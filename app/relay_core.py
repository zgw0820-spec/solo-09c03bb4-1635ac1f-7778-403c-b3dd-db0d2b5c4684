"""Packet-level logic for the UDP relay.

The core is transport independent so it can be unit tested. It returns a list
of :class:`Forward` objects; the UDP protocol sends them to the old analyzer
always and to the new analyzer only once it has been attached.

Design notes
------------
* One UDP port receives IPFIX (version 10) and NetFlow v9 (version 9)
  datagrams mixed together; the version field selects the parser.
* Template caches are keyed by ``(exporter_ip, exporter_port, odid,
  template_id)`` and the two protocols use *separate* caches: a v9 source id
  may equal an IPFIX observation domain id and the template ids may collide
  as well, even on the same exporter IP:port.  Each side updates its own
  cache and the analyzers decode each stream with its own template.
* Every ``Forward`` carries a ``protocol`` tag so the UDP layer gives each
  exporter *and each protocol* its own egress socket.  The analyzers key
  their caches by UDP peer, so the converted v9 stream and the native IPFIX
  stream of the same exporter never share a template cache entry.
* Set payloads are forwarded byte-for-byte.  Template field order is therefore
  preserved all the way to the analyzers.
* A message may contain several sets.  Each set is handled separately so one
  data set with an unknown template is dropped while the other sets in the
  same message continue.
* Only ordinary template sets (id 2) and fixed-length data sets are accepted.
* NetFlow v9 templates are convertible only when they carry src/dst IPv4,
  IN_BYTES, FIRST_SWITCHED and LAST_SWITCHED as 4-octet fields.  A template
  id that is redefined into an unsupported shape stops (drops) the v9 data
  referencing it until a supported definition arrives again.
"""

from __future__ import annotations

import time
from collections import deque
from dataclasses import dataclass
from typing import Deque, Iterable

from . import ipfix, netflow9

NEW = "new"
OLD = "old"

PROTOCOL_IPFIX = "ipfix"
PROTOCOL_V9 = "v9"

# The IPFIX template the relay generates for every supported v9 template.
V9_CONVERTED_FIELDS: tuple[ipfix.FieldSpec, ...] = (
    ipfix.FieldSpec(ie=8, length=4),    # sourceIPv4Address
    ipfix.FieldSpec(ie=12, length=4),   # destinationIPv4Address
    ipfix.FieldSpec(ie=1, length=4),    # octetDeltaCount
    ipfix.FieldSpec(ie=152, length=8),  # flowStartMilliseconds
    ipfix.FieldSpec(ie=153, length=8),  # flowEndMilliseconds
)


@dataclass(frozen=True)
class Forward:
    """One IPFIX message to send downstream on behalf of an exporter."""

    source_ip: str
    source_port: int
    message: bytes
    targets: frozenset[str]
    protocol: str = PROTOCOL_IPFIX


@dataclass
class DropEvent:
    at: float
    source_ip: str
    source_port: int
    reason: str
    observation_domain_id: int | None = None
    template_id: int | None = None
    detail: str = ""

    def as_dict(self) -> dict:
        return {
            "at": self.at,
            "source": f"{self.source_ip}:{self.source_port}",
            "source_ip": self.source_ip,
            "source_port": self.source_port,
            "reason": self.reason,
            "observation_domain_id": self.observation_domain_id,
            "template_id": self.template_id,
            "detail": self.detail,
        }


@dataclass
class TemplateEntry:
    source_ip: str
    source_port: int
    observation_domain_id: int
    template_id: int
    fields: tuple[ipfix.FieldSpec, ...]
    updated_at: float

    @property
    def record_length(self) -> int | None:
        return ipfix.record_length(self.fields)

    def as_dict(self) -> dict:
        return {
            "source": f"{self.source_ip}:{self.source_port}",
            "source_ip": self.source_ip,
            "source_port": self.source_port,
            "observation_domain_id": self.observation_domain_id,
            "template_id": self.template_id,
            "fields": [f.as_dict() for f in self.fields],
            "record_length": self.record_length,
            "updated_at": self.updated_at,
        }


@dataclass
class V9TemplateEntry:
    """A NetFlow v9 template as last defined by the exporter.

    Unsupported definitions are kept (with the reason) so that data
    referencing the template id is dropped with an explanation instead of
    being decoded with a stale definition.
    """

    source_ip: str
    source_port: int
    source_id: int
    template_id: int
    fields: tuple[netflow9.V9Field, ...]
    supported: bool
    reason: str
    updated_at: float

    @property
    def record_length(self) -> int | None:
        try:
            return netflow9.record_length(self.fields)
        except netflow9.V9Error:
            return None

    def as_dict(self) -> dict:
        return {
            "source": f"{self.source_ip}:{self.source_port}",
            "source_ip": self.source_ip,
            "source_port": self.source_port,
            "source_id": self.source_id,
            "template_id": self.template_id,
            "fields": [f.as_dict() for f in self.fields],
            "record_length": self.record_length,
            "supported": self.supported,
            "reason": self.reason,
            "updated_at": self.updated_at,
        }


@dataclass
class ExporterStats:
    source_ip: str
    source_port: int
    datagrams: int = 0
    bytes: int = 0
    messages: int = 0
    v9_packets: int = 0
    template_sets: int = 0
    template_records: int = 0
    data_sets: int = 0
    records: int = 0
    sets_forwarded: int = 0
    drops: int = 0
    last_seen: float = 0.0

    def as_dict(self) -> dict:
        return {
            "source": f"{self.source_ip}:{self.source_port}",
            "source_ip": self.source_ip,
            "source_port": self.source_port,
            "datagrams": self.datagrams,
            "bytes": self.bytes,
            "messages": self.messages,
            "v9_packets": self.v9_packets,
            "template_sets": self.template_sets,
            "template_records": self.template_records,
            "data_sets": self.data_sets,
            "records": self.records,
            "sets_forwarded": self.sets_forwarded,
            "drops": self.drops,
            "last_seen": self.last_seen,
        }


def _first_options_template_id(payload: bytes) -> int | None:
    try:
        records = ipfix.parse_options_template_set(payload)
    except ipfix.IpfixError:
        return None
    return records[0].template_id if records else None


class RelayCore:
    """Parses ingress datagrams, validates them against templates, forwards."""

    def __init__(self, *, max_drops: int = 100, max_templates: int = 1000):
        self.templates: dict[tuple[str, int, int, int], TemplateEntry] = {}
        self.v9_templates: dict[tuple[str, int, int, int], V9TemplateEntry] = {}
        self.exporters: dict[tuple[str, int], ExporterStats] = {}
        self.drops: Deque[DropEvent] = deque(maxlen=max_drops)
        self.new_attached = False
        self.max_templates = max_templates
        self.started_at = time.time()
        self.total_drops = 0
        self.messages_parsed = 0
        self.v9_packets = 0
        self.v9_records_converted = 0
        self._v9_sequences: dict[tuple[str, int, int], int] = {}

    # ------------------------------------------------------------------ helpers
    def _stats(self, source: tuple[str, int]) -> ExporterStats:
        stats = self.exporters.get(source)
        if stats is None:
            stats = ExporterStats(source_ip=source[0], source_port=source[1])
            self.exporters[source] = stats
        return stats

    def _drop(
        self,
        source: tuple[str, int],
        reason: str,
        *,
        odid: int | None = None,
        template_id: int | None = None,
        detail: str = "",
        at: float | None = None,
    ) -> None:
        event = DropEvent(
            at=at if at is not None else time.time(),
            source_ip=source[0],
            source_port=source[1],
            reason=reason,
            observation_domain_id=odid,
            template_id=template_id,
            detail=detail,
        )
        self.drops.append(event)
        self.total_drops += 1
        self._stats(source).drops += 1

    def _targets(self) -> frozenset[str]:
        return frozenset({OLD, NEW}) if self.new_attached else frozenset({OLD})

    def _forward(
        self,
        set_id: int,
        payload: bytes,
        message: ipfix.ParsedMessage,
        source: tuple[str, int],
        *,
        targets: Iterable[str] | None = None,
        sequence_number: int | None = None,
        export_time: int | None = None,
    ) -> Forward:
        built = ipfix.build_message(
            [(set_id, payload)],
            observation_domain_id=message.observation_domain_id,
            sequence_number=(
                message.sequence_number
                if sequence_number is None
                else sequence_number
            ),
            export_time=(
                message.export_time if export_time is None else export_time
            ),
        )
        return Forward(
            source_ip=source[0],
            source_port=source[1],
            message=built,
            targets=(
                self._targets() if targets is None else frozenset(targets)
            ),
        )

    # ------------------------------------------------------------------- ingest
    def handle_datagram(
        self, data: bytes, source: tuple[str, int]
    ) -> list[Forward]:
        """Process one UDP datagram, returning messages to forward.

        IPFIX and NetFlow v9 share the same UDP port; the version field in
        the first two octets selects the parser.
        """
        at = time.time()
        stats = self._stats(source)
        stats.datagrams += 1
        stats.bytes += len(data)
        stats.last_seen = at

        if len(data) >= 2:
            version = int.from_bytes(data[:2], "big")
            if version == ipfix.VERSION:
                return self._handle_ipfix_datagram(data, source, stats, at)
            if version == netflow9.VERSION:
                return self._handle_v9_datagram(data, source, stats, at)
            self._drop(
                source,
                "unknown-version",
                detail=f"neither IPFIX (10) nor NetFlow v9 (9): version {version}",
                at=at,
            )
        else:
            self._drop(source, "malformed-datagram", detail="datagram too short", at=at)
        return []

    def _handle_ipfix_datagram(
        self,
        data: bytes,
        source: tuple[str, int],
        stats: ExporterStats,
        at: float,
    ) -> list[Forward]:
        forwards: list[Forward] = []
        try:
            for message in ipfix.iter_messages(data):
                self.messages_parsed += 1
                stats.messages += 1
                forwards.extend(self._handle_message(message, source, stats, at))
        except ipfix.IpfixError as exc:
            # Messages already yielded above have been handled; only the
            # malformed remainder of the datagram is lost.
            self._drop(
                source, "malformed-datagram", detail=str(exc), at=at
            )
        return forwards

    def _handle_message(
        self,
        message: ipfix.ParsedMessage,
        source: tuple[str, int],
        stats: ExporterStats,
        at: float,
    ) -> list[Forward]:
        forwards: list[Forward] = []
        odid = message.observation_domain_id

        for set_id, payload in message.sets:
            if set_id == ipfix.SET_ID_TEMPLATE:
                stats.template_sets += 1
                forwards.extend(
                    self._handle_ordinary_templates(
                        payload, message, source, stats, at
                    )
                )
            elif set_id == ipfix.SET_ID_OPTIONS_TEMPLATE:
                stats.template_sets += 1
                self._drop(
                    source,
                    "options-template-unsupported",
                    odid=odid,
                    template_id=_first_options_template_id(payload),
                    detail="only ordinary templates are processed",
                    at=at,
                )
            elif set_id >= ipfix.FIRST_DATA_SET_ID:
                stats.data_sets += 1
                key = (source[0], source[1], odid, set_id)
                entry = self.templates.get(key)
                if entry is None:
                    self._drop(
                        source,
                        "missing-template",
                        odid=odid,
                        template_id=set_id,
                        detail="data set dropped; other sets in the message continue",
                        at=at,
                    )
                    continue
                try:
                    records = ipfix.decode_data_set(entry.fields, payload)
                except ipfix.IpfixError as exc:
                    self._drop(
                        source,
                        "malformed-data",
                        odid=odid,
                        template_id=set_id,
                        detail=str(exc),
                        at=at,
                    )
                    continue
                stats.records += len(records)
                forwards.append(
                    self._forward(set_id, payload, message, source)
                )
                stats.sets_forwarded += 1
            else:
                self._drop(
                    source,
                    "unsupported-set-id",
                    odid=odid,
                    template_id=set_id,
                    detail=f"reserved set id {set_id}",
                    at=at,
                )
        return forwards

    def _handle_ordinary_templates(
        self,
        payload: bytes,
        message: ipfix.ParsedMessage,
        source: tuple[str, int],
        stats: ExporterStats,
        at: float,
    ) -> list[Forward]:
        odid = message.observation_domain_id
        try:
            records = ipfix.parse_template_set(payload)
        except ipfix.IpfixError as exc:
            self._drop(
                source,
                "malformed-template",
                odid=odid,
                detail=str(exc),
                at=at,
            )
            return []

        accepted: list[ipfix.TemplateRecord] = []
        for record in records:
            stats.template_records += 1
            if ipfix.record_length(record.fields) is None:
                self._drop(
                    source,
                    "variable-length-template-unsupported",
                    odid=odid,
                    template_id=record.template_id,
                    detail="only fixed-length templates are processed",
                    at=at,
                )
                continue
            key = (source[0], source[1], odid, record.template_id)
            if len(self.templates) >= self.max_templates and key not in self.templates:
                self._drop(
                    source,
                    "template-cache-full",
                    odid=odid,
                    template_id=record.template_id,
                    at=at,
                )
                continue
            self.templates[key] = TemplateEntry(
                source_ip=source[0],
                source_port=source[1],
                observation_domain_id=odid,
                template_id=record.template_id,
                fields=record.fields,
                updated_at=at,
            )
            accepted.append(record)

        if not accepted:
            return []
        # Re-encode only accepted records so unsupported templates (for
        # example variable-length ones) are never forwarded.
        rebuilt = ipfix.encode_template_payload(accepted)
        forward = self._forward(
            ipfix.SET_ID_TEMPLATE, rebuilt, message, source
        )
        stats.sets_forwarded += 1
        return [forward]

    # ----------------------------------------------------------- NetFlow v9
    def _handle_v9_datagram(
        self,
        data: bytes,
        source: tuple[str, int],
        stats: ExporterStats,
        at: float,
    ) -> list[Forward]:
        try:
            packet = netflow9.parse_packet(data)
        except netflow9.V9Error as exc:
            self._drop(source, "malformed-v9-datagram", detail=str(exc), at=at)
            return []
        self.v9_packets += 1
        stats.v9_packets += 1

        forwards: list[Forward] = []
        for flowset in packet.flowsets:
            flowset_id = flowset.flowset_id
            if flowset_id == netflow9.FLOWSET_TEMPLATE:
                stats.template_sets += 1
                forwards.extend(
                    self._handle_v9_templates(
                        flowset.payload, packet, source, stats, at
                    )
                )
            elif flowset_id == netflow9.FLOWSET_OPTIONS_TEMPLATE:
                stats.template_sets += 1
                self._drop(
                    source,
                    "options-template-unsupported",
                    odid=packet.source_id,
                    detail="v9 options FlowSet; only ordinary templates are processed",
                    at=at,
                )
            elif flowset_id >= netflow9.FIRST_TEMPLATE_ID:
                stats.data_sets += 1
                forward = self._handle_v9_data(flowset, packet, source, stats, at)
                if forward is not None:
                    forwards.append(forward)
            else:
                self._drop(
                    source,
                    "unsupported-set-id",
                    odid=packet.source_id,
                    template_id=flowset_id,
                    detail=f"reserved v9 FlowSet id {flowset_id}",
                    at=at,
                )
        return forwards

    def _v9_sequence(
        self, source: tuple[str, int], source_id: int, advance: int = 0
    ) -> int:
        key = (source[0], source[1], source_id)
        sequence = self._v9_sequences.get(key, 0)
        self._v9_sequences[key] = sequence + advance
        return sequence

    def _v9_converted_template_message(
        self, template_id: int, packet: netflow9.V9Packet, source: tuple[str, int]
    ) -> bytes:
        payload = ipfix.encode_template_payload(
            [
                ipfix.TemplateRecord(
                    template_id=template_id, fields=V9_CONVERTED_FIELDS
                )
            ]
        )
        return ipfix.build_message(
            [(ipfix.SET_ID_TEMPLATE, payload)],
            observation_domain_id=packet.source_id,
            sequence_number=self._v9_sequence(source, packet.source_id),
            export_time=packet.unix_secs,
        )

    def _handle_v9_templates(
        self,
        payload: bytes,
        packet: netflow9.V9Packet,
        source: tuple[str, int],
        stats: ExporterStats,
        at: float,
    ) -> list[Forward]:
        try:
            records = netflow9.parse_template_flowset(payload)
        except netflow9.V9Error as exc:
            self._drop(
                source,
                "malformed-template",
                odid=packet.source_id,
                detail=str(exc),
                at=at,
            )
            return []

        forwards: list[Forward] = []
        for record in records:
            stats.template_records += 1
            reason = netflow9.unsupported_reason(record.fields)
            key = (source[0], source[1], packet.source_id, record.template_id)
            if (
                len(self.v9_templates) >= self.max_templates
                and key not in self.v9_templates
            ):
                self._drop(
                    source,
                    "template-cache-full",
                    odid=packet.source_id,
                    template_id=record.template_id,
                    at=at,
                )
                continue
            # Replace whatever definition was cached, even a supported one:
            # the exporter's latest definition wins.
            self.v9_templates[key] = V9TemplateEntry(
                source_ip=source[0],
                source_port=source[1],
                source_id=packet.source_id,
                template_id=record.template_id,
                fields=record.fields,
                supported=reason is None,
                reason=reason or "",
                updated_at=at,
            )
            if reason is not None:
                self._drop(
                    source,
                    "v9-template-unsupported",
                    odid=packet.source_id,
                    template_id=record.template_id,
                    detail=(
                        f"v9 模板改为不支持的定义（{reason}）；引用该模板号的 "
                        "v9 数据将停发，收到支持的定义后恢复"
                    ),
                    at=at,
                )
                continue
            # Announce the converted IPFIX template downstream so analyzers
            # can decode the converted data records that follow.
            message = self._v9_converted_template_message(
                record.template_id, packet, source
            )
            stats.sets_forwarded += 1
            forwards.append(
                Forward(
                    source_ip=source[0],
                    source_port=source[1],
                    message=message,
                    targets=self._targets(),
                    protocol=PROTOCOL_V9,
                )
            )
        return forwards

    def _handle_v9_data(
        self,
        flowset: netflow9.V9FlowSet,
        packet: netflow9.V9Packet,
        source: tuple[str, int],
        stats: ExporterStats,
        at: float,
    ) -> Forward | None:
        template_id = flowset.flowset_id
        key = (source[0], source[1], packet.source_id, template_id)
        entry = self.v9_templates.get(key)
        if entry is None:
            self._drop(
                source,
                "missing-template",
                odid=packet.source_id,
                template_id=template_id,
                detail="v9 data FlowSet dropped; no template cached",
                at=at,
            )
            return None
        if not entry.supported:
            self._drop(
                source,
                "v9-template-unsupported",
                odid=packet.source_id,
                template_id=template_id,
                detail=(
                    f"v9 数据停发：模板 {template_id} 当前为不支持的定义"
                    f"（{entry.reason}），等待支持的定义"
                ),
                at=at,
            )
            return None
        try:
            raws = list(netflow9.iter_data_records(entry.fields, flowset.payload))
        except netflow9.V9Error as exc:
            self._drop(
                source,
                "malformed-data",
                odid=packet.source_id,
                template_id=template_id,
                detail=str(exc),
                at=at,
            )
            return None
        if not raws:
            self._drop(
                source,
                "empty-data",
                odid=packet.source_id,
                template_id=template_id,
                at=at,
            )
            return None
        converted = [
            netflow9.convert_record(
                entry.fields,
                raw,
                sys_uptime_ms=packet.sys_uptime_ms,
                unix_secs=packet.unix_secs,
            )
            for raw in raws
        ]
        message = ipfix.build_data_message(
            template_id,
            converted,
            observation_domain_id=packet.source_id,
            sequence_number=self._v9_sequence(
                source, packet.source_id, advance=len(converted)
            ),
            export_time=packet.unix_secs,
        )
        stats.records += len(converted)
        stats.sets_forwarded += 1
        self.v9_records_converted += len(converted)
        return Forward(
            source_ip=source[0],
            source_port=source[1],
            message=message,
            targets=self._targets(),
            protocol=PROTOCOL_V9,
        )

    # ------------------------------------------------------------------ replay
    def build_template_replay(self) -> list[Forward]:
        """Templates to send to the new analyzer when it is attached.

        Replaying the relay's cached templates makes the first data batch the
        new analyzer receives decodable with templates that the relay already
        holds.  Templates are grouped per exporter/ODID so the analyzers keep
        each exporter's original field order.  Supported v9 templates are
        replayed as their converted IPFIX form on the v9 egress stream.
        """
        groups: dict[tuple[str, int, int], list[ipfix.TemplateRecord]] = {}
        for (source_ip, source_port, odid, _tid), entry in sorted(
            self.templates.items()
        ):
            groups.setdefault((source_ip, source_port, odid), []).append(
                ipfix.TemplateRecord(
                    template_id=entry.template_id, fields=entry.fields
                )
            )
        now = int(time.time())
        forwards: list[Forward] = []
        for (source_ip, source_port, odid), records in groups.items():
            payload = ipfix.encode_template_payload(records)
            message = ipfix.build_message(
                [(ipfix.SET_ID_TEMPLATE, payload)],
                observation_domain_id=odid,
                sequence_number=0,
                export_time=now,
            )
            forwards.append(
                Forward(
                    source_ip=source_ip,
                    source_port=source_port,
                    message=message,
                    targets=frozenset({NEW}),
                    protocol=PROTOCOL_IPFIX,
                )
            )
        v9_groups: dict[tuple[str, int, int], list[ipfix.TemplateRecord]] = {}
        for (source_ip, source_port, source_id, _tid), entry in sorted(
            self.v9_templates.items()
        ):
            if not entry.supported:
                continue
            v9_groups.setdefault((source_ip, source_port, source_id), []).append(
                ipfix.TemplateRecord(
                    template_id=entry.template_id, fields=V9_CONVERTED_FIELDS
                )
            )
        for (source_ip, source_port, source_id), records in v9_groups.items():
            payload = ipfix.encode_template_payload(records)
            message = ipfix.build_message(
                [(ipfix.SET_ID_TEMPLATE, payload)],
                observation_domain_id=source_id,
                sequence_number=self._v9_sequence(
                    (source_ip, source_port), source_id
                ),
                export_time=now,
            )
            forwards.append(
                Forward(
                    source_ip=source_ip,
                    source_port=source_port,
                    message=message,
                    targets=frozenset({NEW}),
                    protocol=PROTOCOL_V9,
                )
            )
        return forwards

    def attach_new(self) -> list[Forward]:
        replay = self.build_template_replay()
        self.new_attached = True
        return replay

    def detach_new(self) -> None:
        self.new_attached = False

    # ------------------------------------------------------------------- state
    def state(self) -> dict:
        return {
            "new_attached": self.new_attached,
            "started_at": self.started_at,
            "messages_parsed": self.messages_parsed,
            "total_drops": self.total_drops,
            "v9": {
                "packets": self.v9_packets,
                "records_converted": self.v9_records_converted,
                "templates": len(self.v9_templates),
                "unsupported": sum(
                    1 for entry in self.v9_templates.values() if not entry.supported
                ),
            },
            "counters": {
                "exporters": len(self.exporters),
                "templates": len(self.templates),
                "drops": self.total_drops,
            },
            "exporters": [
                stats.as_dict()
                for _key, stats in sorted(self.exporters.items())
            ],
            "templates": [
                entry.as_dict()
                for _key, entry in sorted(self.templates.items())
            ],
            "v9_templates": [
                entry.as_dict()
                for _key, entry in sorted(self.v9_templates.items())
            ],
            "drops": [event.as_dict() for event in list(self.drops)],
        }
