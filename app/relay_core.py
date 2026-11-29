"""Packet-level logic for the UDP relay.

The core is transport independent so it can be unit tested. It returns a list
of :class:`Forward` objects; the UDP protocol sends them to the old analyzer
always and to the new analyzer only once it has been attached.

Design notes
------------
* Template caches are keyed by ``(exporter_ip, exporter_port, odid,
  template_id)``.  This is essential: the two switch sample sources share
  observation domain id and template id but use different field orders, so a
  cache keyed only by ODID/template id would decode one switch with the other
  switch's template.
* Set payloads are forwarded byte-for-byte.  Template field order is therefore
  preserved all the way to the analyzers.
* A message may contain several sets.  Each set is handled separately so one
  data set with an unknown template is dropped while the other sets in the
  same message continue.
* Only ordinary template sets (id 2) and fixed-length data sets are accepted.
"""

from __future__ import annotations

import time
from collections import deque
from dataclasses import dataclass
from typing import Deque, Iterable

from . import ipfix

NEW = "new"
OLD = "old"


@dataclass(frozen=True)
class Forward:
    """One IPFIX message to send downstream on behalf of an exporter."""

    source_ip: str
    source_port: int
    message: bytes
    targets: frozenset[str]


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
class ExporterStats:
    source_ip: str
    source_port: int
    datagrams: int = 0
    bytes: int = 0
    messages: int = 0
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
        self.exporters: dict[tuple[str, int], ExporterStats] = {}
        self.drops: Deque[DropEvent] = deque(maxlen=max_drops)
        self.new_attached = False
        self.max_templates = max_templates
        self.started_at = time.time()
        self.total_drops = 0
        self.messages_parsed = 0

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
        """Process one UDP datagram, returning messages to forward."""
        at = time.time()
        stats = self._stats(source)
        stats.datagrams += 1
        stats.bytes += len(data)
        stats.last_seen = at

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

    # ------------------------------------------------------------------ replay
    def build_template_replay(self) -> list[Forward]:
        """Templates to send to the new analyzer when it is attached.

        Replaying the relay's cached templates makes the first data batch the
        new analyzer receives decodable with templates that the relay already
        holds.  Templates are grouped per exporter/ODID so the analyzers keep
        each exporter's original field order.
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
            "drops": [event.as_dict() for event in list(self.drops)],
        }
