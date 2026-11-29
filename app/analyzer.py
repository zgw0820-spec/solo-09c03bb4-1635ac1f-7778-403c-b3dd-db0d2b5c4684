"""Independent IPFIX analyzer used for both the old and the new endpoint.

Each process keeps its own template cache, keyed by the UDP peer plus
observation domain id and template id.  Because the relay forwards each
exporter through its own source port, two switches that share an observation
domain id and template id still get separate cache entries and are decoded
with their own field order.
"""

from __future__ import annotations

import os
import socket
import threading
import time
from collections import deque
from dataclasses import dataclass, field
from typing import Deque

import uvicorn
from fastapi import FastAPI

from . import ipfix
from .relay_core import DropEvent


@dataclass
class StreamStats:
    peer_ip: str
    peer_port: int
    datagrams: int = 0
    bytes: int = 0
    messages: int = 0
    template_sets: int = 0
    template_records: int = 0
    data_sets: int = 0
    records: int = 0
    drops: int = 0
    last_seen: float = 0.0

    def as_dict(self) -> dict:
        return {
            "peer": f"{self.peer_ip}:{self.peer_port}",
            "peer_ip": self.peer_ip,
            "peer_port": self.peer_port,
            "datagrams": self.datagrams,
            "bytes": self.bytes,
            "messages": self.messages,
            "template_sets": self.template_sets,
            "template_records": self.template_records,
            "data_sets": self.data_sets,
            "records": self.records,
            "drops": self.drops,
            "last_seen": self.last_seen,
        }


@dataclass
class AggFlow:
    template_id: int
    source: str
    destination: str
    source_port: int | None
    destination_port: int | None
    protocol: object
    octets: object
    packets: object
    flows: int = 0

    def as_dict(self) -> dict:
        return {
            "template_id": self.template_id,
            "source": self.source,
            "destination": self.destination,
            "source_port": self.source_port,
            "destination_port": self.destination_port,
            "protocol": self.protocol,
            "octets": self.octets,
            "packets": self.packets,
            "flows": self.flows,
        }


@dataclass
class _StreamState:
    stats: StreamStats
    aggregates: dict = field(default_factory=dict)
    recent: Deque[dict] = field(default_factory=lambda: deque(maxlen=25))


@dataclass
class CachedTemplate:
    peer_ip: str
    peer_port: int
    observation_domain_id: int
    template_id: int
    fields: tuple[ipfix.FieldSpec, ...]
    updated_at: float

    def as_dict(self) -> dict:
        return {
            "peer": f"{self.peer_ip}:{self.peer_port}",
            "peer_ip": self.peer_ip,
            "peer_port": self.peer_port,
            "observation_domain_id": self.observation_domain_id,
            "template_id": self.template_id,
            "fields": [f.as_dict() for f in self.fields],
            "record_length": ipfix.record_length(self.fields),
            "updated_at": self.updated_at,
        }


class AnalyzerCore:
    def __init__(self, *, max_drops: int = 100, max_templates: int = 1000):
        self.lock = threading.RLock()
        self.templates: dict[tuple[str, int, int, int], CachedTemplate] = {}
        self.streams: dict[tuple[str, int], _StreamState] = {}
        self.drops: Deque[DropEvent] = deque(maxlen=max_drops)
        self.max_templates = max_templates
        self.started_at = time.time()
        self.total_drops = 0
        self.options_templates_rejected = 0
        self.variable_templates_rejected = 0

    def reset(self) -> None:
        with self.lock:
            self.templates.clear()
            self.streams.clear()
            self.drops.clear()
            self.total_drops = 0
            self.options_templates_rejected = 0
            self.variable_templates_rejected = 0

    def _stream(self, peer: tuple[str, int]) -> _StreamState:
        state = self.streams.get(peer)
        if state is None:
            state = _StreamState(
                stats=StreamStats(peer_ip=peer[0], peer_port=peer[1])
            )
            self.streams[peer] = state
        return state

    def _drop(
        self,
        peer: tuple[str, int],
        reason: str,
        *,
        odid: int | None = None,
        template_id: int | None = None,
        detail: str = "",
        at: float | None = None,
    ) -> None:
        event = DropEvent(
            at=at if at is not None else time.time(),
            source_ip=peer[0],
            source_port=peer[1],
            reason=reason,
            observation_domain_id=odid,
            template_id=template_id,
            detail=detail,
        )
        self.drops.append(event)
        self.total_drops += 1
        self._stream(peer).stats.drops += 1

    def handle_datagram(self, data: bytes, peer: tuple[str, int]) -> None:
        at = time.time()
        with self.lock:
            state = self._stream(peer)
            stats = state.stats
            stats.datagrams += 1
            stats.bytes += len(data)
            stats.last_seen = at
            try:
                for message in ipfix.iter_messages(data):
                    stats.messages += 1
                    self._handle_message(message, peer, state, at)
            except ipfix.IpfixError as exc:
                self._drop(peer, "malformed-datagram", detail=str(exc), at=at)

    def _handle_message(
        self,
        message: ipfix.ParsedMessage,
        peer: tuple[str, int],
        state: _StreamState,
        at: float,
    ) -> None:
        stats = state.stats
        odid = message.observation_domain_id

        for set_id, payload in message.sets:
            if set_id == ipfix.SET_ID_TEMPLATE:
                stats.template_sets += 1
                try:
                    records = ipfix.parse_template_set(payload)
                except ipfix.IpfixError as exc:
                    self._drop(
                        peer, "malformed-template", odid=odid, detail=str(exc), at=at
                    )
                    continue
                for record in records:
                    stats.template_records += 1
                    if ipfix.record_length(record.fields) is None:
                        self.variable_templates_rejected += 1
                        self._drop(
                            peer,
                            "variable-length-template-unsupported",
                            odid=odid,
                            template_id=record.template_id,
                            detail="only fixed-length templates are processed",
                            at=at,
                        )
                        continue
                    key = (peer[0], peer[1], odid, record.template_id)
                    if (
                        len(self.templates) >= self.max_templates
                        and key not in self.templates
                    ):
                        self._drop(
                            peer,
                            "template-cache-full",
                            odid=odid,
                            template_id=record.template_id,
                            at=at,
                        )
                        continue
                    self.templates[key] = CachedTemplate(
                        peer_ip=peer[0],
                        peer_port=peer[1],
                        observation_domain_id=odid,
                        template_id=record.template_id,
                        fields=record.fields,
                        updated_at=at,
                    )
            elif set_id == ipfix.SET_ID_OPTIONS_TEMPLATE:
                stats.template_sets += 1
                self.options_templates_rejected += 1
                template_id = None
                try:
                    records = ipfix.parse_options_template_set(payload)
                    if records:
                        template_id = records[0].template_id
                except ipfix.IpfixError:
                    pass
                self._drop(
                    peer,
                    "options-template-unsupported",
                    odid=odid,
                    template_id=template_id,
                    detail="only ordinary templates are processed",
                    at=at,
                )
            elif set_id >= ipfix.FIRST_DATA_SET_ID:
                stats.data_sets += 1
                key = (peer[0], peer[1], odid, set_id)
                entry = self.templates.get(key)
                if entry is None:
                    self._drop(
                        peer,
                        "missing-template",
                        odid=odid,
                        template_id=set_id,
                        detail="data set dropped; source and template id recorded",
                        at=at,
                    )
                    continue
                try:
                    records = ipfix.decode_data_set(entry.fields, payload)
                except ipfix.IpfixError as exc:
                    self._drop(
                        peer,
                        "malformed-data",
                        odid=odid,
                        template_id=set_id,
                        detail=str(exc),
                        at=at,
                    )
                    continue
                if not records:
                    self._drop(
                        peer,
                        "empty-data",
                        odid=odid,
                        template_id=set_id,
                        at=at,
                    )
                    continue
                stats.records += len(records)
                for chunks in records:
                    self._record_flow(state, set_id, chunks, at)
            else:
                self._drop(
                    peer,
                    "unsupported-set-id",
                    odid=odid,
                    template_id=set_id,
                    at=at,
                )

    def _record_flow(
        self,
        state: _StreamState,
        template_id: int,
        chunks,
        at: float,
    ) -> None:
        flow = ipfix.describe_record(chunks)
        source = flow.get("source_ipv4") or flow.get("source_ipv6")
        destination = flow.get("destination_ipv4") or flow.get("destination_ipv6")
        key = (
            template_id,
            source,
            destination,
            flow.get("source_port"),
            flow.get("destination_port"),
            flow.get("protocol"),
        )
        aggregate = state.aggregates.get(key)
        if aggregate is None:
            aggregate = AggFlow(
                template_id=template_id,
                source=source,
                destination=destination,
                source_port=flow.get("source_port"),
                destination_port=flow.get("destination_port"),
                protocol=flow.get("protocol"),
                octets=flow.get("octets"),
                packets=flow.get("packets"),
            )
            state.aggregates[key] = aggregate
        aggregate.flows += 1
        state.recent.append(
            {
                "at": at,
                "template_id": template_id,
                "fields": flow["fields"],
                "source_ipv4": flow.get("source_ipv4"),
                "destination_ipv4": flow.get("destination_ipv4"),
                "octets": flow.get("octets"),
                "packets": flow.get("packets"),
            }
        )

    def state(self, *, recent_limit: int = 25) -> dict:
        with self.lock:
            streams = []
            for (peer_ip, peer_port), state in sorted(self.streams.items()):
                aggregates = [
                    item.as_dict() for item in state.aggregates.values()
                ]
                streams.append(
                    {
                        **state.stats.as_dict(),
                        "aggregates": aggregates,
                        "recent_flows": list(state.recent)[-recent_limit:],
                        "templates": [
                            tpl.as_dict()
                            for (ip, port, _odid, _tid), tpl in sorted(
                                self.templates.items()
                            )
                            if (ip, port) == (peer_ip, peer_port)
                        ],
                    }
                )
            return {
                "started_at": self.started_at,
                "total_drops": self.total_drops,
                "options_templates_rejected": self.options_templates_rejected,
                "variable_templates_rejected": self.variable_templates_rejected,
                "templates": [
                    tpl.as_dict()
                    for _key, tpl in sorted(self.templates.items())
                ],
                "streams": streams,
                "drops": [event.as_dict() for event in list(self.drops)],
            }


class AnalyzerService:
    def __init__(self, name: str, udp_port: int, control_port: int):
        self.name = name
        self.udp_port = udp_port
        self.control_port = control_port
        self.core = AnalyzerCore()
        self._sock = None
        self._thread: threading.Thread | None = None
        self._stop = threading.Event()

    def start_socket(self) -> None:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind(("0.0.0.0", self.udp_port))
        sock.settimeout(0.5)
        self._sock = sock
        self._thread = threading.Thread(
            target=self._receive_loop, name=f"analyzer-{self.name}", daemon=True
        )
        self._thread.start()

    def _receive_loop(self) -> None:
        while not self._stop.is_set():
            try:
                data, peer = self._sock.recvfrom(65535)
            except socket.timeout:
                continue
            except OSError:
                break
            self.core.handle_datagram(data, (peer[0], peer[1]))

    def stop(self) -> None:
        self._stop.set()
        if self._sock is not None:
            self._sock.close()
        if self._thread is not None:
            self._thread.join(timeout=2)

    def app(self) -> FastAPI:
        api = FastAPI(title=f"IPFIX analyzer ({self.name})")

        @api.get("/health")
        def health():
            return {"ok": True, "name": self.name}

        @api.get("/status")
        def status(recent: int = 25):
            return {
                "name": self.name,
                "udp_port": self.udp_port,
                "running": self._thread is not None and self._thread.is_alive(),
                **self.core.state(recent_limit=max(0, min(recent, 200))),
            }

        @api.post("/reset")
        def reset():
            self.core.reset()
            return {"ok": True, "reset": True}

        return api


def create_app() -> FastAPI:
    name = os.environ.get("ANALYZER_NAME", "analyzer")
    udp_port = int(os.environ.get("ANALYZER_UDP_PORT", "2055"))
    control_port = int(os.environ.get("ANALYZER_CONTROL_PORT", "8085"))
    service = AnalyzerService(name, udp_port, control_port)
    service.start_socket()
    app = service.app()
    app.state.service = service
    return app


def main() -> None:
    application = create_app()
    service = application.state.service
    print(
        f"analyzer {service.name}: udp/{service.udp_port} control/{service.control_port}",
        flush=True,
    )
    uvicorn.run(
        application, host="0.0.0.0", port=service.control_port, log_level="warning"
    )


if __name__ == "__main__":
    main()
