"""Two sample switch exporters.

Both switches use observation domain 7 and template id 300.  Their templates
carry the same fields in a different order (and use two different timestamp
IEs), so a decoder that keys a cache only by ODID/template id will decode one
of them wrongly.  The relay and analyzers key by UDP peer as well.
"""

from __future__ import annotations

import os
import socket
import time

import uvicorn
from fastapi import FastAPI
from pydantic import BaseModel

from . import ipfix

MISSING_TEMPLATE_ID = 399


def _field(ie: int, length: int) -> dict:
    return {"ie": ie, "length": length}


# Switch A: source first, octets before packets, millisecond start.
SWITCH_A = {
    "key": "a",
    "label": "Switch A (source-first template)",
    "observation_domain_id": 7,
    "template_id": 300,
    "fields": [
        _field(8, 4),    # sourceIPv4Address
        _field(12, 4),   # destinationIPv4Address
        _field(7, 2),    # sourceTransportPort
        _field(11, 2),   # destinationTransportPort
        _field(1, 4),    # octetDeltaCount
        _field(2, 4),    # packetDeltaCount
        _field(152, 8),  # flowStartMilliseconds
    ],
    "flows": [
        {"8": "10.1.1.1", "12": "10.2.2.2", "7": 5000, "11": 443,
         "1": 1200, "2": 3, "152": 1750000000000},
        {"8": "10.1.1.5", "12": "10.2.2.9", "7": 5001, "11": 80,
         "1": 800, "2": 2, "152": 1750000000500},
    ],
}

# Switch B: destination first, packets before octets, millisecond end.
SWITCH_B = {
    "key": "b",
    "label": "Switch B (destination-first template)",
    "observation_domain_id": 7,
    "template_id": 300,
    "fields": [
        _field(12, 4),   # destinationIPv4Address
        _field(8, 4),    # sourceIPv4Address
        _field(11, 2),   # destinationTransportPort
        _field(7, 2),    # sourceTransportPort
        _field(2, 4),    # packetDeltaCount
        _field(1, 4),    # octetDeltaCount
        _field(153, 8),  # flowEndMilliseconds
    ],
    "flows": [
        {"12": "10.4.4.4", "8": "10.3.3.3", "11": 8443, "7": 6000,
         "2": 7, "1": 5000, "153": 1750000001000},
        {"12": "10.4.4.1", "8": "10.3.3.7", "11": 53, "7": 6001,
         "2": 1, "1": 300, "153": 1750000001500},
    ],
}

SWITCHES = {sample["key"]: sample for sample in (SWITCH_A, SWITCH_B)}


def encode_value(ie: int, length: int, value) -> bytes:
    if isinstance(value, (bytes, bytearray)):
        raw = bytes(value)
        if len(raw) != length:
            raise ValueError(f"field {ie}: expected {length} bytes, got {len(raw)}")
        return raw
    if ie in (8, 12, 225, 226):
        import ipaddress

        raw = ipaddress.IPv4Address(value).packed
        if len(raw) != length:
            raise ValueError(f"field {ie}: IPv4 needs 4 bytes, template has {length}")
        return raw
    number = int(value)
    return number.to_bytes(length, "big", signed=False)


def encode_flow(sample: dict, flow: dict) -> bytes:
    return b"".join(
        encode_value(field["ie"], field["length"], flow[str(field["ie"])])
        for field in sample["fields"]
    )


class SwitchSender:
    """Transport-level exporter: builds IPFIX and sends UDP to the relay."""

    def __init__(
        self,
        sample: dict,
        relay_addr: tuple[str, int],
        *,
        source_port: int = 0,
    ):
        self.sample = sample
        self.relay_addr = relay_addr
        self.source_port = source_port
        self.sequence = 0
        self.stats = {
            "templates_sent": 0,
            "data_messages_sent": 0,
            "records_sent": 0,
            "missing_template_messages_sent": 0,
            "send_errors": 0,
        }
        self._sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self._sock.bind(("0.0.0.0", source_port))

    @property
    def key(self) -> str:
        return self.sample["key"]

    def _fields(self) -> tuple[ipfix.FieldSpec, ...]:
        return ipfix.fields_from_dicts(self.sample["fields"])

    def _send(self, message: bytes) -> None:
        try:
            self._sock.sendto(message, self.relay_addr)
        except OSError:
            self.stats["send_errors"] += 1

    def send_template(self) -> bytes:
        message = ipfix.build_template_message(
            self.sample["template_id"],
            self._fields(),
            observation_domain_id=self.sample["observation_domain_id"],
            sequence_number=self.sequence,
        )
        self._send(message)
        self.stats["templates_sent"] += 1
        return message

    def send_data(self, count: int = 3) -> bytes:
        flows = self.sample["flows"]
        records = [
            encode_flow(self.sample, flows[index % len(flows)])
            for index in range(max(1, count))
        ]
        message = ipfix.build_data_message(
            self.sample["template_id"],
            records,
            observation_domain_id=self.sample["observation_domain_id"],
            sequence_number=self.sequence,
            export_time=int(time.time()),
        )
        self._send(message)
        self.sequence += len(records)
        self.stats["data_messages_sent"] += 1
        self.stats["records_sent"] += len(records)
        return message

    def send_data_with_unknown_template(self, count: int = 1) -> bytes:
        """One message: a valid data set plus a set for an undeclared template.

        The relay must drop only the undeclared set and forward the valid one.
        """
        flows = self.sample["flows"]
        valid_payload = b"".join(
            encode_flow(self.sample, flows[index % len(flows)])
            for index in range(max(1, count))
        )
        unknown_payload = b"\xde\xad\xbe\xef" * max(1, count)
        message = ipfix.build_message(
            [
                (self.sample["template_id"], valid_payload),
                (MISSING_TEMPLATE_ID, unknown_payload),
            ],
            observation_domain_id=self.sample["observation_domain_id"],
            sequence_number=self.sequence,
            export_time=int(time.time()),
        )
        self._send(message)
        self.sequence += len(valid_payload) // ipfix.record_length(
            self._fields()
        )
        self.stats["data_messages_sent"] += 1
        self.stats["missing_template_messages_sent"] += 1
        self.stats["records_sent"] += len(valid_payload) // ipfix.record_length(
            self._fields()
        )
        return message

    def close(self) -> None:
        self._sock.close()

    def status(self) -> dict:
        return {
            "key": self.key,
            "label": self.sample["label"],
            "observation_domain_id": self.sample["observation_domain_id"],
            "template_id": self.sample["template_id"],
            "fields": [
                f.as_dict() for f in self._fields()
            ],
            "relay": f"{self.relay_addr[0]}:{self.relay_addr[1]}",
            "sequence": self.sequence,
            **self.stats,
        }


class _CountBody(BaseModel):
    count: int = 3


def create_app(sender: SwitchSender) -> FastAPI:
    api = FastAPI(title=f"sample switch {sender.key}")
    api.state.sender = sender

    def _count(count: int) -> int:
        return max(1, min(int(count), 100))

    @api.get("/health")
    def health():
        return {"ok": True, "switch": sender.key}

    @api.get("/status")
    def status():
        return sender.status()

    @api.post("/send/template")
    def send_template():
        sender.send_template()
        return {"ok": True, **sender.status()}

    @api.post("/send/data")
    def send_data(body: _CountBody):
        sender.send_data(_count(body.count))
        return {"ok": True, **sender.status()}

    @api.post("/send/unknown-template")
    def send_unknown_template(body: _CountBody):
        sender.send_data_with_unknown_template(_count(body.count))
        return {"ok": True, **sender.status()}

    @api.get("/template")
    def template():
        return {
            "observation_domain_id": sender.sample["observation_domain_id"],
            "template_id": sender.sample["template_id"],
            "fields": [f.as_dict() for f in sender._fields()],
        }

    return api


def build_sender_from_env() -> SwitchSender:
    key = os.environ.get("SWITCH_KEY", "a")
    if key not in SWITCHES:
        raise SystemExit(f"unknown SWITCH_KEY {key!r}; expected one of {sorted(SWITCHES)}")
    relay_host = os.environ.get("RELAY_HOST", "relay")
    relay_port = int(os.environ.get("RELAY_PORT", "2055"))
    return SwitchSender(
        SWITCHES[key],
        (relay_host, relay_port),
        source_port=int(os.environ.get("SWITCH_SOURCE_PORT", "0")),
    )


def main() -> None:
    application = create_app(build_sender_from_env())
    sender: SwitchSender = application.state.sender
    control_port = int(os.environ.get("SWITCH_CONTROL_PORT", "8091"))
    print(
        f"switch {sender.key}: template {sender.sample['template_id']} "
        f"odid {sender.sample['observation_domain_id']} "
        f"-> relay {sender.relay_addr[0]}:{sender.relay_addr[1]}",
        flush=True,
    )
    uvicorn.run(application, host="0.0.0.0", port=control_port, log_level="warning")


if __name__ == "__main__":
    main()
