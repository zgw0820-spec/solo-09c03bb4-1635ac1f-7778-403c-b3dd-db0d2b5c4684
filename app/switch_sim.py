"""Two sample switch exporters.

Both switches use observation domain 7 and template id 300.  Their templates
carry the same fields in a different order (and use two different timestamp
IEs), so a decoder that keys a cache only by ODID/template id will decode one
of them wrongly.  The relay and analyzers key by UDP peer as well.

Each switch *also* exports NetFlow v9 from the same UDP source port to the
same relay port, with a v9 source id and template id that deliberately equal
its IPFIX observation domain id and template id (7 and 300) but with yet
another field order.  The relay must keep the two protocol caches separate
and convert the v9 records to IPFIX.
"""

from __future__ import annotations

import ipaddress
import os
import socket
import time

import uvicorn
from fastapi import FastAPI
from pydantic import BaseModel

from . import ipfix, netflow9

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

# NetFlow v9 definitions.  Source id and template id deliberately match the
# IPFIX observation domain 7 / template 300 of the same switch, but the field
# order differs again, so mixing the two caches up would decode garbage.
# Flow ages are relative to the sender's virtual sysUpTime.
V9_A = {
    "source_id": 7,
    "template_id": 300,
    "fields": [
        (netflow9.LAST_SWITCHED, 4),
        (netflow9.IPV4_DST_ADDR, 4),
        (netflow9.IN_BYTES, 4),
        (netflow9.IPV4_SRC_ADDR, 4),
        (netflow9.FIRST_SWITCHED, 4),
    ],
    "flows": [
        {"8": "10.5.5.1", "12": "10.6.6.1", "1": 64000,
         "age_start_ms": 5000, "age_end_ms": 1000},
        {"8": "10.5.5.9", "12": "10.6.6.2", "1": 2750,
         "age_start_ms": 8000, "age_end_ms": 6500},
    ],
}

V9_B = {
    "source_id": 7,
    "template_id": 300,
    "fields": [
        (netflow9.IN_BYTES, 4),
        (netflow9.IPV4_SRC_ADDR, 4),
        (netflow9.FIRST_SWITCHED, 4),
        (netflow9.IPV4_DST_ADDR, 4),
        (netflow9.LAST_SWITCHED, 4),
    ],
    "flows": [
        {"8": "10.7.7.1", "12": "10.8.8.1", "1": 48000,
         "age_start_ms": 12000, "age_end_ms": 9000},
        {"8": "10.7.7.2", "12": "10.8.8.2", "1": 1500,
         "age_start_ms": 3000, "age_end_ms": 2500},
    ],
}

# Same template id, but IN_BYTES is 8 octets and the switched timestamps are
# missing: the relay must stop the v9 data referencing it until a supported
# definition arrives again.
V9_UNSUPPORTED_FIELDS = [
    (netflow9.IPV4_SRC_ADDR, 4),
    (netflow9.IPV4_DST_ADDR, 4),
    (netflow9.IN_BYTES, 8),
]

# Wraparound demo: sysUpTime has just wrapped past 2**32, so FIRST/LAST are
# large values close to 0xFFFFFFFF while sysUpTime itself is small.
V9_WRAP_SYS_UPTIME_MS = 2_000
V9_WRAP_AGE_START_MS = 2_500
V9_WRAP_AGE_END_MS = 2_200
V9_WRAP_FLOW = {"8": "10.9.9.9", "12": "10.10.10.10", "1": 99000}

SWITCH_A["v9"] = V9_A
SWITCH_B["v9"] = V9_B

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


def encode_v9_record(fields: list, values: dict) -> bytes:
    """Encode one v9 record walking the template fields in order."""
    out = b""
    for ftype, flen in fields:
        value = values[ftype]
        if ftype in (netflow9.IPV4_SRC_ADDR, netflow9.IPV4_DST_ADDR):
            out += ipaddress.IPv4Address(value).packed
        else:
            out += int(value).to_bytes(flen, "big")
    return out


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
        self.v9_sequence = 0
        # Virtual boot time one hour in the past: sysUpTime is the number of
        # milliseconds since the (simulated) switch booted.
        self.v9_booted_at = time.time() - 3600
        self.stats = {
            "templates_sent": 0,
            "data_messages_sent": 0,
            "records_sent": 0,
            "missing_template_messages_sent": 0,
            "v9_templates_sent": 0,
            "v9_unsupported_templates_sent": 0,
            "v9_data_packets_sent": 0,
            "v9_records_sent": 0,
            "v9_wraparound_packets_sent": 0,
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

    # ----------------------------------------------------------- NetFlow v9
    def _v9_sys_uptime(self) -> int:
        return int((time.time() - self.v9_booted_at) * 1000) & 0xFFFFFFFF

    def _v9_send(
        self,
        flowsets: list[tuple[int, bytes]],
        *,
        sys_uptime_ms: int | None = None,
        record_count: int = 0,
    ) -> bytes:
        packet = netflow9.build_packet(
            flowsets,
            sys_uptime_ms=(
                self._v9_sys_uptime() if sys_uptime_ms is None else sys_uptime_ms
            ),
            unix_secs=int(time.time()),
            sequence=self.v9_sequence,
            source_id=self.sample["v9"]["source_id"],
            record_count=record_count,
        )
        self.v9_sequence += 1  # v9 sequence numbers count export packets
        self._send(packet)
        return packet

    def _v9_template_payload(self, fields: list) -> bytes:
        return netflow9.encode_template_flowset_payload(
            [
                netflow9.V9TemplateRecord(
                    template_id=self.sample["v9"]["template_id"],
                    fields=tuple(
                        netflow9.V9Field(type=ftype, length=flen)
                        for ftype, flen in fields
                    ),
                )
            ]
        )

    def send_v9_template(self) -> bytes:
        packet = self._v9_send(
            [
                (
                    netflow9.FLOWSET_TEMPLATE,
                    self._v9_template_payload(self.sample["v9"]["fields"]),
                )
            ],
            record_count=1,
        )
        self.stats["v9_templates_sent"] += 1
        return packet

    def send_v9_unsupported_template(self) -> bytes:
        """Redefine the same template id with an unsupported field shape."""
        packet = self._v9_send(
            [
                (
                    netflow9.FLOWSET_TEMPLATE,
                    self._v9_template_payload(V9_UNSUPPORTED_FIELDS),
                )
            ],
            record_count=1,
        )
        self.stats["v9_unsupported_templates_sent"] += 1
        return packet

    def _v9_flow_values(self, flow: dict, sys_uptime_ms: int) -> dict:
        return {
            netflow9.IPV4_SRC_ADDR: flow["8"],
            netflow9.IPV4_DST_ADDR: flow["12"],
            netflow9.IN_BYTES: flow["1"],
            netflow9.FIRST_SWITCHED: (sys_uptime_ms - flow["age_start_ms"])
            % netflow9.U32_MODULUS,
            netflow9.LAST_SWITCHED: (sys_uptime_ms - flow["age_end_ms"])
            % netflow9.U32_MODULUS,
        }

    def send_v9_data(self, count: int = 3) -> bytes:
        v9 = self.sample["v9"]
        flows = v9["flows"]
        sys_uptime = self._v9_sys_uptime()
        records = [
            encode_v9_record(
                v9["fields"],
                self._v9_flow_values(flows[index % len(flows)], sys_uptime),
            )
            for index in range(max(1, count))
        ]
        packet = self._v9_send(
            [(v9["template_id"], b"".join(records))],
            sys_uptime_ms=sys_uptime,
            record_count=len(records),
        )
        self.stats["v9_data_packets_sent"] += 1
        self.stats["v9_records_sent"] += len(records)
        return packet

    def send_v9_wraparound(self) -> bytes:
        """One v9 packet whose sysUpTime has just wrapped past 2**32."""
        v9 = self.sample["v9"]
        values = {
            netflow9.IPV4_SRC_ADDR: V9_WRAP_FLOW["8"],
            netflow9.IPV4_DST_ADDR: V9_WRAP_FLOW["12"],
            netflow9.IN_BYTES: V9_WRAP_FLOW["1"],
            netflow9.FIRST_SWITCHED: (
                V9_WRAP_SYS_UPTIME_MS - V9_WRAP_AGE_START_MS
            )
            % netflow9.U32_MODULUS,
            netflow9.LAST_SWITCHED: (V9_WRAP_SYS_UPTIME_MS - V9_WRAP_AGE_END_MS)
            % netflow9.U32_MODULUS,
        }
        record = encode_v9_record(v9["fields"], values)
        packet = self._v9_send(
            [(v9["template_id"], record)],
            sys_uptime_ms=V9_WRAP_SYS_UPTIME_MS,
            record_count=1,
        )
        self.stats["v9_wraparound_packets_sent"] += 1
        self.stats["v9_records_sent"] += 1
        return packet

    def send_mixed(self, count: int = 3) -> dict:
        """Interleave v9 and IPFIX on the same UDP port towards the relay."""
        self.send_template()
        self.send_v9_template()
        for _ in range(max(1, count)):
            self.send_v9_data(1)
            self.send_data(1)
        return {"v9_records": max(1, count), "ipfix_records": max(1, count)}

    def status(self) -> dict:
        return {
            "key": self.key,
            "label": self.sample["label"],
            "observation_domain_id": self.sample["observation_domain_id"],
            "template_id": self.sample["template_id"],
            "fields": [
                f.as_dict() for f in self._fields()
            ],
            "v9": {
                "source_id": self.sample["v9"]["source_id"],
                "template_id": self.sample["v9"]["template_id"],
                "fields": [
                    {"type": ftype, "name": netflow9.field_name(ftype), "length": flen}
                    for ftype, flen in self.sample["v9"]["fields"]
                ],
            },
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

    @api.post("/send/v9-template")
    def send_v9_template():
        sender.send_v9_template()
        return {"ok": True, **sender.status()}

    @api.post("/send/v9-unsupported-template")
    def send_v9_unsupported_template():
        sender.send_v9_unsupported_template()
        return {"ok": True, **sender.status()}

    @api.post("/send/v9-data")
    def send_v9_data(body: _CountBody):
        sender.send_v9_data(_count(body.count))
        return {"ok": True, **sender.status()}

    @api.post("/send/v9-wraparound")
    def send_v9_wraparound():
        sender.send_v9_wraparound()
        return {"ok": True, **sender.status()}

    @api.post("/send/mixed")
    def send_mixed(body: _CountBody):
        result = sender.send_mixed(_count(body.count))
        return {"ok": True, **result, **sender.status()}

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
        f"+ v9 source {sender.sample['v9']['source_id']} "
        f"template {sender.sample['v9']['template_id']} "
        f"-> relay {sender.relay_addr[0]}:{sender.relay_addr[1]}",
        flush=True,
    )
    uvicorn.run(application, host="0.0.0.0", port=control_port, log_level="warning")


if __name__ == "__main__":
    main()
