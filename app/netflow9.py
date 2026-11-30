"""Minimal NetFlow v9 (RFC 3954) codec used by the relay.

Scope, mirroring the IPFIX side of this lab:

* one packet per UDP datagram, header ``>HHIIII`` (version, record count,
  sysUpTime, UNIX secs, sequence, source id)
* ordinary template FlowSets (id 0) and fixed-length data FlowSets
  (id >= 256); options template FlowSets (id 1) are recognised but reported
  as unsupported
* a template is *supported* when it carries source/destination IPv4,
  IN_BYTES, FIRST_SWITCHED and LAST_SWITCHED, each exactly 4 octets; other
  fields may be present and are skipped while walking a record

The relay converts supported data records into IPFIX records with fields
sourceIPv4Address(8)/4, destinationIPv4Address(12)/4, octetDeltaCount(1)/4,
flowStartMilliseconds(152)/8 and flowEndMilliseconds(153)/8.  The two
millisecond timestamps are derived from the packet's export time and
sysUpTime with 32-bit wraparound handled by modular subtraction.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass
from typing import Iterator, Sequence

VERSION = 9
HEADER_LEN = 20
FLOWSET_TEMPLATE = 0
FLOWSET_OPTIONS_TEMPLATE = 1
FIRST_TEMPLATE_ID = 256

# Field types the relay needs (RFC 3954 section 8).
IN_BYTES = 1
IN_PKTS = 2
PROTOCOL = 4
L4_SRC_PORT = 7
IPV4_SRC_ADDR = 8
L4_DST_PORT = 11
IPV4_DST_ADDR = 12
LAST_SWITCHED = 21
FIRST_SWITCHED = 22

FIELD_NAMES = {
    IN_BYTES: "IN_BYTES",
    IN_PKTS: "IN_PKTS",
    PROTOCOL: "PROTOCOL",
    L4_SRC_PORT: "L4_SRC_PORT",
    IPV4_SRC_ADDR: "IPV4_SRC_ADDR",
    L4_DST_PORT: "L4_DST_PORT",
    IPV4_DST_ADDR: "IPV4_DST_ADDR",
    LAST_SWITCHED: "LAST_SWITCHED",
    FIRST_SWITCHED: "FIRST_SWITCHED",
}

# A v9 template is convertible when it carries these fields with exactly
# these lengths.  Order inside the template is free; records are walked in
# template field order.
REQUIRED_LENGTHS = {
    IPV4_SRC_ADDR: 4,
    IPV4_DST_ADDR: 4,
    IN_BYTES: 4,
    FIRST_SWITCHED: 4,
    LAST_SWITCHED: 4,
}

U32_MODULUS = 1 << 32


class V9Error(ValueError):
    """Raised when a NetFlow v9 packet cannot be parsed."""


@dataclass(frozen=True)
class V9Field:
    type: int
    length: int

    def as_dict(self) -> dict:
        return {
            "type": self.type,
            "name": field_name(self.type),
            "length": self.length,
        }


@dataclass(frozen=True)
class V9TemplateRecord:
    template_id: int
    fields: tuple[V9Field, ...]


@dataclass(frozen=True)
class V9FlowSet:
    flowset_id: int
    payload: bytes


@dataclass(frozen=True)
class V9Packet:
    sys_uptime_ms: int
    unix_secs: int
    sequence: int
    source_id: int
    record_count: int
    flowsets: tuple[V9FlowSet, ...]


def field_name(ftype: int) -> str:
    return FIELD_NAMES.get(ftype, f"type-{ftype}")


# --------------------------------------------------------------------- parse
def parse_packet(data: bytes) -> V9Packet:
    """Parse one NetFlow v9 packet (the whole UDP datagram)."""
    if len(data) < HEADER_LEN:
        raise V9Error("packet shorter than the NetFlow v9 header")
    version, count, sys_uptime, unix_secs, sequence, source_id = struct.unpack(
        ">HHIIII", data[:HEADER_LEN]
    )
    if version != VERSION:
        raise V9Error(f"unsupported NetFlow version {version}")
    flowsets: list[V9FlowSet] = []
    position = HEADER_LEN
    while position < len(data):
        if position + 4 > len(data):
            raise V9Error("trailing bytes after the last FlowSet")
        flowset_id, length = struct.unpack(">HH", data[position : position + 4])
        if length < 4:
            raise V9Error(f"invalid FlowSet length {length}")
        end = position + length
        if end > len(data):
            raise V9Error("FlowSet extends past the packet")
        flowsets.append(V9FlowSet(flowset_id, data[position + 4 : end]))
        position = end
    return V9Packet(
        sys_uptime_ms=sys_uptime,
        unix_secs=unix_secs,
        sequence=sequence,
        source_id=source_id,
        record_count=count,
        flowsets=tuple(flowsets),
    )


def parse_template_flowset(payload: bytes) -> tuple[V9TemplateRecord, ...]:
    """Parse the payload of FlowSet id 0 (ordinary templates)."""
    records: list[V9TemplateRecord] = []
    position = 0
    while position + 4 <= len(payload):
        template_id, field_count = struct.unpack(
            ">HH", payload[position : position + 4]
        )
        if template_id < FIRST_TEMPLATE_ID:
            raise V9Error(
                f"template id {template_id} is below {FIRST_TEMPLATE_ID}"
            )
        if field_count == 0:
            raise V9Error("template contains no fields")
        position += 4
        fields: list[V9Field] = []
        for _ in range(field_count):
            if position + 4 > len(payload):
                raise V9Error("truncated template field specification")
            ftype, flen = struct.unpack(">HH", payload[position : position + 4])
            position += 4
            fields.append(V9Field(type=ftype, length=flen))
        records.append(
            V9TemplateRecord(template_id=template_id, fields=tuple(fields))
        )
    if position != len(payload):
        raise V9Error("template FlowSet has trailing bytes")
    return tuple(records)


def record_length(fields: Sequence[V9Field]) -> int:
    total = sum(field.length for field in fields)
    if total <= 0:
        raise V9Error("template has a zero record length")
    return total


def unsupported_reason(fields: Sequence[V9Field]) -> str | None:
    """None when the template is convertible, else a human-readable reason."""
    lengths: dict[int, int] = {}
    for field in fields:
        lengths.setdefault(field.type, field.length)
    for ftype, want in REQUIRED_LENGTHS.items():
        have = lengths.get(ftype)
        if have is None:
            return f"模板缺少字段 {field_name(ftype)}"
        if have != want:
            return f"字段 {field_name(ftype)} 长度 {have}，需要 {want}"
    return None


def iter_data_records(
    fields: Sequence[V9Field], payload: bytes
) -> Iterator[bytes]:
    """Yield raw records from a data FlowSet payload (padding tolerated)."""
    length = record_length(fields)
    position = 0
    while position + length <= len(payload):
        yield payload[position : position + length]
        position += length
    remainder = len(payload) - position
    if remainder > 3:
        raise V9Error(
            f"data FlowSet has {remainder} trailing bytes (truncated record?)"
        )


# ----------------------------------------------------------------- conversion
def flow_times_ms(
    sys_uptime_ms: int, unix_secs: int, first_switched: int, last_switched: int
) -> tuple[int, int]:
    """Convert FIRST/LAST_SWITCHED to epoch-millisecond flow start/end.

    FIRST_SWITCHED and LAST_SWITCHED are copies of the exporter's 32-bit
    sysUpTime at flow start/end.  Subtracting modulo 2**32 keeps the flow
    age correct even when sysUpTime has wrapped past 0xFFFFFFFF (which
    happens every ~49.7 days of exporter uptime).
    """
    export_ms = unix_secs * 1000
    start = export_ms - ((sys_uptime_ms - first_switched) % U32_MODULUS)
    end = export_ms - ((sys_uptime_ms - last_switched) % U32_MODULUS)
    return start, end


def convert_record(
    fields: Sequence[V9Field],
    raw: bytes,
    *,
    sys_uptime_ms: int,
    unix_secs: int,
) -> bytes:
    """Build the converted IPFIX record: 8/4, 12/4, 1/4, 152/8, 153/8.

    The template must be supported (see :func:`unsupported_reason`); fields
    are read in template order and everything else is skipped.
    """
    values: dict[int, int] = {}
    offset = 0
    for field in fields:
        if field.type in REQUIRED_LENGTHS:
            values[field.type] = int.from_bytes(
                raw[offset : offset + field.length], "big"
            )
        offset += field.length
    start_ms, end_ms = flow_times_ms(
        sys_uptime_ms,
        unix_secs,
        values[FIRST_SWITCHED],
        values[LAST_SWITCHED],
    )
    return (
        values[IPV4_SRC_ADDR].to_bytes(4, "big")
        + values[IPV4_DST_ADDR].to_bytes(4, "big")
        + values[IN_BYTES].to_bytes(4, "big")
        + start_ms.to_bytes(8, "big")
        + end_ms.to_bytes(8, "big")
    )


# -------------------------------------------------------------------- build
def _padding(length: int) -> int:
    return (-length) % 4


def encode_template_flowset_payload(records: Sequence[V9TemplateRecord]) -> bytes:
    payload = b""
    for record in records:
        if record.template_id < FIRST_TEMPLATE_ID:
            raise V9Error(
                f"template id {record.template_id} is below {FIRST_TEMPLATE_ID}"
            )
        if not record.fields:
            raise V9Error("template contains no fields")
        payload += struct.pack(">HH", record.template_id, len(record.fields))
        for field in record.fields:
            payload += struct.pack(">HH", field.type, field.length)
    return payload


def build_packet(
    flowsets: Sequence[tuple[int, bytes]],
    *,
    sys_uptime_ms: int,
    unix_secs: int,
    sequence: int,
    source_id: int,
    record_count: int = 0,
) -> bytes:
    """Assemble a NetFlow v9 packet from ``(flowset_id, payload)`` tuples."""
    body = b""
    for flowset_id, payload in flowsets:
        padded = payload + b"\x00" * _padding(len(payload))
        body += struct.pack(">HH", flowset_id, 4 + len(padded)) + padded
    header = struct.pack(
        ">HHIIII",
        VERSION,
        record_count & 0xFFFF,
        sys_uptime_ms & 0xFFFFFFFF,
        unix_secs & 0xFFFFFFFF,
        sequence & 0xFFFFFFFF,
        source_id & 0xFFFFFFFF,
    )
    return header + body
