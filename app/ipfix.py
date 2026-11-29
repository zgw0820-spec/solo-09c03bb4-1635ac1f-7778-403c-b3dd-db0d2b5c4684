"""Small, strict IPFIX (RFC 7011) codec used by the relay and the analyzers.

Only the parts needed by this lab are implemented:

* version 10 messages (several messages may be concatenated in one UDP datagram)
* ordinary (non-options) template sets
* fixed-length data records (variable-length fields are explicitly rejected)
* template records may carry enterprise fields, but the bit is preserved

Options templates are recognised but deliberately not decoded.
"""

from __future__ import annotations

import ipaddress
import struct
import time
from dataclasses import dataclass
from typing import Iterable, Iterator, Sequence

VERSION = 10
SET_ID_TEMPLATE = 2
SET_ID_OPTIONS_TEMPLATE = 3
FIRST_TEMPLATE_ID = 256
VARIABLE_LENGTH = 0xFFFF
# Set ids 0 and 1 are reserved by RFC 7011, 2 and 3 are the template sets.
FIRST_DATA_SET_ID = FIRST_TEMPLATE_ID

HEADER_LEN = 16


class IpfixError(ValueError):
    """Raised when a packet cannot be parsed according to RFC 7011."""


@dataclass(frozen=True)
class FieldSpec:
    ie: int
    length: int
    enterprise: int | None = None

    def as_dict(self) -> dict:
        return {
            "ie": self.ie,
            "name": ie_name(self.ie),
            "length": self.length,
            "enterprise": self.enterprise,
        }

    def signature(self) -> tuple:
        return (self.ie, self.length, self.enterprise)


@dataclass(frozen=True)
class TemplateRecord:
    template_id: int
    fields: tuple[FieldSpec, ...]
    scope_field_count: int | None = None


@dataclass(frozen=True)
class ParsedMessage:
    observation_domain_id: int
    sequence_number: int
    export_time: int
    sets: tuple[tuple[int, bytes], ...]


def ie_name(ie: int) -> str:
    return IE_NAMES.get(ie, f"ie-{ie}")


IE_NAMES = {
    1: "octetDeltaCount",
    2: "packetDeltaCount",
    4: "protocolIdentifier",
    5: "ipClassOfService",
    6: "tcpControlBits",
    7: "sourceTransportPort",
    8: "sourceIPv4Address",
    9: "sourceIPv4PrefixLength",
    10: "ingressInterface",
    11: "destinationTransportPort",
    12: "destinationIPv4Address",
    13: "destinationIPv4PrefixLength",
    14: "egressInterface",
    15: "ipVersion",
    27: "sourceIPv6Address",
    28: "destinationIPv6Address",
    32: "icmpTypeCodeIPv4",
    56: "sourceMacAddress",
    57: "postDestinationMacAddress",
    58: "vlanId",
    61: "flowDirection",
    80: "destinationMacAddress",
    85: "octetTotalCount",
    86: "packetTotalCount",
    148: "flowStartDeltaMicroseconds",
    150: "flowStartSeconds",
    151: "flowEndSeconds",
    152: "flowStartMilliseconds",
    153: "flowEndMilliseconds",
    176: "icmpTypeIPv4",
    177: "icmpCodeIPv4",
    178: "icmpTypeIPv6",
    179: "icmpCodeIPv6",
    225: "postNATSourceIPv4Address",
    226: "postNATDestinationIPv4Address",
    258: "collectionTimeMilliseconds",
}

# IEs whose value is naturally a number.
_INTEGER_IES = {
    1, 2, 4, 5, 6, 7, 9, 10, 11, 13, 14, 15, 32, 56, 57, 58, 61, 80, 85,
    86, 148, 150, 151, 152, 153, 176, 177, 178, 179, 225, 226, 258,
}
_IPV4_IES = {8, 12, 225, 226}
_IPV6_IES = {27, 28}

_MAC_IES = {56, 57, 80}


def field_from_dict(value: dict) -> FieldSpec:
    """Build a FieldSpec from a JSON/config object."""
    try:
        ie = int(value["ie"])
        length = int(value["length"])
    except (KeyError, TypeError, ValueError) as exc:
        raise IpfixError(f"invalid field definition: {value!r}") from exc
    if ie < 0 or ie > 0x7FFF:
        raise IpfixError(f"information element id out of range: {ie}")
    if length < 0 or length > 0xFFFF:
        raise IpfixError(f"field length out of range: {length}")
    enterprise = value.get("enterprise")
    if enterprise is not None:
        enterprise = int(enterprise)
        if enterprise < 0 or enterprise > 0xFFFFFFFF:
            raise IpfixError(f"enterprise number out of range: {enterprise}")
    return FieldSpec(ie=ie, length=length, enterprise=enterprise)


def fields_from_dicts(values: Iterable[dict]) -> tuple[FieldSpec, ...]:
    return tuple(field_from_dict(value) for value in values)


def _u16(value: int) -> bytes:
    return struct.pack(">H", value)


def _u32(value: int) -> bytes:
    return struct.pack(">I", value)


def _padding(length: int) -> int:
    return (-length) % 4


def encode_field_spec(field: FieldSpec) -> bytes:
    raw_id = field.ie
    extra = b""
    if field.enterprise is not None:
        raw_id |= 0x8000
        extra = _u32(field.enterprise)
    return _u16(raw_id) + _u16(field.length) + extra


def encode_template_payload(records: Sequence[TemplateRecord]) -> bytes:
    """Encode the payload (without set header) of a template set."""
    payload = b""
    for record in records:
        if record.template_id < FIRST_TEMPLATE_ID:
            raise IpfixError(
                f"template id {record.template_id} is below {FIRST_TEMPLATE_ID}"
            )
        payload += _u16(record.template_id) + _u16(len(record.fields))
        for field in record.fields:
            payload += encode_field_spec(field)
    return payload


def build_message(
    sets: Sequence[tuple[int, bytes]],
    *,
    observation_domain_id: int,
    sequence_number: int,
    export_time: int | None = None,
) -> bytes:
    """Assemble an IPFIX message.

    ``sets`` contains ``(set_id, payload_without_set_header)`` tuples; set
    padding is added here so the resulting set length is 4-octet aligned.
    """
    if not 0 <= observation_domain_id <= 0xFFFFFFFF:
        raise IpfixError("observation domain id out of range")
    body = b""
    for set_id, payload in sets:
        padded = payload + b"\x00" * _padding(len(payload))
        body += _u16(set_id) + _u16(4 + len(padded)) + padded
    total = HEADER_LEN + len(body)
    if total > 0xFFFF:
        raise IpfixError("message is too large for the IPFIX length field")
    if export_time is None:
        export_time = int(time.time())
    header = (
        _u16(VERSION)
        + _u16(total)
        + _u32(export_time & 0xFFFFFFFF)
        + _u32(sequence_number & 0xFFFFFFFF)
        + _u32(observation_domain_id)
    )
    return header + body


def build_template_message(
    template_id: int,
    fields: Sequence[FieldSpec],
    *,
    observation_domain_id: int,
    sequence_number: int,
    export_time: int | None = None,
) -> bytes:
    record = TemplateRecord(template_id=template_id, fields=tuple(fields))
    payload = encode_template_payload([record])
    return build_message(
        [(SET_ID_TEMPLATE, payload)],
        observation_domain_id=observation_domain_id,
        sequence_number=sequence_number,
        export_time=export_time,
    )


def build_data_payload(records: Sequence[bytes]) -> bytes:
    return b"".join(records)


def build_data_message(
    template_id: int,
    records: Sequence[bytes],
    *,
    observation_domain_id: int,
    sequence_number: int,
    export_time: int | None = None,
) -> bytes:
    return build_message(
        [(template_id, build_data_payload(records))],
        observation_domain_id=observation_domain_id,
        sequence_number=sequence_number,
        export_time=export_time,
    )


def parse_message(data: bytes) -> ParsedMessage:
    """Parse one complete IPFIX message (which must start at data[0])."""
    if len(data) < HEADER_LEN:
        raise IpfixError("message shorter than the IPFIX header")
    version, message_length, export_time, sequence, odid = struct.unpack(
        ">HHIII", data[:HEADER_LEN]
    )
    if version != VERSION:
        raise IpfixError(f"unsupported IPFIX version {version}")
    if message_length < HEADER_LEN:
        raise IpfixError(f"invalid IPFIX message length {message_length}")
    if message_length > len(data):
        raise IpfixError("truncated IPFIX message")
    if message_length != len(data):
        raise IpfixError("message length does not match payload")

    sets: list[tuple[int, bytes]] = []
    position = HEADER_LEN
    while position < message_length:
        if position + 4 > message_length:
            raise IpfixError("truncated set header")
        set_id, set_length = struct.unpack(">HH", data[position : position + 4])
        if set_length < 4:
            raise IpfixError(f"invalid set length {set_length}")
        if position + set_length > message_length:
            raise IpfixError("set extends past the IPFIX message")
        sets.append(
            (set_id, data[position + 4 : position + set_length])
        )
        position += set_length
    if position != message_length:
        raise IpfixError("set lengths do not add up to the message length")
    return ParsedMessage(
        observation_domain_id=odid,
        sequence_number=sequence,
        export_time=export_time,
        sets=tuple(sets),
    )


def iter_messages(data: bytes) -> Iterator[ParsedMessage]:
    """Yield concatenated messages from one UDP datagram.

    Raises IpfixError if any message is malformed or if bytes are left over.
    Messages yielded before an error have already been consumed; the relay
    processes those and only reports the malformed remainder.
    """
    position = 0
    while position < len(data):
        if position + 4 > len(data):
            raise IpfixError("trailing bytes after the last IPFIX message")
        version, message_length = struct.unpack(">HH", data[position : position + 4])
        if version != VERSION:
            raise IpfixError(f"unsupported IPFIX version {version}")
        if message_length < HEADER_LEN:
            raise IpfixError(f"invalid IPFIX message length {message_length}")
        end = position + message_length
        if end > len(data):
            raise IpfixError("truncated IPFIX message")
        yield parse_message(data[position:end])
        position = end


def parse_template_set(payload: bytes) -> tuple[TemplateRecord, ...]:
    """Parse the payload of set id 2 (ordinary templates)."""
    records: list[TemplateRecord] = []
    position = 0
    while position + 4 <= len(payload):
        template_id, field_count = struct.unpack(
            ">HH", payload[position : position + 4]
        )
        if template_id < FIRST_TEMPLATE_ID:
            raise IpfixError(
                f"template id {template_id} is below {FIRST_TEMPLATE_ID}"
            )
        if field_count == 0:
            raise IpfixError("template contains no fields")
        position += 4
        fields: list[FieldSpec] = []
        for _ in range(field_count):
            if position + 4 > len(payload):
                raise IpfixError("truncated template field specification")
            raw_id, field_length = struct.unpack(
                ">HH", payload[position : position + 4]
            )
            position += 4
            enterprise = None
            if raw_id & 0x8000:
                if position + 4 > len(payload):
                    raise IpfixError("truncated enterprise field specification")
                enterprise = struct.unpack(">I", payload[position : position + 4])[0]
                position += 4
            fields.append(
                FieldSpec(ie=raw_id & 0x7FFF, length=field_length, enterprise=enterprise)
            )
        records.append(TemplateRecord(template_id=template_id, fields=tuple(fields)))
    return tuple(records)


def parse_options_template_set(payload: bytes) -> tuple[TemplateRecord, ...]:
    """Parse enough of an options template set to report it as unsupported."""
    records: list[TemplateRecord] = []
    position = 0
    while position + 6 <= len(payload):
        template_id, field_count, scope_count = struct.unpack(
            ">HHH", payload[position : position + 6]
        )
        if template_id < FIRST_TEMPLATE_ID:
            raise IpfixError(
                f"options template id {template_id} is below {FIRST_TEMPLATE_ID}"
            )
        if field_count == 0 or scope_count == 0 or scope_count > field_count:
            raise IpfixError("invalid options template scope/field count")
        position += 6
        fields: list[FieldSpec] = []
        for _ in range(field_count):
            if position + 4 > len(payload):
                raise IpfixError("truncated options template field specification")
            raw_id, field_length = struct.unpack(
                ">HH", payload[position : position + 4]
            )
            position += 4
            enterprise = None
            if raw_id & 0x8000:
                if position + 4 > len(payload):
                    raise IpfixError(
                        "truncated options template enterprise specification"
                    )
                enterprise = struct.unpack(">I", payload[position : position + 4])[0]
                position += 4
            fields.append(
                FieldSpec(ie=raw_id & 0x7FFF, length=field_length, enterprise=enterprise)
            )
        records.append(
            TemplateRecord(
                template_id=template_id,
                fields=tuple(fields),
                scope_field_count=scope_count,
            )
        )
    return tuple(records)


def record_length(fields: Sequence[FieldSpec]) -> int | None:
    """Return the fixed record length, or None for variable-length templates."""
    if not fields:
        return None
    total = 0
    for field in fields:
        if field.length == VARIABLE_LENGTH:
            return None
        total += field.length
    return total if total > 0 else None


def decode_data_set(
    fields: Sequence[FieldSpec], payload: bytes
) -> tuple[tuple[tuple[FieldSpec, bytes], ...], ...]:
    """Decode a fixed-length data set payload into records of field chunks."""
    length = record_length(fields)
    if length is None:
        raise IpfixError("template is not a fixed-length template")
    records: list[tuple[tuple[FieldSpec, bytes], ...]] = []
    position = 0
    while position + length <= len(payload):
        raw = payload[position : position + length]
        chunks: list[tuple[FieldSpec, bytes]] = []
        offset = 0
        for field in fields:
            chunks.append((field, raw[offset : offset + field.length]))
            offset += field.length
        records.append(tuple(chunks))
        position += length
    remainder = len(payload) - position
    if remainder > 3:
        raise IpfixError(
            f"data set has {remainder} trailing bytes (truncated record?)"
        )
    return tuple(records)


def format_field_value(field: FieldSpec, raw: bytes) -> tuple[object, str]:
    """Return (JSON-safe value, display string) for a field chunk."""
    if field.enterprise is not None:
        return raw.hex(), f"0x{raw.hex()}"
    if field.ie in _IPV4_IES and len(raw) == 4:
        value = str(ipaddress.IPv4Address(raw))
        return value, value
    if field.ie in _IPV6_IES and len(raw) == 16:
        value = str(ipaddress.IPv6Address(raw))
        return value, value
    if field.ie in _MAC_IES and len(raw) in (6, 8):
        value = ":".join(f"{byte:02x}" for byte in raw)
        return value, value
    if field.ie in _INTEGER_IES:
        value = int.from_bytes(raw, "big") if raw else 0
        return value, str(value)
    return raw.hex(), f"0x{raw.hex()}"


def describe_record(
    chunks: Sequence[tuple[FieldSpec, bytes]]
) -> dict:
    """Decode one record into a display object plus common convenience fields."""
    fields: list[dict] = []
    values: dict = {}
    for field, raw in chunks:
        value, display = format_field_value(field, raw)
        fields.append(
            {
                "ie": field.ie,
                "name": ie_name(field.ie),
                "enterprise": field.enterprise,
                "value": value,
                "display": display,
            }
        )
        values.setdefault(field.ie, value)

    def _first(candidates: Sequence[int]):
        for candidate in candidates:
            if candidate in values:
                return values[candidate]
        return None

    return {
        "fields": fields,
        "source_ipv4": _first((8, 225)),
        "destination_ipv4": _first((12, 226)),
        "source_ipv6": _first((27,)),
        "destination_ipv6": _first((28,)),
        "octets": _first((1, 85)),  # octetDeltaCount / octetTotalCount
        "packets": _first((2, 86)),
        "protocol": _first((4,)),
        "source_port": _first((7,)),
        "destination_port": _first((11,)),
    }


def template_signature(fields: Sequence[FieldSpec]) -> tuple:
    return tuple(field.signature() for field in fields)
