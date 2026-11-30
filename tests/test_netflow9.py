"""NetFlow v9 codec and v9->IPFIX conversion tests (core level, no sockets)."""

import struct

import pytest

from app import ipfix, netflow9
from app.relay_core import (
    NEW,
    OLD,
    PROTOCOL_IPFIX,
    PROTOCOL_V9,
    V9_CONVERTED_FIELDS,
    RelayCore,
)
from app.switch_sim import SWITCH_A, V9_UNSUPPORTED_FIELDS

SOURCE = ("127.0.0.1", 5091)
SOURCE_ID = 7
TEMPLATE_ID = 300

# Template field order used by most tests: deliberately *not* the order of
# the converted IPFIX template, so a mix-up would be visible.
V9_FIELDS = (
    netflow9.V9Field(netflow9.LAST_SWITCHED, 4),
    netflow9.V9Field(netflow9.IPV4_DST_ADDR, 4),
    netflow9.V9Field(netflow9.IN_BYTES, 4),
    netflow9.V9Field(netflow9.IPV4_SRC_ADDR, 4),
    netflow9.V9Field(netflow9.FIRST_SWITCHED, 4),
)


def _v9_template_packet(fields=V9_FIELDS, template_id=TEMPLATE_ID, source_id=SOURCE_ID):
    payload = netflow9.encode_template_flowset_payload(
        [netflow9.V9TemplateRecord(template_id=template_id, fields=tuple(fields))]
    )
    return netflow9.build_packet(
        [(netflow9.FLOWSET_TEMPLATE, payload)],
        sys_uptime_ms=3_600_000,
        unix_secs=1_750_000_000,
        sequence=0,
        source_id=source_id,
        record_count=1,
    )


def _v9_record(src, dst, in_bytes, first, last, fields=V9_FIELDS):
    values = {
        netflow9.IPV4_SRC_ADDR: src,
        netflow9.IPV4_DST_ADDR: dst,
        netflow9.IN_BYTES: in_bytes,
        netflow9.FIRST_SWITCHED: first,
        netflow9.LAST_SWITCHED: last,
    }
    out = b""
    for field in fields:
        value = values.get(field.type, 0)
        if field.type in (netflow9.IPV4_SRC_ADDR, netflow9.IPV4_DST_ADDR):
            import ipaddress

            out += ipaddress.IPv4Address(value).packed
        else:
            out += value.to_bytes(field.length, "big")
    return out


def _v9_data_packet(
    records, template_id=TEMPLATE_ID, sys_uptime_ms=3_600_000, unix_secs=1_750_000_000
):
    return netflow9.build_packet(
        [(template_id, b"".join(records))],
        sys_uptime_ms=sys_uptime_ms,
        unix_secs=unix_secs,
        sequence=0,
        source_id=SOURCE_ID,
        record_count=len(records),
    )


def _decode_converted(forward):
    """Parse a converted IPFIX data message into describe_record dicts."""
    message = ipfix.parse_message(forward.message)
    assert len(message.sets) == 1
    set_id, payload = message.sets[0]
    records = ipfix.decode_data_set(V9_CONVERTED_FIELDS, payload)
    return message, set_id, [ipfix.describe_record(r) for r in records]


# --------------------------------------------------------------------- codec
def test_v9_template_round_trip():
    packet = netflow9.parse_packet(_v9_template_packet())
    assert packet.source_id == SOURCE_ID
    assert packet.sys_uptime_ms == 3_600_000
    assert packet.unix_secs == 1_750_000_000
    assert len(packet.flowsets) == 1
    flowset = packet.flowsets[0]
    assert flowset.flowset_id == netflow9.FLOWSET_TEMPLATE
    (record,) = netflow9.parse_template_flowset(flowset.payload)
    assert record.template_id == TEMPLATE_ID
    assert [f.type for f in record.fields] == [21, 12, 1, 8, 22]
    assert netflow9.record_length(record.fields) == 20


def test_v9_data_flowset_padding_tolerated():
    record = _v9_record("10.5.5.1", "10.6.6.1", 64000, 3_595_000, 3_599_000)
    packet = netflow9.parse_packet(_v9_data_packet([record]))
    flowset = packet.flowsets[0]
    assert flowset.flowset_id == TEMPLATE_ID
    # 20-byte record padded to 20 (already aligned); add an unaligned case:
    fields = V9_FIELDS + (netflow9.V9Field(netflow9.PROTOCOL, 1),)
    raw = _v9_record("10.5.5.1", "10.6.6.1", 100, 10, 20, fields=fields)
    assert len(raw) == 21
    payload = raw + b"\x00" * 3  # 21 bytes -> padded to 24
    assert list(netflow9.iter_data_records(fields, payload)) == [raw]


def test_v9_malformed_packets_rejected():
    with pytest.raises(netflow9.V9Error):
        netflow9.parse_packet(b"\x00\x09\x00")
    with pytest.raises(netflow9.V9Error):
        netflow9.parse_packet(b"\x00\x0a" + b"\x00" * 18)  # version 10 here
    with pytest.raises(netflow9.V9Error):
        netflow9.parse_template_flowset(b"\x00\x64")  # truncated


def test_unsupported_reason():
    assert netflow9.unsupported_reason(V9_FIELDS) is None
    missing = tuple(f for f in V9_FIELDS if f.type != netflow9.FIRST_SWITCHED)
    assert "FIRST_SWITCHED" in netflow9.unsupported_reason(missing)
    wide = tuple(
        netflow9.V9Field(f.type, 8 if f.type == netflow9.IN_BYTES else f.length)
        for f in V9_FIELDS
    )
    reason = netflow9.unsupported_reason(wide)
    assert "IN_BYTES" in reason and "8" in reason
    extra = V9_FIELDS + (netflow9.V9Field(netflow9.PROTOCOL, 1),)
    assert netflow9.unsupported_reason(extra) is None  # extra fields are skipped


def test_flow_times_ms_normal():
    start, end = netflow9.flow_times_ms(
        sys_uptime_ms=3_600_000,
        unix_secs=1_750_000_000,
        first_switched=3_595_000,
        last_switched=3_599_000,
    )
    assert start == 1_750_000_000_000 - 5_000
    assert end == 1_750_000_000_000 - 1_000


def test_flow_times_ms_wraparound():
    # sysUpTime wrapped: now 2_000, FIRST was 2_500 ms ago, LAST 2_200 ms ago.
    first = (2_000 - 2_500) % netflow9.U32_MODULUS
    last = (2_000 - 2_200) % netflow9.U32_MODULUS
    assert first == 0xFFFFFE0C and last == 0xFFFFFF38
    start, end = netflow9.flow_times_ms(
        sys_uptime_ms=2_000, unix_secs=1_750_000_000,
        first_switched=first, last_switched=last,
    )
    assert start == 1_750_000_000_000 - 2_500
    assert end == 1_750_000_000_000 - 2_200
    assert end - start == 300


def test_flow_times_ms_exact_wrap_boundary():
    # FIRST_SWITCHED == sysUpTime means "just started": delta 0.
    start, end = netflow9.flow_times_ms(0xFFFFFFFF, 100, 0xFFFFFFFF, 0xFFFFFFFF)
    assert start == 100_000 and end == 100_000


# ------------------------------------------------------------- relay convert
def test_relay_converts_v9_to_ipfix():
    relay = RelayCore()
    forwards = relay.handle_datagram(_v9_template_packet(), SOURCE)
    assert len(forwards) == 1
    assert forwards[0].protocol == PROTOCOL_V9
    assert forwards[0].targets == frozenset({OLD})
    # The generated IPFIX template keeps the v9 source id / template id.
    template_message = ipfix.parse_message(forwards[0].message)
    assert template_message.observation_domain_id == SOURCE_ID
    (record,) = ipfix.parse_template_set(template_message.sets[0][1])
    assert record.template_id == TEMPLATE_ID
    assert [f.ie for f in record.fields] == [8, 12, 1, 152, 153]

    record = _v9_record("10.5.5.1", "10.6.6.1", 64000, 3_595_000, 3_599_000)
    forwards = relay.handle_datagram(_v9_data_packet([record]), SOURCE)
    assert len(forwards) == 1
    assert forwards[0].protocol == PROTOCOL_V9
    message, set_id, decoded = _decode_converted(forwards[0])
    assert message.observation_domain_id == SOURCE_ID
    assert message.export_time == 1_750_000_000
    assert set_id == TEMPLATE_ID
    (flow,) = decoded
    assert flow["source_ipv4"] == "10.5.5.1"
    assert flow["destination_ipv4"] == "10.6.6.1"
    assert flow["octets"] == 64000
    values = {f["ie"]: f["value"] for f in flow["fields"]}
    assert values[152] == 1_750_000_000_000 - 5_000
    assert values[153] == 1_750_000_000_000 - 1_000
    assert relay.v9_records_converted == 1


def test_relay_converts_wraparound_record():
    relay = RelayCore()
    relay.handle_datagram(_v9_template_packet(), SOURCE)
    first = (2_000 - 2_500) % netflow9.U32_MODULUS
    last = (2_000 - 2_200) % netflow9.U32_MODULUS
    record = _v9_record("10.9.9.9", "10.10.10.10", 99000, first, last)
    forwards = relay.handle_datagram(
        _v9_data_packet([record], sys_uptime_ms=2_000), SOURCE
    )
    _, _, decoded = _decode_converted(forwards[0])
    values = {f["ie"]: f["value"] for f in decoded[0]["fields"]}
    assert values[152] == 1_750_000_000_000 - 2_500
    assert values[153] == 1_750_000_000_000 - 2_200


def test_mixed_protocols_same_source_same_ids():
    """v9 source id == IPFIX ODID and equal template ids on one IP:port."""
    relay = RelayCore()
    # IPFIX template 300 / ODID 7 (source-first) from the switch sample.
    ipfix_template = ipfix.build_template_message(
        TEMPLATE_ID,
        ipfix.fields_from_dicts(SWITCH_A["fields"]),
        observation_domain_id=7,
        sequence_number=0,
    )
    relay.handle_datagram(ipfix_template, SOURCE)
    relay.handle_datagram(_v9_template_packet(), SOURCE)

    # Both caches updated separately despite identical ids.
    ipfix_entry = relay.templates[(SOURCE[0], SOURCE[1], 7, TEMPLATE_ID)]
    v9_entry = relay.v9_templates[(SOURCE[0], SOURCE[1], SOURCE_ID, TEMPLATE_ID)]
    assert ipfix_entry.fields[0].ie == 8
    assert v9_entry.fields[0].type == netflow9.LAST_SWITCHED
    assert v9_entry.supported

    # Native IPFIX data is forwarded byte-for-byte on the ipfix stream.
    from app.switch_sim import encode_flow

    native = encode_flow(SWITCH_A, SWITCH_A["flows"][0])
    ipfix_data = ipfix.build_data_message(
        TEMPLATE_ID, [native], observation_domain_id=7, sequence_number=1
    )
    forwards = relay.handle_datagram(ipfix_data, SOURCE)
    assert len(forwards) == 1
    assert forwards[0].protocol == PROTOCOL_IPFIX
    parsed = ipfix.parse_message(forwards[0].message)
    assert parsed.sets[0][1].startswith(native)

    # v9 data is converted on the v9 stream; the IPFIX cache is untouched.
    record = _v9_record("10.5.5.1", "10.6.6.1", 64000, 3_595_000, 3_599_000)
    forwards = relay.handle_datagram(_v9_data_packet([record]), SOURCE)
    assert len(forwards) == 1
    assert forwards[0].protocol == PROTOCOL_V9
    _, _, decoded = _decode_converted(forwards[0])
    assert decoded[0]["source_ipv4"] == "10.5.5.1"
    assert relay.templates[(SOURCE[0], SOURCE[1], 7, TEMPLATE_ID)].fields[0].ie == 8


def test_v9_missing_template_dropped():
    relay = RelayCore()
    record = _v9_record("10.5.5.1", "10.6.6.1", 1, 1, 1)
    forwards = relay.handle_datagram(_v9_data_packet([record]), SOURCE)
    assert forwards == []
    assert relay.drops[-1].reason == "missing-template"
    assert relay.drops[-1].observation_domain_id == SOURCE_ID
    assert relay.drops[-1].template_id == TEMPLATE_ID


def test_v9_unsupported_template_stops_data_and_supported_recovers():
    relay = RelayCore()
    relay.handle_datagram(_v9_template_packet(), SOURCE)
    record = _v9_record("10.5.5.1", "10.6.6.1", 64000, 3_595_000, 3_599_000)
    assert len(relay.handle_datagram(_v9_data_packet([record]), SOURCE)) == 1

    # Redefine template 300 with an unsupported shape: data stops, reason shown.
    unsupported = _v9_template_packet(
        fields=[netflow9.V9Field(t, l) for t, l in V9_UNSUPPORTED_FIELDS]
    )
    forwards = relay.handle_datagram(unsupported, SOURCE)
    assert forwards == []  # no converted template is emitted
    drop = relay.drops[-1]
    assert drop.reason == "v9-template-unsupported"
    assert drop.template_id == TEMPLATE_ID
    assert "IN_BYTES" in drop.detail
    entry = relay.v9_templates[(SOURCE[0], SOURCE[1], SOURCE_ID, TEMPLATE_ID)]
    assert not entry.supported

    forwards = relay.handle_datagram(_v9_data_packet([record]), SOURCE)
    assert forwards == []
    drop = relay.drops[-1]
    assert drop.reason == "v9-template-unsupported"
    assert "停发" in drop.detail and "IN_BYTES" in drop.detail

    # A supported definition restores the flow (and re-announces the template).
    forwards = relay.handle_datagram(_v9_template_packet(), SOURCE)
    assert len(forwards) == 1
    assert forwards[0].protocol == PROTOCOL_V9
    assert relay.v9_templates[(SOURCE[0], SOURCE[1], SOURCE_ID, TEMPLATE_ID)].supported
    forwards = relay.handle_datagram(_v9_data_packet([record]), SOURCE)
    assert len(forwards) == 1
    _, _, decoded = _decode_converted(forwards[0])
    assert decoded[0]["octets"] == 64000


def test_v9_options_flowset_dropped():
    relay = RelayCore()
    # options template FlowSet (id 1) with a minimal plausible payload
    payload = struct.pack(">HHH", 400, 4, 4) + struct.pack(">HH", 8, 4)
    packet = netflow9.build_packet(
        [(netflow9.FLOWSET_OPTIONS_TEMPLATE, payload)],
        sys_uptime_ms=1,
        unix_secs=1_750_000_000,
        sequence=0,
        source_id=SOURCE_ID,
    )
    forwards = relay.handle_datagram(packet, SOURCE)
    assert forwards == []
    assert relay.drops[-1].reason == "options-template-unsupported"
    assert relay.drops[-1].observation_domain_id == SOURCE_ID


def test_unknown_version_dropped():
    relay = RelayCore()
    forwards = relay.handle_datagram(b"\x00\x05" + b"\x00" * 18, SOURCE)
    assert forwards == []
    assert relay.drops[-1].reason == "unknown-version"


def test_v9_replay_uses_converted_template_on_v9_stream():
    relay = RelayCore()
    relay.handle_datagram(_v9_template_packet(), SOURCE)
    # An unsupported template must not be replayed.
    relay.handle_datagram(
        _v9_template_packet(
            fields=[netflow9.V9Field(t, l) for t, l in V9_UNSUPPORTED_FIELDS],
            template_id=301,
        ),
        SOURCE,
    )
    replay = relay.attach_new()
    assert len(replay) == 1
    forward = replay[0]
    assert forward.protocol == PROTOCOL_V9
    assert forward.targets == frozenset({NEW})
    message = ipfix.parse_message(forward.message)
    assert message.observation_domain_id == SOURCE_ID
    (record,) = ipfix.parse_template_set(message.sets[0][1])
    assert record.template_id == TEMPLATE_ID
    assert [f.ie for f in record.fields] == [8, 12, 1, 152, 153]


def test_v9_and_ipfix_replay_together():
    relay = RelayCore()
    relay.handle_datagram(
        ipfix.build_template_message(
            TEMPLATE_ID,
            ipfix.fields_from_dicts(SWITCH_A["fields"]),
            observation_domain_id=7,
            sequence_number=0,
        ),
        SOURCE,
    )
    relay.handle_datagram(_v9_template_packet(), SOURCE)
    replay = relay.attach_new()
    assert {f.protocol for f in replay} == {PROTOCOL_IPFIX, PROTOCOL_V9}
