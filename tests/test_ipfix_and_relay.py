import ipaddress
import socket
import struct
import time

import pytest

from app import ipfix
from app.relay_core import NEW, OLD, RelayCore
from app.switch_sim import MISSING_TEMPLATE_ID, SWITCH_A, SWITCH_B, encode_flow


def _fields(sample):
    return ipfix.fields_from_dicts(sample["fields"])


def test_round_trip_message_header():
    fields = _fields(SWITCH_A)
    message = ipfix.build_template_message(
        300, fields, observation_domain_id=7, sequence_number=42
    )
    parsed = ipfix.parse_message(message)
    assert parsed.observation_domain_id == 7
    assert parsed.sequence_number == 42
    assert len(parsed.sets) == 1
    assert parsed.sets[0][0] == ipfix.SET_ID_TEMPLATE


def test_template_parse_preserves_field_order():
    fields = _fields(SWITCH_B)
    payload = ipfix.encode_template_payload(
        [ipfix.TemplateRecord(template_id=300, fields=fields)]
    )
    (record,) = ipfix.parse_template_set(payload)
    assert record.template_id == 300
    assert [f.ie for f in record.fields] == [12, 8, 11, 7, 2, 1, 153]
    assert ipfix.record_length(record.fields) == 28


def test_data_decode_both_orders():
    flow_a = encode_flow(SWITCH_A, SWITCH_A["flows"][0])
    flow_b = encode_flow(SWITCH_B, SWITCH_B["flows"][0])

    chunks_a = ipfix.decode_data_set(_fields(SWITCH_A), flow_a)
    (record,) = chunks_a
    decoded = ipfix.describe_record(record)
    assert decoded["source_ipv4"] == "10.1.1.1"
    assert decoded["destination_ipv4"] == "10.2.2.2"
    assert decoded["octets"] == 1200
    assert decoded["packets"] == 3

    chunks_b = ipfix.decode_data_set(_fields(SWITCH_B), flow_b)
    (record,) = chunks_b
    decoded = ipfix.describe_record(record)
    assert decoded["source_ipv4"] == "10.3.3.3"
    assert decoded["destination_ipv4"] == "10.4.4.4"
    assert decoded["octets"] == 5000
    assert decoded["packets"] == 7


def test_enterprise_field_spec_round_trip():
    field = ipfix.FieldSpec(ie=1, length=4, enterprise=9)
    assert ipfix.encode_field_spec(field) == struct.pack(">HHI", 0x8001, 4, 9)


def test_variable_length_rejected():
    fields = (ipfix.FieldSpec(ie=8, length=ipfix.VARIABLE_LENGTH),)
    assert ipfix.record_length(fields) is None
    with pytest.raises(ipfix.IpfixError):
        ipfix.decode_data_set(fields, b"")


def test_truncated_record_rejected():
    fields = _fields(SWITCH_A)
    with pytest.raises(ipfix.IpfixError):
        ipfix.decode_data_set(fields, b"\x00" * 7)


def test_malformed_message_rejected():
    with pytest.raises(ipfix.IpfixError):
        ipfix.parse_message(b"\x00" * 16)
    with pytest.raises(ipfix.IpfixError):
        ipfix.parse_message(ipfix.build_message([], observation_domain_id=1, sequence_number=1)[:-1])


def test_concatenated_messages():
    a = ipfix.build_template_message(
        300, _fields(SWITCH_A), observation_domain_id=7, sequence_number=0
    )
    b = ipfix.build_template_message(
        301, _fields(SWITCH_B), observation_domain_id=8, sequence_number=0
    )
    messages = list(ipfix.iter_messages(a + b))
    assert len(messages) == 2
    assert {m.observation_domain_id for m in messages} == {7, 8}


def test_template_cache_is_per_exporter():
    relay = RelayCore()
    a = ipfix.build_template_message(
        300, _fields(SWITCH_A), observation_domain_id=7, sequence_number=0
    )
    b = ipfix.build_template_message(
        300, _fields(SWITCH_B), observation_domain_id=7, sequence_number=0
    )
    relay.handle_datagram(a, ("127.0.0.1", 5091))
    relay.handle_datagram(b, ("127.0.0.1", 5092))
    assert relay.templates[("127.0.0.1", 5091, 7, 300)].fields[0].ie == 8
    assert relay.templates[("127.0.0.1", 5092, 7, 300)].fields[0].ie == 12

    data_a = ipfix.build_data_message(
        300,
        [encode_flow(SWITCH_A, SWITCH_A["flows"][0])],
        observation_domain_id=7,
        sequence_number=1,
    )
    data_b = ipfix.build_data_message(
        300,
        [encode_flow(SWITCH_B, SWITCH_B["flows"][0])],
        observation_domain_id=7,
        sequence_number=1,
    )
    forwards = relay.handle_datagram(data_a, ("127.0.0.1", 5091))
    forwards += relay.handle_datagram(data_b, ("127.0.0.1", 5092))
    assert len(forwards) == 2
    assert all(f.targets == frozenset({OLD}) for f in forwards)
    assert relay.total_drops == 0


def test_missing_template_dropped_and_rest_forwarded():
    relay = RelayCore()
    template = ipfix.build_template_message(
        300, _fields(SWITCH_A), observation_domain_id=7, sequence_number=0
    )
    relay.handle_datagram(template, ("127.0.0.1", 5091))

    good = encode_flow(SWITCH_A, SWITCH_A["flows"][0])
    bad = b"\xde\xad\xbe\xef" * 4
    message = ipfix.build_message(
        [(300, good), (MISSING_TEMPLATE_ID, bad)],
        observation_domain_id=7,
        sequence_number=1,
    )
    forwards = relay.handle_datagram(message, ("127.0.0.1", 5091))
    assert len(forwards) == 1
    parsed = ipfix.parse_message(forwards[0].message)
    assert [s[0] for s in parsed.sets] == [300]
    assert parsed.sets[0][1].startswith(good)

    assert relay.total_drops == 1
    drop = relay.drops[-1]
    assert drop.reason == "missing-template"
    assert drop.source_ip == "127.0.0.1"
    assert drop.source_port == 5091
    assert drop.observation_domain_id == 7
    assert drop.template_id == MISSING_TEMPLATE_ID


def test_new_analyzer_only_gets_data_after_attach():
    relay = RelayCore()
    template = ipfix.build_template_message(
        300, _fields(SWITCH_A), observation_domain_id=7, sequence_number=0
    )
    data = ipfix.build_data_message(
        300,
        [encode_flow(SWITCH_A, SWITCH_A["flows"][0])],
        observation_domain_id=7,
        sequence_number=1,
    )
    relay.handle_datagram(template, ("127.0.0.1", 5091))
    before = relay.handle_datagram(data, ("127.0.0.1", 5091))
    assert before[0].targets == frozenset({OLD})

    replay = relay.attach_new()
    assert len(replay) == 1
    assert replay[0].targets == frozenset({NEW})
    replayed = ipfix.parse_message(replay[0].message)
    assert replayed.sets[0][0] == ipfix.SET_ID_TEMPLATE

    after = relay.handle_datagram(data, ("127.0.0.1", 5091))
    assert after[0].targets == frozenset({NEW, OLD})

    relay.detach_new()
    again = relay.handle_datagram(data, ("127.0.0.1", 5091))
    assert again[0].targets == frozenset({OLD})


def test_replay_separates_exporters_with_same_odid_and_template():
    relay = RelayCore()
    for port, sample in ((5091, SWITCH_A), (5092, SWITCH_B)):
        relay.handle_datagram(
            ipfix.build_template_message(
                300, _fields(sample), observation_domain_id=7, sequence_number=0
            ),
            ("127.0.0.1", port),
        )
    replay = relay.build_template_replay()
    assert len(replay) == 2
    orders = {}
    for forward in replay:
        parsed = ipfix.parse_message(forward.message)
        (record,) = ipfix.parse_template_set(parsed.sets[0][1])
        orders[forward.source_port] = [f.ie for f in record.fields]
    assert orders[5091][0] == 8
    assert orders[5092][0] == 12


def test_options_template_is_dropped():
    relay = RelayCore()
    # template id 400, 2 fields, 1 scope field; then two field specs
    payload = struct.pack(">HHH", 400, 2, 1) + struct.pack(">HH", 8, 4) + struct.pack(
        ">HH", 1, 4
    )
    message = ipfix.build_message(
        [(ipfix.SET_ID_OPTIONS_TEMPLATE, payload)],
        observation_domain_id=7,
        sequence_number=0,
    )
    forwards = relay.handle_datagram(message, ("127.0.0.1", 5091))
    assert forwards == []
    assert relay.drops[-1].reason == "options-template-unsupported"
    assert relay.drops[-1].observation_domain_id == 7


def test_variable_length_template_is_dropped_but_others_forwarded():
    relay = RelayCore()
    fixed = ipfix.TemplateRecord(300, ipfix.fields_from_dicts(SWITCH_A["fields"]))
    variable = ipfix.TemplateRecord(
        301, (ipfix.FieldSpec(ie=8, length=ipfix.VARIABLE_LENGTH),)
    )
    payload = ipfix.encode_template_payload([fixed, variable])
    message = ipfix.build_message(
        [(ipfix.SET_ID_TEMPLATE, payload)],
        observation_domain_id=7,
        sequence_number=0,
    )
    forwards = relay.handle_datagram(message, ("127.0.0.1", 5091))
    assert len(forwards) == 1
    (record,) = ipfix.parse_template_set(ipfix.parse_message(forwards[0].message).sets[0][1])
    assert record.template_id == 300
    assert 301 not in {tid for (_ip, _port, _odid, tid) in relay.templates}
    assert relay.drops[-1].reason == "variable-length-template-unsupported"


def test_malformed_datagram_recorded_with_source():
    relay = RelayCore()
    relay.handle_datagram(b"\x00\x0a\x00\x05" + b"\x00" * 20, ("127.0.0.1", 5091))
    assert relay.total_drops == 1
    assert relay.drops[-1].reason == "malformed-datagram"
    assert relay.drops[-1].source_port == 5091
