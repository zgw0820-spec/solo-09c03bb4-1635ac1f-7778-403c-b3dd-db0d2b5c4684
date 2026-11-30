"""End-to-end test over real UDP sockets (no Docker required).

Starts a relay, two independent analyzers and two switch exporters in
processes, then checks the hand-over invariants through the HTTP APIs.

Ports are chosen relative to the pytest worker (``PYTEST_XDIST_WORKER`` is not
used here) so the test can run alongside a local compose stack by overriding
the base port with ``IPFIX_TEST_PORT_BASE``.
"""

from __future__ import annotations

import multiprocessing as mp
import os
import socket
import time

import httpx
import pytest

from app import ipfix
from app.analyzer import AnalyzerCore
from app.relay_core import RelayCore
from app.switch_sim import SWITCH_A, SWITCH_B, encode_flow

BASE = int(os.environ.get("IPFIX_TEST_PORT_BASE", "18000"))
RELAY_UDP = BASE + 55
RELAY_CTL = BASE + 80
OLD_UDP = BASE + 65
OLD_CTL = BASE + 85
NEW_UDP = BASE + 75
NEW_CTL = BASE + 95
A_SRC = BASE + 91
B_SRC = BASE + 92


def _wait_port(host: str, port: int, *, udp: bool = False, timeout: float = 15.0) -> None:
    kind = socket.SOCK_DGRAM if udp else socket.SOCK_STREAM
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            with socket.socket(socket.AF_INET, kind) as sock:
                sock.settimeout(0.4)
                if udp:
                    sock.sendto(b"", (host, port))
                    return
                sock.connect((host, port))
                return
        except OSError:
            time.sleep(0.1)
    raise TimeoutError(f"port {port} ({'udp' if udp else 'tcp'}) did not come up")


def _wait_http(url: str, timeout: float = 15.0) -> None:
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            if httpx.get(url, timeout=0.6).status_code == 200:
                return
        except httpx.HTTPError:
            time.sleep(0.1)
    raise TimeoutError(f"{url} did not answer")


def _run_relay() -> None:
    os.environ.update(
        RELAY_LISTEN_PORT=str(RELAY_UDP),
        RELAY_CONTROL_PORT=str(RELAY_CTL),
        OLD_ANALYZER_HOST="127.0.0.1",
        OLD_ANALYZER_PORT=str(OLD_UDP),
        NEW_ANALYZER_HOST="127.0.0.1",
        NEW_ANALYZER_PORT=str(NEW_UDP),
    )
    from app import relay

    relay.main()


def _run_analyzer(name: str, udp: int, ctl: int) -> None:
    os.environ.update(
        ANALYZER_NAME=name,
        ANALYZER_UDP_PORT=str(udp),
        ANALYZER_CONTROL_PORT=str(ctl),
    )
    from app import analyzer

    analyzer.main()


def _run_switch(key: str, src: int) -> None:
    os.environ.update(
        SWITCH_KEY=key,
        SWITCH_SOURCE_PORT=str(src),
        RELAY_HOST="127.0.0.1",
        RELAY_PORT=str(RELAY_UDP),
        SWITCH_CONTROL_PORT=str(BASE + (91 if key == "a" else 92)),
    )
    from app import switch_sim

    switch_sim.main()


@pytest.fixture(scope="module")
def stack():
    ctx = mp.get_context("spawn")
    procs = [
        ctx.Process(target=_run_analyzer, args=("old", OLD_UDP, OLD_CTL), daemon=True),
        ctx.Process(target=_run_analyzer, args=("new", NEW_UDP, NEW_CTL), daemon=True),
        ctx.Process(target=_run_relay, daemon=True),
        ctx.Process(target=_run_switch, args=("a", A_SRC), daemon=True),
        ctx.Process(target=_run_switch, args=("b", B_SRC), daemon=True),
    ]
    for proc in procs:
        proc.start()
    try:
        _wait_http(f"http://127.0.0.1:{OLD_CTL}/health")
        _wait_http(f"http://127.0.0.1:{NEW_CTL}/health")
        _wait_http(f"http://127.0.0.1:{RELAY_CTL}/health")
        _wait_http(f"http://127.0.0.1:{BASE + 91}/health")
        _wait_http(f"http://127.0.0.1:{BASE + 92}/health")
        yield {
            "relay": f"http://127.0.0.1:{RELAY_CTL}",
            "old": f"http://127.0.0.1:{OLD_CTL}",
            "new": f"http://127.0.0.1:{NEW_CTL}",
            "a": f"http://127.0.0.1:{BASE + 91}",
            "b": f"http://127.0.0.1:{BASE + 92}",
        }
    finally:
        for proc in procs:
            proc.terminate()
        for proc in procs:
            proc.join(timeout=5)


def _reset(stack) -> None:
    httpx.post(f"{stack['relay']}/reset", timeout=2)
    httpx.post(f"{stack['old']}/reset", timeout=2)
    httpx.post(f"{stack['new']}/reset", timeout=2)


def _records(status: dict) -> int:
    return sum(stream["records"] for stream in status["streams"])


def _wait_records(status_url: str, minimum: int, timeout: float = 3.0) -> dict:
    deadline = time.time() + timeout
    status = {}
    while time.time() < deadline:
        status = httpx.get(status_url, timeout=2).json()
        if _records(status) >= minimum:
            return status
        time.sleep(0.05)
    raise AssertionError(f"expected {minimum} records, got {_records(status)}: {status}")


def test_full_handover_over_udp(stack):
    _reset(stack)

    # 1. Both switches send templates only.  They share ODID 7 / template 300.
    httpx.post(f"{stack['a']}/send/template", timeout=2)
    httpx.post(f"{stack['b']}/send/template", timeout=2)
    relay = httpx.get(f"{stack['relay']}/state", timeout=2).json()
    assert len(relay["templates"]) == 2
    orders = {t["source_port"]: t["fields"][0]["ie"] for t in relay["templates"]}
    assert orders == {A_SRC: 8, B_SRC: 12}
    assert relay["new_attached"] is False

    # 2. Data before attach reaches the old analyzer only.
    httpx.post(f"{stack['a']}/send/data", json={"count": 3}, timeout=2)
    httpx.post(f"{stack['b']}/send/data", json={"count": 3}, timeout=2)
    old = _wait_records(f"{stack['old']}/status", 6)
    assert _records(old) == 6
    new = httpx.get(f"{stack['new']}/status", timeout=2).json()
    assert _records(new) == 0
    assert old["total_drops"] == 0

    # Both switches decode correctly despite sharing ODID/template id.
    sources = {a["source"] for s in old["streams"] for a in s["aggregates"]}
    assert "10.1.1.1" in sources and "10.3.3.3" in sources
    octets = {a["source"]: a["octets"] for s in old["streams"] for a in s["aggregates"]}
    assert octets["10.1.1.1"] == 1200 and octets["10.3.3.3"] == 5000

    # 3. Attach the new analyzer; the relay replays its cached templates.
    attach = httpx.post(f"{stack['relay']}/attach", timeout=2).json()
    assert attach["ok"] and attach["replayed"] == 2
    new = httpx.get(f"{stack['new']}/status", timeout=2).json()
    assert len(new["templates"]) == 2
    assert _records(new) == 0
    new_orders = {t["peer_port"]: t["fields"][0]["ie"] for t in new["templates"]}
    # The analyzers see the relay's per-exporter egress sockets, not the switch
    # source ports.  There must still be two distinct peers with two orders.
    assert len(new_orders) == 2
    assert sorted(new_orders.values()) == [8, 12]

    # 4. First data batch after attach must decode on the new side too.
    httpx.post(f"{stack['a']}/send/data", json={"count": 3}, timeout=2)
    httpx.post(f"{stack['b']}/send/data", json={"count": 3}, timeout=2)
    new = _wait_records(f"{stack['new']}/status", 6)
    assert _records(new) == 6
    new_sources = {a["source"] for s in new["streams"] for a in s["aggregates"]}
    assert new_sources == {"10.1.1.1", "10.1.1.5", "10.3.3.3", "10.3.3.7"}
    new_octets = {a["source"]: a["octets"] for s in new["streams"] for a in s["aggregates"]}
    assert new_octets["10.1.1.1"] == 1200 and new_octets["10.3.3.3"] == 5000
    assert new["total_drops"] == 0

    # Old keeps receiving throughout.
    old = _wait_records(f"{stack['old']}/status", 12)
    assert _records(old) == 12

    # 5. A missing template is dropped with source + template id, other sets pass.
    httpx.post(f"{stack['a']}/send/unknown-template", json={"count": 1}, timeout=2)
    old = _wait_records(f"{stack['old']}/status", 13)
    new = _wait_records(f"{stack['new']}/status", 7)
    relay = httpx.get(f"{stack['relay']}/state", timeout=2).json()
    drop = relay["drops"][-1]
    assert drop["reason"] == "missing-template"
    assert drop["source_ip"] == "127.0.0.1"
    assert drop["source_port"] == A_SRC
    assert drop["observation_domain_id"] == 7
    assert drop["template_id"] == 399
    assert old["total_drops"] == 0 and new["total_drops"] == 0


def test_replay_endpoint_rebuilds_new_templates(stack):
    # Simulate a restarted new analyzer by clearing its cache, then replay.
    httpx.post(f"{stack['new']}/reset", timeout=2)
    new = httpx.get(f"{stack['new']}/status", timeout=2).json()
    assert len(new["templates"]) == 0
    replay = httpx.post(f"{stack['relay']}/replay", timeout=2).json()
    assert replay["replayed"] == 2
    deadline = time.time() + 3
    while time.time() < deadline:
        new = httpx.get(f"{stack['new']}/status", timeout=2).json()
        if len(new["templates"]) == 2:
            break
        time.sleep(0.05)
    assert len(new["templates"]) == 2
    orders = {t["peer_port"]: t["fields"][0]["ie"] for t in new["templates"]}
    assert sorted(orders.values()) == [8, 12]
    # Data still decodes on the new side after the replay.
    httpx.post(f"{stack['a']}/send/data", json={"count": 2}, timeout=2)
    new = _wait_records(f"{stack['new']}/status", 2)
    assert new["total_drops"] == 0


def test_detach_stops_new_side(stack):
    httpx.post(f"{stack['relay']}/detach", timeout=2)
    httpx.post(f"{stack['a']}/send/data", json={"count": 2}, timeout=2)
    time.sleep(0.4)
    new = httpx.get(f"{stack['new']}/status", timeout=2).json()
    old = httpx.get(f"{stack['old']}/status", timeout=2).json()
    before_new = _records(new)
    before_old = _records(old)
    httpx.post(f"{stack['a']}/send/data", json={"count": 2}, timeout=2)
    time.sleep(0.4)
    old = httpx.get(f"{stack['old']}/status", timeout=2).json()
    new = httpx.get(f"{stack['new']}/status", timeout=2).json()
    assert _records(old) == before_old + 2
    assert _records(new) == before_new


def _egress_by_protocol(relay_state: dict, source_port: int) -> dict:
    return {
        entry["protocol"]: entry
        for entry in relay_state["egress"]
        if entry["source_port"] == source_port
    }


def _stream_by_peer_port(status: dict, peer_port: int) -> dict | None:
    for stream in status["streams"]:
        if stream["peer_port"] == peer_port:
            return stream
    return None


def test_mixed_v9_and_ipfix_same_port(stack):
    """Both switches interleave v9 and IPFIX from the same UDP source port.

    v9 source id 7 / template 300 collide with the IPFIX ODID 7 / template
    300 of the same switch; the relay must keep separate caches and emit two
    egress streams per switch, and the old analyzer must decode all four
    streams with their own template definitions.
    """
    _reset(stack)
    httpx.post(f"{stack['a']}/send/mixed", json={"count": 3}, timeout=2)
    httpx.post(f"{stack['b']}/send/mixed", json={"count": 3}, timeout=2)

    old = _wait_records(f"{stack['old']}/status", 12)
    relay = httpx.get(f"{stack['relay']}/state", timeout=2).json()

    # Separate template caches: 2 native IPFIX + 2 v9 (supported).
    assert len(relay["templates"]) == 2
    assert len(relay["v9_templates"]) == 2
    assert all(t["supported"] for t in relay["v9_templates"])
    assert relay["v9"]["records_converted"] == 6

    # Four egress streams: (a, ipfix), (a, v9), (b, ipfix), (b, v9).
    egress_a = _egress_by_protocol(relay, A_SRC)
    egress_b = _egress_by_protocol(relay, B_SRC)
    assert set(egress_a) == {"ipfix", "v9"}
    assert set(egress_b) == {"ipfix", "v9"}
    ports = {e["egress_port"] for e in relay["egress"]}
    assert len(ports) == 4

    # The analyzer decoded each stream with its own template definition.
    a_ipfix = _stream_by_peer_port(old, egress_a["ipfix"]["egress_port"])
    a_v9 = _stream_by_peer_port(old, egress_a["v9"]["egress_port"])
    b_ipfix = _stream_by_peer_port(old, egress_b["ipfix"]["egress_port"])
    b_v9 = _stream_by_peer_port(old, egress_b["v9"]["egress_port"])
    assert all(s is not None for s in (a_ipfix, a_v9, b_ipfix, b_v9))
    assert old["total_drops"] == 0

    def agg_values(stream):
        return {a["source"]: (a["destination"], a["octets"]) for a in stream["aggregates"]}

    # Native IPFIX values from the switch samples.
    assert agg_values(a_ipfix)["10.1.1.1"] == ("10.2.2.2", 1200)
    assert agg_values(b_ipfix)["10.3.3.3"] == ("10.4.4.4", 5000)
    # Converted v9 values (would be garbage if decoded with the wrong cache).
    assert agg_values(a_v9)["10.5.5.1"] == ("10.6.6.1", 64000)
    assert agg_values(b_v9)["10.7.7.1"] == ("10.8.8.1", 48000)

    # Converted v9 flows carry computed millisecond start/end times.
    recent = a_v9["recent_flows"]
    assert recent, "expected decoded v9 flows on the v9 stream"
    fields = {f["name"]: f["value"] for f in recent[0]["fields"]}
    start = fields["flowStartMilliseconds"]
    end = fields["flowEndMilliseconds"]
    now_ms = time.time() * 1000
    # Virtual switch booted one hour ago; flow ages are a few seconds.
    assert now_ms - 3_700_000 < start <= now_ms
    assert start <= end <= now_ms


def test_v9_wraparound_over_udp(stack):
    """A v9 packet whose sysUpTime wrapped past 2**32 converts correctly."""
    _reset(stack)
    httpx.post(f"{stack['a']}/send/v9-template", timeout=2)
    before = time.time() * 1000
    httpx.post(f"{stack['a']}/send/v9-wraparound", timeout=2)
    after = time.time() * 1000

    old = _wait_records(f"{stack['old']}/status", 1)
    relay = httpx.get(f"{stack['relay']}/state", timeout=2).json()
    egress_a = _egress_by_protocol(relay, A_SRC)
    stream = _stream_by_peer_port(old, egress_a["v9"]["egress_port"])
    assert stream is not None
    flow = stream["recent_flows"][-1]
    fields = {f["name"]: f["value"] for f in flow["fields"]}
    start = fields["flowStartMilliseconds"]
    end = fields["flowEndMilliseconds"]
    # FIRST_SWITCHED was 2500 ms before export, LAST 2200 ms before export.
    assert end - start == 300
    assert before - 2500 - 1000 <= start <= after - 2500 + 1000
    assert flow["source_ipv4"] == "10.9.9.9"
    assert flow["octets"] == 99000


def test_v9_unsupported_template_stop_and_recover_over_udp(stack):
    _reset(stack)
    httpx.post(f"{stack['a']}/send/v9-template", timeout=2)
    httpx.post(f"{stack['a']}/send/v9-data", json={"count": 2}, timeout=2)
    old = _wait_records(f"{stack['old']}/status", 2)
    relay = httpx.get(f"{stack['relay']}/state", timeout=2).json()
    egress_a = _egress_by_protocol(relay, A_SRC)
    stream = _stream_by_peer_port(old, egress_a["v9"]["egress_port"])
    assert stream["records"] == 2

    # Redefine template 300 as unsupported: v9 data referencing it stops.
    httpx.post(f"{stack['a']}/send/v9-unsupported-template", timeout=2)
    time.sleep(0.3)
    relay = httpx.get(f"{stack['relay']}/state", timeout=2).json()
    entry = next(
        t for t in relay["v9_templates"]
        if t["source_port"] == A_SRC and t["template_id"] == 300
    )
    assert entry["supported"] is False
    assert "IN_BYTES" in entry["reason"]

    httpx.post(f"{stack['a']}/send/v9-data", json={"count": 2}, timeout=2)
    time.sleep(0.4)
    old = httpx.get(f"{stack['old']}/status", timeout=2).json()
    stream = _stream_by_peer_port(old, egress_a["v9"]["egress_port"])
    assert stream["records"] == 2  # nothing new decoded
    relay = httpx.get(f"{stack['relay']}/state", timeout=2).json()
    stops = [
        d for d in relay["drops"]
        if d["reason"] == "v9-template-unsupported" and d["source_port"] == A_SRC
    ]
    assert stops, "expected v9-template-unsupported drops"
    assert any("停发" in d["detail"] for d in stops)
    assert any("IN_BYTES" in d["detail"] for d in stops)

    # A supported definition again: traffic resumes on the same ids.
    httpx.post(f"{stack['a']}/send/v9-template", timeout=2)
    httpx.post(f"{stack['a']}/send/v9-data", json={"count": 2}, timeout=2)
    deadline = time.time() + 3
    while time.time() < deadline:
        old = httpx.get(f"{stack['old']}/status", timeout=2).json()
        stream = _stream_by_peer_port(old, egress_a["v9"]["egress_port"])
        if stream and stream["records"] >= 4:
            break
        time.sleep(0.05)
    assert stream["records"] == 4
    relay = httpx.get(f"{stack['relay']}/state", timeout=2).json()
    entry = next(
        t for t in relay["v9_templates"]
        if t["source_port"] == A_SRC and t["template_id"] == 300
    )
    assert entry["supported"] is True
    assert old["total_drops"] == 0


def test_analyzer_isolates_exporters_with_same_template_id():
    """Direct core-level check: same relay socket must not share templates."""
    core = AnalyzerCore()
    for port, sample in ((5091, SWITCH_A), (5092, SWITCH_B)):
        template = ipfix.build_template_message(
            300,
            ipfix.fields_from_dicts(sample["fields"]),
            observation_domain_id=7,
            sequence_number=0,
        )
        core.handle_datagram(template, ("127.0.0.1", port))
    data_a = ipfix.build_data_message(
        300,
        [encode_flow(SWITCH_A, SWITCH_A["flows"][0])],
        observation_domain_id=7,
        sequence_number=1,
    )
    core.handle_datagram(data_a, ("127.0.0.1", 5091))
    state = core.state()
    stream = next(s for s in state["streams"] if s["peer_port"] == 5091)
    agg = stream["aggregates"][0]
    assert agg["source"] == "10.1.1.1"
    assert agg["octets"] == 1200
