"""Start the whole lab locally (no Docker) and print the URLs.

Used for manual self-testing.  Each service is a separate process; the web
aggregator points at the local ports via environment variables.
"""

from __future__ import annotations

import multiprocessing as mp
import os
import signal
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import httpx

BASE = int(os.environ.get("IPFIX_TEST_PORT_BASE", "18000"))
RELAY_UDP = BASE + 55
RELAY_CTL = BASE + 80
OLD_UDP = BASE + 65
OLD_CTL = BASE + 85
NEW_UDP = BASE + 75
NEW_CTL = BASE + 95
A_CTL = BASE + 91
B_CTL = BASE + 92
A_SRC = BASE + 91
B_SRC = BASE + 92
WEB_PORT = BASE + 100


def run_analyzer(name, udp, ctl):
    os.environ.update(
        ANALYZER_NAME=name, ANALYZER_UDP_PORT=str(udp), ANALYZER_CONTROL_PORT=str(ctl)
    )
    from app import analyzer

    analyzer.main()


def run_relay():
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


def run_switch(key, src, ctl):
    os.environ.update(
        SWITCH_KEY=key,
        SWITCH_SOURCE_PORT=str(src),
        SWITCH_CONTROL_PORT=str(ctl),
        RELAY_HOST="127.0.0.1",
        RELAY_PORT=str(RELAY_UDP),
    )
    from app import switch_sim

    switch_sim.main()


def run_web():
    os.environ.update(
        WEB_PORT=str(WEB_PORT),
        RELAY_CONTROL_URL=f"http://127.0.0.1:{RELAY_CTL}",
        OLD_ANALYZER_URL=f"http://127.0.0.1:{OLD_CTL}",
        NEW_ANALYZER_URL=f"http://127.0.0.1:{NEW_CTL}",
        SWITCH_A_URL=f"http://127.0.0.1:{A_CTL}",
        SWITCH_B_URL=f"http://127.0.0.1:{B_CTL}",
    )
    from app import web

    import uvicorn

    uvicorn.run(web.app, host="0.0.0.0", port=WEB_PORT, log_level="warning")


def wait(url: str, timeout: float = 15.0) -> None:
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            if httpx.get(url, timeout=0.5).status_code == 200:
                return
        except httpx.HTTPError:
            time.sleep(0.1)
    raise SystemExit(f"{url} did not start")


def main() -> None:
    ctx = mp.get_context("spawn")
    procs = [
        ctx.Process(target=run_analyzer, args=("old", OLD_UDP, OLD_CTL), daemon=True),
        ctx.Process(target=run_analyzer, args=("new", NEW_UDP, NEW_CTL), daemon=True),
        ctx.Process(target=run_relay, daemon=True),
        ctx.Process(target=run_switch, args=("a", A_SRC, A_CTL), daemon=True),
        ctx.Process(target=run_switch, args=("b", B_SRC, B_CTL), daemon=True),
        ctx.Process(target=run_web, daemon=True),
    ]
    for proc in procs:
        proc.start()
    for url in (
        f"http://127.0.0.1:{OLD_CTL}/health",
        f"http://127.0.0.1:{NEW_CTL}/health",
        f"http://127.0.0.1:{RELAY_CTL}/health",
        f"http://127.0.0.1:{A_CTL}/health",
        f"http://127.0.0.1:{B_CTL}/health",
        f"http://127.0.0.1:{WEB_PORT}/health",
    ):
        wait(url)
    print(
        f"web:        http://127.0.0.1:{WEB_PORT}/\n"
        f"relay ctl:  http://127.0.0.1:{RELAY_CTL}/state\n"
        f"old ctl:    http://127.0.0.1:{OLD_CTL}/status\n"
        f"new ctl:    http://127.0.0.1:{NEW_CTL}/status\n"
        f"switch a:   http://127.0.0.1:{A_CTL}/status\n"
        f"switch b:   http://127.0.0.1:{B_CTL}/status\n"
        f"relay udp:  127.0.0.1:{RELAY_UDP}\n\nCtrl-C to stop.",
        flush=True,
    )

    def _stop(*_args):
        for proc in procs:
            proc.terminate()
        sys.exit(0)

    signal.signal(signal.SIGINT, _stop)
    signal.signal(signal.SIGTERM, _stop)
    while True:
        time.sleep(1)


if __name__ == "__main__":
    main()
