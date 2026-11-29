"""UDP IPFIX relay with HTTP control endpoints.

Ingress: UDP (default 2055) from the sample switches.
Egress:  the old analyzer always, the new analyzer only after ``/attach``.

Every exporter gets its own egress socket, so the analyzers can key template
caches by the relay's source port and keep the two switches apart even though
both use observation domain 7 and template 300.
"""

from __future__ import annotations

import os
import socket
import threading

import uvicorn
from fastapi import FastAPI

from .relay_core import NEW, OLD, Forward, RelayCore


class RelayService:
    def __init__(
        self,
        *,
        listen_host: str,
        listen_port: int,
        old_addr: tuple[str, int],
        new_addr: tuple[str, int],
        control_port: int,
    ):
        self.listen_host = listen_host
        self.listen_port = listen_port
        self.old_addr = old_addr
        self.new_addr = new_addr
        self.control_port = control_port
        self.core = RelayCore()
        self._lock = threading.RLock()
        self._sock: socket.socket | None = None
        self._egress: dict[tuple[str, int], socket.socket] = {}
        self._thread: threading.Thread | None = None
        self._stop = threading.Event()
        self.stats = {
            "datagrams_received": 0,
            "messages_forwarded": 0,
            "bytes_forwarded": 0,
            "forward_errors": 0,
        }

    # ---------------------------------------------------------------- transport
    def start(self) -> None:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind((self.listen_host, self.listen_port))
        sock.settimeout(0.5)
        self._sock = sock
        self._thread = threading.Thread(
            target=self._receive_loop, name="relay-udp", daemon=True
        )
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        if self._sock is not None:
            self._sock.close()
        for egress in self._egress.values():
            egress.close()
        if self._thread is not None:
            self._thread.join(timeout=2)

    def _receive_loop(self) -> None:
        while not self._stop.is_set():
            try:
                data, peer = self._sock.recvfrom(65535)
            except socket.timeout:
                continue
            except OSError:
                break
            self.stats["datagrams_received"] += 1
            forwards = self.handle(data, (peer[0], peer[1]))
            self.dispatch(forwards)

    def _egress_socket(self, source: tuple[str, int]) -> socket.socket:
        sock = self._egress.get(source)
        if sock is None:
            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            sock.bind(("0.0.0.0", 0))
            self._egress[source] = sock
        return sock

    def handle(self, data: bytes, source: tuple[str, int]) -> list[Forward]:
        with self._lock:
            return self.core.handle_datagram(data, source)

    def dispatch(self, forwards: list[Forward]) -> None:
        for forward in forwards:
            sock = self._egress_socket((forward.source_ip, forward.source_port))
            for target in forward.targets:
                address = self.old_addr if target == OLD else self.new_addr
                try:
                    sock.sendto(forward.message, address)
                    self.stats["messages_forwarded"] += 1
                    self.stats["bytes_forwarded"] += len(forward.message)
                except OSError:
                    self.stats["forward_errors"] += 1

    # ------------------------------------------------------------------- control
    def attach_new(self) -> dict:
        with self._lock:
            if self.core.new_attached:
                return {"ok": True, "new_attached": True, "already": True, "replayed": 0}
            replay = self.core.attach_new()
            self.dispatch(replay)
            return {
                "ok": True,
                "new_attached": True,
                "already": False,
                "replayed": len(replay),
            }

    def replay_templates(self) -> dict:
        with self._lock:
            replay = self.core.build_template_replay()
            self.dispatch(replay)
            return {"ok": True, "new_attached": self.core.new_attached, "replayed": len(replay)}

    def detach_new(self) -> dict:
        with self._lock:
            self.core.detach_new()
            return {"ok": True, "new_attached": False}

    def reset(self) -> dict:
        with self._lock:
            for egress in self._egress.values():
                egress.close()
            self._egress.clear()
            self.core = RelayCore()
            self.stats = dict.fromkeys(self.stats, 0)
            return {"ok": True, "reset": True}

    def state(self) -> dict:
        with self._lock:
            return {
                "listen": f"{self.listen_host}:{self.listen_port}",
                "old_target": f"{self.old_addr[0]}:{self.old_addr[1]}",
                "new_target": f"{self.new_addr[0]}:{self.new_addr[1]}",
                "transport": self.stats,
                **self.core.state(),
            }

    def app(self) -> FastAPI:
        api = FastAPI(title="IPFIX relay")

        @api.get("/health")
        def health():
            return {"ok": True}

        @api.get("/state")
        def state():
            return self.state()

        @api.post("/attach")
        def attach():
            return self.attach_new()

        @api.post("/replay")
        def replay():
            return self.replay_templates()

        @api.post("/detach")
        def detach():
            return self.detach_new()

        @api.post("/reset")
        def reset():
            return self.reset()

        return api


def create_app() -> FastAPI:
    old_host = os.environ.get("OLD_ANALYZER_HOST", "analyzer-old")
    old_port = int(os.environ.get("OLD_ANALYZER_PORT", "2065"))
    new_host = os.environ.get("NEW_ANALYZER_HOST", "analyzer-new")
    new_port = int(os.environ.get("NEW_ANALYZER_PORT", "2075"))
    service = RelayService(
        listen_host=os.environ.get("RELAY_LISTEN_HOST", "0.0.0.0"),
        listen_port=int(os.environ.get("RELAY_LISTEN_PORT", "2055")),
        old_addr=(old_host, old_port),
        new_addr=(new_host, new_port),
        control_port=int(os.environ.get("RELAY_CONTROL_PORT", "8080")),
    )
    service.start()
    app = service.app()
    app.state.service = service
    return app


def main() -> None:
    application = create_app()
    service: RelayService = application.state.service
    print(
        "relay: udp/{port} -> old {old} , new {new} (attached={attached})".format(
            port=service.listen_port,
            old="%s:%d" % service.old_addr,
            new="%s:%d" % service.new_addr,
            attached=service.core.new_attached,
        ),
        flush=True,
    )
    uvicorn.run(
        application, host="0.0.0.0", port=service.control_port, log_level="warning"
    )


if __name__ == "__main__":
    main()
