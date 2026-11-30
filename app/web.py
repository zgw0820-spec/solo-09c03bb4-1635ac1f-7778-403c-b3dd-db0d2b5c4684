"""FastAPI web page that drives the IPFIX lab.

The page talks to the relay control API, the two analyzer APIs and the two
sample-switch APIs.  It never inspects packets itself: everything shown under
"old" and "new" is decoded by the respective analyzer process from the
datagrams it actually received.
"""

from __future__ import annotations

import asyncio
import os
from pathlib import Path

import httpx
from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import HTMLResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from pydantic import BaseModel

BASE_DIR = Path(__file__).resolve().parent

SERVICES = {
    "relay": os.environ.get("RELAY_CONTROL_URL", "http://relay:8080"),
    "old": os.environ.get("OLD_ANALYZER_URL", "http://analyzer-old:8085"),
    "new": os.environ.get("NEW_ANALYZER_URL", "http://analyzer-new:8095"),
    "switch_a": os.environ.get("SWITCH_A_URL", "http://switch-a:8091"),
    "switch_b": os.environ.get("SWITCH_B_URL", "http://switch-b:8092"),
}
TIMEOUT = float(os.environ.get("CONTROL_TIMEOUT", "2.5"))


class CountBody(BaseModel):
    count: int = 3


async def call(client: httpx.AsyncClient, service: str, method: str, path: str, **kwargs):
    url = SERVICES[service] + path
    try:
        response = await client.request(method, url, **kwargs)
        response.raise_for_status()
        return response.json()
    except (httpx.HTTPError, ValueError) as exc:
        return {"_error": f"{service}: {exc}"}


async def gather_state(client: httpx.AsyncClient) -> dict:
    relay, old, new, switch_a, switch_b = await asyncio.gather(
        call(client, "relay", "GET", "/state"),
        call(client, "old", "GET", "/status"),
        call(client, "new", "GET", "/status"),
        call(client, "switch_a", "GET", "/status"),
        call(client, "switch_b", "GET", "/status"),
    )
    return {
        "relay": relay,
        "old": old,
        "new": new,
        "switch_a": switch_a,
        "switch_b": switch_b,
        "services": SERVICES,
    }


def create_app() -> FastAPI:
    app = FastAPI(title="IPFIX hand-over lab")
    app.mount("/static", StaticFiles(directory=BASE_DIR / "static"), name="static")
    templates = Jinja2Templates(directory=BASE_DIR / "templates")

    @app.get("/", response_class=HTMLResponse)
    async def index(request: Request):
        return templates.TemplateResponse(
            request, "index.html", {"services": SERVICES}
        )

    @app.get("/api/state")
    async def api_state():
        async with httpx.AsyncClient(timeout=TIMEOUT) as client:
            return await gather_state(client)

    @app.post("/api/relay/attach")
    async def attach():
        async with httpx.AsyncClient(timeout=TIMEOUT) as client:
            return await call(client, "relay", "POST", "/attach")

    @app.post("/api/relay/replay")
    async def replay():
        async with httpx.AsyncClient(timeout=TIMEOUT) as client:
            return await call(client, "relay", "POST", "/replay")

    @app.post("/api/relay/detach")
    async def detach():
        async with httpx.AsyncClient(timeout=TIMEOUT) as client:
            return await call(client, "relay", "POST", "/detach")

    @app.post("/api/switch/{switch}/template")
    async def send_template(switch: str):
        service = {"a": "switch_a", "b": "switch_b"}.get(switch)
        if service is None:
            raise HTTPException(status_code=404, detail="unknown switch")
        async with httpx.AsyncClient(timeout=TIMEOUT) as client:
            return await call(client, service, "POST", "/send/template")

    @app.post("/api/switch/{switch}/data")
    async def send_data(switch: str, body: CountBody):
        service = {"a": "switch_a", "b": "switch_b"}.get(switch)
        if service is None:
            raise HTTPException(status_code=404, detail="unknown switch")
        async with httpx.AsyncClient(timeout=TIMEOUT) as client:
            return await call(
                client, service, "POST", "/send/data", json={"count": body.count}
            )

    @app.post("/api/switch/{switch}/unknown-template")
    async def send_unknown(switch: str, body: CountBody):
        service = {"a": "switch_a", "b": "switch_b"}.get(switch)
        if service is None:
            raise HTTPException(status_code=404, detail="unknown switch")
        async with httpx.AsyncClient(timeout=TIMEOUT) as client:
            return await call(
                client,
                service,
                "POST",
                "/send/unknown-template",
                json={"count": body.count},
            )

    @app.post("/api/switch/{switch}/v9-template")
    async def send_v9_template(switch: str):
        service = {"a": "switch_a", "b": "switch_b"}.get(switch)
        if service is None:
            raise HTTPException(status_code=404, detail="unknown switch")
        async with httpx.AsyncClient(timeout=TIMEOUT) as client:
            return await call(client, service, "POST", "/send/v9-template")

    @app.post("/api/switch/{switch}/v9-unsupported-template")
    async def send_v9_unsupported(switch: str):
        service = {"a": "switch_a", "b": "switch_b"}.get(switch)
        if service is None:
            raise HTTPException(status_code=404, detail="unknown switch")
        async with httpx.AsyncClient(timeout=TIMEOUT) as client:
            return await call(client, service, "POST", "/send/v9-unsupported-template")

    @app.post("/api/switch/{switch}/v9-data")
    async def send_v9_data(switch: str, body: CountBody):
        service = {"a": "switch_a", "b": "switch_b"}.get(switch)
        if service is None:
            raise HTTPException(status_code=404, detail="unknown switch")
        async with httpx.AsyncClient(timeout=TIMEOUT) as client:
            return await call(
                client, service, "POST", "/send/v9-data", json={"count": body.count}
            )

    @app.post("/api/switch/{switch}/v9-wraparound")
    async def send_v9_wraparound(switch: str):
        service = {"a": "switch_a", "b": "switch_b"}.get(switch)
        if service is None:
            raise HTTPException(status_code=404, detail="unknown switch")
        async with httpx.AsyncClient(timeout=TIMEOUT) as client:
            return await call(client, service, "POST", "/send/v9-wraparound")

    @app.post("/api/switch/{switch}/mixed")
    async def send_mixed(switch: str, body: CountBody):
        service = {"a": "switch_a", "b": "switch_b"}.get(switch)
        if service is None:
            raise HTTPException(status_code=404, detail="unknown switch")
        async with httpx.AsyncClient(timeout=TIMEOUT) as client:
            return await call(
                client, service, "POST", "/send/mixed", json={"count": body.count}
            )

    @app.post("/api/analyzer/{side}/reset")
    async def reset_analyzer(side: str):
        if side not in ("old", "new"):
            raise HTTPException(status_code=404, detail="unknown analyzer")
        async with httpx.AsyncClient(timeout=TIMEOUT) as client:
            return await call(client, side, "POST", "/reset")

    @app.post("/api/reset")
    async def reset_all():
        async with httpx.AsyncClient(timeout=TIMEOUT) as client:
            results = await asyncio.gather(
                call(client, "relay", "POST", "/reset"),
                call(client, "old", "POST", "/reset"),
                call(client, "new", "POST", "/reset"),
            )
        return {"relay": results[0], "old": results[1], "new": results[2]}

    @app.get("/health")
    async def health():
        return {"ok": True}

    return app


app = create_app()


def main() -> None:
    import uvicorn

    uvicorn.run(app, host="0.0.0.0", port=int(os.environ.get("WEB_PORT", "8000")))


if __name__ == "__main__":
    main()
