from __future__ import annotations

import base64
import json
import threading
import time
from http.server import BaseHTTPRequestHandler, HTTPServer
from typing import TYPE_CHECKING, Any, cast

import pytest
from connectrpc.code import Code
from connectrpc.errors import ConnectError
from protobuf.wkt import Duration

import emailauthn
from emailauthn.google.rpc.error_details_pb import ErrorInfo, RetryInfo
from emailauthn.v1.flow_pb import Flow
from emailauthn.v1.flow_service_pb import GetFlowRequest, GetFlowResponse

if TYPE_CHECKING:
    from collections.abc import Iterator

NAME = "projects/01a1bded-db60-7854-9d80-e2d83af4dd2e/flows/01a1bded-db60-7854-9d80-e2d83af4dd2f"


class Limited(HTTPServer):
    calls: int
    failures: int
    reason: str
    delay_ms: int | None


class Handler(BaseHTTPRequestHandler):
    def do_POST(self) -> None:
        server = cast("Limited", self.server)
        self.rfile.read(int(self.headers.get("Content-Length", "0")))
        server.calls += 1
        if server.calls <= server.failures:
            info = ErrorInfo(reason=server.reason, domain="emailauthn.com")
            details = [{"type": "google.rpc.ErrorInfo", "value": encode(info.to_binary())}]
            if server.delay_ms is not None:
                delay = Duration(
                    seconds=server.delay_ms // 1000, nanos=server.delay_ms % 1000 * 1_000_000
                )
                details.append(
                    {
                        "type": "google.rpc.RetryInfo",
                        "value": encode(RetryInfo(retry_delay=delay).to_binary()),
                    }
                )
            body = json.dumps(
                {"code": "resource_exhausted", "message": "slow down", "details": details}
            ).encode()
            self.send_response(429)
            self.send_header("Content-Type", "application/json")
        else:
            body = GetFlowResponse(flow=Flow(name=NAME)).to_binary()
            self.send_response(200)
            self.send_header("Content-Type", "application/proto")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, format: str, *args: object) -> None:
        return


def encode(data: bytes) -> str:
    return base64.b64encode(data).decode().rstrip("=")


@pytest.fixture
def server() -> Iterator[Limited]:
    limited = Limited(("127.0.0.1", 0), Handler)
    limited.calls = 0
    limited.failures = 0
    limited.reason = "RATE_LIMITED"
    limited.delay_ms = 10
    thread = threading.Thread(target=limited.serve_forever, daemon=True)
    thread.start()
    yield limited
    limited.shutdown()
    limited.server_close()
    thread.join()


def base_url(server: Limited) -> str:
    return f"http://127.0.0.1:{server.server_port}/api"


CASES: dict[str, tuple[int, str, int | None, dict[str, Any], int, bool]] = {
    "retried after the delay": (2, "RATE_LIMITED", 10, {}, 3, True),
    "gives up after two retries": (3, "RATE_LIMITED", 10, {}, 3, False),
    "a delay above the cap": (1, "RATE_LIMITED", 3_600_000, {}, 1, False),
    "no RetryInfo": (1, "RATE_LIMITED", None, {}, 1, False),
    "another reason": (1, "PLAN_LIMIT_REACHED", 10, {}, 1, False),
    "turned off": (1, "RATE_LIMITED", 10, {"max_retries": 0}, 1, False),
    "one retry": (2, "RATE_LIMITED", 10, {"max_retries": 1}, 2, False),
    "a lowered cap": (1, "RATE_LIMITED", 10, {"max_retry_delay_ms": 5}, 1, False),
    "a delay equal to the cap": (1, "RATE_LIMITED", 10, {"max_retry_delay_ms": 10}, 2, True),
}


def configure(server: Limited, failures: int, reason: str, delay_ms: int | None) -> None:
    server.failures = failures
    server.reason = reason
    server.delay_ms = delay_ms


@pytest.mark.parametrize(
    ("failures", "reason", "delay_ms", "options", "calls", "succeeds"),
    CASES.values(),
    ids=CASES.keys(),
)
def test_sync_retries(
    server: Limited,
    failures: int,
    reason: str,
    delay_ms: int | None,
    options: dict[str, Any],
    calls: int,
    succeeds: bool,
) -> None:
    configure(server, failures, reason, delay_ms)
    with emailauthn.Client("ea_sk_example", base_url(server), **options) as client:
        if succeeds:
            response = client.flows.get_flow(GetFlowRequest(name=NAME))
            assert response.flow is not None
        else:
            with pytest.raises(ConnectError) as raised:
                client.flows.get_flow(GetFlowRequest(name=NAME))
            assert raised.value.code == Code.RESOURCE_EXHAUSTED
    assert server.calls == calls


@pytest.mark.parametrize(
    ("failures", "reason", "delay_ms", "options", "calls", "succeeds"),
    CASES.values(),
    ids=CASES.keys(),
)
async def test_async_retries(
    server: Limited,
    failures: int,
    reason: str,
    delay_ms: int | None,
    options: dict[str, Any],
    calls: int,
    succeeds: bool,
) -> None:
    configure(server, failures, reason, delay_ms)
    async with emailauthn.AsyncClient("ea_sk_example", base_url(server), **options) as client:
        if succeeds:
            response = await client.flows.get_flow(GetFlowRequest(name=NAME))
            assert response.flow is not None
        else:
            with pytest.raises(ConnectError) as raised:
                await client.flows.get_flow(GetFlowRequest(name=NAME))
            assert raised.value.code == Code.RESOURCE_EXHAUSTED
    assert server.calls == calls


def test_no_retry_past_the_timeout(server: Limited) -> None:
    configure(server, 1, "RATE_LIMITED", 1500)
    started = time.monotonic()
    with (
        emailauthn.Client("ea_sk_example", base_url(server), timeout_ms=500) as client,
        pytest.raises(ConnectError),
    ):
        client.flows.get_flow(GetFlowRequest(name=NAME))
    assert server.calls == 1
    assert time.monotonic() - started < 1
