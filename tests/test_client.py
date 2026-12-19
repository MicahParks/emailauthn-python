from __future__ import annotations

import base64
import json
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from typing import TYPE_CHECKING, Any, cast

import pytest
from connectrpc.code import Code
from connectrpc.errors import ConnectError

import emailauthn
from emailauthn.google.rpc.error_details_pb import ErrorInfo
from emailauthn.v1.error_reason_pb import ErrorReason
from emailauthn.v1.flow_pb import Flow
from emailauthn.v1.flow_service_pb import GetFlowRequest, GetFlowResponse
from emailauthn.v1.group_service_pb import ListGroupsRequest
from emailauthn.v1.passkey_service_pb import ListPasskeysRequest
from emailauthn.v1.password_service_pb import DeleteUserPasswordRequest
from emailauthn.v1.project_config_service_pb import GetProjectConfigRequest
from emailauthn.v1.session_service_pb import GetSessionRequest
from emailauthn.v1.social_identity_service_pb import ListSocialIdentitiesRequest
from emailauthn.v1.totp_service_pb import DeleteTotpFactorRequest
from emailauthn.v1.user_email_service_pb import ListUserEmailsRequest
from emailauthn.v1.user_service_pb import GetUserRequest

if TYPE_CHECKING:
    from collections.abc import Iterator

NAME = "projects/01a1bded-db60-7854-9d80-e2d83af4dd2e/flows/01a1bded-db60-7854-9d80-e2d83af4dd2f"

SERVICES: list[tuple[str, str, str, Any]] = [
    ("flows", "FlowService", "get_flow", GetFlowRequest()),
    ("users", "UserService", "get_user", GetUserRequest()),
    ("user_emails", "UserEmailService", "list_user_emails", ListUserEmailsRequest()),
    ("sessions", "SessionService", "get_session", GetSessionRequest()),
    ("passwords", "PasswordService", "delete_user_password", DeleteUserPasswordRequest()),
    ("totp", "TotpService", "delete_totp_factor", DeleteTotpFactorRequest()),
    ("passkeys", "PasskeyService", "list_passkeys", ListPasskeysRequest()),
    (
        "social_identities",
        "SocialIdentityService",
        "list_social_identities",
        ListSocialIdentitiesRequest(),
    ),
    ("groups", "GroupService", "list_groups", ListGroupsRequest()),
    ("project_config", "ProjectConfigService", "get_project_config", GetProjectConfigRequest()),
]


class Recorder(HTTPServer):
    requests: list[tuple[str, str | None]]
    fail: bool
    empty: bool


class Handler(BaseHTTPRequestHandler):
    def do_POST(self) -> None:
        recorder = cast("Recorder", self.server)
        self.rfile.read(int(self.headers.get("Content-Length", "0")))
        recorder.requests.append((self.path, self.headers.get("Authorization")))
        if recorder.fail:
            info = ErrorInfo(reason="CODE_INCORRECT", domain="emailauthn.com")
            body = json.dumps(
                {
                    "code": "invalid_argument",
                    "message": "that code is not correct",
                    "details": [
                        {
                            "type": "google.rpc.ErrorInfo",
                            "value": base64.b64encode(info.to_binary()).decode().rstrip("="),
                        }
                    ],
                }
            ).encode()
            self.send_response(400)
            self.send_header("Content-Type", "application/json")
        else:
            body = b"" if recorder.empty else GetFlowResponse(flow=Flow(name=NAME)).to_binary()
            self.send_response(200)
            self.send_header("Content-Type", "application/proto")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, format: str, *args: object) -> None:
        return


@pytest.fixture
def server() -> Iterator[Recorder]:
    recorder = Recorder(("127.0.0.1", 0), Handler)
    recorder.requests = []
    recorder.fail = False
    recorder.empty = False
    thread = threading.Thread(target=recorder.serve_forever, daemon=True)
    thread.start()
    yield recorder
    recorder.shutdown()
    recorder.server_close()
    thread.join()


def base_url(server: Recorder) -> str:
    return f"http://127.0.0.1:{server.server_port}/api/"


def test_api_key_is_required() -> None:
    with pytest.raises(ValueError):
        emailauthn.Client(api_key="", base_url="https://auth.example.com/api")
    with pytest.raises(ValueError):
        emailauthn.AsyncClient(api_key="", base_url="https://auth.example.com/api")


def test_sync_client_sends_the_key(server: Recorder) -> None:
    with emailauthn.Client(api_key="ea_sk_example", base_url=base_url(server)) as client:
        response = client.flows.get_flow(GetFlowRequest(name=NAME))
    assert response.flow is not None
    assert response.flow.name == NAME
    assert server.requests == [("/api/emailauthn.v1.FlowService/GetFlow", "Bearer ea_sk_example")]


async def test_async_client_sends_the_key(server: Recorder) -> None:
    async with emailauthn.AsyncClient(api_key="ea_sk_example", base_url=base_url(server)) as client:
        response = await client.flows.get_flow(GetFlowRequest(name=NAME))
    assert response.flow is not None
    assert response.flow.name == NAME
    assert server.requests == [("/api/emailauthn.v1.FlowService/GetFlow", "Bearer ea_sk_example")]


def expected_paths() -> list[tuple[str, str]]:
    return [
        (f"/api/emailauthn.v1.{service}/{method.title().replace('_', '')}", "Bearer ea_sk_example")
        for _, service, method, _ in SERVICES
    ]


def test_sync_client_reaches_every_service(server: Recorder) -> None:
    server.empty = True
    with emailauthn.Client(api_key="ea_sk_example", base_url=base_url(server)) as client:
        for accessor, _, method, request in SERVICES:
            getattr(getattr(client, accessor), method)(request)
    assert server.requests == expected_paths()


async def test_async_client_reaches_every_service(server: Recorder) -> None:
    server.empty = True
    async with emailauthn.AsyncClient(api_key="ea_sk_example", base_url=base_url(server)) as client:
        for accessor, _, method, request in SERVICES:
            await getattr(getattr(client, accessor), method)(request)
    assert server.requests == expected_paths()


def test_error_reason_is_readable(server: Recorder) -> None:
    server.fail = True
    with (
        emailauthn.Client(api_key="ea_sk_example", base_url=base_url(server)) as client,
        pytest.raises(ConnectError) as raised,
    ):
        client.flows.get_flow(GetFlowRequest(name=NAME))
    assert raised.value.code == Code.INVALID_ARGUMENT
    assert emailauthn.reason_of(raised.value) is ErrorReason.CODE_INCORRECT
