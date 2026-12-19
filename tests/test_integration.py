from __future__ import annotations

import os
import secrets
from typing import TYPE_CHECKING
from urllib.parse import parse_qs, urlsplit

import pytest
from connectrpc.code import Code
from connectrpc.errors import ConnectError
from protobuf import Oneof
from protobuf.wkt import FieldMask, Struct

import emailauthn
from emailauthn import reason_of
from emailauthn.v1.email_pb import EmailDelivery
from emailauthn.v1.error_reason_pb import ErrorReason
from emailauthn.v1.flow_pb import FlowInput, FlowIntent, FlowState, SendEmailInput
from emailauthn.v1.flow_service_pb import (
    AdvanceFlowRequest,
    CreateFlowRequest,
    GetFlowRequest,
    VerifyEmailLinkRequest,
)
from emailauthn.v1.session_service_pb import (
    AuthenticateSessionRequest,
    RefreshSessionRequest,
    RevokeSessionRequest,
)
from emailauthn.v1.user_pb import User
from emailauthn.v1.user_service_pb import (
    DeleteUserRequest,
    GetUserRequest,
    LookupUserRequest,
    UpdateUserRequest,
)

if TYPE_CHECKING:
    from collections.abc import Callable
    from types import ModuleType

    from emailauthn.v1.flow_service_pb import CreateFlowResponse

API_KEY = os.environ.get("EMAILAUTHN_API_KEY", "")
PUBLISHABLE_KEY = os.environ.get("EMAILAUTHN_PUBLISHABLE_KEY", "")
BASE_URL = os.environ.get("EMAILAUTHN_BASE_URL", "")
ISSUER = os.environ.get("EMAILAUTHN_ISSUER", "")

pytestmark = pytest.mark.skipif(
    not API_KEY or not BASE_URL, reason="EMAILAUTHN_API_KEY or EMAILAUTHN_BASE_URL is not set"
)


def address() -> str:
    return f"sdk-python-{secrets.token_hex(6)}@example.com"


def wrong(code: str) -> str:
    return "000001" if code == "000000" else "000000"


def sign_in_request(email: str) -> CreateFlowRequest:
    return CreateFlowRequest(
        intent=FlowIntent.SIGN_IN,
        email=email,
        send_email=SendEmailInput(delivery=EmailDelivery.RETURNED),
    )


def code_request(created: CreateFlowResponse, code: str) -> AdvanceFlowRequest:
    assert created.flow is not None
    return AdvanceFlowRequest(
        name=created.flow.name,
        flow_token=created.flow_token,
        action=Oneof("input", FlowInput(input=Oneof("email_code", code))),
    )


def test_code_flow_and_session(readme: Callable[[str], ModuleType]) -> None:
    email = address()
    with emailauthn.Client(api_key=API_KEY, base_url=BASE_URL) as client:
        created = client.flows.create_flow(sign_in_request(email))
        assert created.flow is not None
        assert created.flow_token
        assert created.code

        with pytest.raises(ConnectError) as raised:
            client.flows.advance_flow(code_request(created, wrong(created.code)))
        assert reason_of(raised.value) is ErrorReason.CODE_INCORRECT

        advanced = client.flows.advance_flow(code_request(created, created.code))
        result = advanced.result
        assert result is not None
        assert result.user is not None
        assert result.user.email == email
        assert result.user_created
        assert result.session is not None
        assert result.access_token
        assert result.refresh_token.startswith("ea_rt_")

        got = client.flows.get_flow(
            GetFlowRequest(name=created.flow.name, flow_token=created.flow_token)
        )
        assert got.flow is not None
        assert got.flow.state is FlowState.COMPLETED

        if ISSUER:
            token = readme("access_token")
            claims, user, session = token.verify_access_token(result.access_token)
            assert user == result.user.name
            assert session == result.session.name
            assert emailauthn.parse_session_name(session) == (
                token.verifier.project,
                claims.sub,
                claims.sid,
            )
            assert claims.email == email
            assert claims.email_verified is True

        refreshed = client.sessions.refresh_session(
            RefreshSessionRequest(refresh_token=result.refresh_token)
        )
        assert refreshed.access_token
        assert refreshed.refresh_token != result.refresh_token

        revoked = client.sessions.revoke_session(
            RevokeSessionRequest(target=Oneof("refresh_token", refreshed.refresh_token))
        )
        assert revoked.session is not None
        assert revoked.session.revoke_time is not None

        with pytest.raises(ConnectError) as raised:
            client.sessions.refresh_session(
                RefreshSessionRequest(refresh_token=refreshed.refresh_token)
            )
        assert reason_of(raised.value) is ErrorReason.SESSION_REVOKED


def test_link_flow() -> None:
    email = address()
    with emailauthn.Client(api_key=API_KEY, base_url=BASE_URL) as client:
        created = client.flows.create_flow(sign_in_request(email))
        if not created.link:
            pytest.skip("the project has no redirect URI, so its emails carry no link")
        token = parse_qs(urlsplit(created.link).query)["token"][0]
        verified = client.flows.verify_email_link(
            VerifyEmailLinkRequest(link_token=token, flow=created.flow.name)
        )
        assert verified.result is not None
        assert verified.result.user is not None
        assert verified.result.user.email == email
        assert verified.result.refresh_token


def test_users_and_custom_claims() -> None:
    email = address()
    with emailauthn.Client(api_key=API_KEY, base_url=BASE_URL) as client:
        created = client.flows.create_flow(sign_in_request(email))
        result = client.flows.advance_flow(code_request(created, created.code)).result
        assert result is not None
        assert result.user is not None

        found = client.users.lookup_user(LookupUserRequest(key=Oneof("email", email)))
        assert found.user is not None
        assert found.user.name == result.user.name

        updated = client.users.update_user(
            UpdateUserRequest(
                user=User(name=found.user.name, custom_claims=Struct.from_python({"plan": "pro"})),
                update_mask=FieldMask(paths=["custom_claims"]),
            )
        )
        assert updated.user is not None
        assert updated.user.custom_claims is not None
        assert updated.user.custom_claims.to_python() == {"plan": "pro"}

        refreshed = client.sessions.refresh_session(
            RefreshSessionRequest(refresh_token=result.refresh_token)
        )
        if ISSUER:
            claims = emailauthn.TokenVerifier(ISSUER).verify(refreshed.access_token)
            assert claims.claims == {"plan": "pro"}
        authenticated = client.sessions.authenticate_session(
            AuthenticateSessionRequest(access_token=refreshed.access_token)
        )
        assert authenticated.user is not None
        assert authenticated.user.name == found.user.name

        client.users.delete_user(DeleteUserRequest(name=found.user.name))
        with pytest.raises(ConnectError) as raised:
            client.users.get_user(GetUserRequest(name=found.user.name))
        assert raised.value.code == Code.NOT_FOUND
        assert reason_of(raised.value) is ErrorReason.NOT_FOUND


@pytest.mark.skipif(not PUBLISHABLE_KEY, reason="EMAILAUTHN_PUBLISHABLE_KEY is not set")
def test_publishable_key_is_refused_outside_its_methods() -> None:
    nobody = "00000000-0000-0000-0000-000000000000"
    with (
        emailauthn.Client(api_key=PUBLISHABLE_KEY, base_url=BASE_URL) as client,
        pytest.raises(ConnectError) as raised,
    ):
        client.users.get_user(GetUserRequest(name=emailauthn.user_name(nobody, nobody)))
    assert raised.value.code == Code.PERMISSION_DENIED
    assert reason_of(raised.value) is ErrorReason.SECRET_KEY_REQUIRED


async def test_async_code_flow_and_session() -> None:
    email = address()
    async with emailauthn.AsyncClient(api_key=API_KEY, base_url=BASE_URL) as client:
        created = await client.flows.create_flow(sign_in_request(email))

        with pytest.raises(ConnectError) as raised:
            await client.flows.advance_flow(code_request(created, wrong(created.code)))
        assert reason_of(raised.value) is ErrorReason.CODE_INCORRECT

        result = (await client.flows.advance_flow(code_request(created, created.code))).result
        assert result is not None
        assert result.user is not None
        assert result.user.email == email

        if ISSUER:
            verifier = emailauthn.AsyncTokenVerifier(ISSUER)
            claims = await verifier.verify(result.access_token)
            assert emailauthn.user_name(verifier.project, claims.sub) == result.user.name

        refreshed = await client.sessions.refresh_session(
            RefreshSessionRequest(refresh_token=result.refresh_token)
        )
        assert refreshed.refresh_token != result.refresh_token

        revoked = await client.sessions.revoke_session(
            RevokeSessionRequest(target=Oneof("refresh_token", refreshed.refresh_token))
        )
        assert revoked.session is not None
        assert revoked.session.revoke_time is not None
