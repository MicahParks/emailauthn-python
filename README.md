# EmailAuthn for Python

The Python SDK for [EmailAuthn](https://emailauthn.com): email codes and links, passwords, passkeys, social sign-in, authenticator apps, users, sessions, and groups.

## Install

```sh
pip install emailauthn
```

With uv: `uv add emailauthn`.

Requires Python 3.11 or newer. Built on [Connect for Python](https://github.com/connectrpc/connect-py) (`connectrpc`), `protobuf-py`, and [PyJWT](https://pyjwt.readthedocs.io).

## Client

```python
import os

import emailauthn

client = emailauthn.Client(
    api_key=os.environ["EMAILAUTHN_API_KEY"],
    base_url=os.environ["EMAILAUTHN_BASE_URL"],
)
```

`base_url` is your instance's public URL plus `/api`, such as `https://auth.example.com/api`. The key, a secret `ea_sk_…` or a publishable `ea_pk_…`, is sent as `Authorization: Bearer <key>`. The client holds one generated Connect client per service:

| Attribute | Service |
| --- | --- |
| `client.flows` | `FlowService`: sign-in, step-up, address verification, password reset |
| `client.users` | `UserService` |
| `client.user_emails` | `UserEmailService` |
| `client.sessions` | `SessionService` |
| `client.passwords` | `PasswordService` |
| `client.totp` | `TotpService` |
| `client.passkeys` | `PasskeyService` |
| `client.social_identities` | `SocialIdentityService` |
| `client.groups` | `GroupService` |
| `client.project_config` | `ProjectConfigService` |

Requests and responses are the generated messages in `emailauthn.v1`, one module per proto file (`emailauthn.v1.flow_service_pb`, `emailauthn.v1.flow_pb`, …); a message field that is unset reads as `None`, and a `oneof` is set with `protobuf.Oneof`.

`Client` is a context manager and takes `timeout_ms`, `http_client` (a `pyqwest.SyncClient`, for TLS or proxy settings), `interceptors`, `max_retries`, and `max_retry_delay_ms`. `emailauthn.AsyncClient` has the same shape with awaitable methods and a `pyqwest.Client`:

```python
import asyncio

from emailauthn.v1.user_service_pb import ListUsersRequest


async def main() -> None:
    async with emailauthn.AsyncClient(
        api_key=os.environ["EMAILAUTHN_API_KEY"],
        base_url=os.environ["EMAILAUTHN_BASE_URL"],
    ) as client:
        response = await client.users.list_users(ListUsersRequest(page_size=10))
        print([user.email for user in response.users])


asyncio.run(main())
```

A call refused with `RATE_LIMITED` whose `google.rpc.RetryInfo` asks for at most `max_retry_delay_ms` (default 2000) is retried after that delay plus up to 100 ms of jitter, at most `max_retries` times (default 2; `0` turns retries off), and never past `timeout_ms`. An hourly email limit asks for the time to the next clock hour, so it raises at once unless the hour is under 2 seconds away.

## Sign in

A sign-in is a flow. Create one for the address the user typed. When email is the only first factor the project's policy enables, EmailAuthn sends the sign-in email (a code, a link, or both, as the project's email preset says) at once; when it offers others too, pass `send_email=SendEmailInput()` to send it at once.

```python
from emailauthn.v1.flow_pb import FlowIntent
from emailauthn.v1.flow_service_pb import CreateFlowRequest

created = client.flows.create_flow(
    CreateFlowRequest(intent=FlowIntent.SIGN_IN, email="ada@example.com")
)
flow_name, flow_token = created.flow.name, created.flow_token
```

Keep `flow_name` (`projects/…/flows/…`) and `flow_token` (`ea_ft_…`) with the sign-in form: every later call for the flow takes them. When the user submits the code, advance the flow with it:

```python
from protobuf import Oneof

from emailauthn.v1.flow_pb import FlowInput
from emailauthn.v1.flow_service_pb import AdvanceFlowRequest

advanced = client.flows.advance_flow(
    AdvanceFlowRequest(
        name=flow_name,
        flow_token=flow_token,
        action=Oneof("input", FlowInput(input=Oneof("email_code", code))),
    )
)
if advanced.result is not None:
    user = advanced.result.user
    access_token, refresh_token = advanced.result.access_token, advanced.result.refresh_token
```

The email's link is one of the project's redirect URIs with a `token` query parameter added. In the handler for that URI, exchange the token, naming the flow this browser started: a secret key sends `flow`, the flow's name (a `flow_token` from a secret key is ignored; it is for a publishable key in the browser):

```python
from emailauthn.v1.flow_service_pb import VerifyEmailLinkRequest

verified = client.flows.verify_email_link(VerifyEmailLinkRequest(link_token=token, flow=flow_name))
```

In the browser that started the flow, the link completes the email factor and `verified.result` is set as above. Opened anywhere else it spends nothing and returns `verified.approval`, which a second call with `decision` approves or denies; once approved, the flow's `approved_elsewhere` turns true. In the first browser, ask the person to continue as the flow's `email`, then take the result, once, with `advance_flow` and `action=Oneof("collect", CollectInput(confirmed=True))`; without the confirmation the call fails with `CONFIRMATION_REQUIRED`.

`get_flow` reads where a flow stands without changing it:

```python
from emailauthn.v1.flow_service_pb import GetFlowRequest

flow = client.flows.get_flow(GetFlowRequest(name=flow_name, flow_token=flow_token)).flow
print(flow.state, flow.step, flow.factors)
```

`flow.step` says what to ask for next: an emailed code or link, a password, a passkey, a second factor, a new password, an enrollment. Passwords, passkeys, social sign-in, and authenticator apps go through the same flow, each as another `FlowInput` at its step. A completed flow's `result` holds the user, `user_created`, the session, the access token and its expiry, and the refresh token; it is returned once.

## Sessions

The access token is a short-lived JWT. The refresh token is single use: each refresh returns its replacement, and presenting a spent one revokes the session.

```python
from emailauthn.v1.session_service_pb import RefreshSessionRequest, RevokeSessionRequest

refreshed = client.sessions.refresh_session(RefreshSessionRequest(refresh_token=refresh_token))
access_token, refresh_token = refreshed.access_token, refreshed.refresh_token

client.sessions.revoke_session(RevokeSessionRequest(target=Oneof("refresh_token", refresh_token)))
```

A secret key may also revoke by name (`Oneof("name", "projects/…/users/…/sessions/…")`) and call `revoke_user_sessions`, `authenticate_session`, `get_session`, and `list_sessions`.

## Publishable keys

A secret key (`ea_sk_…`) may call every method and must stay on your server. A publishable key (`ea_pk_…`) may call only:

- `flows.create_flow`, `flows.get_flow`, `flows.advance_flow`, and `flows.verify_email_link`
- `sessions.refresh_session`
- `sessions.revoke_session`, by refresh token
- `project_config.get_project_config`

Anything else fails with the reason `SECRET_KEY_REQUIRED`, as do `EMAIL_DELIVERY_RETURNED`, `skip_session`, `request_id`, naming a `user` or `session` in `create_flow`, and revoking a session by name. A request that carries an `Origin` header must come from one of the project's allowed origins, or it fails with `ORIGIN_NOT_ALLOWED`.

## Errors

A failed call raises `connectrpc.errors.ConnectError`. `emailauthn.reason_of` returns its reason, an `ErrorReason`. Branch on the reason, never on the message:

```python
from connectrpc.errors import ConnectError

from emailauthn.v1.error_reason_pb import ErrorReason

try:
    client.flows.advance_flow(
        AdvanceFlowRequest(
            name=flow_name,
            flow_token=flow_token,
            action=Oneof("input", FlowInput(input=Oneof("email_code", code))),
        )
    )
except ConnectError as error:
    reason = emailauthn.reason_of(error)
    if reason is ErrorReason.CODE_INCORRECT:
        print("wrong code, try again")
    elif reason in (ErrorReason.CHALLENGE_EXPIRED, ErrorReason.CHALLENGE_FAILED):
        print("ask for a new code")
    elif reason in (ErrorReason.FLOW_EXPIRED, ErrorReason.FLOW_FAILED):
        print("start again")
    else:
        raise
```

`reason_of` returns `ErrorReason.UNSPECIFIED` for `None`, for an error that is not from EmailAuthn, and for a reason newer than this version of the SDK. `error.code` is the Connect code. The reason comes from the error's `google.rpc.ErrorInfo` detail, whose domain is `emailauthn.ERROR_DOMAIN`.

## Access tokens

Verify an access token locally against the project's published keys with `emailauthn.TokenVerifier`. Its issuer, `{base URL}/projects/{project}`, is the "Token issuer" on the project's API keys page; its last path segment is the project ID, `verifier.project`.

```python
import os

import emailauthn

verifier = emailauthn.TokenVerifier(os.environ["EMAILAUTHN_ISSUER"])


def verify_access_token(access_token: str) -> tuple[emailauthn.AccessTokenClaims, str, str]:
    claims = verifier.verify(access_token)
    user = emailauthn.user_name(verifier.project, claims.sub)
    session = emailauthn.session_name(verifier.project, claims.sub, claims.sid)
    return claims, user, session
```

Create the verifier once and share it; it is safe across threads. The constructor raises `ValueError` for an issuer that is not an `http` or `https` URL ending in `/projects/{project}`, and fetches nothing. `verify` raises `emailauthn.InvalidTokenError`, whose message says why and whose `__cause__` holds the underlying error where there is one, unless:

- the token is a compact JWS whose header has `typ` `at+jwt` (or `application/at+jwt`), so an ID token is refused;
- its `alg` is RS256, ES256, or EdDSA, and its `kid` names a key in the key set of that type (an RSA key of at least 2048 bits, P-256, or Ed25519) whose `alg` and `use`, if given, are that algorithm and `sig`;
- the signature verifies;
- `iss` is the issuer, and `aud` is the project ID or an array that contains it (an OpenID Connect session's token has `[project, client]`);
- `exp` is in the future and `nbf`, if present, is not;
- `sub` and `sid` are present.

The verifier fetches `{issuer}/.well-known/jwks.json` on its first verification, again once its copy is 10 minutes old, and when a token names a key the copy lacks, one fetch at a time with a 10-second timeout: concurrent verifications wait for the fetch in flight. Once it holds a copy it fetches at most once every 30 seconds, and a failed fetch keeps the copy; until a fetch succeeds, each verification tries again. `http_client` takes a `pyqwest.SyncClient`. `emailauthn.AsyncTokenVerifier` is the same with `await verifier.verify(access_token)` and a `pyqwest.Client`.

`verify` returns an `AccessTokenClaims`: `iss`, `sub` (the user ID), `aud` (always a list), `exp`, `iat`, `jti`, `sid` (the session ID), `client_id`, `auth_time`, `acr` (`aal1` or `aal2`), `amr`, `scope` (OpenID Connect sessions only), `email`, `email_verified`, `groups` (group IDs), `external_id`, and `claims` (the user's custom claims). Times are Unix seconds; an absent claim reads as `None`, `""`, `False`, or empty.

Local verification does not see a revoked session until its access token expires. `client.sessions.authenticate_session` asks the server and does.

## Names

Every resource name starts at its project: `projects/{project}/users/{user}` and `projects/{project}/users/{user}/sessions/{session}`; `sub` and `sid` are bare IDs. `emailauthn.user_name(project, user)` and `emailauthn.session_name(project, user, session)` build them; `emailauthn.parse_user_name(name)` returns `(project, user)` and `emailauthn.parse_session_name(name)` returns `(project, user, session)`, each raising `ValueError` for a name the server would refuse.

## Webhooks

Verify the signature over the raw request body before trusting it, and before any JSON parsing:

```python
from emailauthn.v1.event_pb import EventType


def handle_webhook(headers: dict[str, str], body: bytes) -> int:
    try:
        event = emailauthn.verify_webhook(
            os.environ["EMAILAUTHN_WEBHOOK_SECRET"],
            headers.get(emailauthn.WEBHOOK_SIGNATURE_HEADER),
            body,
        )
    except emailauthn.WebhookSignatureError:
        return 400
    if event.type is EventType.USER_CREATED:
        print(event.end_user, event.email)
    return 204
```

The first argument is the endpoint's signing secret (`whsec_…`). `verify_webhook` checks `EmailAuthn-Signature` (`t=…,v1=…`, HMAC-SHA256 of `{t}.{body}` with the secret) in constant time, refuses a timestamp further than `tolerance_seconds` from now (default 300), and returns the `Event`. Of several `v1` values, one match is enough. A failed check, a missing header included, raises `emailauthn.WebhookSignatureError`; an empty secret raises `ValueError`.

The event's `type` is an `EventType`, `end_user` the `projects/{project}/users/{user}` it concerns, `user` that user as it was when the event was written, and `session` the session, for session events; `reason`, `actor`, `target`, and `detail` say more. The `EmailAuthn-Event-Id` header (`emailauthn.WEBHOOK_EVENT_ID_HEADER`) is the same on every retry of one event: use it to deduplicate. Fields a newer server adds are ignored, and its new event types read as `EventType.UNSPECIFIED`.

## Development

`src/emailauthn/v1` and `src/emailauthn/google` are generated from the EmailAuthn Protobuf API with `protoc-gen-py` and `protoc-gen-connectrpc`. This repository is written by `clients/generate.sh python` in the [EmailAuthn repository](https://github.com/MicahParks/emailauthn) from its `clients/python/` directory: change it there, not here.

```sh
uv run pytest
uv run ruff check && uv run ruff format --check
```

`tests/readme/` holds the token code above; `tests/test_readme.py` runs it against tokens the server signed, serving the key set on 127.0.0.1:18473. `tests/test_webhook.py` checks `verify_webhook` against a webhook the server signed.

`tests/test_integration.py` runs against a real server when `EMAILAUTHN_API_KEY` (the secret key, `ea_sk_…`, of a project kept for testing: it creates users) and `EMAILAUTHN_BASE_URL` are set; `EMAILAUTHN_ISSUER` and `EMAILAUTHN_PUBLISHABLE_KEY` complete it.

## License

Apache-2.0, copyright Hypoxia, LLC. See [LICENSE](LICENSE).
