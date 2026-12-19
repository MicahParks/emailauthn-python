from __future__ import annotations

from typing import TYPE_CHECKING

from connectrpc.interceptor import MetadataInterceptor, MetadataInterceptorSync

from emailauthn._retry import DEFAULT_MAX_RETRIES, DEFAULT_MAX_RETRY_DELAY_MS, _RetryRateLimited
from emailauthn.v1.flow_service_connect import FlowServiceClient, FlowServiceClientSync
from emailauthn.v1.group_service_connect import GroupServiceClient, GroupServiceClientSync
from emailauthn.v1.passkey_service_connect import PasskeyServiceClient, PasskeyServiceClientSync
from emailauthn.v1.password_service_connect import (
    PasswordServiceClient,
    PasswordServiceClientSync,
)
from emailauthn.v1.project_config_service_connect import (
    ProjectConfigServiceClient,
    ProjectConfigServiceClientSync,
)
from emailauthn.v1.session_service_connect import SessionServiceClient, SessionServiceClientSync
from emailauthn.v1.social_identity_service_connect import (
    SocialIdentityServiceClient,
    SocialIdentityServiceClientSync,
)
from emailauthn.v1.totp_service_connect import TotpServiceClient, TotpServiceClientSync
from emailauthn.v1.user_email_service_connect import (
    UserEmailServiceClient,
    UserEmailServiceClientSync,
)
from emailauthn.v1.user_service_connect import UserServiceClient, UserServiceClientSync

if TYPE_CHECKING:
    from collections.abc import Iterable
    from types import TracebackType
    from typing import Self

    import pyqwest
    from connectrpc.interceptor import Interceptor, InterceptorSync
    from connectrpc.request import RequestContext


class _BearerAuth(MetadataInterceptorSync[None], MetadataInterceptor[None]):
    def __init__(self, api_key: str) -> None:
        if not api_key:
            raise ValueError("api_key is required")
        self._authorization = f"Bearer {api_key}"

    def on_start_sync(self, ctx: RequestContext, /) -> None:
        ctx.request_headers["authorization"] = self._authorization

    async def on_start(self, ctx: RequestContext) -> None:
        ctx.request_headers["authorization"] = self._authorization


class Client:
    flows: FlowServiceClientSync
    users: UserServiceClientSync
    user_emails: UserEmailServiceClientSync
    sessions: SessionServiceClientSync
    passwords: PasswordServiceClientSync
    totp: TotpServiceClientSync
    passkeys: PasskeyServiceClientSync
    social_identities: SocialIdentityServiceClientSync
    groups: GroupServiceClientSync
    project_config: ProjectConfigServiceClientSync

    def __init__(
        self,
        api_key: str,
        base_url: str,
        *,
        timeout_ms: int | None = None,
        http_client: pyqwest.SyncClient | None = None,
        interceptors: Iterable[InterceptorSync] = (),
        max_retries: int = DEFAULT_MAX_RETRIES,
        max_retry_delay_ms: float = DEFAULT_MAX_RETRY_DELAY_MS,
    ) -> None:
        url = base_url.rstrip("/")
        retry = (_RetryRateLimited(max_retries, max_retry_delay_ms),) if max_retries > 0 else ()
        chain = (*retry, _BearerAuth(api_key), *interceptors)
        timeout, http = timeout_ms, http_client
        self.flows = FlowServiceClientSync(
            url, timeout_ms=timeout, http_client=http, interceptors=chain
        )
        self.users = UserServiceClientSync(
            url, timeout_ms=timeout, http_client=http, interceptors=chain
        )
        self.user_emails = UserEmailServiceClientSync(
            url, timeout_ms=timeout, http_client=http, interceptors=chain
        )
        self.sessions = SessionServiceClientSync(
            url, timeout_ms=timeout, http_client=http, interceptors=chain
        )
        self.passwords = PasswordServiceClientSync(
            url, timeout_ms=timeout, http_client=http, interceptors=chain
        )
        self.totp = TotpServiceClientSync(
            url, timeout_ms=timeout, http_client=http, interceptors=chain
        )
        self.passkeys = PasskeyServiceClientSync(
            url, timeout_ms=timeout, http_client=http, interceptors=chain
        )
        self.social_identities = SocialIdentityServiceClientSync(
            url, timeout_ms=timeout, http_client=http, interceptors=chain
        )
        self.groups = GroupServiceClientSync(
            url, timeout_ms=timeout, http_client=http, interceptors=chain
        )
        self.project_config = ProjectConfigServiceClientSync(
            url, timeout_ms=timeout, http_client=http, interceptors=chain
        )

    def close(self) -> None:
        self.flows.close()
        self.users.close()
        self.user_emails.close()
        self.sessions.close()
        self.passwords.close()
        self.totp.close()
        self.passkeys.close()
        self.social_identities.close()
        self.groups.close()
        self.project_config.close()

    def __enter__(self) -> Self:
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc_value: BaseException | None,
        traceback: TracebackType | None,
    ) -> None:
        self.close()


class AsyncClient:
    flows: FlowServiceClient
    users: UserServiceClient
    user_emails: UserEmailServiceClient
    sessions: SessionServiceClient
    passwords: PasswordServiceClient
    totp: TotpServiceClient
    passkeys: PasskeyServiceClient
    social_identities: SocialIdentityServiceClient
    groups: GroupServiceClient
    project_config: ProjectConfigServiceClient

    def __init__(
        self,
        api_key: str,
        base_url: str,
        *,
        timeout_ms: int | None = None,
        http_client: pyqwest.Client | None = None,
        interceptors: Iterable[Interceptor] = (),
        max_retries: int = DEFAULT_MAX_RETRIES,
        max_retry_delay_ms: float = DEFAULT_MAX_RETRY_DELAY_MS,
    ) -> None:
        url = base_url.rstrip("/")
        retry = (_RetryRateLimited(max_retries, max_retry_delay_ms),) if max_retries > 0 else ()
        chain = (*retry, _BearerAuth(api_key), *interceptors)
        timeout, http = timeout_ms, http_client
        self.flows = FlowServiceClient(
            url, timeout_ms=timeout, http_client=http, interceptors=chain
        )
        self.users = UserServiceClient(
            url, timeout_ms=timeout, http_client=http, interceptors=chain
        )
        self.user_emails = UserEmailServiceClient(
            url, timeout_ms=timeout, http_client=http, interceptors=chain
        )
        self.sessions = SessionServiceClient(
            url, timeout_ms=timeout, http_client=http, interceptors=chain
        )
        self.passwords = PasswordServiceClient(
            url, timeout_ms=timeout, http_client=http, interceptors=chain
        )
        self.totp = TotpServiceClient(url, timeout_ms=timeout, http_client=http, interceptors=chain)
        self.passkeys = PasskeyServiceClient(
            url, timeout_ms=timeout, http_client=http, interceptors=chain
        )
        self.social_identities = SocialIdentityServiceClient(
            url, timeout_ms=timeout, http_client=http, interceptors=chain
        )
        self.groups = GroupServiceClient(
            url, timeout_ms=timeout, http_client=http, interceptors=chain
        )
        self.project_config = ProjectConfigServiceClient(
            url, timeout_ms=timeout, http_client=http, interceptors=chain
        )

    async def close(self) -> None:
        await self.flows.close()
        await self.users.close()
        await self.user_emails.close()
        await self.sessions.close()
        await self.passwords.close()
        await self.totp.close()
        await self.passkeys.close()
        await self.social_identities.close()
        await self.groups.close()
        await self.project_config.close()

    async def __aenter__(self) -> Self:
        return self

    async def __aexit__(
        self,
        exc_type: type[BaseException] | None,
        exc_value: BaseException | None,
        traceback: TracebackType | None,
    ) -> None:
        await self.close()
