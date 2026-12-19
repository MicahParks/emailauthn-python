from __future__ import annotations

from connectrpc.errors import ConnectError

from emailauthn.google.rpc.error_details_pb import ErrorInfo
from emailauthn.v1.error_reason_pb import ErrorReason

ERROR_DOMAIN = "emailauthn.com"


def reason_of(error: BaseException | None) -> ErrorReason:
    if isinstance(error, ConnectError):
        for detail in error.details:
            info = detail.value(ErrorInfo)
            if info is not None and info.domain == ERROR_DOMAIN:
                return ErrorReason.__members__.get(info.reason, ErrorReason.UNSPECIFIED)
    return ErrorReason.UNSPECIFIED
