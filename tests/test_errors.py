from __future__ import annotations

import pytest
from connectrpc.code import Code
from connectrpc.errors import ConnectError

import emailauthn
from emailauthn.google.rpc.error_details_pb import ErrorInfo
from emailauthn.v1.error_reason_pb import ErrorReason


def refused(*details: ErrorInfo) -> ConnectError:
    return ConnectError(Code.INVALID_ARGUMENT, "refused", details)


@pytest.mark.parametrize(
    ("error", "reason"),
    [
        pytest.param(
            refused(ErrorInfo(reason="CODE_INCORRECT", domain=emailauthn.ERROR_DOMAIN)),
            ErrorReason.CODE_INCORRECT,
            id="a known reason",
        ),
        pytest.param(
            refused(
                ErrorInfo(reason="OTHER", domain="example.com"),
                ErrorInfo(reason="FLOW_EXPIRED", domain=emailauthn.ERROR_DOMAIN),
            ),
            ErrorReason.FLOW_EXPIRED,
            id="after another domain's detail",
        ),
        pytest.param(
            refused(ErrorInfo(reason="FROM_THE_FUTURE", domain=emailauthn.ERROR_DOMAIN)),
            ErrorReason.UNSPECIFIED,
            id="a reason from a newer server",
        ),
        pytest.param(
            refused(ErrorInfo(reason="CODE_INCORRECT", domain="example.com")),
            ErrorReason.UNSPECIFIED,
            id="another domain",
        ),
        pytest.param(refused(), ErrorReason.UNSPECIFIED, id="no details"),
        pytest.param(ValueError("x"), ErrorReason.UNSPECIFIED, id="not a Connect error"),
        pytest.param(None, ErrorReason.UNSPECIFIED, id="no error"),
    ],
)
def test_reason_of(error: BaseException | None, reason: ErrorReason) -> None:
    assert emailauthn.reason_of(error) is reason
