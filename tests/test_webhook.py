from __future__ import annotations

import hashlib
import hmac
import json
import time
from pathlib import Path

import pytest

import emailauthn
from emailauthn.v1.event_pb import EventType

VECTORS = json.loads((Path(__file__).parent / "vectors.json").read_text())
WEBHOOK = VECTORS["webhook"]
SECRET = WEBHOOK["secret"]
HEADER = WEBHOOK["header"]
BODY = WEBHOOK["body"].encode()
SENT = WEBHOOK["timestamp"]
SIGNATURE = HEADER.split("v1=")[1]
OTHER_HEADER = WEBHOOK["headerFromOtherSecret"]
OTHER_SIGNATURE = OTHER_HEADER.split("v1=")[1]


def sign(body: bytes, secret: str = SECRET, seconds: int = SENT) -> str:
    mac = hmac.new(secret.encode(), f"{seconds}.".encode() + body, hashlib.sha256)
    return f"t={seconds},v1={mac.hexdigest()}"


def set_now(monkeypatch: pytest.MonkeyPatch, now: float) -> None:
    monkeypatch.setattr(time, "time", lambda: now)


@pytest.mark.parametrize(
    ("header", "offset", "tolerance"),
    [
        pytest.param(HEADER, 0, 300, id="the backend's vector"),
        pytest.param(f"v1={SIGNATURE}, t={SENT}", 0, 300, id="fields in another order"),
        pytest.param(f"{HEADER},v2=later", 0, 300, id="unknown fields in the header"),
        pytest.param(f"{HEADER},v1={OTHER_SIGNATURE}", 0, 300, id="a match before another v1"),
        pytest.param(f"{OTHER_HEADER},v1={SIGNATURE}", 0, 300, id="a match after another v1"),
        pytest.param(HEADER, 300, 300, id="late within the default"),
        pytest.param(HEADER, -300, 300, id="early within the default"),
        pytest.param(HEADER, 1800, 3600, id="late within a wider tolerance"),
    ],
)
def test_accepts(
    monkeypatch: pytest.MonkeyPatch, header: str, offset: int, tolerance: float
) -> None:
    set_now(monkeypatch, SENT + offset)
    event = emailauthn.verify_webhook(SECRET, header, BODY, tolerance_seconds=tolerance)
    user = emailauthn.user_name(VECTORS["project"], VECTORS["user"])
    assert event.name == "events/0195c2de-7c4a-7000-8000-00000000d001"
    assert event.type is EventType.SESSION_CREATED
    assert event.create_time is not None
    assert event.create_time.to_datetime().timestamp() == SENT - 60
    assert event.project == f"projects/{VECTORS['project']}"
    assert event.email == "ada@example.com"
    assert event.end_user == user
    assert event.user is not None
    assert event.user.name == user
    assert event.user.external_id == "customer-42"
    assert event.user.metadata is not None
    assert event.user.metadata.to_python() == {"plan": "pro"}
    assert event.session is not None
    assert event.session.name == emailauthn.session_name(
        VECTORS["project"], VECTORS["user"], VECTORS["session"]
    )


@pytest.mark.parametrize(
    ("secret", "header", "body", "offset", "tolerance"),
    [
        pytest.param(SECRET, HEADER, BODY, 301, 300, id="late beyond the default"),
        pytest.param(SECRET, HEADER, BODY, -301, 300, id="early beyond the default"),
        pytest.param(SECRET, HEADER, BODY, 120, 60, id="late beyond a tighter tolerance"),
        pytest.param(SECRET, HEADER, BODY, 86400, float("nan"), id="a tolerance that is no number"),
        pytest.param("whsec_other", HEADER, BODY, 0, 300, id="another secret"),
        pytest.param(SECRET, OTHER_HEADER, BODY, 0, 300, id="signed by another secret"),
        pytest.param(
            SECRET,
            f"{OTHER_HEADER},v1={SIGNATURE[:32]}",
            BODY,
            0,
            300,
            id="two v1, neither matching",
        ),
        pytest.param(SECRET, HEADER, BODY + b" ", 0, 300, id="a changed body"),
        pytest.param(
            SECRET, f"t={SENT + 1},v1={SIGNATURE}", BODY, 0, 300, id="a changed timestamp"
        ),
        pytest.param(SECRET, f"t=0{SENT},v1={SIGNATURE}", BODY, 0, 300, id="a padded timestamp"),
        pytest.param(
            SECRET, f"t={'9' * 5000},v1={SIGNATURE}", BODY, 0, 300, id="an endless timestamp"
        ),
        pytest.param(
            SECRET, f"t={SENT},v1={SIGNATURE.upper()}", BODY, 0, 300, id="an uppercase signature"
        ),
        pytest.param(
            SECRET, f"t={SENT},v1={SIGNATURE[:32]}", BODY, 0, 300, id="a truncated signature"
        ),
        pytest.param(SECRET, f"t={SENT},v1=é", BODY, 0, 300, id="a signature that is not ASCII"),
        pytest.param(
            SECRET, f"t={SENT},v1=\udcff", BODY, 0, 300, id="a signature UTF-8 cannot hold"
        ),
        pytest.param(SECRET, f"t={SENT}", BODY, 0, 300, id="no signature"),
        pytest.param(SECRET, f"v1={SIGNATURE}", BODY, 0, 300, id="no timestamp"),
        pytest.param(SECRET, "", BODY, 0, 300, id="an empty header"),
        pytest.param(SECRET, None, BODY, 0, 300, id="no header"),
    ],
)
def test_rejects(
    monkeypatch: pytest.MonkeyPatch,
    secret: str,
    header: str | None,
    body: bytes,
    offset: int,
    tolerance: float,
) -> None:
    set_now(monkeypatch, SENT + offset)
    with pytest.raises(emailauthn.WebhookSignatureError):
        emailauthn.verify_webhook(secret, header, body, tolerance_seconds=tolerance)


def test_refuses_an_empty_secret() -> None:
    header = sign(BODY, secret="", seconds=int(time.time()))
    with pytest.raises(ValueError, match="secret"):
        emailauthn.verify_webhook("", header, BODY)


def test_signs_like_the_backend() -> None:
    assert sign(BODY) == HEADER


def test_reads_an_event_from_a_newer_server(monkeypatch: pytest.MonkeyPatch) -> None:
    set_now(monkeypatch, SENT)
    body = b'{"name":"events/1","type":"EVENT_TYPE_FROM_THE_FUTURE","futureField":{"a":1}}'
    event = emailauthn.verify_webhook(SECRET, sign(body), body)
    assert event.name == "events/1"
    assert event.type is EventType.UNSPECIFIED


def test_fails_to_parse_a_signed_body_that_is_not_an_event(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    set_now(monkeypatch, SENT)
    with pytest.raises(Exception) as raised:
        emailauthn.verify_webhook(SECRET, sign(b"not json"), b"not json")
    assert not isinstance(raised.value, emailauthn.WebhookSignatureError)


def test_uses_the_clock_and_the_default_tolerance() -> None:
    now = int(time.time())
    assert emailauthn.verify_webhook(SECRET, sign(BODY, seconds=now), BODY).name
    with pytest.raises(emailauthn.WebhookSignatureError):
        emailauthn.verify_webhook(SECRET, sign(BODY, seconds=now - 3600), BODY)
