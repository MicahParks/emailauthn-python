from __future__ import annotations

import hashlib
import hmac
import re
import time

from emailauthn.v1.event_pb import Event

WEBHOOK_SIGNATURE_HEADER = "EmailAuthn-Signature"
WEBHOOK_EVENT_HEADER = "EmailAuthn-Event"
WEBHOOK_EVENT_ID_HEADER = "EmailAuthn-Event-Id"
WEBHOOK_DELIVERY_ID_HEADER = "EmailAuthn-Delivery-Id"
DEFAULT_WEBHOOK_TOLERANCE_SECONDS = 300

_TIMESTAMP = re.compile("0|[1-9][0-9]{0,11}")


class WebhookSignatureError(Exception):
    pass


def verify_webhook(
    secret: str,
    signature_header: str | None,
    body: bytes,
    *,
    tolerance_seconds: float = DEFAULT_WEBHOOK_TOLERANCE_SECONDS,
) -> Event:
    if not secret:
        raise ValueError("the webhook secret is empty")
    timestamp = ""
    signatures: list[bytes] = []
    for part in (signature_header or "").split(","):
        key, _, value = part.strip().partition("=")
        if key == "t":
            timestamp = value
        elif key == "v1":
            signatures.append(value.encode(errors="replace"))
    if _TIMESTAMP.fullmatch(timestamp) is None:
        raise WebhookSignatureError("the header has no timestamp")
    if not abs(time.time() - int(timestamp)) <= tolerance_seconds:
        raise WebhookSignatureError(
            f"the timestamp is outside the tolerance of {tolerance_seconds} seconds"
        )
    mac = hmac.new(secret.encode(), timestamp.encode() + b"." + body, hashlib.sha256)
    expected = mac.hexdigest().encode()
    if not any(hmac.compare_digest(expected, signature) for signature in signatures):
        raise WebhookSignatureError("the signature does not match the body")
    return Event.from_json(body, ignore_unknown_fields=True)
