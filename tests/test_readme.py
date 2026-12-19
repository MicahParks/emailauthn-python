from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from typing import TYPE_CHECKING
from urllib.parse import urlsplit

import pytest

import emailauthn

if TYPE_CHECKING:
    from collections.abc import Callable, Iterator
    from types import ModuleType

TESTS = Path(__file__).parent
VECTORS = json.loads((TESTS / "vectors.json").read_text())
LOCAL = VECTORS["local"]


@pytest.fixture(scope="module")
def verify_access_token(
    readme: Callable[[str], ModuleType],
) -> Iterator[Callable[[str], tuple[emailauthn.AccessTokenClaims, str, str]]]:
    issuer = urlsplit(LOCAL["issuer"])
    key_set = json.dumps(VECTORS["jwks"]).encode()

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            if self.path != f"{issuer.path}/.well-known/jwks.json":
                self.send_error(404)
                return
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(key_set)))
            self.end_headers()
            self.wfile.write(key_set)

        def log_message(self, format: str, *args: object) -> None:
            pass

    assert issuer.hostname is not None and issuer.port is not None
    server = HTTPServer((issuer.hostname, issuer.port), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    with pytest.MonkeyPatch.context() as patch:
        patch.setenv("EMAILAUTHN_ISSUER", LOCAL["issuer"])
        module = readme("access_token")
    yield module.verify_access_token
    server.shutdown()
    server.server_close()


@pytest.mark.parametrize(
    "token", ["rs256", "es256", "eddsa", "customClaims", "arrayAudience", "applicationAtJwt"]
)
def test_accepts_what_the_backend_signed(
    verify_access_token: Callable[[str], tuple[emailauthn.AccessTokenClaims, str, str]],
    token: str,
) -> None:
    claims, user, session = verify_access_token(LOCAL["tokens"][token])
    assert claims.iss == LOCAL["issuer"]
    assert VECTORS["project"] in claims.aud
    assert claims.sub == VECTORS["user"]
    assert claims.sid == VECTORS["session"]
    assert claims.email == "ada@example.com"
    assert user == f"projects/{VECTORS['project']}/users/{VECTORS['user']}"
    assert session == f"{user}/sessions/{VECTORS['session']}"
    if token == "customClaims":
        assert claims.email_verified is False
        assert claims.claims == {"role": "admin", "plan": {"seats": 5}}
        assert claims.groups == VECTORS["groups"]
    else:
        assert claims.email_verified is True
        assert claims.claims == {}


@pytest.mark.parametrize(
    ("token", "reason"),
    [
        ("expired", "expired"),
        ("noExpiry", "no exp"),
        ("wrongIssuer", "iss"),
        ("wrongAudience", "aud"),
        ("wrongArrayAudience", "aud"),
        ("forgedSignature", "signature"),
        ("hs256", "alg"),
        ("rotatedKey", "no key"),
        ("unknownKey", "no key"),
        ("wrongType", "typ"),
        ("noType", "typ"),
        ("idToken", "typ"),
    ],
)
def test_rejects_a_token(
    verify_access_token: Callable[[str], tuple[emailauthn.AccessTokenClaims, str, str]],
    token: str,
    reason: str,
) -> None:
    with pytest.raises(emailauthn.InvalidTokenError, match=reason):
        verify_access_token(LOCAL["tokens"][token])
