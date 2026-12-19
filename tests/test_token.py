from __future__ import annotations

import asyncio
import base64
import json
import threading
import time
from dataclasses import replace
from pathlib import Path
from typing import TYPE_CHECKING, Any

import pyqwest
import pytest
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ed25519, padding, rsa

import emailauthn
from emailauthn import AccessTokenClaims, InvalidTokenError

if TYPE_CHECKING:
    from collections.abc import Callable, Iterator

VECTORS = json.loads((Path(__file__).parent / "vectors.json").read_text())
LOCAL = VECTORS["local"]
TOKENS = LOCAL["tokens"]
ISSUER = LOCAL["issuer"]
PROJECT = VECTORS["project"]
CLIENT = VECTORS["client"]

BASE = AccessTokenClaims(
    iss=ISSUER,
    sub=VECTORS["user"],
    aud=[PROJECT],
    exp=4102444800,
    iat=1767225600,
    jti="0195c2de-7c4a-7000-8000-00000000d101",
    sid=VECTORS["session"],
    client_id=PROJECT,
    auth_time=1767225600,
    acr="aal1",
    amr=["email"],
    email="ada@example.com",
    email_verified=True,
)

ACCEPTED = {
    "rs256": BASE,
    "es256": BASE,
    "eddsa": BASE,
    "applicationAtJwt": BASE,
    "customClaims": replace(
        BASE,
        email_verified=False,
        claims={"role": "admin", "plan": {"seats": 5}},
        groups=VECTORS["groups"],
        external_id="customer-42",
        acr="aal2",
        amr=["pwd", "otp", "mfa"],
    ),
    "arrayAudience": replace(BASE, aud=[PROJECT, CLIENT], client_id=CLIENT, scope="openid email"),
}

DEEP = base64.urlsafe_b64encode(b"[" * 120_000).decode()

REFUSED = {
    "expired": (TOKENS["expired"], "expired"),
    "noExpiry": (TOKENS["noExpiry"], "no exp"),
    "wrongIssuer": (TOKENS["wrongIssuer"], "iss"),
    "wrongAudience": (TOKENS["wrongAudience"], "aud"),
    "wrongArrayAudience": (TOKENS["wrongArrayAudience"], "aud"),
    "forgedSignature": (TOKENS["forgedSignature"], "signature"),
    "hs256": (TOKENS["hs256"], "alg"),
    "unknownKey": (TOKENS["unknownKey"], "no key"),
    "rotatedKey": (TOKENS["rotatedKey"], "no key"),
    "wrongType": (TOKENS["wrongType"], "typ"),
    "noType": (TOKENS["noType"], "typ"),
    "noKeyId": (TOKENS["noKeyId"], "no kid"),
    "idToken": (TOKENS["idToken"], "typ"),
    "empty": ("", "compact JWS"),
    "one segment": ("not-a-jwt", "compact JWS"),
    "four segments": (TOKENS["rs256"] + ".x", "compact JWS"),
    "not base64url": ("a+b.c.d", "base64url"),
    "header not JSON": ("bm90IGpzb24.e30.", "not JSON"),
    "header an array": ("W10.e30.", "not a JSON object"),
    "header nested without end": (f"{DEEP}.e30.", "not JSON"),
    "payload nested without end": (f"{TOKENS['rs256'].split('.')[0]}.{DEEP}.", "not JSON"),
}


class KeySetServer:
    def __init__(self) -> None:
        self.status = 200
        self.body: Any = VECTORS["jwks"]
        self.urls: list[str] = []
        self.delay = 0.0

    def answer(self, url: str) -> tuple[int, bytes]:
        self.urls.append(url)
        body = self.body if isinstance(self.body, bytes) else json.dumps(self.body).encode()
        return self.status, body


class SyncTransport:
    def __init__(self, server: KeySetServer) -> None:
        self._server = server

    def execute_sync(self, request: pyqwest.SyncRequest) -> pyqwest.SyncResponse:
        time.sleep(self._server.delay)
        status, body = self._server.answer(request.url)
        return pyqwest.SyncResponse(status=status, content=body)


class AsyncTransport:
    def __init__(self, server: KeySetServer) -> None:
        self._server = server

    async def execute(self, request: pyqwest.Request) -> pyqwest.Response:
        await asyncio.sleep(self._server.delay)
        status, body = self._server.answer(request.url)
        return pyqwest.Response(status=status, content=body)


class Clock:
    def __init__(self) -> None:
        self.now = 1000.0

    def __call__(self) -> float:
        return self.now


class Harness:
    def __init__(self, kind: str, issuer: str = ISSUER) -> None:
        self.server = KeySetServer()
        self.clock = Clock()
        self.loop: asyncio.AbstractEventLoop | None = None
        if kind == "sync":
            self.verifier: Any = emailauthn.TokenVerifier(
                issuer, http_client=pyqwest.SyncClient(SyncTransport(self.server))
            )
        else:
            self.loop = asyncio.new_event_loop()
            self.verifier = emailauthn.AsyncTokenVerifier(
                issuer, http_client=pyqwest.Client(AsyncTransport(self.server))
            )
        self.verifier._clock = self.clock

    def verify(self, token: str) -> AccessTokenClaims:
        if self.loop is None:
            return self.verifier.verify(token)
        return self.loop.run_until_complete(self.verifier.verify(token))

    def refuse(self, token: str, reason: str) -> InvalidTokenError:
        with pytest.raises(InvalidTokenError, match=reason) as raised:
            self.verify(token)
        return raised.value

    def close(self) -> None:
        if self.loop is not None:
            self.loop.close()


@pytest.fixture(params=["sync", "async"])
def harness(request: pytest.FixtureRequest) -> Iterator[Harness]:
    made = Harness(request.param)
    yield made
    made.close()


@pytest.mark.parametrize(("token", "claims"), ACCEPTED.items(), ids=ACCEPTED.keys())
def test_accepts_what_the_backend_signed(
    harness: Harness, token: str, claims: AccessTokenClaims
) -> None:
    assert harness.verify(TOKENS[token]) == claims


@pytest.mark.parametrize(("token", "reason"), REFUSED.values(), ids=REFUSED.keys())
def test_refuses_a_token(harness: Harness, token: str, reason: str) -> None:
    harness.refuse(token, reason)


def test_exposes_the_project(harness: Harness) -> None:
    assert harness.verifier.project == PROJECT


def test_one_fetch_for_many_verifications(harness: Harness) -> None:
    for token in ["rs256", "es256", "eddsa", "customClaims", "rs256"]:
        harness.verify(TOKENS[token])
    assert harness.server.urls == [f"{ISSUER}/.well-known/jwks.json"]


def test_construction_fetches_nothing(harness: Harness) -> None:
    assert harness.server.urls == []


def test_concurrent_verifications_share_one_fetch() -> None:
    sync = Harness("sync")
    sync.server.delay = 0.2
    errors: list[BaseException] = []

    def verify() -> None:
        try:
            sync.verify(TOKENS["rs256"])
        except BaseException as error:
            errors.append(error)

    threads = [threading.Thread(target=verify) for _ in range(8)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    assert errors == []
    assert len(sync.server.urls) == 1


async def test_concurrent_async_verifications_share_one_fetch() -> None:
    server = KeySetServer()
    server.delay = 0.2
    verifier = emailauthn.AsyncTokenVerifier(
        ISSUER, http_client=pyqwest.Client(AsyncTransport(server))
    )
    results = await asyncio.gather(*(verifier.verify(TOKENS["rs256"]) for _ in range(8)))
    assert results == [BASE] * 8
    assert len(server.urls) == 1


def test_refreshes_after_ten_minutes(harness: Harness) -> None:
    harness.verify(TOKENS["rs256"])
    harness.clock.now += 599
    harness.verify(TOKENS["rs256"])
    assert len(harness.server.urls) == 1
    harness.clock.now += 1
    harness.verify(TOKENS["rs256"])
    assert len(harness.server.urls) == 2


def test_an_unknown_kid_refetches(harness: Harness) -> None:
    harness.verify(TOKENS["rs256"])
    harness.server.body = VECTORS["rotatedJwks"]
    harness.clock.now += 30
    assert harness.verify(TOKENS["rotatedKey"]) == BASE
    assert len(harness.server.urls) == 2


def test_an_unknown_kid_inside_the_cooldown_does_not_refetch(harness: Harness) -> None:
    harness.verify(TOKENS["rs256"])
    harness.clock.now += 30
    harness.refuse(TOKENS["unknownKey"], "no key")
    assert len(harness.server.urls) == 2
    harness.server.body = VECTORS["rotatedJwks"]
    harness.clock.now += 29
    harness.refuse(TOKENS["rotatedKey"], "no key")
    assert len(harness.server.urls) == 2
    harness.clock.now += 1
    assert harness.verify(TOKENS["rotatedKey"]) == BASE
    assert len(harness.server.urls) == 3


def test_the_first_token_with_an_unknown_kid_fetches_once(harness: Harness) -> None:
    harness.refuse(TOKENS["unknownKey"], "no key")
    harness.verify(TOKENS["rs256"])
    assert len(harness.server.urls) == 1


def test_a_failed_refresh_keeps_the_cached_set(harness: Harness) -> None:
    harness.verify(TOKENS["rs256"])
    harness.server.status = 500
    harness.clock.now += 600
    assert harness.verify(TOKENS["rs256"]) == BASE
    assert len(harness.server.urls) == 2
    harness.clock.now += 29
    harness.verify(TOKENS["eddsa"])
    assert len(harness.server.urls) == 2
    harness.clock.now += 1
    harness.verify(TOKENS["es256"])
    assert len(harness.server.urls) == 3
    harness.server.status = 200
    harness.clock.now += 30
    harness.verify(TOKENS["rs256"])
    harness.clock.now += 599
    harness.verify(TOKENS["rs256"])
    assert len(harness.server.urls) == 4


BAD_KEY_SETS: dict[str, tuple[int, Any]] = {
    "a server error": (500, VECTORS["jwks"]),
    "not found": (404, VECTORS["jwks"]),
    "not JSON": (200, b"<html>"),
    "not an object": (200, [VECTORS["jwks"]]),
    "no keys": (200, {}),
    "keys not a list": (200, {"keys": {}}),
}


@pytest.mark.parametrize(("status", "body"), BAD_KEY_SETS.values(), ids=BAD_KEY_SETS.keys())
def test_a_failed_fetch_with_nothing_cached_refuses(
    harness: Harness, status: int, body: Any
) -> None:
    harness.server.status, harness.server.body = status, body
    error = harness.refuse(TOKENS["rs256"], "could not be fetched")
    assert error.__cause__ is not None
    harness.refuse(TOKENS["rs256"], "could not be fetched")
    assert len(harness.server.urls) == 2
    harness.server.status, harness.server.body = 200, VECTORS["jwks"]
    assert harness.verify(TOKENS["rs256"]) == BASE
    assert len(harness.server.urls) == 3
    harness.verify(TOKENS["eddsa"])
    assert len(harness.server.urls) == 3


def test_concurrent_verifications_share_one_failed_fetch() -> None:
    sync = Harness("sync")
    sync.server.status = 503
    sync.server.delay = 0.2
    refusals: list[BaseException] = []

    def verify() -> None:
        try:
            sync.verify(TOKENS["rs256"])
        except InvalidTokenError as error:
            refusals.append(error)

    threads = [threading.Thread(target=verify) for _ in range(8)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    assert len(refusals) == 8
    assert len(sync.server.urls) == 1


async def test_concurrent_async_verifications_share_one_failed_fetch() -> None:
    server = KeySetServer()
    server.status = 503
    server.delay = 0.2
    verifier = emailauthn.AsyncTokenVerifier(
        ISSUER, http_client=pyqwest.Client(AsyncTransport(server))
    )
    results = await asyncio.gather(
        *(verifier.verify(TOKENS["rs256"]) for _ in range(8)), return_exceptions=True
    )
    assert all(isinstance(result, InvalidTokenError) for result in results)
    assert len(server.urls) == 1


def test_unsupported_keys_are_skipped(harness: Harness) -> None:
    rsa_key, ec_key, ed_key = VECTORS["jwks"]["keys"]
    harness.server.body = {
        "keys": [
            "not a key",
            {"kty": "oct", "kid": "secret", "k": "c2VjcmV0"},
            {**ec_key, "kid": "p384", "crv": "P-384"},
            {**rsa_key, "kid": "rs512", "alg": "RS512"},
            {**ed_key, "kid": "x25519", "crv": "X25519"},
            {**rsa_key, "kid": "broken", "n": "!!"},
            {key: value for key, value in rsa_key.items() if key != "kid"},
            rsa_key,
            ec_key,
            ed_key,
        ]
    }
    for token in ["rs256", "es256", "eddsa"]:
        assert harness.verify(TOKENS[token]) == BASE


def key_set_with(kid: str, **changes: Any) -> dict[str, Any]:
    keys = [dict(key) for key in VECTORS["jwks"]["keys"]]
    for key in keys:
        if key["kid"] == kid:
            key.update(changes)
            for name in [name for name, value in changes.items() if value is None]:
                del key[name]
    return {"keys": keys}


RSA_KID = VECTORS["jwks"]["keys"][0]["kid"]
EC_KEY = VECTORS["jwks"]["keys"][1]

KEY_MISFITS = {
    "alg differs": (key_set_with(RSA_KID, alg="ES256"), "for ES256"),
    "use enc": (key_set_with(RSA_KID, use="enc"), "not for signatures"),
    "kty differs": (
        {"keys": [{**EC_KEY, "kid": RSA_KID}]},
        "is EC, not RSA",
    ),
}


@pytest.mark.parametrize(("key_set", "reason"), KEY_MISFITS.values(), ids=KEY_MISFITS.keys())
def test_refuses_a_key_that_does_not_fit(
    harness: Harness, key_set: dict[str, Any], reason: str
) -> None:
    harness.server.body = key_set
    harness.refuse(TOKENS["rs256"], reason)


def test_a_key_without_alg_or_use_fits(harness: Harness) -> None:
    harness.server.body = key_set_with(RSA_KID, alg=None, use=None)
    assert harness.verify(TOKENS["rs256"]) == BASE


def b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def segment(value: Any) -> str:
    return b64(json.dumps(value).encode())


ED_KEY = ed25519.Ed25519PrivateKey.generate()
ED_JWK = {
    "kty": "OKP",
    "crv": "Ed25519",
    "kid": "test-ed25519",
    "x": b64(
        ED_KEY.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    ),
}
NOW = 2_000_000_000
PAYLOAD = {"iss": ISSUER, "sub": "user", "aud": PROJECT, "sid": "session", "exp": NOW + 60}


def ed_token(payload: dict[str, Any], **header: Any) -> str:
    signing_input = (
        f"{segment({'alg': 'EdDSA', 'kid': ED_JWK['kid'], 'typ': 'at+jwt', **header})}"
        f".{segment(payload)}"
    )
    return f"{signing_input}.{b64(ED_KEY.sign(signing_input.encode()))}"


@pytest.fixture
def signed(harness: Harness) -> Harness:
    harness.server.body = {"keys": [ED_JWK]}
    harness.verifier._now = lambda: NOW
    return harness


ED_HEADER = ed_token(PAYLOAD).split(".")[0]
INFINITE_PAYLOAD = b64(b'{"exp":Infinity}')


def with_signature_of(token: str, other: str) -> str:
    return f"{token.rsplit('.', 1)[0]}.{other.rsplit('.', 1)[1]}"


def without(name: str) -> dict[str, Any]:
    return {key: value for key, value in PAYLOAD.items() if key != name}


EDGE_REFUSALS: dict[str, tuple[str, str]] = {
    "exp is now": (ed_token({**PAYLOAD, "exp": NOW}), "expired"),
    "exp a string": (ed_token({**PAYLOAD, "exp": str(NOW + 60)}), "exp is not a number"),
    "exp a boolean": (ed_token({**PAYLOAD, "exp": True}), "exp is not a number"),
    "nbf in the future": (ed_token({**PAYLOAD, "nbf": NOW + 1}), "not valid yet"),
    "nbf a string": (ed_token({**PAYLOAD, "nbf": "soon"}), "nbf is not a number"),
    "no sub": (ed_token(without("sub")), "no sub"),
    "empty sub": (ed_token({**PAYLOAD, "sub": ""}), "no sub"),
    "no sid": (ed_token(without("sid")), "no sid"),
    "sid a number": (ed_token({**PAYLOAD, "sid": 7}), "sid is not a string"),
    "no aud": (ed_token(without("aud")), "aud"),
    "aud with a number": (ed_token({**PAYLOAD, "aud": [PROJECT, 7]}), "aud"),
    "empty aud": (ed_token({**PAYLOAD, "aud": []}), "aud"),
    "no iss": (ed_token(without("iss")), "iss"),
    "iss with a trailing slash": (ed_token({**PAYLOAD, "iss": ISSUER + "/"}), "iss"),
    "groups a string": (ed_token({**PAYLOAD, "groups": "admins"}), "groups"),
    "claims an array": (ed_token({**PAYLOAD, "claims": []}), "claims"),
    "email_verified a string": (
        ed_token({**PAYLOAD, "email_verified": "true"}),
        "email_verified",
    ),
    "alg none": (ed_token(PAYLOAD, alg="none"), "alg"),
    "alg lowercase": (ed_token(PAYLOAD, alg="eddsa"), "alg"),
    "typ JWT": (ed_token(PAYLOAD, typ="JWT"), "typ"),
    "no kid": (ed_token(PAYLOAD, kid=None), "no kid"),
    "payload an array": (f"{ED_HEADER}.W10.", "payload is not a JSON object"),
    "payload with Infinity": (f"{ED_HEADER}.{INFINITE_PAYLOAD}.", "payload is not JSON"),
    "signature for another payload": (
        with_signature_of(ed_token({**PAYLOAD, "sub": "someone"}), ed_token(PAYLOAD)),
        "signature",
    ),
}


@pytest.mark.parametrize(("token", "reason"), EDGE_REFUSALS.values(), ids=EDGE_REFUSALS.keys())
def test_refuses_an_edge_case(signed: Harness, token: str, reason: str) -> None:
    signed.refuse(token, reason)


def test_accepts_the_least_a_token_carries(signed: Harness) -> None:
    assert signed.verify(ed_token(PAYLOAD)) == AccessTokenClaims(
        iss=ISSUER, sub="user", aud=[PROJECT], exp=NOW + 60, sid="session"
    )


EDGE_ACCEPTANCES: dict[str, dict[str, Any]] = {
    "typ in capitals": {"header": {"typ": "AT+JWT"}},
    "nbf now": {"payload": {"nbf": NOW}},
    "exp a fraction": {"payload": {"exp": NOW + 0.5}},
    "unknown claims": {"payload": {"azp": "x", "nested": {"a": [1]}}},
    "nulls": {"payload": {"jti": None, "groups": None, "claims": None, "iat": None}},
}


@pytest.mark.parametrize("case", EDGE_ACCEPTANCES.values(), ids=EDGE_ACCEPTANCES.keys())
def test_accepts_an_edge_case(signed: Harness, case: dict[str, Any]) -> None:
    payload = {**PAYLOAD, **case.get("payload", {})}
    claims = signed.verify(ed_token(payload, **case.get("header", {})))
    assert claims.sub == "user"
    assert claims.groups == []
    assert claims.claims == {}


def test_refuses_a_short_rsa_key(harness: Harness) -> None:
    key = rsa.generate_private_key(public_exponent=65537, key_size=1024)
    numbers = key.public_key().public_numbers()
    harness.server.body = {
        "keys": [
            {
                "kty": "RSA",
                "kid": "short",
                "n": b64(numbers.n.to_bytes(128, "big")),
                "e": b64(numbers.e.to_bytes(3, "big")),
            }
        ]
    }
    header = segment({"alg": "RS256", "kid": "short", "typ": "at+jwt"})
    signing_input = f"{header}.{segment(PAYLOAD)}"
    signature = key.sign(signing_input.encode(), padding.PKCS1v15(), hashes.SHA256())
    harness.refuse(f"{signing_input}.{b64(signature)}", "shorter than 2048 bits")


GOOD_ISSUERS = {
    "local": (ISSUER, PROJECT),
    "trailing slash": ("https://auth.example.com/api/projects/p1/", "p1"),
    "no prefix": ("https://auth.example.com/projects/p1", "p1"),
    "a port": ("http://localhost:8080/api/projects/p1", "p1"),
}


@pytest.mark.parametrize(("issuer", "project"), GOOD_ISSUERS.values(), ids=GOOD_ISSUERS.keys())
@pytest.mark.parametrize("verifier", [emailauthn.TokenVerifier, emailauthn.AsyncTokenVerifier])
def test_accepts_an_issuer(verifier: Callable[[str], Any], issuer: str, project: str) -> None:
    assert verifier(issuer).project == project


BAD_ISSUERS = {
    "empty": "",
    "not a URL": "auth.example.com/api/projects/p1",
    "another scheme": "ftp://auth.example.com/api/projects/p1",
    "no host": "https:///api/projects/p1",
    "a bad port": "https://auth.example.com:port/api/projects/p1",
    "no project": "https://auth.example.com/api",
    "empty project": "https://auth.example.com/api/projects/",
    "projects alone": "https://auth.example.com/api/projects",
    "empty segment before the project": "https://auth.example.com/api/projects//p1",
    "a query": "https://auth.example.com/api/projects/p1?x=1",
    "a fragment": "https://auth.example.com/api/projects/p1#x",
    "a space": "https://auth.example.com/api/projects/p 1",
    "another collection": "https://auth.example.com/api/project/p1",
}


@pytest.mark.parametrize("issuer", BAD_ISSUERS.values(), ids=BAD_ISSUERS.keys())
@pytest.mark.parametrize("verifier", [emailauthn.TokenVerifier, emailauthn.AsyncTokenVerifier])
def test_refuses_an_issuer(verifier: Callable[[str], Any], issuer: str) -> None:
    with pytest.raises(ValueError, match="issuer"):
        verifier(issuer)
