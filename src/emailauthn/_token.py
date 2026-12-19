from __future__ import annotations

import asyncio
import base64
import json
import math
import re
import threading
import time
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any
from urllib.parse import urlsplit

import pyqwest
from jwt.algorithms import ECAlgorithm, OKPAlgorithm, RSAAlgorithm

if TYPE_CHECKING:
    from collections.abc import Callable

    from jwt.algorithms import Algorithm

_KEY_TYPES = {"RS256": "RSA", "ES256": "EC", "EdDSA": "OKP"}
_ALGORITHMS: dict[str, Algorithm] = {
    "RSA": RSAAlgorithm(RSAAlgorithm.SHA256),
    "EC": ECAlgorithm(ECAlgorithm.SHA256),
    "OKP": OKPAlgorithm(),
}
_CURVES = {"EC": "P-256", "OKP": "Ed25519"}
_PUBLIC_MEMBERS = {"RSA": ("n", "e"), "EC": ("crv", "x", "y"), "OKP": ("crv", "x")}
_TYPES = {"at+jwt", "application/at+jwt"}
_MIN_RSA_BITS = 2048
_MAX_AGE = 600.0
_COOLDOWN = 30.0
_TIMEOUT = 10.0
_ACCEPT = {"accept": "application/json"}
_BASE64URL = re.compile("[A-Za-z0-9_-]*")
_NOT_IN_ISSUER = re.compile(r"[\s?#]")


class InvalidTokenError(Exception):
    pass


@dataclass(frozen=True, kw_only=True)
class AccessTokenClaims:
    iss: str
    sub: str
    aud: list[str]
    exp: int
    iat: int | None = None
    jti: str = ""
    sid: str
    client_id: str = ""
    auth_time: int | None = None
    acr: str = ""
    amr: list[str] = field(default_factory=list)
    scope: str | None = None
    email: str = ""
    email_verified: bool = False
    groups: list[str] = field(default_factory=list)
    external_id: str | None = None
    claims: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class _Key:
    kty: str
    alg: object
    use: object
    public_key: Any


@dataclass(frozen=True)
class _Token:
    alg: str
    kid: str
    payload: dict[str, Any]
    signing_input: bytes
    signature: bytes


class _Verifier:
    def __init__(self, issuer: str) -> None:
        self._issuer, self._project = _parse_issuer(issuer)
        self._jwks_url = f"{self._issuer}/.well-known/jwks.json"
        self._keys: dict[str, _Key] | None = None
        self._fetched_at = 0.0
        self._attempted_at: float | None = None
        self._attempts = 0
        self._fetch_error: Exception | None = None
        self._clock: Callable[[], float] = time.monotonic
        self._now: Callable[[], float] = time.time

    @property
    def project(self) -> str:
        return self._project

    def _should_fetch(self, kid: str, attempts: int) -> bool:
        if self._keys is None:
            return self._attempts == attempts
        now = self._clock()
        if self._attempted_at is not None and now - self._attempted_at < _COOLDOWN:
            return False
        return now - self._fetched_at >= _MAX_AGE or kid not in self._keys

    def _store(self, response: pyqwest.FullResponse) -> None:
        if response.status != 200:
            raise ValueError(f"{self._jwks_url} answered HTTP {response.status}")
        self._keys = _parse_key_set(response.content)
        self._fetched_at = self._clock()
        self._fetch_error = None

    def _key(self, token: _Token) -> Any:
        if self._keys is None:
            raise InvalidTokenError(
                f"the key set at {self._jwks_url} could not be fetched"
            ) from self._fetch_error
        key = self._keys.get(token.kid)
        if key is None:
            raise InvalidTokenError(f"the key set has no key {token.kid!r}") from self._fetch_error
        kty = _KEY_TYPES[token.alg]
        if key.kty != kty:
            raise InvalidTokenError(f"key {token.kid!r} is {key.kty}, not {kty} for {token.alg}")
        if key.alg is not None and key.alg != token.alg:
            raise InvalidTokenError(f"key {token.kid!r} is for {key.alg}, not {token.alg}")
        if key.use is not None and key.use != "sig":
            raise InvalidTokenError(f"key {token.kid!r} is not for signatures")
        if kty == "RSA" and key.public_key.key_size < _MIN_RSA_BITS:
            raise InvalidTokenError(f"key {token.kid!r} is shorter than {_MIN_RSA_BITS} bits")
        return key.public_key

    def _check(self, token: _Token, key: Any) -> AccessTokenClaims:
        if not _ALGORITHMS[_KEY_TYPES[token.alg]].verify(token.signing_input, key, token.signature):
            raise InvalidTokenError("the signature does not verify")
        payload = token.payload
        if payload.get("iss") != self._issuer:
            raise InvalidTokenError(f"iss {payload.get('iss')!r} is not {self._issuer}")
        aud = payload.get("aud")
        audience = [aud] if isinstance(aud, str) else aud
        if (
            not isinstance(audience, list)
            or not all(isinstance(value, str) for value in audience)
            or self._project not in audience
        ):
            raise InvalidTokenError(f"aud {aud!r} does not name the project {self._project}")
        now = self._now()
        exp = _number(payload, "exp")
        if exp is None:
            raise InvalidTokenError("the token has no exp")
        if now >= exp:
            raise InvalidTokenError("the token expired")
        nbf = _number(payload, "nbf")
        if nbf is not None and nbf > now:
            raise InvalidTokenError("the token is not valid yet")
        sub = _string(payload, "sub")
        if not sub:
            raise InvalidTokenError("the token has no sub")
        sid = _string(payload, "sid")
        if not sid:
            raise InvalidTokenError("the token has no sid")
        claims = payload.get("claims")
        if claims is not None and not isinstance(claims, dict):
            raise InvalidTokenError("claims is not an object")
        email_verified = payload.get("email_verified")
        if email_verified is not None and not isinstance(email_verified, bool):
            raise InvalidTokenError("email_verified is not a boolean")
        return AccessTokenClaims(
            iss=self._issuer,
            sub=sub,
            aud=list(audience),
            exp=int(exp),
            iat=_time(payload, "iat"),
            jti=_string(payload, "jti") or "",
            sid=sid,
            client_id=_string(payload, "client_id") or "",
            auth_time=_time(payload, "auth_time"),
            acr=_string(payload, "acr") or "",
            amr=_strings(payload, "amr"),
            scope=_string(payload, "scope"),
            email=_string(payload, "email") or "",
            email_verified=email_verified or False,
            groups=_strings(payload, "groups"),
            external_id=_string(payload, "external_id"),
            claims=claims or {},
        )


class TokenVerifier(_Verifier):
    def __init__(self, issuer: str, *, http_client: pyqwest.SyncClient | None = None) -> None:
        super().__init__(issuer)
        self._http = pyqwest.SyncClient() if http_client is None else http_client
        self._lock = threading.Lock()

    def verify(self, access_token: str) -> AccessTokenClaims:
        token = _decode(access_token)
        attempts = self._attempts
        with self._lock:
            if self._should_fetch(token.kid, attempts):
                self._attempted_at = self._clock()
                try:
                    self._store(self._http.get(self._jwks_url, _ACCEPT, timeout=_TIMEOUT))
                except Exception as error:
                    self._fetch_error = error
                self._attempts += 1
            key = self._key(token)
        return self._check(token, key)


class AsyncTokenVerifier(_Verifier):
    def __init__(self, issuer: str, *, http_client: pyqwest.Client | None = None) -> None:
        super().__init__(issuer)
        self._http = pyqwest.Client() if http_client is None else http_client
        self._lock = asyncio.Lock()

    async def verify(self, access_token: str) -> AccessTokenClaims:
        token = _decode(access_token)
        attempts = self._attempts
        async with self._lock:
            if self._should_fetch(token.kid, attempts):
                self._attempted_at = self._clock()
                try:
                    async with asyncio.timeout(_TIMEOUT):
                        response = await self._http.get(self._jwks_url, _ACCEPT)
                    self._store(response)
                except Exception as error:
                    self._fetch_error = error
                self._attempts += 1
            key = self._key(token)
        return self._check(token, key)


def _parse_issuer(issuer: str) -> tuple[str, str]:
    trimmed = issuer.rstrip("/")
    try:
        parts = urlsplit(trimmed)
        host, _port = parts.hostname, parts.port
    except ValueError as error:
        raise ValueError(f"issuer {issuer!r} is not a URL") from error
    if parts.scheme not in ("http", "https") or not host:
        raise ValueError(f"issuer {issuer!r} is not an absolute http or https URL")
    if _NOT_IN_ISSUER.search(trimmed):
        raise ValueError(f"issuer {issuer!r} has whitespace, a query, or a fragment")
    segments = parts.path.split("/")
    if len(segments) < 3 or segments[-2] != "projects" or not segments[-1]:
        raise ValueError(f"issuer {issuer!r} does not end in /projects/{{project}}")
    return trimmed, segments[-1]


def _decode(access_token: str) -> _Token:
    if not isinstance(access_token, str):
        raise InvalidTokenError("the access token is not a string")
    segments = access_token.split(".")
    if len(segments) != 3:
        raise InvalidTokenError("the access token is not a compact JWS")
    header = _json_object(segments[0], "header")
    payload = _json_object(segments[1], "payload")
    signature = _base64url(segments[2], "signature")
    typ = header.get("typ")
    if not isinstance(typ, str) or typ.lower() not in _TYPES:
        raise InvalidTokenError(f"typ {typ!r} is not at+jwt")
    alg = header.get("alg")
    if not isinstance(alg, str) or alg not in _KEY_TYPES:
        raise InvalidTokenError(f"alg {alg!r} is not RS256, ES256, or EdDSA")
    kid = header.get("kid")
    if not isinstance(kid, str) or not kid:
        raise InvalidTokenError("the header has no kid")
    signing_input = f"{segments[0]}.{segments[1]}".encode()
    return _Token(alg, kid, payload, signing_input, signature)


def _base64url(segment: str, part: str) -> bytes:
    if _BASE64URL.fullmatch(segment) is None or len(segment) % 4 == 1:
        raise InvalidTokenError(f"the {part} is not base64url")
    return base64.urlsafe_b64decode(segment + "=" * (-len(segment) % 4))


def _json_object(segment: str, part: str) -> dict[str, Any]:
    try:
        value = _json(_base64url(segment, part))
    except (ValueError, RecursionError) as error:
        raise InvalidTokenError(f"the {part} is not JSON") from error
    if not isinstance(value, dict):
        raise InvalidTokenError(f"the {part} is not a JSON object")
    return value


def _json(data: bytes) -> Any:
    def refuse(constant: str) -> None:
        raise ValueError(f"{constant} is not JSON")

    return json.loads(data, parse_constant=refuse)


def _parse_key_set(content: bytes) -> dict[str, _Key]:
    document = _json(content)
    jwks = document.get("keys") if isinstance(document, dict) else None
    if not isinstance(jwks, list):
        raise ValueError("the key set has no keys")
    keys: dict[str, _Key] = {}
    for jwk in jwks:
        parsed = _parse_key(jwk)
        if parsed is not None:
            keys.setdefault(*parsed)
    return keys


def _parse_key(jwk: object) -> tuple[str, _Key] | None:
    if not isinstance(jwk, dict):
        return None
    kid, kty, alg = jwk.get("kid"), jwk.get("kty"), jwk.get("alg")
    if not isinstance(kid, str) or not kid or not isinstance(kty, str):
        return None
    if kty not in _PUBLIC_MEMBERS or (kty in _CURVES and jwk.get("crv") != _CURVES[kty]):
        return None
    if alg is not None and (not isinstance(alg, str) or alg not in _KEY_TYPES):
        return None
    public = {"kty": kty, **{name: jwk[name] for name in _PUBLIC_MEMBERS[kty] if name in jwk}}
    try:
        key = _ALGORITHMS[kty].from_jwk(public)
    except Exception:
        return None
    return kid, _Key(kty, alg, jwk.get("use"), key)


def _number(payload: dict[str, Any], name: str) -> float | None:
    value = payload.get(name)
    if value is None:
        return None
    if isinstance(value, bool) or not isinstance(value, int | float) or not math.isfinite(value):
        raise InvalidTokenError(f"{name} is not a number")
    return value


def _time(payload: dict[str, Any], name: str) -> int | None:
    value = _number(payload, name)
    return None if value is None else int(value)


def _string(payload: dict[str, Any], name: str) -> str | None:
    value = payload.get(name)
    if value is not None and not isinstance(value, str):
        raise InvalidTokenError(f"{name} is not a string")
    return value


def _strings(payload: dict[str, Any], name: str) -> list[str]:
    value = payload.get(name)
    if value is None:
        return []
    if not isinstance(value, list) or not all(isinstance(item, str) for item in value):
        raise InvalidTokenError(f"{name} is not a list of strings")
    return value
