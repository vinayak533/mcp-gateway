"""Who is calling over HTTP: bearer tokens, verified (docs/design/identity.md).

Two authenticators turn an ``Authorization`` header into a
:class:`~mcp_gateway.principal.Principal`, or raise :class:`AuthError`:

- :class:`StaticToken`: ``serve.auth_token``; everyone holding it is ``token``.
- :class:`OidcVerifier`: ``serve.auth.oidc``; a JWT from an identity provider
  names its own user and groups.

Both fail closed: anything they cannot verify is refused, never let through as
an anonymous principal.

PyJWT verifies signatures and claims; the gateway fetches the key set itself,
asynchronously (PyJWT's ``PyJWKClient`` uses blocking ``urllib``), caches it for
``jwks_cache_seconds`` and refetches on an unknown ``kid`` at most once per
``jwks_refresh_min_seconds``, so a rotated-in key works as soon as it is
published and a flood of made-up ``kid``\\ s costs the identity provider one
request per interval.
"""

from __future__ import annotations

import hmac
import json
import logging
import time
import unicodedata
from collections.abc import Awaitable, Callable, Collection, Mapping
from typing import TYPE_CHECKING, Any, Protocol

import anyio
import jwt

from mcp_gateway.config import ASYMMETRIC_ALGORITHMS
from mcp_gateway.principal import TOKEN, Principal

if TYPE_CHECKING:
    from mcp_gateway.config import OidcSettings

log = logging.getLogger(__name__)

MAX_TOKEN_CHARS = 16 * 1024
MAX_JWKS_BYTES = 1024 * 1024
JWKS_TIMEOUT_SECONDS = 5.0
MAX_NAME_CHARS = 256
MAX_GROUPS = 256
TIME_CLAIMS = ("exp", "nbf", "iat")

Fetch = Callable[[str], Awaitable[bytes]]
"""Get the JWKS document at a URL (bytes); raises on any failure."""
Clock = Callable[[], float]


class AuthError(Exception):
    """A request that is not authenticated. The message is safe to send back."""


class Authenticator(Protocol):
    async def verify(self, authorization: str | bytes | None) -> Principal:
        """The principal of an ``Authorization`` header value; :class:`AuthError` if none."""
        ...


class StaticToken:
    """``serve.auth_token``: one shared secret, one principal (``token``)."""

    def __init__(self, token: str) -> None:
        self._expected = f"Bearer {token}".encode()

    async def verify(self, authorization: str | bytes | None) -> Principal:
        sent = authorization.encode() if isinstance(authorization, str) else authorization or b""
        if not hmac.compare_digest(sent, self._expected):
            raise AuthError("no valid bearer token")
        return TOKEN


async def fetch_jwks(url: str) -> bytes:
    """GET ``url`` with a timeout and a size limit; no redirects."""
    import httpx2  # noqa: PLC0415 - only OIDC gateways need it at runtime

    async with (
        httpx2.AsyncClient(timeout=JWKS_TIMEOUT_SECONDS, follow_redirects=False) as client,
        client.stream("GET", url, headers={"Accept": "application/json"}) as response,
    ):
        if response.status_code != 200:  # noqa: PLR2004
            raise OSError(f"HTTP {response.status_code}")
        body = bytearray()
        async for chunk in response.aiter_bytes():
            body += chunk
            if len(body) > MAX_JWKS_BYTES:
                raise OSError(f"the key set is larger than {MAX_JWKS_BYTES} bytes")
        return bytes(body)


class OidcVerifier:
    """Verifies JWTs against one issuer's key set. Safe for concurrent use."""

    def __init__(
        self,
        settings: OidcSettings,
        *,
        fetch: Fetch = fetch_jwks,
        clock: Clock = time.monotonic,
    ) -> None:
        self.settings = settings
        self._fetch = fetch
        self._clock = clock
        self._keys: dict[str | None, jwt.PyJWK] = {}
        self._fetched_at: float | None = None
        self._last_attempt: float | None = None
        self._lock = anyio.Lock()

    async def verify(self, authorization: str | bytes | None) -> Principal:
        """The principal of an ``Authorization`` header value; :class:`AuthError` if none."""
        try:
            return await self._verify(authorization)
        except AuthError:
            raise
        except Exception as exc:  # fail closed: a bug here must not let anyone in
            log.exception("auth: token verification failed unexpectedly")
            raise AuthError("the token could not be verified") from exc

    def _header(self, token: str) -> tuple[str, str | None]:
        """The token's ``alg`` and ``kid``, if this gateway accepts them."""
        try:
            header = jwt.get_unverified_header(token)
        except jwt.PyJWTError:
            raise AuthError("the token is not a well-formed JWT") from None
        alg = header.get("alg")
        # `none` and HS* are refused by name, whatever the settings say (the settings
        # cannot list them either): a public key must never become an HMAC secret.
        if (
            not isinstance(alg, str)
            or alg.lower() == "none"
            or alg.upper().startswith("HS")
            or alg not in self.settings.algorithms
        ):
            shown = alg[:32] if isinstance(alg, str) else type(alg).__name__
            raise AuthError(f"tokens signed with {shown!r} are not accepted")
        kid = header.get("kid")
        if kid is not None and not isinstance(kid, str):
            raise AuthError("the token's key id is not a string")
        return alg, kid

    async def _verify(self, authorization: str | bytes | None) -> Principal:
        token = _bearer(authorization)
        alg, kid = self._header(token)
        # The key comes from the configured key set only; a key or key URL in the
        # token's own header (jwk, jku, x5u, x5c) is never looked at.
        key = await self._key(kid)
        if key.algorithm_name != alg:
            raise AuthError("the token's algorithm does not match its key")
        s = self.settings
        required = sorted({"exp", "iat", "iss", "aud", s.user_claim, *s.required_claims})
        try:
            claims = jwt.decode(
                token,
                key,
                algorithms=[alg],
                audience=s.audience,
                issuer=s.issuer,
                leeway=s.leeway_seconds,
                options={
                    "require": required,
                    "verify_signature": True,
                    "enforce_minimum_key_length": True,
                },
            )
        except jwt.ExpiredSignatureError:
            raise AuthError("the token has expired") from None
        except jwt.ImmatureSignatureError:
            raise AuthError("the token is not valid yet") from None
        except jwt.InvalidAudienceError:
            raise AuthError("the token is for another audience") from None
        except jwt.InvalidIssuerError:
            raise AuthError("the token is from another issuer") from None
        except jwt.MissingRequiredClaimError as exc:
            raise AuthError(f"the token has no {exc.claim!r} claim") from None
        except jwt.InvalidSignatureError:
            raise AuthError("the token's signature does not verify") from None
        except jwt.PyJWTError as exc:
            raise AuthError(f"the token is not valid ({type(exc).__name__})") from None
        for claim in TIME_CLAIMS:
            # RFC 7519: a NumericDate is a JSON number. PyJWT reads "9999999999" (a
            # string) as a time too; a token that sends one is not from a careful issuer.
            value = claims.get(claim)
            if claim in claims and (isinstance(value, bool) or not isinstance(value, int | float)):
                raise AuthError(f"the token's {claim!r} claim is not a number")
        for claim in s.required_claims:
            if claims.get(claim) in (None, False, "", [], {}):
                raise AuthError(f"the token's {claim!r} claim is false or empty")
        return _principal(claims, s.user_claim, s.groups_claim)

    def _fresh(self, now: float) -> bool:
        return self._fetched_at is not None and now - self._fetched_at <= (
            self.settings.jwks_cache_seconds
        )

    def _cached(self, kid: str | None) -> jwt.PyJWK | None:
        """The key for ``kid`` from a key set that is still trusted, else ``None``."""
        if not self._fresh(self._clock()):
            return None
        if kid is None:
            # Without a kid, only a key set of exactly one usable key is unambiguous.
            return next(iter(self._keys.values())) if len(self._keys) == 1 else None
        return self._keys.get(kid)

    async def _key(self, kid: str | None) -> jwt.PyJWK:
        if (key := self._cached(kid)) is not None:
            return key
        async with self._lock:
            # Another request may have fetched the set while this one waited.
            if (key := self._cached(kid)) is not None:
                return key
            now = self._clock()
            last = self._last_attempt
            if last is None or now - last >= self.settings.jwks_refresh_min_seconds:
                await self._refresh(now)
            elif not self._fresh(now):
                # Too soon to ask again, and the cached set (if any) is too old to trust.
                raise AuthError("the identity provider's keys could not be fetched")
            key = self._cached(kid)
        if key is None:
            raise AuthError("the token was signed by an unknown key")
        return key

    async def _refresh(self, now: float) -> None:
        self._last_attempt = now
        url = str(self.settings.jwks_url)
        try:
            with anyio.fail_after(JWKS_TIMEOUT_SECONDS * 2):
                raw = await self._fetch(url)
            keys = usable_keys(raw, self.settings.algorithms)
        except Exception as exc:  # every failure means: no new keys
            # A cached set that is still fresh stays in use (it is checked by age).
            log.warning("auth: cannot fetch the key set from %s: %s", url, exc)
            if not self._fresh(self._clock()):
                raise AuthError("the identity provider's keys could not be fetched") from None
            return
        self._keys, self._fetched_at = keys, self._clock()
        log.info("auth: fetched %d signing key(s) from %s", len(keys), url)


def usable_keys(raw: bytes, algorithms: Collection[str]) -> dict[str | None, jwt.PyJWK]:
    """The verification keys of a JWKS document, by ``kid``.

    Skipped: shared-secret keys (``kty: oct``), keys whose ``use`` is not ``sig``,
    keys whose algorithm is not allowed, and anything PyJWT cannot load. Two keys
    with one ``kid`` are both dropped (which one was meant cannot be told). Raises
    ``ValueError`` if no key is left or the document is malformed.
    """
    document = json.loads(raw)
    if not isinstance(document, dict) or not isinstance(document.get("keys"), list):
        raise ValueError("not a JWKS document (no 'keys' list)")
    allowed = set(algorithms) & ASYMMETRIC_ALGORITHMS
    keys: dict[str | None, jwt.PyJWK | None] = {}
    for data in document["keys"]:
        if not isinstance(data, dict) or data.get("kty") == "oct":
            continue
        if data.get("use", "sig") != "sig":
            continue
        kid = data.get("kid")
        if kid is not None and not isinstance(kid, str):
            continue
        try:
            key = jwt.PyJWK(data)
        except Exception:  # noqa: S112 - one unreadable key does not void the others
            continue
        if key.algorithm_name not in allowed:
            continue
        keys[kid] = None if kid in keys else key
    usable = {k: v for k, v in keys.items() if v is not None}
    if not usable:
        raise ValueError("the key set holds no usable signing key")
    return usable


def _bearer(authorization: str | bytes | None) -> str:
    if isinstance(authorization, bytes):
        try:
            authorization = authorization.decode("ascii")
        except UnicodeDecodeError:
            raise AuthError("the Authorization header is not ASCII") from None
    if not authorization:
        raise AuthError("no bearer token")
    scheme, _, token = authorization.partition(" ")
    token = token.strip()
    if scheme.lower() != "bearer" or not token:
        raise AuthError("no bearer token")
    if len(token) > MAX_TOKEN_CHARS or token.count(".") != 2:  # noqa: PLR2004
        raise AuthError("the token is not a well-formed JWT")
    return token


def _name(value: object, what: str) -> str:
    if not isinstance(value, str) or not value or len(value) > MAX_NAME_CHARS:
        raise AuthError(f"the token's {what} is not a usable name")
    if any(unicodedata.category(c) in ("Cc", "Cf", "Zl", "Zp") for c in value):
        raise AuthError(f"the token's {what} contains control characters")
    return value


def _principal(claims: Mapping[str, Any], user_claim: str, groups_claim: str) -> Principal:
    user = _name(claims.get(user_claim), f"{user_claim!r} claim")
    raw = claims.get(groups_claim, [])
    if not isinstance(raw, list) or len(raw) > MAX_GROUPS:
        raise AuthError(f"the token's {groups_claim!r} claim is not a list of names")
    groups = frozenset(_name(g, f"{groups_claim!r} claim") for g in raw)
    return Principal(user, groups, "oidc")
