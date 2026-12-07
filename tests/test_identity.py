"""OIDC / JWT verification (identity.py): every bad token is a 401, never a principal.

Keys are generated here (RSA, EC P-256, Ed25519) and served by a fake JWKS fetcher
with a controllable clock; nothing touches the network.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

import anyio
import jwt
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, rsa
from hypothesis import given, settings
from hypothesis import strategies as st
from jwt.algorithms import ECAlgorithm, OKPAlgorithm, RSAAlgorithm
from pydantic import ValidationError

from mcp_gateway.config import OidcSettings, ServeSettings
from mcp_gateway.identity import (
    AuthError,
    OidcVerifier,
    StaticToken,
    usable_keys,
)
from mcp_gateway.principal import TOKEN, Principal

ISSUER = "https://login.example.com/"
AUDIENCE = "mcp-gateway"
JWKS_URL = "https://login.example.com/.well-known/jwks.json"


# --------------------------------------------------------------------------- #
# Keys, tokens and a fake identity provider
# --------------------------------------------------------------------------- #
@dataclass(frozen=True)
class Key:
    kid: str
    alg: str
    private: Any
    jwk: dict[str, Any]

    def sign(self, claims: dict[str, Any], **header: Any) -> str:
        headers = {"kid": self.kid, **header}
        alg = headers.pop("alg", self.alg)
        if headers.get("kid") is None:
            headers.pop("kid", None)
        return jwt.encode(claims, self.private, algorithm=alg, headers=headers)


def _key(kid: str, alg: str, private: Any, exporter: Any, **extra: Any) -> Key:
    jwk = exporter.to_jwk(private.public_key(), as_dict=True)
    jwk.update({"kid": kid, "alg": alg, "use": "sig", **extra})
    return Key(kid, alg, private, jwk)


@pytest.fixture(scope="module")
def keys() -> dict[str, Key]:
    return {
        "rsa": _key("rsa-1", "RS256", rsa.generate_private_key(65537, 2048), RSAAlgorithm),
        "rsa2": _key("rsa-2", "RS256", rsa.generate_private_key(65537, 2048), RSAAlgorithm),
        "ec": _key("ec-1", "ES256", ec.generate_private_key(ec.SECP256R1()), ECAlgorithm),
        "ed": _key("ed-1", "EdDSA", ed25519.Ed25519PrivateKey.generate(), OKPAlgorithm),
    }


def b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def raw_token(header: dict[str, Any], claims: dict[str, Any], signature: bytes = b"") -> str:
    head = b64(json.dumps(header).encode())
    body = b64(json.dumps(claims).encode())
    return f"{head}.{body}.{b64(signature)}"


def hs256(header: dict[str, Any], claims: dict[str, Any], secret: bytes) -> str:
    head = b64(json.dumps(header).encode())
    body = b64(json.dumps(claims).encode())
    mac = hmac.new(secret, f"{head}.{body}".encode(), hashlib.sha256).digest()
    return f"{head}.{body}.{b64(mac)}"


def claims(**overrides: Any) -> dict[str, Any]:
    now = int(time.time())
    base: dict[str, Any] = {
        "iss": ISSUER,
        "aud": AUDIENCE,
        "sub": "alice@example.com",
        "groups": ["data-team"],
        "iat": now,
        "exp": now + 300,
    }
    base.update(overrides)
    return {k: v for k, v in base.items() if v is not DROP}


DROP = object()


@dataclass
class FakeIdp:
    """A JWKS endpoint: serves ``keys``, counts fetches, can be made to fail."""

    keys: list[dict[str, Any]]
    fetches: list[str] = field(default_factory=list)
    failing: bool = False
    delay: float = 0.0

    async def __call__(self, url: str) -> bytes:
        self.fetches.append(url)
        if self.delay:
            await anyio.sleep(self.delay)
        if self.failing:
            raise OSError("connection refused")
        return json.dumps({"keys": self.keys}).encode()


class Clock:
    def __init__(self) -> None:
        self.now = 1000.0

    def __call__(self) -> float:
        return self.now


def settings_for(**overrides: Any) -> OidcSettings:
    data: dict[str, Any] = {
        "issuer": ISSUER,
        "audience": AUDIENCE,
        "jwks_url": JWKS_URL,
        "algorithms": ["RS256", "ES256", "EdDSA"],
    }
    data.update(overrides)
    return OidcSettings.model_validate(data)


Make = Callable[..., tuple[OidcVerifier, FakeIdp, Clock]]


@pytest.fixture
def make(keys: dict[str, Key]) -> Make:
    def build(
        published: list[Key] | None = None, **overrides: Any
    ) -> tuple[OidcVerifier, FakeIdp, Clock]:
        chosen = [keys["rsa"], keys["ec"], keys["ed"]] if published is None else published
        idp = FakeIdp([k.jwk for k in chosen])
        clock = Clock()
        return OidcVerifier(settings_for(**overrides), fetch=idp, clock=clock), idp, clock

    return build


async def refused(verifier: OidcVerifier, token: str | bytes | None, why: str | None = None) -> str:
    header = token if token is None or isinstance(token, bytes) else f"Bearer {token}"
    with pytest.raises(AuthError, match=why) as info:
        await verifier.verify(header)
    return str(info.value)


async def accepted(verifier: OidcVerifier, token: str) -> Principal:
    return await verifier.verify(f"Bearer {token}")


# --------------------------------------------------------------------------- #
# Good tokens
# --------------------------------------------------------------------------- #
@pytest.mark.parametrize("which", ["rsa", "ec", "ed"])
async def test_a_valid_token_of_each_key_type_names_its_user(
    make: Make, keys: dict[str, Key], which: str
) -> None:
    verifier, _, _ = make()
    principal = await accepted(verifier, keys[which].sign(claims()))
    assert principal == Principal("alice@example.com", frozenset({"data-team"}), "oidc")
    assert principal.label_scope == "user:alice@example.com"


async def test_the_user_and_groups_claims_are_configurable(
    make: Make, keys: dict[str, Key]
) -> None:
    verifier, _, _ = make(user_claim="email", groups_claim="roles")
    token = keys["rsa"].sign(claims(email="bob@example.com", roles=["ops", "dba"]))
    principal = await accepted(verifier, token)
    assert principal.id == "bob@example.com"
    assert principal.groups == {"ops", "dba"}


async def test_no_groups_claim_means_no_groups(make: Make, keys: dict[str, Key]) -> None:
    verifier, _, _ = make()
    principal = await accepted(verifier, keys["rsa"].sign(claims(groups=DROP)))
    assert principal.groups == frozenset()


async def test_an_audience_list_containing_ours_is_accepted(
    make: Make, keys: dict[str, Key]
) -> None:
    verifier, _, _ = make()
    await accepted(verifier, keys["rsa"].sign(claims(aud=["other-app", AUDIENCE])))


async def test_keys_are_fetched_once_and_cached(make: Make, keys: dict[str, Key]) -> None:
    verifier, idp, _ = make()
    for which in ("rsa", "ec", "ed", "rsa"):
        await accepted(verifier, keys[which].sign(claims()))
    assert idp.fetches == [JWKS_URL]


async def test_concurrent_requests_share_one_fetch(make: Make, keys: dict[str, Key]) -> None:
    verifier, idp, _ = make()
    idp.delay = 0.05
    token = keys["rsa"].sign(claims())
    results: list[Principal] = []

    async def one() -> None:
        results.append(await accepted(verifier, token))

    async with anyio.create_task_group() as tg:
        for _ in range(20):
            tg.start_soon(one)
    assert len(results) == 20
    assert len(idp.fetches) == 1


# --------------------------------------------------------------------------- #
# Time: expiry and clock skew
# --------------------------------------------------------------------------- #
async def test_an_expired_token_is_refused(make: Make, keys: dict[str, Key]) -> None:
    verifier, _, _ = make(leeway_seconds=60)
    now = int(time.time())
    await refused(verifier, keys["rsa"].sign(claims(exp=now - 120)), "expired")


async def test_expiry_within_the_leeway_is_accepted(make: Make, keys: dict[str, Key]) -> None:
    verifier, _, _ = make(leeway_seconds=60)
    now = int(time.time())
    await accepted(verifier, keys["rsa"].sign(claims(exp=now - 30)))


async def test_zero_leeway_refuses_a_token_that_just_expired(
    make: Make, keys: dict[str, Key]
) -> None:
    verifier, _, _ = make(leeway_seconds=0)
    now = int(time.time())
    await refused(verifier, keys["rsa"].sign(claims(exp=now - 2)), "expired")


@pytest.mark.parametrize("claim", ["nbf", "iat"])
async def test_a_token_from_the_future_beyond_the_leeway_is_refused(
    make: Make, keys: dict[str, Key], claim: str
) -> None:
    verifier, _, _ = make(leeway_seconds=60)
    future = int(time.time()) + 600
    await refused(verifier, keys["rsa"].sign(claims(**{claim: future})), "not valid yet")


@pytest.mark.parametrize("claim", ["nbf", "iat"])
async def test_a_clock_slightly_ahead_is_within_the_leeway(
    make: Make, keys: dict[str, Key], claim: str
) -> None:
    verifier, _, _ = make(leeway_seconds=60)
    soon = int(time.time()) + 30
    await accepted(verifier, keys["rsa"].sign(claims(**{claim: soon})))


@pytest.mark.parametrize(
    ("claim", "value"),
    [
        ("exp", "9999999999"),
        ("exp", [9999999999]),
        ("iat", "0"),
        ("nbf", "0"),
        ("nbf", None),
    ],
)
async def test_a_time_claim_that_is_not_a_number_is_refused(
    make: Make, keys: dict[str, Key], claim: str, value: object
) -> None:
    """RFC 7519 NumericDate is a JSON number; PyJWT alone would read "9999999999"."""
    verifier, _, _ = make()
    await refused(verifier, keys["rsa"].sign(claims(**{claim: value})))


# --------------------------------------------------------------------------- #
# Claims: missing, wrong issuer, wrong audience
# --------------------------------------------------------------------------- #
@pytest.mark.parametrize("claim", ["exp", "iat", "iss", "aud", "sub"])
async def test_a_missing_required_claim_is_refused(
    make: Make, keys: dict[str, Key], claim: str
) -> None:
    verifier, _, _ = make()
    message = await refused(verifier, keys["rsa"].sign(claims(**{claim: DROP})))
    assert claim in message


async def test_a_missing_configured_claim_is_refused(make: Make, keys: dict[str, Key]) -> None:
    verifier, _, _ = make(required_claims=["email_verified"])
    await refused(verifier, keys["rsa"].sign(claims()), "email_verified")


@pytest.mark.parametrize("value", [False, None, "", []])
async def test_a_configured_claim_that_is_false_or_empty_is_refused(
    make: Make, keys: dict[str, Key], value: object
) -> None:
    verifier, _, _ = make(required_claims=["email_verified"])
    await refused(verifier, keys["rsa"].sign(claims(email_verified=value)), "email_verified")


async def test_a_configured_claim_that_is_true_is_accepted(
    make: Make, keys: dict[str, Key]
) -> None:
    verifier, _, _ = make(required_claims=["email_verified"])
    await accepted(verifier, keys["rsa"].sign(claims(email_verified=True)))


@pytest.mark.parametrize(
    "issuer",
    [
        "https://evil.example/",
        "https://login.example.com",  # no trailing slash: not the same string
        "https://login.example.com/tenant",  # a longer issuer containing ours
        "login.example.com",  # a substring of ours
        "HTTPS://LOGIN.EXAMPLE.COM/",
    ],
)
async def test_an_unknown_issuer_is_refused(make: Make, keys: dict[str, Key], issuer: str) -> None:
    verifier, _, _ = make()
    await refused(verifier, keys["rsa"].sign(claims(iss=issuer)), "another issuer")


@pytest.mark.parametrize("audience", ["other-app", ["other-app"], "mcp-gateway-2", "mcp", []])
async def test_a_wrong_audience_is_refused(
    make: Make, keys: dict[str, Key], audience: object
) -> None:
    verifier, _, _ = make()
    await refused(verifier, keys["rsa"].sign(claims(aud=audience)))


# --------------------------------------------------------------------------- #
# Algorithms: none, HS*, confusion, mismatch, embedded keys
# --------------------------------------------------------------------------- #
@pytest.mark.parametrize("alg", ["none", "None", "NONE", "nOnE"])
async def test_an_unsigned_token_is_refused(make: Make, keys: dict[str, Key], alg: str) -> None:
    verifier, idp, _ = make()
    token = raw_token({"alg": alg, "typ": "JWT", "kid": "rsa-1"}, claims())
    await refused(verifier, token, "not accepted")
    assert idp.fetches == []  # refused before any key was looked up


async def test_an_unsigned_token_with_an_empty_signature_and_no_kid_is_refused(
    make: Make,
) -> None:
    verifier, _, _ = make()
    await refused(verifier, raw_token({"alg": "none"}, claims()), "not accepted")


@pytest.mark.parametrize("alg", ["HS256", "HS384", "HS512", "hs256"])
async def test_hmac_signed_with_the_public_key_is_refused(
    make: Make, keys: dict[str, Key], alg: str
) -> None:
    """Algorithm confusion: the RSA public key (PEM and JWK forms) used as an HMAC secret."""
    verifier, _, _ = make()
    public = keys["rsa"].private.public_key()
    pem = public.public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    for secret in (pem, json.dumps(keys["rsa"].jwk).encode(), b""):
        token = hs256({"alg": alg, "kid": "rsa-1"}, claims(), secret)
        await refused(verifier, token, "not accepted")


async def test_hmac_is_refused_even_if_the_key_set_holds_a_shared_secret(
    make: Make, keys: dict[str, Key]
) -> None:
    secret = b"0123456789abcdef0123456789abcdef"
    oct_key = {"kty": "oct", "kid": "shared", "k": b64(secret), "alg": "HS256"}
    verifier, idp, _ = make()
    idp.keys.append(oct_key)
    token = hs256({"alg": "HS256", "kid": "shared"}, claims(), secret)
    await refused(verifier, token, "not accepted")


async def test_an_algorithm_not_configured_is_refused(make: Make, keys: dict[str, Key]) -> None:
    verifier, _, _ = make(algorithms=["RS256"])
    await refused(verifier, keys["ec"].sign(claims()), "not accepted")


@pytest.mark.parametrize(("which", "claimed"), [("rsa", "RS384"), ("rsa", "PS256")])
async def test_a_token_whose_algorithm_differs_from_its_key_is_refused(
    make: Make, keys: dict[str, Key], which: str, claimed: str
) -> None:
    """The RSA key is published for RS256; a token signed with it under RS384/PS256 fails."""
    verifier, _, _ = make(algorithms=["RS256", "RS384", "PS256"])
    token = keys[which].sign(claims(), alg=claimed)
    await refused(verifier, token, "does not match its key")


async def test_a_token_naming_another_keys_kid_under_its_algorithm_is_refused(
    make: Make, keys: dict[str, Key]
) -> None:
    """An ES256 token that names the RSA key's kid: the key decides the algorithm."""
    verifier, _, _ = make()
    token = keys["ec"].sign(claims(), kid="rsa-1")
    await refused(verifier, token, "does not match its key")


async def test_a_signature_by_another_key_with_a_known_kid_is_refused(
    make: Make, keys: dict[str, Key]
) -> None:
    verifier, _, _ = make(published=[keys["rsa"]])
    forged = keys["rsa2"].sign(claims(), kid="rsa-1")
    await refused(verifier, forged, "signature does not verify")


async def test_a_tampered_payload_is_refused(make: Make, keys: dict[str, Key]) -> None:
    verifier, _, _ = make()
    head, _, sig = keys["rsa"].sign(claims()).split(".")
    body = b64(json.dumps(claims(sub="root@example.com")).encode())
    await refused(verifier, f"{head}.{body}.{sig}", "signature does not verify")


@pytest.mark.parametrize("field_name", ["jwk", "jku", "x5u", "x5c"])
async def test_a_key_carried_in_the_token_itself_is_never_used(
    make: Make, keys: dict[str, Key], field_name: str
) -> None:
    """The attacker signs with their own key and points at it from the header."""
    verifier, idp, _ = make(published=[keys["rsa"]])
    attacker = keys["rsa2"]
    pointer: Any = {
        "jwk": attacker.jwk,
        "jku": "https://evil.example/jwks.json",
        "x5u": "https://evil.example/cert.pem",
        "x5c": ["MIIB"],
    }[field_name]
    token = attacker.sign(claims(), kid="attacker", **{field_name: pointer})
    await refused(verifier, token, "unknown key")
    assert set(idp.fetches) == {JWKS_URL}


async def test_a_short_rsa_key_is_refused(make: Make) -> None:
    weak_rsa = rsa.generate_private_key(65537, 1024)  # noqa: S505 - weak on purpose
    weak = _key("weak", "RS256", weak_rsa, RSAAlgorithm)
    verifier, _, _ = make(published=[weak])
    with pytest.warns(jwt.warnings.InsecureKeyLengthWarning):  # PyJWT warns when signing
        token = weak.sign(claims())
    await refused(verifier, token, "not valid")


# --------------------------------------------------------------------------- #
# Keys: unknown kid, rotation, refetch limit, provider failures
# --------------------------------------------------------------------------- #
async def test_an_unknown_kid_is_refused_after_one_refetch(
    make: Make, keys: dict[str, Key]
) -> None:
    verifier, idp, clock = make(published=[keys["rsa"]])
    await accepted(verifier, keys["rsa"].sign(claims()))
    clock.now += 31  # past jwks_refresh_min_seconds
    await refused(verifier, keys["rsa2"].sign(claims()), "unknown key")
    assert len(idp.fetches) == 2


async def test_a_rotated_in_key_works_once_published(make: Make, keys: dict[str, Key]) -> None:
    verifier, idp, clock = make(published=[keys["rsa"]])
    await accepted(verifier, keys["rsa"].sign(claims()))
    idp.keys.append(keys["rsa2"].jwk)  # the provider rotates a new key in
    clock.now += 31
    principal = await accepted(verifier, keys["rsa2"].sign(claims(sub="bob@example.com")))
    assert principal.id == "bob@example.com"
    assert len(idp.fetches) == 2
    await accepted(verifier, keys["rsa"].sign(claims()))  # the old key still works


async def test_a_rotated_out_key_stops_working_when_the_cache_expires(
    make: Make, keys: dict[str, Key]
) -> None:
    verifier, idp, clock = make(published=[keys["rsa"], keys["rsa2"]], jwks_cache_seconds=300)
    old = keys["rsa"].sign(claims())
    await accepted(verifier, old)
    idp.keys = [keys["rsa2"].jwk]  # the provider removes the old key
    clock.now += 200
    await accepted(verifier, old)  # still cached
    clock.now += 101
    await refused(verifier, old, "unknown key")
    await accepted(verifier, keys["rsa2"].sign(claims()))


async def test_made_up_kids_refetch_at_most_once_per_interval(
    make: Make, keys: dict[str, Key]
) -> None:
    verifier, idp, clock = make(published=[keys["rsa"]], jwks_refresh_min_seconds=30)
    await accepted(verifier, keys["rsa"].sign(claims()))
    clock.now += 31
    for i in range(50):
        await refused(verifier, keys["rsa2"].sign(claims(), kid=f"made-up-{i}"), "unknown key")
    assert len(idp.fetches) == 2  # the first fetch, then one refetch for all 50
    clock.now += 31
    await refused(verifier, keys["rsa2"].sign(claims(), kid="another"), "unknown key")
    assert len(idp.fetches) == 3


async def test_an_unreachable_provider_means_401(make: Make, keys: dict[str, Key]) -> None:
    verifier, idp, clock = make()
    idp.failing = True
    await refused(verifier, keys["rsa"].sign(claims()), "could not be fetched")
    # Within the refetch interval it is not asked again, and still nobody gets in.
    await refused(verifier, keys["rsa"].sign(claims()), "could not be fetched")
    assert len(idp.fetches) == 1
    idp.failing = False
    clock.now += 31
    await accepted(verifier, keys["rsa"].sign(claims()))


async def test_a_failed_refetch_keeps_a_fresh_key_set(make: Make, keys: dict[str, Key]) -> None:
    verifier, idp, clock = make(published=[keys["rsa"]])
    await accepted(verifier, keys["rsa"].sign(claims()))
    clock.now += 31
    idp.failing = True
    await refused(verifier, keys["rsa2"].sign(claims()), "unknown key")
    await accepted(verifier, keys["rsa"].sign(claims()))  # the cached set is still fresh


async def test_a_stale_key_set_is_not_trusted_when_the_provider_is_down(
    make: Make, keys: dict[str, Key]
) -> None:
    verifier, idp, clock = make(published=[keys["rsa"]], jwks_cache_seconds=300)
    token = keys["rsa"].sign(claims())
    await accepted(verifier, token)
    idp.failing = True
    clock.now += 301
    await refused(verifier, token, "could not be fetched")
    await refused(verifier, token, "could not be fetched")  # rate-limited, still refused


@pytest.mark.parametrize(
    "document",
    [b"not json", b"[]", b'{"keys": {}}', b'{"keys": []}', b"{}", b'{"keys": [1, "a", null]}'],
)
async def test_a_malformed_key_set_means_401(keys: dict[str, Key], document: bytes) -> None:
    async def serve(url: str) -> bytes:
        return document

    verifier = OidcVerifier(settings_for(), fetch=serve, clock=Clock())
    await refused(verifier, keys["rsa"].sign(claims()), "could not be fetched")


async def test_a_token_without_kid_needs_a_single_key_set(make: Make, keys: dict[str, Key]) -> None:
    single, _, _ = make(published=[keys["rsa"]])
    await accepted(single, keys["rsa"].sign(claims(), kid=None))
    several, _, _ = make()
    await refused(several, keys["rsa"].sign(claims(), kid=None), "unknown key")


async def test_a_non_string_kid_is_refused(make: Make, keys: dict[str, Key]) -> None:
    verifier, idp, _ = make()
    token = raw_token({"alg": "RS256", "kid": 7}, claims(), b"x" * 256)
    await refused(verifier, token, "key id|well-formed")
    assert idp.fetches == []


# --------------------------------------------------------------------------- #
# Reading the key set
# --------------------------------------------------------------------------- #
def test_usable_keys_skips_what_cannot_verify(keys: dict[str, Key]) -> None:
    rsa_jwk = keys["rsa"].jwk
    document = {
        "keys": [
            rsa_jwk,
            {"kty": "oct", "kid": "secret", "k": b64(b"x" * 32)},
            {**keys["ec"].jwk, "use": "enc"},
            {**keys["ed"].jwk, "kty": "RSA"},  # unreadable
            {"kty": "EC", "kid": "broken", "crv": "P-256", "x": "AA", "y": "AA"},
            {**keys["rsa2"].jwk, "kid": 5},
            "not a key",
        ]
    }
    found = usable_keys(json.dumps(document).encode(), ["RS256", "ES256", "EdDSA"])
    assert list(found) == ["rsa-1"]


def test_usable_keys_drops_algorithms_not_allowed(keys: dict[str, Key]) -> None:
    document = {"keys": [keys["rsa"].jwk, keys["ec"].jwk]}
    assert list(usable_keys(json.dumps(document).encode(), ["ES256"])) == ["ec-1"]


def test_two_keys_with_one_kid_are_both_dropped(keys: dict[str, Key]) -> None:
    twin = {**keys["rsa2"].jwk, "kid": "rsa-1"}
    document = {"keys": [keys["rsa"].jwk, twin, twin, keys["ec"].jwk]}
    assert list(usable_keys(json.dumps(document).encode(), ["RS256", "ES256"])) == ["ec-1"]


def test_a_key_set_with_nothing_usable_is_an_error(keys: dict[str, Key]) -> None:
    with pytest.raises(ValueError, match="no usable"):
        usable_keys(json.dumps({"keys": [keys["rsa"].jwk]}).encode(), ["ES256"])


# --------------------------------------------------------------------------- #
# The principal's names
# --------------------------------------------------------------------------- #
@pytest.mark.parametrize(
    "overrides",
    [
        {"sub": 42},
        {"sub": ""},
        {"sub": ["alice"]},
        {"sub": "a" * 257},
        {"sub": "alice\x00@example.com"},
        {"sub": "alice\u202e@example.com"},  # right-to-left override
        {"sub": "alice\n@example.com"},
        {"groups": "data-team"},
        {"groups": None},
        {"groups": [1]},
        {"groups": [""]},
        {"groups": ["ops\u200b"]},  # zero-width space
        {"groups": [f"g{i}" for i in range(257)]},
        {"groups": {"data-team": True}},
    ],
)
async def test_malformed_names_are_refused_not_dropped(
    make: Make, keys: dict[str, Key], overrides: dict[str, Any]
) -> None:
    verifier, _, _ = make()
    await refused(verifier, keys["rsa"].sign(claims(**overrides)))


# --------------------------------------------------------------------------- #
# The Authorization header
# --------------------------------------------------------------------------- #
@pytest.mark.parametrize(
    "header",
    [
        None,
        "",
        b"",
        "Bearer",
        "Bearer ",
        "Basic YWxpY2U6c2VjcmV0",
        "Token abc.def.ghi",
        "Bearer abc.def",
        "Bearer a.b.c.d",
        "Bearer " + "a" * 16 * 1024 + ".b.c",
        b"Bearer \xff.\xfe.\xfd",
        "Bearer abc.def.ghi",
    ],
)
async def test_a_missing_or_malformed_header_is_refused(
    make: Make, header: str | bytes | None
) -> None:
    verifier, idp, _ = make()
    with pytest.raises(AuthError):
        await verifier.verify(header)
    assert idp.fetches == []


async def test_the_scheme_is_case_insensitive(make: Make, keys: dict[str, Key]) -> None:
    verifier, _, _ = make()
    token = keys["rsa"].sign(claims())
    assert (await verifier.verify(f"bearer {token}")).id == "alice@example.com"
    assert (await verifier.verify(f"BEARER {token}".encode())).id == "alice@example.com"


async def test_an_unexpected_error_is_a_401_not_a_pass(
    make: Make, keys: dict[str, Key], monkeypatch: pytest.MonkeyPatch
) -> None:
    verifier, _, _ = make()

    def broken(*args: object, **kwargs: object) -> dict[str, Any]:
        raise RuntimeError("bug")

    monkeypatch.setattr(jwt, "decode", broken)
    await refused(verifier, keys["rsa"].sign(claims()), "could not be verified")


@settings(max_examples=200, deadline=None)
@given(header=st.one_of(st.none(), st.text(max_size=300), st.binary(max_size=300)))
def test_arbitrary_headers_never_authenticate(header: str | bytes | None) -> None:
    idp = FakeIdp([])

    async def attempt() -> None:
        verifier = OidcVerifier(settings_for(), fetch=idp, clock=Clock())
        with pytest.raises(AuthError):
            await verifier.verify(header)

    anyio.run(attempt)


@settings(max_examples=200, deadline=None)
@given(
    header=st.dictionaries(st.sampled_from(["alg", "kid", "typ", "crit", "jku"]), st.text()),
    payload=st.dictionaries(st.text(max_size=8), st.text(max_size=20)),
    signature=st.binary(max_size=64),
)
def test_arbitrary_tokens_never_authenticate(
    keys: dict[str, Key], header: dict[str, Any], payload: dict[str, Any], signature: bytes
) -> None:
    idp = FakeIdp([keys["rsa"].jwk, keys["ec"].jwk, keys["ed"].jwk])

    async def attempt() -> None:
        verifier = OidcVerifier(settings_for(), fetch=idp, clock=Clock())
        with pytest.raises(AuthError):
            await verifier.verify(f"Bearer {raw_token(header, payload, signature)}")

    anyio.run(attempt)


# --------------------------------------------------------------------------- #
# The static token
# --------------------------------------------------------------------------- #
async def test_the_static_token_is_one_principal() -> None:
    static = StaticToken("test-token-0123456789abcdef")
    assert await static.verify("Bearer test-token-0123456789abcdef") is TOKEN
    assert await static.verify(b"Bearer test-token-0123456789abcdef") is TOKEN
    for wrong in (None, "", "Bearer nope", "bearer test-token-0123456789abcdef", "Bearer"):
        with pytest.raises(AuthError):
            await static.verify(wrong)


# --------------------------------------------------------------------------- #
# Settings
# --------------------------------------------------------------------------- #
@pytest.mark.parametrize("alg", ["none", "HS256", "HS512", "RS1", "rs256"])
def test_settings_refuse_symmetric_and_unknown_algorithms(alg: str) -> None:
    with pytest.raises(ValidationError, match="not allowed"):
        settings_for(algorithms=["RS256", alg])


def test_settings_refuse_an_empty_or_duplicate_algorithm_list() -> None:
    with pytest.raises(ValidationError):
        settings_for(algorithms=[])
    with pytest.raises(ValidationError, match="duplicates"):
        settings_for(algorithms=["RS256", "RS256"])


@pytest.mark.parametrize(
    "url",
    [
        "http://login.example.com/jwks.json",
        "https://user:pass@login.example.com/jwks.json",
        "ftp://login.example.com/jwks.json",
    ],
)
def test_settings_refuse_an_insecure_jwks_url(url: str) -> None:
    with pytest.raises(ValidationError):
        settings_for(jwks_url=url)


@pytest.mark.parametrize("url", ["http://127.0.0.1:9000/jwks", "http://localhost/jwks"])
def test_settings_allow_plain_http_to_localhost(url: str) -> None:
    assert str(settings_for(jwks_url=url).jwks_url).startswith("http://")


def test_settings_refuse_a_refetch_interval_longer_than_the_cache() -> None:
    with pytest.raises(ValidationError, match="jwks_refresh_min_seconds"):
        settings_for(jwks_cache_seconds=10, jwks_refresh_min_seconds=30)


def test_serve_settings_take_oidc_instead_of_a_token() -> None:
    oidc = {"issuer": ISSUER, "audience": AUDIENCE, "jwks_url": JWKS_URL}
    serve = ServeSettings.model_validate({"transport": "streamable_http", "auth": {"oidc": oidc}})
    assert serve.auth.oidc is not None
    assert serve.auth_token is None
    with pytest.raises(ValidationError, match="cannot both be set"):
        ServeSettings.model_validate(
            {"transport": "streamable_http", "auth_token": "x" * 20, "auth": {"oidc": oidc}}
        )
    with pytest.raises(ValidationError, match=r"or auth\.oidc"):
        ServeSettings.model_validate({"transport": "streamable_http", "auth": {}})
