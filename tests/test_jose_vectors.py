"""Conformance tests driven by published JOSE test vectors.

The vectors live in ``tests/vectors/``; its README names each source. Valid
vectors must verify or load. Invalid vectors must be rejected with a PyJWT
exception, so an unrelated exception fails the test. Vectors PyJWT does not
meet yet are listed in ``KNOWN_FAILURES`` and run as strict xfails: a fix
turns them into XPASS failures until the entry is removed.
"""

from __future__ import annotations

import base64
import copy
import json
import re
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any

import pytest

from jwt import PyJWK, PyJWKClient, PyJWKSet, PyJWS, get_unverified_header
from jwt.algorithms import get_default_algorithms, has_crypto
from jwt.exceptions import PyJWTError

VECTORS = Path(__file__).parent / "vectors"

# Vector id -> what PyJWT does instead of what the vector expects.
KNOWN_FAILURES: dict[str, str] = {
    "wycheproof-jws-353-rsa_encryptionrejectWrongUse": 'PyJWK verifies with an RSA key whose "use" is "enc"',
    "wycheproof-jws-354-ec_key_for_encryptionrejectWrongUse": 'PyJWK verifies with an EC key whose "use" is "enc"',
    "wycheproof-jws-355-rsa_encryptionrejectWrongKeyOps": 'PyJWK verifies with an RSA key whose "key_ops" lacks "verify"',
    "wycheproof-jws-356-ec_key_for_encryptionrejectWrongKeyOps": 'PyJWK verifies with an EC key whose "key_ops" lacks "verify"',
    "wycheproof-jwk-001-jws_mixedSymmetryKeysetrejectsValid": "PyJWKSet accepts a set that mixes a symmetric key with an EC key",
    "wycheproof-jwk-004-jws_duplicate_kidrejectsDuplicateKid": 'PyJWKSet accepts two keys with the same "kid" and the client uses the first',
    "wycheproof-jwk-007-jws_rsa_roca_keyrejectsKeyWithRocaVulnerability": "PyJWK accepts an RSA modulus with the ROCA weak-key structure",
    "wycheproof-jwk-008-keysize_too_smallrejects1024bitRsaKey": "A 1024-bit RSA key only warns unless enforce_minimum_key_length is set",
    "wycheproof-jwk-010-HS256key_too_short": "A 31-byte HS256 key only warns unless enforce_minimum_key_length is set",
    "wycheproof-jwk-011-HS384key_too_short": "A 47-byte HS384 key only warns unless enforce_minimum_key_length is set",
    "wycheproof-jwk-012-HS512key_too_short": "A 63-byte HS512 key only warns unless enforce_minimum_key_length is set",
}

# Vector id -> why the upstream expectation is wrong, so the vector is skipped.
UPSTREAM_ERRATA: dict[str, str] = {
    "wycheproof-jws-346-rfc7520Figure20": 'the key declares "alg": "PS256" but the token is PS384 (RFC 7517 Section 4.4)',
    "wycheproof-jws-350-rfc7520WithKeyOpsFigure20": 'the key declares "alg": "PS256" but the token is PS384 (RFC 7517 Section 4.4)',
    "wycheproof-jws-347-rfc7520Figure27": 'the key declares "alg": "ES521", which RFC 7518 does not register (ES512 is)',
    "wycheproof-jws-351-rfc7520WithKeyOpsFigure27": 'the key declares "alg": "ES521", which RFC 7518 does not register (ES512 is)',
    "wycheproof-jws-367-base64invalidBase64Padding": "the token is byte-identical to the valid tcId 357",
    "wycheproof-jws-370-base64invalidBase64PaddingInPayload": "the token is byte-identical to the valid tcId 357",
    "wycheproof-jws-372-base64InvalidCharacterInsertedInHeader": 'marked valid, but "?" is not base64url (RFC 7515 Section 2)',
    "wycheproof-jws-373-base64InvalidCharacterInsertedInPayload": 'marked valid, but "?" is not base64url (RFC 7515 Section 2)',
}


def _load(*parts: str) -> Any:
    return json.loads(VECTORS.joinpath(*parts).read_text(encoding="utf-8"))


def _b64decode(value: str) -> bytes:
    return base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))


def _keys(jwk_or_set: dict[str, Any]) -> list[dict[str, Any]]:
    keys: list[dict[str, Any]] = jwk_or_set.get("keys", [jwk_or_set])
    return keys


def _case(vector_id: str, jwks: list[dict[str, Any]], *values: Any) -> Any:
    marks = []
    if not has_crypto and any(jwk.get("kty") != "oct" for jwk in jwks):
        marks.append(pytest.mark.skip(reason="Requires cryptography library"))
    if vector_id in UPSTREAM_ERRATA:
        marks.append(
            pytest.mark.skip(
                reason="Upstream vector error: " + UPSTREAM_ERRATA[vector_id]
            )
        )
    if vector_id in KNOWN_FAILURES:
        marks.append(pytest.mark.xfail(strict=True, reason=KNOWN_FAILURES[vector_id]))
    return pytest.param(*values, id=vector_id, marks=marks)


def _check(result: str, verify: Callable[[], object]) -> None:
    if result == "valid":
        verify()
    elif result == "invalid":
        with pytest.raises(PyJWTError):
            verify()
    else:
        raise AssertionError(f"unexpected vector result {result!r}")


# Wycheproof (https://github.com/C2SP/wycheproof)


def _wycheproof_cases(filename: str, prefix: str) -> Iterator[Any]:
    for group in _load("wycheproof", filename)["testGroups"]:
        # Verification uses the public key when the group has one; symmetric
        # groups only carry the shared "private" key.
        key = group.get("public", group["private"])
        for test in group["tests"]:
            name = re.sub(r"[^A-Za-z0-9_]", "", f"{group['comment']}-{test['comment']}")
            vector_id = f"{prefix}-{test['tcId']:03d}-{name}"
            yield _case(vector_id, _keys(key), key, test["jws"], test["result"])


@pytest.mark.parametrize(
    "jwk, token, result",
    list(_wycheproof_cases("json_web_signature_test.json", "wycheproof-jws")),
)
def test_wycheproof_jws(jwk: dict[str, Any], token: str, result: str) -> None:
    _check(result, lambda: PyJWS().decode_complete(token, key=PyJWK(jwk)))


class _StaticJWKSClient(PyJWKClient):
    """A JWKS client that serves a fixed JWK Set instead of fetching one."""

    def __init__(self, jwks: dict[str, Any]) -> None:
        super().__init__("https://jwks.invalid/", cache_jwk_set=False)
        self._jwks = jwks

    def fetch_data(self) -> Any:
        return copy.deepcopy(self._jwks)


@pytest.mark.parametrize(
    "jwks, token, result",
    list(_wycheproof_cases("json_web_key_test.json", "wycheproof-jwk")),
)
def test_wycheproof_jwk_set(jwks: dict[str, Any], token: str, result: str) -> None:
    def verify() -> object:
        client = _StaticJWKSClient(jwks)
        key = client.get_signing_key(get_unverified_header(token)["kid"])
        return PyJWS().decode_complete(token, key=key)

    _check(result, verify)


# RFC examples (RFC 7515, RFC 7517, RFC 7520, RFC 8037)

RFC = _load("rfc", "jose_rfc_examples.json")


def _rfc_cases(section: str, deterministic_only: bool = False) -> list[Any]:
    return [
        _case(
            entry["id"],
            _keys(entry.get("jwks") or entry.get("jwk") or entry["signing_jwk"]),
            entry,
        )
        for entry in RFC[section]
        if entry.get("deterministic") or not deterministic_only
    ]


@pytest.mark.parametrize("entry", _rfc_cases("jwks"))
def test_rfc_jwk_loads(entry: dict[str, Any]) -> None:
    jwk = entry["jwk"]
    if entry["result"] == "valid":
        key = PyJWK(jwk)
        assert key.key_type == jwk["kty"]
        assert key.key_id == jwk.get("kid")
    else:
        # A JWE-only key: PyJWT has no algorithm that can use it.
        with pytest.raises(PyJWTError):
            PyJWK(jwk)


@pytest.mark.parametrize("entry", _rfc_cases("jwk_sets"))
def test_rfc_jwk_set_loads(entry: dict[str, Any]) -> None:
    keys = PyJWKSet.from_dict(entry["jwks"])

    assert [key.key_id for key in keys] == entry["usable_kids"]


def _rfc_token(entry: dict[str, Any]) -> str:
    token: str = entry["jws"]
    if entry.get("detached"):
        # RFC 7515 Appendix F: the recipient puts the payload back in place.
        header, _, signature = token.split(".")
        token = f"{header}.{entry['payload']}.{signature}"
    return token


@pytest.mark.parametrize("entry", _rfc_cases("jws"))
def test_rfc_jws_verifies(entry: dict[str, Any]) -> None:
    token = _rfc_token(entry)
    key = PyJWK(entry["verification_jwk"], algorithm=entry["alg"])

    decoded = PyJWS().decode_complete(token, key=key, algorithms=[entry["alg"]])

    assert decoded["payload"] == _b64decode(token.split(".")[1])


@pytest.mark.parametrize("entry", _rfc_cases("jws", deterministic_only=True))
def test_rfc_jws_signature_is_reproduced(entry: dict[str, Any]) -> None:
    token = _rfc_token(entry)
    signing_input, signature = token.rsplit(".", 1)
    algorithm = get_default_algorithms()[entry["alg"]]
    key = algorithm.from_jwk(entry["signing_jwk"])

    assert algorithm.sign(signing_input.encode(), key) == _b64decode(signature)


RFC7515_A1_KEY = RFC["jws"][0]["signing_jwk"]


def test_rfc_unsecured_jws_is_rejected() -> None:
    with pytest.raises(PyJWTError):
        PyJWS().decode(
            RFC["unsecured"]["jws"], key=PyJWK(RFC7515_A1_KEY, algorithm="HS256")
        )


def test_rfc_unknown_critical_header_jws_is_rejected() -> None:
    with pytest.raises(PyJWTError):
        PyJWS().decode(RFC["crit"]["jws"], key=PyJWK(RFC7515_A1_KEY, algorithm="HS256"))


def test_rfc_unknown_critical_header_is_rejected_with_a_valid_mac() -> None:
    # RFC 7515 Appendix E's header, MACed with HS256 so that only the "crit"
    # check can reject the token.
    header = {**RFC["crit"]["header"], "alg": "HS256"}
    segments = [
        base64.urlsafe_b64encode(part).rstrip(b"=")
        for part in (json.dumps(header).encode(), b"FAIL")
    ]
    signing_input = b".".join(segments)
    hmac = get_default_algorithms()["HS256"]
    signature = hmac.sign(signing_input, hmac.from_jwk(RFC7515_A1_KEY))
    token = signing_input + b"." + base64.urlsafe_b64encode(signature).rstrip(b"=")

    with pytest.raises(PyJWTError):
        PyJWS().decode(token, key=PyJWK(RFC7515_A1_KEY, algorithm="HS256"))
