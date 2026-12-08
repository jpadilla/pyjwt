from __future__ import annotations

import json
import platform
import sys
from types import FrameType
from typing import Any
from unittest import mock

import pytest

import jwt
from jwt.algorithms import HMACAlgorithm, has_crypto
from jwt.api_jwk import PyJWK, PyJWKSet
from jwt.api_jws import PyJWS
from jwt.api_jwt import PyJWT
from jwt.exceptions import (
    InvalidAlgorithmError,
    InvalidKeyError,
    MissingCryptographyError,
    PyJWKError,
    PyJWKSetError,
)

from jwt.utils import base64url_encode

from .utils import crypto_required, key_path, no_crypto_required, rsa_private_jwk

if has_crypto:
    from cryptography.exceptions import InternalError, UnsupportedAlgorithm
    from cryptography.hazmat.backends import default_backend

    from jwt.algorithms import ECAlgorithm, OKPAlgorithm, RSAAlgorithm

# JWKs that no key can be built from, whether or not cryptography is installed.
UNUSABLE_JWKS = [
    pytest.param({"kty": "oct", "kid": "unusable"}, id="oct-without-k"),
    pytest.param(
        {"kty": "oct", "alg": "HS256", "kid": "unusable"}, id="hs256-without-k"
    ),
    pytest.param(
        {"kty": "oct", "alg": "none", "k": "c2VjcmV0", "kid": "unusable"},
        id="oct-alg-none",
    ),
    pytest.param({"kty": "RSA", "alg": "none", "kid": "unusable"}, id="rsa-alg-none"),
]

# A private key member value, which error messages must not include.
PRIVATE = "UFJJVkFURQ"

# JWKs whose ``alg`` is present but does not name an algorithm.
INVALID_ALG_JWKS = [
    pytest.param(
        {"kty": "oct", "alg": alg, "k": "c2VjcmV0", "kid": "unusable"},
        id=f"alg-{name}",
    )
    for name, alg in [
        ("list", ["HS256"]),
        ("object", {"name": "HS256"}),
        ("empty-list", []),
        ("empty-object", {}),
        ("zero", 0),
        ("false", False),
    ]
] + [
    pytest.param({"kty": "RSA", "alg": ["RS256"], "kid": "unusable"}, id="rsa-alg-list")
]

# JWKs with one member set to NESTED by the test; the value is built per test
# because it is large.
NESTED = object()
NESTED_VALUE_JWKS = [
    pytest.param({"kid": "unusable", "x": NESTED}, id="no-kty"),
    pytest.param({"kid": NESTED, "x": "AQAB"}, id="kid-no-kty"),
    pytest.param({"kty": NESTED, "kid": "unusable"}, id="kty"),
    pytest.param({"kty": "EC", "crv": NESTED, "kid": "unusable"}, id="ec-crv"),
    pytest.param({"kty": "OKP", "crv": NESTED, "kid": "unusable"}, id="okp-crv"),
    pytest.param({"kty": "OKP", "x": NESTED, "kid": "unusable"}, id="okp-no-crv"),
    pytest.param({"kty": "oct", "alg": NESTED, "kid": "unusable"}, id="alg"),
    pytest.param(
        {"kty": "oct", "alg": "XX999", "k": NESTED, "kid": "unusable"},
        id="unknown-alg",
    ),
    pytest.param({"kty": "oct", "k": NESTED, "kid": "unusable"}, id="oct-k"),
    pytest.param(
        {"kty": "EC", "alg": "ES256", "crv": NESTED, "x": "AQAB", "y": "AQAB"},
        id="es256-crv",
        marks=crypto_required,
    ),
    pytest.param(
        {"kty": "OKP", "alg": "EdDSA", "crv": NESTED, "x": "AQAB"},
        id="eddsa-crv",
        marks=crypto_required,
    ),
]

# Errors that are not about the key and must not be mistaken for an invalid key.
UNEXPECTED_ERRORS = [
    pytest.param(RuntimeError("unexpected"), id="runtime-error"),
    pytest.param(RecursionError("unexpected"), id="recursion-error"),
]
if has_crypto:
    UNEXPECTED_ERRORS += [
        pytest.param(InternalError("unexpected", []), id="internal-error"),
        pytest.param(UnsupportedAlgorithm("unexpected"), id="unsupported-algorithm"),
    ]


def load_usable_hmac_jwk() -> dict[str, Any]:
    with open(key_path("jwk_hmac.json")) as keyfile:
        jwk: dict[str, Any] = json.load(keyfile)
    return jwk


def with_nested_value(jwk_data: dict[str, Any]) -> dict[str, Any]:
    nested: list[Any] = []
    for _ in range(100_000):
        nested = [nested]
    return {
        name: nested if value is NESTED else value for name, value in jwk_data.items()
    }


def stack_depth() -> int:
    depth = 0
    frame: FrameType | None = sys._getframe(1)
    while frame is not None:
        depth += 1
        frame = frame.f_back
    return depth


class TestPyJWK:
    @crypto_required
    def test_should_load_key_from_jwk_data_dict(self) -> None:
        algo = RSAAlgorithm(RSAAlgorithm.SHA256)

        with open(key_path("jwk_rsa_pub.json")) as keyfile:
            pub_key = algo.from_jwk(keyfile.read())

        key_data_str = algo.to_jwk(pub_key)
        key_data = json.loads(key_data_str)

        # TODO Should `to_jwk` set these?
        key_data["alg"] = "RS256"
        key_data["use"] = "sig"
        key_data["kid"] = "keyid-abc123"

        jwk = PyJWK.from_dict(key_data)

        assert jwk.key_type == "RSA"
        assert jwk.key_id == "keyid-abc123"
        assert jwk.public_key_use == "sig"

    @crypto_required
    def test_should_load_key_from_jwk_data_json_string(self) -> None:
        algo = RSAAlgorithm(RSAAlgorithm.SHA256)

        with open(key_path("jwk_rsa_pub.json")) as keyfile:
            pub_key = algo.from_jwk(keyfile.read())

        key_data_str = algo.to_jwk(pub_key)
        key_data = json.loads(key_data_str)

        # TODO Should `to_jwk` set these?
        key_data["alg"] = "RS256"
        key_data["use"] = "sig"
        key_data["kid"] = "keyid-abc123"

        jwk = PyJWK.from_json(json.dumps(key_data))

        assert jwk.key_type == "RSA"
        assert jwk.key_id == "keyid-abc123"
        assert jwk.public_key_use == "sig"

    @crypto_required
    def test_should_load_key_without_alg_from_dict(self) -> None:
        with open(key_path("jwk_rsa_pub.json")) as keyfile:
            key_data = json.loads(keyfile.read())

        jwk = PyJWK.from_dict(key_data)

        assert jwk.key_type == "RSA"
        assert isinstance(jwk.Algorithm, RSAAlgorithm)
        assert jwk.Algorithm.hash_alg == RSAAlgorithm.SHA256
        assert jwk.algorithm_name == "RS256"

    @crypto_required
    def test_should_load_key_from_dict_with_algorithm(self) -> None:
        with open(key_path("jwk_rsa_pub.json")) as keyfile:
            key_data = json.loads(keyfile.read())

        jwk = PyJWK.from_dict(key_data, algorithm="RS256")

        assert jwk.key_type == "RSA"
        assert isinstance(jwk.Algorithm, RSAAlgorithm)
        assert jwk.Algorithm.hash_alg == RSAAlgorithm.SHA256
        assert jwk.algorithm_name == "RS256"

    @crypto_required
    @pytest.mark.parametrize("algorithm", (None, "PS256"))
    def test_should_reject_rsa_private_key_without_crt_values(
        self, algorithm: str | None
    ) -> None:
        with open(key_path("jwk_rsa_key.json")) as keyfile:
            keydata = json.loads(keyfile.read())
        for parameter in ("p", "q", "dp", "dq", "qi"):
            del keydata[parameter]

        with pytest.raises(InvalidKeyError, match="must include p, q, dp, dq and qi"):
            PyJWK(keydata, algorithm)

    @crypto_required
    def test_should_load_key_ec_p256_from_dict(self) -> None:
        with open(key_path("jwk_ec_pub_P-256.json")) as keyfile:
            key_data = json.loads(keyfile.read())

        jwk = PyJWK.from_dict(key_data)

        assert jwk.key_type == "EC"
        assert isinstance(jwk.Algorithm, ECAlgorithm)
        assert jwk.Algorithm.hash_alg == ECAlgorithm.SHA256
        assert jwk.algorithm_name == "ES256"

    @crypto_required
    def test_should_load_key_ec_p384_from_dict(self) -> None:
        with open(key_path("jwk_ec_pub_P-384.json")) as keyfile:
            key_data = json.loads(keyfile.read())

        jwk = PyJWK.from_dict(key_data)

        assert jwk.key_type == "EC"
        assert isinstance(jwk.Algorithm, ECAlgorithm)
        assert jwk.Algorithm.hash_alg == ECAlgorithm.SHA384
        assert jwk.algorithm_name == "ES384"

    @crypto_required
    def test_should_load_key_ec_p521_from_dict(self) -> None:
        with open(key_path("jwk_ec_pub_P-521.json")) as keyfile:
            key_data = json.loads(keyfile.read())

        jwk = PyJWK.from_dict(key_data)

        assert jwk.key_type == "EC"
        assert isinstance(jwk.Algorithm, ECAlgorithm)
        assert jwk.Algorithm.hash_alg == ECAlgorithm.SHA512
        assert jwk.algorithm_name == "ES512"

    @crypto_required
    def test_should_load_key_ec_secp256k1_from_dict(self) -> None:
        with open(key_path("jwk_ec_pub_secp256k1.json")) as keyfile:
            key_data = json.loads(keyfile.read())

        jwk = PyJWK.from_dict(key_data)

        assert jwk.key_type == "EC"
        assert isinstance(jwk.Algorithm, ECAlgorithm)
        assert jwk.Algorithm.hash_alg == ECAlgorithm.SHA256
        assert jwk.algorithm_name == "ES256K"

    @crypto_required
    def test_should_load_key_hmac_from_dict(self) -> None:
        with open(key_path("jwk_hmac.json")) as keyfile:
            key_data = json.loads(keyfile.read())

        jwk = PyJWK.from_dict(key_data)

        assert jwk.key_type == "oct"
        assert isinstance(jwk.Algorithm, HMACAlgorithm)
        assert jwk.Algorithm.hash_alg == HMACAlgorithm.SHA256
        assert jwk.algorithm_name == "HS256"

    @crypto_required
    def test_should_load_key_hmac_without_alg_from_dict(self) -> None:
        with open(key_path("jwk_hmac.json")) as keyfile:
            key_data = json.loads(keyfile.read())

        del key_data["alg"]
        jwk = PyJWK.from_dict(key_data)

        assert jwk.key_type == "oct"
        assert isinstance(jwk.Algorithm, HMACAlgorithm)
        assert jwk.Algorithm.hash_alg == HMACAlgorithm.SHA256
        assert jwk.algorithm_name == "HS256"

    @crypto_required
    def test_should_load_key_okp_without_alg_from_dict(self) -> None:
        with open(key_path("jwk_okp_pub_Ed25519.json")) as keyfile:
            key_data = json.loads(keyfile.read())

        jwk = PyJWK.from_dict(key_data)

        assert jwk.key_type == "OKP"
        assert isinstance(jwk.Algorithm, OKPAlgorithm)
        assert jwk.algorithm_name == "EdDSA"

    @crypto_required
    def test_from_dict_should_throw_exception_if_arg_is_invalid(self) -> None:
        with open(key_path("jwk_rsa_pub.json")) as keyfile:
            valid_rsa_pub = json.loads(keyfile.read())
        with open(key_path("jwk_ec_pub_P-256.json")) as keyfile:
            valid_ec_pub = json.loads(keyfile.read())
        with open(key_path("jwk_okp_pub_Ed25519.json")) as keyfile:
            valid_okp_pub = json.loads(keyfile.read())

        # Unknown algorithm
        with pytest.raises(PyJWKError):
            PyJWK.from_dict(valid_rsa_pub, algorithm="unknown")

        # Missing kty
        v = valid_rsa_pub.copy()
        del v["kty"]
        with pytest.raises(InvalidKeyError):
            PyJWK.from_dict(v)

        # Unknown kty
        v = valid_rsa_pub.copy()
        v["kty"] = "unknown"
        with pytest.raises(InvalidKeyError):
            PyJWK.from_dict(v)

        # Unknown EC crv
        v = valid_ec_pub.copy()
        v["crv"] = "unknown"
        with pytest.raises(InvalidKeyError):
            PyJWK.from_dict(v)

        # Unknown OKP crv
        v = valid_okp_pub.copy()
        v["crv"] = "unknown"
        with pytest.raises(InvalidKeyError):
            PyJWK.from_dict(v)

        # Missing OKP crv
        v = valid_okp_pub.copy()
        del v["crv"]
        with pytest.raises(InvalidKeyError):
            PyJWK.from_dict(v)

    @pytest.mark.parametrize("jwk_data", UNUSABLE_JWKS)
    def test_unusable_jwk_raises_invalid_key_error(
        self, jwk_data: dict[str, Any]
    ) -> None:
        with pytest.raises(InvalidKeyError):
            PyJWK.from_dict(jwk_data)

    def test_none_algorithm_argument_raises_invalid_key_error(self) -> None:
        with pytest.raises(InvalidKeyError):
            PyJWK.from_dict(load_usable_hmac_jwk(), algorithm="none")

    @pytest.mark.parametrize(
        "alg",
        [
            pytest.param(["HS256"], id="list"),
            pytest.param({"name": "HS256"}, id="object"),
            pytest.param([], id="empty-list"),
            pytest.param({}, id="empty-object"),
            pytest.param(256, id="number"),
            pytest.param(0, id="zero"),
            pytest.param(True, id="true"),
            pytest.param(False, id="false"),
        ],
    )
    def test_non_string_alg_raises_pyjwk_error(self, alg: Any) -> None:
        jwk_data = load_usable_hmac_jwk()
        jwk_data["alg"] = alg

        with pytest.raises(PyJWKError, match="alg must be a string"):
            PyJWK.from_dict(jwk_data)

    @pytest.mark.parametrize(
        "alg",
        [pytest.param(None, id="null"), pytest.param("", id="empty"), "missing"],
    )
    def test_missing_null_or_empty_alg_is_determined_from_kty(self, alg: Any) -> None:
        jwk_data = load_usable_hmac_jwk()
        jwk_data["alg"] = alg
        if alg == "missing":
            del jwk_data["alg"]

        assert PyJWK.from_dict(jwk_data).algorithm_name == "HS256"

    @no_crypto_required
    def test_empty_alg_without_crypto_raises_missing_crypto_error(self) -> None:
        with pytest.raises(MissingCryptographyError):
            PyJWK.from_dict({"kty": "RSA", "alg": "", "n": "AQAB", "e": "AQAB"})

    def test_error_message_label_reads_members_with_get(self) -> None:
        class GetOnly(dict[str, Any]):
            def __getitem__(self, name: str) -> Any:
                raise KeyError(name)

        with pytest.raises(InvalidKeyError, match="key-1"):
            PyJWK.from_dict(GetOnly(kid="key-1", kty="XX"))

    @pytest.mark.parametrize(
        "jwk_data",
        [
            pytest.param({"d": PRIVATE}, id="no-kty"),
            pytest.param({"kty": "XX", "d": PRIVATE}, id="unknown-kty"),
            pytest.param({"kty": "EC", "crv": "XX", "d": PRIVATE}, id="ec-crv"),
            pytest.param({"kty": "OKP", "d": PRIVATE}, id="okp-no-crv"),
            pytest.param({"kty": "oct", "alg": "XX", "k": PRIVATE}, id="alg"),
            pytest.param({"kty": "oct", "alg": [], "k": PRIVATE}, id="alg-type"),
        ],
    )
    def test_error_message_names_key_without_other_members(
        self, jwk_data: dict[str, Any]
    ) -> None:
        jwk_data["kid"] = "key-1"

        with pytest.raises((InvalidKeyError, PyJWKError)) as exc:
            PyJWK.from_dict(jwk_data)

        assert "key-1" in str(exc.value)
        assert PRIVATE not in str(exc.value)

    @pytest.mark.parametrize("jwk_data", NESTED_VALUE_JWKS)
    def test_nested_member_value_raises_pyjwt_error(
        self, jwk_data: dict[str, Any]
    ) -> None:
        with pytest.raises((InvalidKeyError, PyJWKError)) as exc:
            PyJWK.from_dict(with_nested_value(jwk_data))

        assert len(str(exc.value)) < 200

    @no_crypto_required
    def test_missing_crypto_library_good_error_message(self) -> None:
        with pytest.raises(PyJWKError) as exc:
            PyJWK({"kty": "dummy"}, algorithm="RS256")
            assert "cryptography" in str(exc.value)

    @no_crypto_required
    def test_missing_crypto_library_raises_missing_cryptography_error(self) -> None:
        with pytest.raises(MissingCryptographyError):
            PyJWK({"kty": "dummy"}, algorithm="RS256")


class TestPyJWKSet:
    @crypto_required
    def test_should_skip_malformed_rsa_key_and_load_remaining_keys(self) -> None:
        with open(key_path("jwk_rsa_key.json")) as keyfile:
            malformed_key = json.loads(keyfile.read())

        malformed_key["d"] = "AAAAAA"
        for parameter in ("p", "q", "dp", "dq", "qi"):
            del malformed_key[parameter]

        with open(key_path("jwk_rsa_pub.json")) as keyfile:
            valid_key = json.loads(keyfile.read())

        jwk_set = PyJWKSet.from_dict({"keys": [malformed_key, valid_key]})

        assert len(jwk_set.keys) == 1
        assert jwk_set.keys[0].key_type == "RSA"

    @crypto_required
    def test_should_skip_rsa_private_key_without_crt_values_and_load_remaining_keys(
        self,
    ) -> None:
        with open(key_path("jwk_rsa_key.json")) as keyfile:
            stripped_key = json.loads(keyfile.read())
        stripped_key["kid"] = "without-crt-values"
        for parameter in ("p", "q", "dp", "dq", "qi"):
            del stripped_key[parameter]

        # n is prime, so p and q could only be searched for, never found
        n = 2**2203 - 1
        crafted_key = {
            **rsa_private_jwk(n, 65537, pow(65537, -1, n - 1)),
            "kid": "unfactorable",
        }

        with open(key_path("jwk_rsa_pub.json")) as keyfile:
            valid_key = json.loads(keyfile.read())

        jwk_set = PyJWKSet.from_dict({"keys": [stripped_key, crafted_key, valid_key]})

        assert len(jwk_set.keys) == 1
        assert jwk_set.keys[0].key_id == valid_key["kid"]

    @crypto_required
    @pytest.mark.parametrize("parameter", ("p", "q", "dp", "dq", "qi"))
    def test_should_skip_rsa_private_key_missing_one_crt_value(
        self, parameter: str
    ) -> None:
        with open(key_path("jwk_rsa_key.json")) as keyfile:
            partial_key = json.loads(keyfile.read())
        partial_key["kid"] = f"without-{parameter}"
        del partial_key[parameter]

        with open(key_path("jwk_rsa_pub.json")) as keyfile:
            valid_key = json.loads(keyfile.read())

        jwk_set = PyJWKSet.from_dict({"keys": [partial_key, valid_key]})

        assert len(jwk_set.keys) == 1
        assert jwk_set.keys[0].key_id == valid_key["kid"]

    @crypto_required
    def test_should_load_keys_from_jwk_data_dict(self) -> None:
        algo = RSAAlgorithm(RSAAlgorithm.SHA256)

        with open(key_path("jwk_rsa_pub.json")) as keyfile:
            pub_key = algo.from_jwk(keyfile.read())

        key_data_str = algo.to_jwk(pub_key)
        key_data = json.loads(key_data_str)

        # TODO Should `to_jwk` set these?
        key_data["alg"] = "RS256"
        key_data["use"] = "sig"
        key_data["kid"] = "keyid-abc123"

        jwk_set = PyJWKSet.from_dict({"keys": [key_data]})
        jwk = jwk_set.keys[0]

        assert jwk.key_type == "RSA"
        assert jwk.key_id == "keyid-abc123"
        assert jwk.public_key_use == "sig"

    @crypto_required
    def test_should_load_keys_from_jwk_data_json_string(self) -> None:
        algo = RSAAlgorithm(RSAAlgorithm.SHA256)

        with open(key_path("jwk_rsa_pub.json")) as keyfile:
            pub_key = algo.from_jwk(keyfile.read())

        key_data_str = algo.to_jwk(pub_key)
        key_data = json.loads(key_data_str)

        # TODO Should `to_jwk` set these?
        key_data["alg"] = "RS256"
        key_data["use"] = "sig"
        key_data["kid"] = "keyid-abc123"

        jwk_set = PyJWKSet.from_json(json.dumps({"keys": [key_data]}))
        jwk = jwk_set.keys[0]

        assert jwk.key_type == "RSA"
        assert jwk.key_id == "keyid-abc123"
        assert jwk.public_key_use == "sig"

    @crypto_required
    def test_keyset_should_index_by_kid(self) -> None:
        algo = RSAAlgorithm(RSAAlgorithm.SHA256)

        with open(key_path("jwk_rsa_pub.json")) as keyfile:
            pub_key = algo.from_jwk(keyfile.read())

        key_data_str = algo.to_jwk(pub_key)
        key_data = json.loads(key_data_str)

        # TODO Should `to_jwk` set these?
        key_data["alg"] = "RS256"
        key_data["use"] = "sig"
        key_data["kid"] = "keyid-abc123"

        jwk_set = PyJWKSet.from_dict({"keys": [key_data]})

        jwk = jwk_set.keys[0]
        assert jwk == jwk_set["keyid-abc123"]

        with pytest.raises(KeyError):
            _ = jwk_set["this-kid-does-not-exist"]

    @crypto_required
    def test_keyset_iterator(self) -> None:
        algo = RSAAlgorithm(RSAAlgorithm.SHA256)

        with open(key_path("jwk_rsa_pub.json")) as keyfile:
            pub_key = algo.from_jwk(keyfile.read())

        key_data_str = algo.to_jwk(pub_key)
        key_data = json.loads(key_data_str)

        jwk_set = PyJWKSet.from_dict({"keys": [key_data]})

        assert jwk_set.keys == [jwk for jwk in jwk_set]

    @crypto_required
    def test_keyset_skips_members_that_are_not_objects(self) -> None:
        # A JWKS member that isn't a JSON object is an unusable key, not a
        # reason to fail the whole set with an uncaught AttributeError.
        algo = RSAAlgorithm(RSAAlgorithm.SHA256)
        with open(key_path("jwk_rsa_pub.json")) as keyfile:
            pub_key = algo.from_jwk(keyfile.read())

        key_data = json.loads(algo.to_jwk(pub_key))
        key_data["alg"] = "RS256"
        key_data["kid"] = "usable"

        keyset = PyJWKSet.from_dict({"keys": [None, "nope", 7, key_data]})

        assert [key.key_id for key in keyset.keys] == ["usable"]

    @crypto_required
    def test_keyset_of_only_non_object_members_raises_set_error(self) -> None:
        with pytest.raises(PyJWKSetError):
            PyJWKSet.from_dict({"keys": [None]})

    @crypto_required
    def test_keyset_skips_members_with_invalid_component_types(self) -> None:
        # RSA components must be strings; a number is unusable and must not
        # surface as an uncaught TypeError.
        with pytest.raises(PyJWKSetError):
            PyJWKSet.from_dict({"keys": [{"kty": "RSA", "n": 1, "e": "AQAB"}]})

    @pytest.mark.parametrize("unusable", UNUSABLE_JWKS + INVALID_ALG_JWKS)
    def test_keyset_skips_unusable_member(self, unusable: dict[str, Any]) -> None:
        usable = load_usable_hmac_jwk()

        for keys in ([unusable, usable], [usable, unusable]):
            keyset = PyJWKSet.from_dict({"keys": keys})

            assert [key.key_id for key in keyset.keys] == [usable["kid"]]

    @pytest.mark.parametrize("unusable", UNUSABLE_JWKS + INVALID_ALG_JWKS)
    def test_keyset_of_only_unusable_member_raises_set_error(
        self, unusable: dict[str, Any]
    ) -> None:
        with pytest.raises(PyJWKSetError):
            PyJWKSet.from_dict({"keys": [unusable]})

    def test_keyset_loads_member_with_empty_alg(self) -> None:
        keyset = PyJWKSet([dict(load_usable_hmac_jwk(), alg="")])

        assert [key.algorithm_name for key in keyset.keys] == ["HS256"]

    @pytest.mark.parametrize("jwk_data", NESTED_VALUE_JWKS)
    def test_keyset_skips_member_with_nested_value(
        self, jwk_data: dict[str, Any]
    ) -> None:
        unusable = with_nested_value(jwk_data)
        usable = load_usable_hmac_jwk()

        for keys in ([unusable, usable], [usable, unusable]):
            keyset = PyJWKSet(keys)

            assert [key.key_id for key in keyset.keys] == [usable["kid"]]

    @crypto_required
    @pytest.mark.parametrize(
        ("key_file", "patched", "error_class"),
        [
            pytest.param(
                "jwk_ec_pub_secp256k1.json",
                "EllipticCurvePublicNumbers",
                "UnsupportedAlgorithm",
                id="ec",
            ),
            pytest.param(
                "jwk_ec_pub_secp256k1.json",
                "EllipticCurvePublicNumbers",
                "InternalError",
                id="ec-internal-error",
            ),
            pytest.param(
                "jwk_okp_pub_Ed448.json",
                "Ed448PublicKey",
                "UnsupportedAlgorithm",
                id="okp",
            ),
        ],
    )
    def test_keyset_skips_key_on_curve_unsupported_by_backend(
        self, key_file: str, patched: str, error_class: str
    ) -> None:
        # cryptography raises UnsupportedAlgorithm for a curve its backend
        # lacks. Releases before 42 raise InternalError instead for an EC
        # curve that OpenSSL knows by name but cannot build.
        with open(key_path(key_file)) as keyfile:
            unsupported = json.load(keyfile)
        usable = load_usable_hmac_jwk()
        error = (
            UnsupportedAlgorithm("not supported by this backend")
            if error_class == "UnsupportedAlgorithm"
            else InternalError("not supported by this backend", [])
        )
        constructor = mock.Mock(
            return_value=mock.Mock(**{"public_key.side_effect": error}),
            **{"from_public_bytes.side_effect": error},
        )

        with mock.patch(f"jwt.algorithms.{patched}", constructor):
            with mock.patch.object(
                default_backend(), "elliptic_curve_supported", return_value=False
            ):
                for keys in ([unsupported, usable], [usable, unsupported]):
                    keyset = PyJWKSet(keys)

                    assert [key.key_id for key in keyset.keys] == [usable["kid"]]

    @pytest.mark.parametrize("error", UNEXPECTED_ERRORS)
    def test_keyset_propagates_unexpected_error(self, error: Exception) -> None:
        with mock.patch("jwt.algorithms.HMACAlgorithm.from_jwk", side_effect=error):
            with pytest.raises(type(error)):
                PyJWKSet([load_usable_hmac_jwk()])

    @pytest.mark.skipif(
        platform.python_implementation() == "PyPy",
        reason="PyPy is unreliable close to a lowered recursion limit",
    )
    def test_keyset_near_recursion_limit_loads_all_keys_or_raises(self) -> None:
        keys = [load_usable_hmac_jwk()]
        if has_crypto:
            for name in ("rsa_pub", "ec_key_P-256", "okp_key_Ed25519"):
                with open(key_path(f"jwk_{name}.json")) as keyfile:
                    keys.append(dict(json.load(keyfile), kid=name))
        expected = [key["kid"] for key in keys]
        limit = sys.getrecursionlimit()
        depth = stack_depth()

        # The first attempt that does not raise RecursionError must load
        # every key.
        for headroom in range(1, 100):
            try:
                sys.setrecursionlimit(depth + headroom)
                keyset = PyJWKSet(keys)
            except RecursionError:
                continue
            finally:
                sys.setrecursionlimit(limit)

            assert [key.key_id for key in keyset.keys] == expected
            break
        else:
            pytest.fail("the keys did not load within the recursion headroom tried")

    @crypto_required
    def test_jwk_with_invalid_component_type_raises_invalid_key_error(self) -> None:
        with pytest.raises(InvalidKeyError):
            PyJWK({"kty": "RSA", "alg": "RS256", "n": 1, "e": "AQAB"})

    @crypto_required
    def test_keyset_with_unknown_alg(self) -> None:
        # first keyset with unusable key and usable key
        with open(key_path("jwk_keyset_with_unknown_alg.json")) as keyfile:
            jwks_text = keyfile.read()
        jwks = json.loads(jwks_text)
        assert len(jwks.get("keys")) == 2
        keyset = PyJWKSet.from_json(jwks_text)
        assert len(keyset.keys) == 1

        # second keyset with only unusable key -> catch exception
        with open(key_path("jwk_keyset_only_unknown_alg.json")) as keyfile:
            jwks_text = keyfile.read()
            jwks = json.loads(jwks_text)
            assert len(jwks.get("keys")) == 1
            with pytest.raises(PyJWKSetError):
                _ = PyJWKSet.from_json(jwks_text)

    @crypto_required
    def test_invalid_keys_list(self) -> None:
        with pytest.raises(PyJWKSetError) as err:
            PyJWKSet(keys="string")  # type: ignore[arg-type]
        assert str(err.value) == "Invalid JWK Set value"

    @crypto_required
    def test_empty_keys_list(self) -> None:
        with pytest.raises(PyJWKSetError) as err:
            PyJWKSet(keys=[])
        assert str(err.value) == "The JWK Set did not contain any keys"

    @no_crypto_required
    def test_missing_crypto_library_raises_when_required(self) -> None:
        with pytest.raises(MissingCryptographyError):
            PyJWKSet(keys=[{"kty": "RSA"}])


class TestPyJWKInstanceRegistry:
    """A PyJWS/PyJWT instance's enabled algorithms also apply to PyJWK keys."""

    secret = b"0123456789abcdef0123456789abcdef"
    payload = b'{"some":"payload"}'

    def _jwk(self) -> PyJWK:
        return PyJWK.from_dict(
            {"kty": "oct", "alg": "HS256", "k": base64url_encode(self.secret).decode()}
        )

    def _token(self) -> str:
        return PyJWS().encode(self.payload, self.secret, algorithm="HS256")

    @pytest.mark.parametrize("algorithms", [["HS256"], None])
    def test_decode_refuses_algorithm_disabled_on_instance(
        self, algorithms: list[str] | None
    ) -> None:
        jws = PyJWS(algorithms=["RS256"])

        with pytest.raises(InvalidAlgorithmError, match="Algorithm not supported"):
            jws.decode(self._token(), self._jwk(), algorithms=algorithms)

    def test_decode_verifies_after_registering_algorithm(self) -> None:
        jws = PyJWS(algorithms=["RS256"])
        jws.register_algorithm("HS256", HMACAlgorithm(HMACAlgorithm.SHA256))

        assert jws.decode(self._token(), self._jwk()) == self.payload

    def test_pyjwt_decode_refuses_algorithm_unregistered_on_instance(self) -> None:
        pyjwt = PyJWT()
        pyjwt._jws.unregister_algorithm("HS256")
        token = jwt.encode({"some": "payload"}, self.secret, algorithm="HS256")

        with pytest.raises(InvalidAlgorithmError, match="Algorithm not supported"):
            pyjwt.decode(token, self._jwk())

    def test_default_instances_unaffected(self) -> None:
        token = jwt.encode({"some": "payload"}, self.secret, algorithm="HS256")

        assert jwt.decode(token, self._jwk()) == {"some": "payload"}
        assert jwt.decode(token, self._jwk(), algorithms=["HS256"]) == {
            "some": "payload"
        }


@crypto_required
class TestOctJWKWithAsymmetricKeyBytes:
    """An oct JWK whose ``k`` is an asymmetric key is refused at use time."""

    def _public_pem(self) -> bytes:
        with open(key_path("testkey2_rsa.pub.pem"), "rb") as f:
            return f.read()

    def _jwk_data(self) -> dict[str, str]:
        return {
            "kty": "oct",
            "alg": "HS256",
            "kid": "oct-pem",
            "k": base64url_encode(self._public_pem()).decode(),
        }

    def test_from_dict_refused_on_encode_and_decode(self) -> None:
        jwk = PyJWK.from_dict(self._jwk_data())
        token = jwt.encode({"some": "payload"}, jwt.Key.from_secret(self._public_pem()))

        with pytest.raises(InvalidKeyError, match="asymmetric key"):
            jwt.encode({"some": "payload"}, jwk)
        with pytest.raises(InvalidKeyError, match="asymmetric key"):
            jwt.decode(token, jwk)

    def test_jwk_set_member_refused_on_decode(self) -> None:
        jwk = PyJWKSet.from_dict({"keys": [self._jwk_data()]})["oct-pem"]
        token = jwt.encode({"some": "payload"}, jwt.Key.from_secret(self._public_pem()))

        with pytest.raises(InvalidKeyError, match="asymmetric key"):
            jwt.decode(token, jwk)
