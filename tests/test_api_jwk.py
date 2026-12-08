from __future__ import annotations

import json
from typing import Any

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


def load_usable_hmac_jwk() -> dict[str, Any]:
    with open(key_path("jwk_hmac.json")) as keyfile:
        jwk: dict[str, Any] = json.load(keyfile)
    return jwk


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

    @pytest.mark.parametrize("unusable", UNUSABLE_JWKS)
    def test_keyset_skips_unusable_member(self, unusable: dict[str, Any]) -> None:
        usable = load_usable_hmac_jwk()

        for keys in ([unusable, usable], [usable, unusable]):
            keyset = PyJWKSet.from_dict({"keys": keys})

            assert [key.key_id for key in keyset.keys] == [usable["kid"]]

    @pytest.mark.parametrize("unusable", UNUSABLE_JWKS)
    def test_keyset_of_only_unusable_member_raises_set_error(
        self, unusable: dict[str, Any]
    ) -> None:
        with pytest.raises(PyJWKSetError):
            PyJWKSet.from_dict({"keys": [unusable]})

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
