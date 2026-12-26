from __future__ import annotations

import json
from typing import Any

import pytest

import jwt
from jwt import Key
from jwt.algorithms import has_crypto
from jwt.api_jws import PyJWS
from jwt.api_jwt import PyJWT
from jwt.exceptions import (
    InvalidAlgorithmError,
    InvalidKeyError,
    MissingCryptographyError,
)
from jwt.warnings import InsecureKeyLengthWarning, RemovedInPyjwt3Warning

from .utils import crypto_required, key_path, no_crypto_required

if has_crypto:
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import ec, ed25519, rsa

SECRET = b"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
PAYLOAD = {"some": "payload"}


def _read(name: str) -> bytes:
    with open(key_path(name), "rb") as f:
        return f.read()


def _private(name: str) -> Any:
    return serialization.load_pem_private_key(_read(name), password=None)


def _public_pem(private_key: Any) -> bytes:
    return bytes(
        private_key.public_key().public_bytes(
            serialization.Encoding.PEM,
            serialization.PublicFormat.SubjectPublicKeyInfo,
        )
    )


def _public_openssh(private_key: Any) -> bytes:
    return bytes(
        private_key.public_key().public_bytes(
            serialization.Encoding.OpenSSH,
            serialization.PublicFormat.OpenSSH,
        )
    )


def _public_der(private_key: Any) -> bytes:
    return bytes(
        private_key.public_key().public_bytes(
            serialization.Encoding.DER,
            serialization.PublicFormat.SubjectPublicKeyInfo,
        )
    )


def _hs256_token_signed_with(secret: bytes) -> str:
    """An HS256 token whose HMAC secret is ``secret``, built without the guard."""
    return jwt.encode(PAYLOAD, Key.from_secret(secret), algorithm="HS256")


ASYMMETRIC_CASES = [
    ("RS256", "testkey_rsa.priv"),
    ("PS256", "testkey_rsa.priv"),
    ("ES256", "testkey_ec.priv"),
    ("EdDSA", "testkey_ed25519"),
]


class TestFromSecret:
    @pytest.mark.parametrize("algorithms", [None, ["HS256"]])
    def test_round_trip(self, algorithms: list[str] | None) -> None:
        key = Key.from_secret(SECRET)
        token = jwt.encode(PAYLOAD, key)

        assert jwt.get_unverified_header(token)["alg"] == "HS256"
        assert jwt.decode(token, key, algorithms=algorithms) == PAYLOAD

    @pytest.mark.parametrize("algorithm", ["HS384", "HS512"])
    def test_other_hmac_algorithms(self, algorithm: str) -> None:
        key = Key.from_secret(SECRET, algorithm)
        token = jwt.encode(PAYLOAD, key)

        assert key.algorithm_name == algorithm
        assert jwt.get_unverified_header(token)["alg"] == algorithm
        assert jwt.decode(token, key) == PAYLOAD

    def test_str_secret_is_utf8(self) -> None:
        key = Key.from_secret("sécret-" * 8)

        assert key.prepared == ("sécret-" * 8).encode("utf-8")

    @pytest.mark.parametrize("algorithm", ["RS256", "ES256", "EdDSA", "none", "XX1"])
    def test_non_hmac_algorithm_raises(self, algorithm: str) -> None:
        with pytest.raises(InvalidKeyError):
            Key.from_secret(SECRET, algorithm)

    @pytest.mark.parametrize("secret", [b"", ""])
    def test_empty_secret_raises(self, secret: str | bytes) -> None:
        with pytest.raises(InvalidKeyError):
            Key.from_secret(secret)

    def test_non_str_bytes_secret_raises(self) -> None:
        with pytest.raises(InvalidKeyError):
            Key.from_secret(bytearray(SECRET))  # type: ignore[arg-type]

    def test_secret_containing_ssh_marker(self) -> None:
        secret = b"prefix-ssh-rsa-suffix-0123456789abcdef0123456789"
        key = Key.from_secret(secret)

        assert jwt.decode(jwt.encode(PAYLOAD, key), key) == PAYLOAD

    def test_json_jwk_string_is_the_secret(self) -> None:
        secret = json.dumps({"kty": "oct", "k": "c2VjcmV0"}).encode()
        key = Key.from_secret(secret)

        assert key.prepared == secret
        assert jwt.decode(jwt.encode(PAYLOAD, key), key) == PAYLOAD

    @crypto_required
    @pytest.mark.parametrize("encoding", ["pem", "openssh", "der"])
    def test_public_key_bytes_are_the_secret(self, encoding: str) -> None:
        private_key = _private("testkey_rsa.priv")
        secret = {
            "pem": _public_pem,
            "openssh": _public_openssh,
            "der": _public_der,
        }[encoding](private_key)
        key = Key.from_secret(secret)

        assert key.prepared == secret
        assert jwt.decode(jwt.encode(PAYLOAD, key), key) == PAYLOAD

    @crypto_required
    def test_secret_from_public_pem_rejects_rs256_token(self) -> None:
        private_key = _private("testkey_rsa.priv")
        key = Key.from_secret(_public_pem(private_key))
        token = jwt.encode(PAYLOAD, Key.load(private_key, "RS256"), algorithm="RS256")

        with pytest.raises(InvalidAlgorithmError):
            jwt.decode(token, key)
        with pytest.raises(InvalidAlgorithmError):
            jwt.decode(token, key, algorithms=["RS256"])

    def test_short_secret_warns(self) -> None:
        key = Key.from_secret(b"short")

        with pytest.warns(InsecureKeyLengthWarning):
            token = jwt.encode(PAYLOAD, key)
        with pytest.warns(InsecureKeyLengthWarning):
            jwt.decode(token, key)

    def test_short_secret_errors_when_enforced(self) -> None:
        key = Key.from_secret(b"short")
        strict = PyJWT(options={"enforce_minimum_key_length": True})

        with pytest.raises(InvalidKeyError):
            strict.encode(PAYLOAD, key)

        with pytest.warns(InsecureKeyLengthWarning):
            token = jwt.encode(PAYLOAD, key)
        with pytest.raises(InvalidKeyError):
            strict.decode(token, key)


@crypto_required
class TestLoad:
    @pytest.mark.parametrize(("algorithm", "private_name"), ASYMMETRIC_CASES)
    def test_pem_round_trip(self, algorithm: str, private_name: str) -> None:
        private_pem = _read(private_name)
        public_pem = _public_pem(_private(private_name))

        signing = Key.load(private_pem, algorithm)
        verifying = Key.load(public_pem.decode(), algorithm)
        token = jwt.encode(PAYLOAD, signing)

        assert jwt.get_unverified_header(token)["alg"] == algorithm
        assert jwt.decode(token, verifying) == PAYLOAD
        assert jwt.decode(token, verifying, algorithms=[algorithm]) == PAYLOAD

    @pytest.mark.parametrize(
        ("algorithm", "private_name"),
        [
            ("RS256", "testkey_rsa.priv"),
            ("ES256", "testkey_ec.priv"),
            ("EdDSA", "testkey_ed25519"),
        ],
    )
    def test_openssh_public_key(self, algorithm: str, private_name: str) -> None:
        private_key = _private(private_name)
        verifying = Key.load(_public_openssh(private_key), algorithm)
        token = jwt.encode(
            PAYLOAD, Key.load(private_key, algorithm), algorithm=algorithm
        )

        assert jwt.decode(token, verifying) == PAYLOAD

    @pytest.mark.parametrize(("algorithm", "private_name"), ASYMMETRIC_CASES)
    def test_cryptography_objects_round_trip(
        self, algorithm: str, private_name: str
    ) -> None:
        private_key = _private(private_name)
        signing = Key.load(private_key, algorithm)
        verifying = Key.load(private_key.public_key(), algorithm)

        assert signing.prepared is private_key
        assert jwt.decode(jwt.encode(PAYLOAD, signing), verifying) == PAYLOAD

    def test_hmac_from_bytes_uses_the_guarded_path(self) -> None:
        key = Key.load(SECRET, "HS256")

        assert key.prepared == SECRET
        assert jwt.decode(jwt.encode(PAYLOAD, key), key) == PAYLOAD

    @pytest.mark.parametrize("encoding", ["pem", "openssh", "der"])
    def test_public_key_bytes_for_hmac_raises(self, encoding: str) -> None:
        private_key = _private("testkey_rsa.priv")
        data = {
            "pem": _public_pem,
            "openssh": _public_openssh,
            "der": _public_der,
        }[encoding](private_key)

        with pytest.raises(InvalidKeyError):
            Key.load(data, "HS256")

    def test_rsa_pem_for_ec_algorithm_raises(self) -> None:
        with pytest.raises(InvalidKeyError):
            Key.load(_read("testkey_rsa.priv"), "ES256")

    @pytest.mark.parametrize(
        ("private_name", "algorithm"),
        [
            ("testkey_rsa.priv", "ES256"),
            ("testkey_rsa.priv", "EdDSA"),
            ("testkey_ec.priv", "RS256"),
            ("testkey_ed25519", "PS256"),
        ],
    )
    def test_wrong_family_object_raises(
        self, private_name: str, algorithm: str
    ) -> None:
        private_key = _private(private_name)

        with pytest.raises(InvalidKeyError):
            Key.load(private_key, algorithm)
        with pytest.raises(InvalidKeyError):
            Key.load(private_key.public_key(), algorithm)

    @pytest.mark.parametrize(
        "private_name", ["testkey_rsa.priv", "testkey_ec.priv", "testkey_ed25519"]
    )
    def test_object_for_hmac_raises(self, private_name: str) -> None:
        private_key = _private(private_name)

        with pytest.raises(InvalidKeyError):
            Key.load(private_key, "HS256")
        with pytest.raises(InvalidKeyError):
            Key.load(private_key.public_key(), "HS512")

    def test_ec_key_on_wrong_curve_raises(self) -> None:
        p384 = ec.generate_private_key(ec.SECP384R1())

        with pytest.raises(InvalidKeyError):
            Key.load(p384, "ES256")
        with pytest.raises(InvalidKeyError):
            Key.load(_public_pem(p384), "ES256")

    @pytest.mark.parametrize(
        ("data", "algorithm"),
        [
            (b"not a key", "RS256"),
            ("not a key", "ES256"),
            (b"not a key", "EdDSA"),
            (
                b"-----BEGIN PUBLIC KEY-----\ngarbage\n-----END PUBLIC KEY-----\n",
                "RS256",
            ),
            (b"\xff\xfe", "EdDSA"),
            (b"", "RS256"),
            (b"", "HS256"),
            (12345, "RS256"),
            (12345, "HS256"),
            (b"ssh-rsa AAAA", "RS256"),
            (b"ecdsa-sha2-nistp256 AAAA", "ES256"),
        ],
    )
    def test_every_failure_is_invalid_key_error(
        self, data: Any, algorithm: str
    ) -> None:
        with pytest.raises(InvalidKeyError):
            Key.load(data, algorithm)

    def test_rs256_key_rejects_hs256_token_signed_with_its_pem(self) -> None:
        public_pem = _public_pem(_private("testkey_rsa.priv"))
        key = Key.load(public_pem, "RS256")
        token = _hs256_token_signed_with(public_pem)

        with pytest.raises(InvalidAlgorithmError):
            jwt.decode(token, key)
        with pytest.raises(InvalidAlgorithmError):
            jwt.decode(token, key, algorithms=["HS256", "RS256"])

    def test_key_is_prepared_once(self, monkeypatch: pytest.MonkeyPatch) -> None:
        key = Key.load(_read("testkey_rsa.priv"), "RS256")
        verifying = Key.load(_private("testkey_rsa.priv").public_key(), "RS256")

        def fail(*args: Any, **kwargs: Any) -> Any:
            raise AssertionError("prepare_key called on a Key")

        monkeypatch.setattr(type(key.Algorithm), "prepare_key", fail)
        token = jwt.encode(PAYLOAD, key)
        assert jwt.decode(token, verifying) == PAYLOAD


class TestAlgorithmResolution:
    @pytest.mark.parametrize("algorithm", ["none", "XX1", ""])
    def test_load_unknown_or_none_raises(self, algorithm: str) -> None:
        with pytest.raises(InvalidKeyError):
            Key.load(SECRET, algorithm)

    @pytest.mark.parametrize("data", [None, ""])
    def test_load_none_algorithm_with_empty_key_raises(self, data: Any) -> None:
        with pytest.raises(InvalidKeyError, match='"none"'):
            Key.load(data, "none")

    def test_non_str_algorithm_raises(self) -> None:
        with pytest.raises(InvalidKeyError):
            Key.load(SECRET, None)  # type: ignore[arg-type]

    @no_crypto_required
    @pytest.mark.parametrize("algorithm", ["RS256", "ES256", "PS256", "EdDSA"])
    def test_load_asymmetric_without_cryptography(self, algorithm: str) -> None:
        with pytest.raises(MissingCryptographyError):
            Key.load(b"-----BEGIN PUBLIC KEY-----", algorithm)

    @no_crypto_required
    def test_from_secret_without_cryptography(self) -> None:
        key = Key.from_secret(SECRET)

        assert jwt.decode(jwt.encode(PAYLOAD, key), key) == PAYLOAD


class TestKeyObject:
    def test_no_public_constructor(self) -> None:
        with pytest.raises(TypeError):
            Key("HS256", jwt.get_algorithm_by_name("HS256"), SECRET)

    def test_public_constructors_are_from_secret_and_load(self) -> None:
        constructors = {
            name
            for name, value in vars(Key).items()
            if isinstance(value, (classmethod, staticmethod))
            and not name.startswith("_")
        }

        assert constructors == {"from_secret", "load"}

    def test_attributes_are_read_only(self) -> None:
        key = Key.from_secret(SECRET)

        with pytest.raises(AttributeError):
            key.prepared = b"other"  # type: ignore[misc]
        with pytest.raises(AttributeError):
            key.algorithm_name = "HS512"  # type: ignore[misc]
        with pytest.raises(AttributeError):
            key.extra = 1  # type: ignore[attr-defined]

    def test_repr_hides_key_material(self) -> None:
        key = Key.from_secret(b"s3cret-value-that-must-not-leak-0123456789")

        assert repr(key) == "<Key algorithm='HS256'>"
        assert "s3cret" not in repr(key)
        assert "s3cret" not in str(key)

    def test_exported(self) -> None:
        assert "Key" in jwt.__all__
        assert jwt.Key is Key


class TestEncode:
    def test_explicit_algorithm_none_uses_key_algorithm(self) -> None:
        key = Key.from_secret(SECRET, "HS512")
        token = jwt.encode(PAYLOAD, key, algorithm=None)

        assert jwt.get_unverified_header(token)["alg"] == "HS512"

    def test_explicit_matching_algorithm(self) -> None:
        key = Key.from_secret(SECRET, "HS512")
        token = jwt.encode(PAYLOAD, key, algorithm="HS512")

        assert jwt.decode(token, key) == PAYLOAD

    @pytest.mark.parametrize("algorithm", ["HS256", "HS384", "none", "RS256"])
    def test_explicit_different_algorithm_raises(self, algorithm: str) -> None:
        key = Key.from_secret(SECRET, "HS512")

        with pytest.raises(InvalidAlgorithmError):
            jwt.encode(PAYLOAD, key, algorithm=algorithm)

    def test_header_alg_different_from_key_raises(self) -> None:
        key = Key.from_secret(SECRET, "HS512")

        with pytest.raises(InvalidAlgorithmError):
            jwt.encode(PAYLOAD, key, headers={"alg": "HS256"})

    def test_jws_encode_and_detached_payload(self) -> None:
        key = Key.from_secret(SECRET)
        jws = PyJWS()
        token = jws.encode(b"hello", key, is_payload_detached=True)

        decoded = jws.decode_complete(token, key, detached_payload=b"hello")
        assert decoded["payload"] == b"hello"


class TestDecode:
    def test_algorithms_list_still_enforced(self) -> None:
        key = Key.from_secret(SECRET)
        token = jwt.encode(PAYLOAD, key)

        with pytest.raises(InvalidAlgorithmError):
            jwt.decode(token, key, algorithms=["HS512"])

    def test_token_with_other_hmac_alg_rejected(self) -> None:
        token = jwt.encode(PAYLOAD, Key.from_secret(SECRET, "HS512"), algorithm="HS512")
        key = Key.from_secret(SECRET, "HS256")

        with pytest.raises(InvalidAlgorithmError):
            jwt.decode(token, key)
        with pytest.raises(InvalidAlgorithmError):
            jwt.decode(token, key, algorithms=["HS256", "HS512"])

    def test_none_token_rejected(self) -> None:
        token = jwt.encode(PAYLOAD, "", algorithm="none")

        with pytest.raises(InvalidAlgorithmError):
            jwt.decode(token, Key.from_secret(SECRET), algorithms=["none", "HS256"])

    def test_decode_complete(self) -> None:
        key = Key.from_secret(SECRET)
        decoded = jwt.decode_complete(jwt.encode(PAYLOAD, key), key)

        assert decoded["payload"] == PAYLOAD
        assert decoded["header"]["alg"] == "HS256"

    def test_tampered_signature_rejected(self) -> None:
        key = Key.from_secret(SECRET)
        token = jwt.encode(PAYLOAD, Key.from_secret(SECRET[::-1]))

        with pytest.raises(jwt.InvalidSignatureError):
            jwt.decode(token, key)


class TestInstanceRegistry:
    """A Key respects algorithms disabled on a PyJWS/PyJWT instance."""

    @pytest.mark.parametrize("algorithms", [["HS256"], None])
    def test_decode_refuses_algorithm_disabled_on_instance(
        self, algorithms: list[str] | None
    ) -> None:
        key = Key.from_secret(SECRET)
        token = PyJWS().encode(b"payload", key)
        jws = PyJWS(algorithms=["RS256"])

        with pytest.raises(InvalidAlgorithmError, match="Algorithm not supported"):
            jws.decode(token, key, algorithms=algorithms)

    def test_decode_verifies_after_registering_algorithm(self) -> None:
        from jwt.algorithms import HMACAlgorithm

        key = Key.from_secret(SECRET)
        token = PyJWS().encode(b"payload", key)
        jws = PyJWS(algorithms=["RS256"])
        jws.register_algorithm("HS256", HMACAlgorithm(HMACAlgorithm.SHA256))

        assert jws.decode(token, key) == b"payload"

    def test_pyjwt_decode_refuses_algorithm_unregistered_on_instance(self) -> None:
        key = Key.from_secret(SECRET)
        token = jwt.encode(PAYLOAD, key)
        pyjwt = PyJWT()
        pyjwt._jws.unregister_algorithm("HS256")

        with pytest.raises(InvalidAlgorithmError, match="Algorithm not supported"):
            pyjwt.decode(token, key)

    def test_encode_refuses_algorithm_disabled_on_instance(self) -> None:
        jws = PyJWS(algorithms=["RS256"])

        with pytest.raises(NotImplementedError, match="Algorithm not supported"):
            with pytest.warns(RemovedInPyjwt3Warning):
                jws.encode(b"payload", SECRET, algorithm="HS256")
        with pytest.raises(NotImplementedError, match="Algorithm not supported"):
            jws.encode(b"payload", Key.from_secret(SECRET))

    def test_default_instances_unaffected(self) -> None:
        key = Key.from_secret(SECRET)

        assert jwt.decode(jwt.encode(PAYLOAD, key), key) == PAYLOAD


@crypto_required
class TestNoUnparsedAsymmetricKey:
    """No public path stores unparsed bytes for an asymmetric algorithm."""

    @pytest.mark.parametrize(("algorithm", "private_name"), ASYMMETRIC_CASES)
    def test_load_stores_a_cryptography_key(
        self, algorithm: str, private_name: str
    ) -> None:
        key = Key.load(_read(private_name), algorithm)

        assert not isinstance(key.prepared, (str, bytes))
        assert isinstance(
            key.prepared,
            (
                rsa.RSAPrivateKey,
                ec.EllipticCurvePrivateKey,
                ed25519.Ed25519PrivateKey,
            ),
        )

    @pytest.mark.parametrize("algorithm", ["RS256", "PS256", "ES256", "EdDSA"])
    def test_from_secret_refuses_asymmetric_algorithm(self, algorithm: str) -> None:
        with pytest.raises(InvalidKeyError):
            Key.from_secret(_read("testkey_rsa.priv"), algorithm)


class TestErrorsDoNotLeakKeyMaterial:
    """Swapped arguments put the secret or key where the algorithm goes."""

    SWAPPED = "my-secret-value"

    def test_from_secret_with_swapped_arguments(self) -> None:
        with pytest.raises(InvalidKeyError) as error:
            Key.from_secret("HS256", self.SWAPPED)

        assert self.SWAPPED not in str(error.value)
        assert "HS256" in str(error.value)

    def test_load_with_swapped_arguments(self) -> None:
        pem = "-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBg\n-----END PRIVATE KEY-----"
        with pytest.raises(InvalidKeyError) as error:
            Key.load("RS256", pem)

        assert "MIIEvQIBADANBg" not in str(error.value)

    @pytest.mark.parametrize("algorithm", ["RS256", "none"])
    def test_known_names_are_still_named(self, algorithm: str) -> None:
        with pytest.raises(InvalidKeyError, match=algorithm):
            Key.from_secret(SECRET, algorithm)

    def test_secret_that_is_not_utf8_text(self) -> None:
        with pytest.raises(InvalidKeyError) as error:
            Key.load("abc\ud800def", "HS256")

        assert error.value.__cause__ is None
        assert "\\ud800" not in str(error.value)


class TestFromSecretErrors:
    @pytest.mark.parametrize("algorithm", [["HS256"], b"HS256", None])
    def test_non_str_algorithm(self, algorithm: Any) -> None:
        with pytest.raises(InvalidKeyError):
            Key.from_secret(SECRET, algorithm)

    def test_str_secret_that_cannot_be_encoded(self) -> None:
        with pytest.raises(InvalidKeyError, match="UTF-8"):
            Key.from_secret("abc\ud800def")


class TestEncodeHeaderAlg:
    @pytest.mark.parametrize("alg", ["", None, 0, False])
    def test_falsy_header_alg_raises(self, alg: Any) -> None:
        key = Key.from_secret(SECRET)

        with pytest.raises(InvalidAlgorithmError):
            jwt.encode(PAYLOAD, key, headers={"alg": alg})

    def test_matching_header_alg(self) -> None:
        key = Key.from_secret(SECRET, "HS384")
        token = jwt.encode(PAYLOAD, key, headers={"alg": "HS384"})

        assert jwt.get_unverified_header(token)["alg"] == "HS384"


class TestInstanceAlgorithms:
    """Key.from_secret() and Key.load() take algorithms from a PyJWS or PyJWT
    instance when one is given."""

    @staticmethod
    def _jws_with_custom_hmac() -> PyJWS:
        from jwt.algorithms import HMACAlgorithm

        class CustomHMAC(HMACAlgorithm):
            pass

        jws = PyJWS()
        jws.register_algorithm("XH256", CustomHMAC(CustomHMAC.SHA256))
        return jws

    def test_from_secret_with_custom_hmac(self) -> None:
        jws = self._jws_with_custom_hmac()
        key = Key.from_secret(SECRET, "XH256", jws=jws)

        token = jws.encode(b"payload", key)

        assert key.algorithm_name == "XH256"
        assert type(key.Algorithm).__name__ == "CustomHMAC"
        assert jws.get_unverified_header(token)["alg"] == "XH256"
        assert jws.decode(token, key) == b"payload"

    def test_default_instance_refuses_custom_key(self) -> None:
        jws = self._jws_with_custom_hmac()
        key = Key.from_secret(SECRET, "XH256", jws=jws)

        with pytest.raises(InvalidAlgorithmError):
            PyJWS().decode(jws.encode(b"payload", key), key)

    def test_custom_name_needs_a_registration(self) -> None:
        with pytest.raises(InvalidKeyError, match="Unsupported algorithm"):
            Key.from_secret(SECRET, "XH256")

    def test_default_uses_module_level_registrations(self) -> None:
        from jwt.algorithms import HMACAlgorithm

        class CustomHMAC(HMACAlgorithm):
            pass

        jwt.register_algorithm("XH256", CustomHMAC(CustomHMAC.SHA256))
        try:
            key = Key.from_secret(SECRET, "XH256")
            loaded = Key.load(SECRET, "XH256")
            token = jwt.encode(PAYLOAD, key)

            assert type(key.Algorithm).__name__ == "CustomHMAC"
            assert jwt.decode(token, key) == PAYLOAD
            assert jwt.decode(token, loaded) == PAYLOAD
        finally:
            jwt.unregister_algorithm("XH256")

        with pytest.raises(InvalidKeyError, match="Unsupported algorithm"):
            Key.from_secret(SECRET, "XH256")

    def test_default_follows_a_module_level_replacement(self) -> None:
        from jwt.algorithms import HMACAlgorithm

        jwt.unregister_algorithm("HS256")
        jwt.register_algorithm("HS256", HMACAlgorithm(HMACAlgorithm.SHA512))
        try:
            key = Key.from_secret(SECRET)
            token = jwt.encode(PAYLOAD, key)

            assert jwt.decode(token, key) == PAYLOAD
            with pytest.raises(InvalidAlgorithmError, match="not the one"):
                PyJWS().decode(token, key)
        finally:
            jwt.unregister_algorithm("HS256")
            jwt.register_algorithm("HS256", HMACAlgorithm(HMACAlgorithm.SHA256))

        key = Key.from_secret(SECRET)
        assert jwt.decode(jwt.encode(PAYLOAD, key), key, ["HS256"]) == PAYLOAD

    def test_pyjwt_instance(self) -> None:
        from jwt.algorithms import HMACAlgorithm

        class CustomHMAC(HMACAlgorithm):
            pass

        pyjwt = PyJWT()
        pyjwt._jws.register_algorithm("XH256", CustomHMAC(CustomHMAC.SHA256))
        key = Key.load(SECRET, "XH256", jws=pyjwt)

        assert pyjwt.decode(pyjwt.encode(PAYLOAD, key), key) == PAYLOAD

    @crypto_required
    def test_load_with_custom_asymmetric(self) -> None:
        from jwt.algorithms import RSAAlgorithm

        class CustomRSA(RSAAlgorithm):
            pass

        jws = PyJWS()
        jws.register_algorithm("XR256", CustomRSA(CustomRSA.SHA256))
        private_key = Key.load(_read("testkey_rsa.priv"), "XR256", jws=jws)
        public_key = Key.load(_read("testkey_rsa.pub"), "XR256", jws=jws)

        token = jws.encode(b"payload", private_key)

        assert jws.decode(token, public_key) == b"payload"
        with pytest.raises(InvalidKeyError, match="HMAC"):
            Key.from_secret(SECRET, "XR256", jws=jws)

    def test_algorithm_disabled_on_the_instance(self) -> None:
        jws = PyJWS(algorithms=["HS512"])

        with pytest.raises(InvalidKeyError, match="Unsupported algorithm"):
            Key.from_secret(SECRET, "HS256", jws=jws)
        assert Key.from_secret(SECRET, "HS512", jws=jws).algorithm_name == "HS512"

    def test_unsupported_name_lists_the_instance_algorithms(self) -> None:
        jws = self._jws_with_custom_hmac()

        with pytest.raises(InvalidKeyError, match="XH256"):
            Key.load(SECRET, "nope", jws=jws)

    @staticmethod
    def _jws_with_sha512_as_hs256() -> PyJWS:
        from jwt.algorithms import HMACAlgorithm

        jws = PyJWS()
        jws.unregister_algorithm("HS256")
        jws.register_algorithm("HS256", HMACAlgorithm(HMACAlgorithm.SHA512))
        return jws

    def test_other_instance_refuses_a_key_for_a_different_algorithm(self) -> None:
        custom = self._jws_with_sha512_as_hs256()
        key = Key.from_secret(SECRET, "HS256", jws=custom)
        token = custom.encode(b"payload", key)

        with pytest.raises(InvalidAlgorithmError, match="not the one"):
            PyJWS().decode(token, key)
        with pytest.raises(InvalidAlgorithmError, match="not the one"):
            PyJWS().encode(b"payload", key)
        assert custom.decode(token, key) == b"payload"

    def test_instance_refuses_a_default_key_for_a_different_algorithm(self) -> None:
        custom = self._jws_with_sha512_as_hs256()
        key = Key.from_secret(SECRET)
        token = jwt.encode(PAYLOAD, key)

        with pytest.raises(InvalidAlgorithmError, match="not the one"):
            custom.decode(token, key)
        with pytest.raises(InvalidAlgorithmError, match="not the one"):
            custom.encode(b"payload", key)

    def test_instances_with_equal_algorithms_accept_each_others_keys(self) -> None:
        key = Key.from_secret(SECRET, jws=PyJWS())

        assert PyJWS().decode(PyJWS().encode(b"payload", key), key) == b"payload"
        assert jwt.decode(jwt.encode(PAYLOAD, key), key) == PAYLOAD

    @pytest.mark.parametrize("jws", [object(), "HS256", None])
    def test_jws_must_be_an_instance(self, jws: Any) -> None:
        if jws is None:
            assert Key.from_secret(SECRET, jws=jws).algorithm_name == "HS256"
            return
        with pytest.raises(TypeError, match="PyJWS or PyJWT"):
            Key.from_secret(SECRET, jws=jws)
        with pytest.raises(TypeError, match="PyJWS or PyJWT"):
            Key.load(SECRET, "HS256", jws=jws)
