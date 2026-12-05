"""ML-DSA (RFC 9964) support: algorithms, AKP JWKs, and JWS round trips."""

from __future__ import annotations

import json
from typing import Any

import pytest

import jwt
from jwt import PyJWK, PyJWKSet
from jwt.algorithms import has_mldsa, requires_cryptography
from jwt.api_jws import PyJWS
from jwt.exceptions import InvalidAlgorithmError, InvalidKeyError
from jwt.utils import base64url_decode, base64url_encode

from .utils import crypto_required, key_path, mldsa_required

if has_mldsa:
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from cryptography.hazmat.primitives.asymmetric.mldsa import (
        MLDSA44PrivateKey,
        MLDSA44PublicKey,
        MLDSA65PrivateKey,
        MLDSA65PublicKey,
        MLDSA87PrivateKey,
        MLDSA87PublicKey,
    )
    from cryptography.hazmat.primitives.serialization import (
        Encoding,
        NoEncryption,
        PrivateFormat,
        PublicFormat,
    )

    from jwt.algorithms import AllowedMLDSAPrivateKeys, MLDSAAlgorithm

    KEY_CLASSES: dict[str, tuple[type[Any], type[Any]]] = {
        "ML-DSA-44": (MLDSA44PrivateKey, MLDSA44PublicKey),
        "ML-DSA-65": (MLDSA65PrivateKey, MLDSA65PublicKey),
        "ML-DSA-87": (MLDSA87PrivateKey, MLDSA87PublicKey),
    }

ALGS = ["ML-DSA-44", "ML-DSA-65", "ML-DSA-87"]

# FIPS 204 Table 2, repeated in RFC 9964 Table 1.
SIZES = {
    "ML-DSA-44": (1312, 2420),
    "ML-DSA-65": (1952, 3309),
    "ML-DSA-87": (2592, 4627),
}

# The payload of every RFC 9964 Appendix A.1 JWS example.
RFC_PAYLOAD = b"It\xe2\x80\x99s a dangerous business, Frodo, going out your door."


def load_rfc_examples() -> dict[str, dict[str, Any]]:
    """RFC 9964 Appendix A.1 examples: an all-zeros-seed JWK and a JWS per alg."""
    with open(key_path("rfc9964_ml_dsa_jose_examples.json")) as f:
        examples: dict[str, dict[str, Any]] = json.load(f)
    return examples


def public_jwk(jwk: dict[str, Any]) -> dict[str, Any]:
    return {k: v for k, v in jwk.items() if k != "priv"}


def generate(alg: str) -> AllowedMLDSAPrivateKeys:
    key: AllowedMLDSAPrivateKeys = KEY_CLASSES[alg][0].generate()
    return key


@crypto_required
def test_mldsa_algorithms_require_cryptography() -> None:
    assert set(ALGS) <= requires_cryptography


@mldsa_required
class TestMLDSARFC9964Examples:
    @pytest.mark.parametrize("alg", ALGS)
    def test_rfc_jws_verifies_with_public_jwk(self, alg: str) -> None:
        example = load_rfc_examples()[alg]
        key = PyJWK(public_jwk(example["jwk"]))

        assert key.algorithm_name == alg
        assert PyJWS().decode(example["jws"], key, algorithms=[alg]) == RFC_PAYLOAD

    @pytest.mark.parametrize("alg", ALGS)
    def test_rfc_private_jwk_matches_public_key(self, alg: str) -> None:
        jwk = load_rfc_examples()[alg]["jwk"]
        key = MLDSAAlgorithm.from_jwk(jwk)

        assert isinstance(key, KEY_CLASSES[alg][0])
        assert key.private_bytes_raw() == bytes(32)
        assert key.public_key().public_bytes_raw() == base64url_decode(jwk["pub"])

    @pytest.mark.parametrize("alg", ALGS)
    def test_to_jwk_reproduces_rfc_jwk(self, alg: str) -> None:
        jwk = load_rfc_examples()[alg]["jwk"]
        key = MLDSAAlgorithm.from_jwk(jwk)
        expected = {k: v for k, v in jwk.items() if k != "kid"}

        assert isinstance(key, KEY_CLASSES[alg][0])
        assert MLDSAAlgorithm.to_jwk(key, as_dict=True) == expected
        assert MLDSAAlgorithm.to_jwk(key.public_key(), as_dict=True) == public_jwk(
            expected
        )

    @pytest.mark.parametrize("alg", ALGS)
    def test_rfc_jws_rejected_by_other_ml_dsa_algorithms(self, alg: str) -> None:
        example = load_rfc_examples()[alg]
        key = PyJWK(public_jwk(example["jwk"]))
        others = [a for a in ALGS if a != alg]

        with pytest.raises(InvalidAlgorithmError):
            PyJWS().decode(example["jws"], key, algorithms=others)


@mldsa_required
class TestMLDSAAlgorithm:
    def test_unknown_parameter_set_is_rejected(self) -> None:
        with pytest.raises(ValueError):
            MLDSAAlgorithm("ML-DSA-128")

    @pytest.mark.parametrize("alg", ALGS)
    def test_sign_and_verify(self, alg: str) -> None:
        algo = MLDSAAlgorithm(alg)
        private_key = algo.prepare_key(generate(alg))
        assert isinstance(private_key, KEY_CLASSES[alg][0])
        public_key = private_key.public_key()

        sig = algo.sign(b"hello", private_key)

        assert len(sig) == SIZES[alg][1]
        assert algo.verify(b"hello", public_key, sig)
        assert algo.verify(b"hello", private_key, sig)
        assert not algo.verify(b"hellp", public_key, sig)
        assert not algo.verify(b"hello", public_key, sig[:-1] + bytes([sig[-1] ^ 1]))
        assert not algo.verify(b"hello", public_key, sig[:100])
        assert not algo.verify(b"hello", public_key, b"")

    @pytest.mark.parametrize("alg", ALGS)
    def test_verify_does_not_use_a_context_string(self, alg: str) -> None:
        # RFC 9964 Section 5: the ctx parameter MUST be the empty string.
        algo = MLDSAAlgorithm(alg)
        private_key = generate(alg)
        with_ctx = private_key.sign(b"hello", b"jwt")

        assert not algo.verify(b"hello", private_key.public_key(), with_ctx)
        private_key.public_key().verify(algo.sign(b"hello", private_key), b"hello")

    @pytest.mark.parametrize("alg", ALGS)
    def test_prepare_key_is_idempotent(self, alg: str) -> None:
        algo = MLDSAAlgorithm(alg)
        private_key = generate(alg)

        assert algo.prepare_key(private_key) is private_key
        assert algo.prepare_key(private_key.public_key()) is not None

    @pytest.mark.parametrize("alg", ALGS)
    @pytest.mark.parametrize("as_bytes", [True, False])
    def test_prepare_key_loads_pem(self, alg: str, as_bytes: bool) -> None:
        algo = MLDSAAlgorithm(alg)
        private_key = generate(alg)
        private_pem = private_key.private_bytes(
            Encoding.PEM, PrivateFormat.PKCS8, NoEncryption()
        )
        public_pem = private_key.public_key().public_bytes(
            Encoding.PEM, PublicFormat.SubjectPublicKeyInfo
        )

        loaded_private = algo.prepare_key(
            private_pem if as_bytes else private_pem.decode()
        )
        loaded_public = algo.prepare_key(
            public_pem if as_bytes else public_pem.decode()
        )

        assert isinstance(loaded_private, KEY_CLASSES[alg][0])
        assert isinstance(loaded_public, KEY_CLASSES[alg][1])
        sig = algo.sign(b"hello", loaded_private)
        assert algo.verify(b"hello", loaded_public, sig)

    @pytest.mark.parametrize("alg", ALGS)
    def test_prepare_key_rejects_other_parameter_sets(self, alg: str) -> None:
        for other in ALGS:
            if other == alg:
                continue
            other_key = generate(other)
            other_pem = other_key.public_key().public_bytes(
                Encoding.PEM, PublicFormat.SubjectPublicKeyInfo
            )
            algo = MLDSAAlgorithm(alg)

            with pytest.raises(InvalidKeyError, match=f"is an {other} key"):
                algo.prepare_key(other_key)
            with pytest.raises(InvalidKeyError, match=f"is an {other} key"):
                algo.prepare_key(other_key.public_key())
            with pytest.raises(InvalidKeyError, match=f"is an {other} key"):
                algo.prepare_key(other_pem)

    def test_prepare_key_rejects_other_key_types(self) -> None:
        algo = MLDSAAlgorithm("ML-DSA-44")
        ed_key = Ed25519PrivateKey.generate()
        ed_pem = ed_key.private_bytes(Encoding.PEM, PrivateFormat.PKCS8, NoEncryption())

        with pytest.raises(InvalidKeyError):
            algo.prepare_key(ed_key)  # type: ignore[arg-type,unused-ignore]
        with pytest.raises(InvalidKeyError):
            algo.prepare_key(ed_pem)
        with pytest.raises(InvalidKeyError, match="Not a public or private key"):
            algo.prepare_key("not a key")
        with pytest.raises(InvalidKeyError, match="Invalid ML-DSA key"):
            algo.prepare_key(
                "-----BEGIN PUBLIC KEY-----\nAAAA\n-----END PUBLIC KEY-----\n"
            )
        # A SubjectPublicKeyInfo with the unknown algorithm OID 1.2.3.4.
        with pytest.raises(InvalidKeyError, match="Unsupported ML-DSA key"):
            algo.prepare_key(
                "-----BEGIN PUBLIC KEY-----\n"
                "MAswBQYDKgMEAwIAAA==\n"
                "-----END PUBLIC KEY-----\n"
            )

    @pytest.mark.parametrize("alg", ALGS)
    @pytest.mark.parametrize("as_dict", [False, True])
    def test_to_jwk_works_with_from_jwk(self, alg: str, as_dict: bool) -> None:
        private_key = generate(alg)
        public_key = private_key.public_key()

        private_jwk: dict[str, Any] | str
        public_jwk_: dict[str, Any] | str
        if as_dict:
            private_jwk = MLDSAAlgorithm.to_jwk(private_key, as_dict=True)
            public_jwk_ = MLDSAAlgorithm.to_jwk(public_key, as_dict=True)
        else:
            private_jwk = MLDSAAlgorithm.to_jwk(private_key, as_dict=False)
            public_jwk_ = MLDSAAlgorithm.to_jwk(public_key, as_dict=False)
        private_obj = (
            private_jwk if isinstance(private_jwk, dict) else json.loads(private_jwk)
        )
        public_obj = (
            public_jwk_ if isinstance(public_jwk_, dict) else json.loads(public_jwk_)
        )

        assert private_obj["kty"] == public_obj["kty"] == "AKP"
        assert private_obj["alg"] == public_obj["alg"] == alg
        assert len(base64url_decode(private_obj["priv"])) == 32
        assert len(base64url_decode(public_obj["pub"])) == SIZES[alg][0]
        assert "priv" not in public_obj

        loaded_private = MLDSAAlgorithm.from_jwk(private_jwk)
        loaded_public = MLDSAAlgorithm.from_jwk(public_jwk_)
        assert isinstance(loaded_private, KEY_CLASSES[alg][0])
        assert isinstance(loaded_public, KEY_CLASSES[alg][1])
        assert loaded_private.private_bytes_raw() == private_key.private_bytes_raw()
        assert loaded_public.public_bytes_raw() == public_key.public_bytes_raw()

    def test_to_jwk_rejects_other_keys(self) -> None:
        with pytest.raises(InvalidKeyError):
            MLDSAAlgorithm.to_jwk(Ed25519PrivateKey.generate())  # type: ignore[call-overload,unused-ignore]


@mldsa_required
class TestMLDSAFromJWK:
    @staticmethod
    def jwk(alg: str = "ML-DSA-44") -> dict[str, Any]:
        jwk: dict[str, Any] = dict(load_rfc_examples()[alg]["jwk"])
        return jwk

    def test_rejects_invalid_json(self) -> None:
        with pytest.raises(InvalidKeyError, match="not valid JSON"):
            MLDSAAlgorithm.from_jwk("{not json")
        with pytest.raises(InvalidKeyError, match="not valid JSON"):
            MLDSAAlgorithm.from_jwk(42)  # type: ignore[arg-type]

    def test_rejects_other_key_types(self) -> None:
        jwk = self.jwk()
        jwk["kty"] = "OKP"
        with pytest.raises(InvalidKeyError, match="Not an Algorithm Key Pair"):
            MLDSAAlgorithm.from_jwk(jwk)

    @pytest.mark.parametrize(
        "alg", [None, "EdDSA", "ML-DSA-128", "ml-dsa-44", ["ML-DSA-44"], 44]
    )
    def test_rejects_missing_or_unknown_alg(self, alg: object) -> None:
        jwk = self.jwk()
        if alg is None:
            del jwk["alg"]
        else:
            jwk["alg"] = alg
        with pytest.raises(InvalidKeyError, match="Unsupported AKP key alg"):
            MLDSAAlgorithm.from_jwk(jwk)

    def test_rejects_missing_pub(self) -> None:
        jwk = self.jwk()
        del jwk["pub"]
        with pytest.raises(InvalidKeyError, match='"pub"'):
            MLDSAAlgorithm.from_jwk(jwk)

    @pytest.mark.parametrize("length", [0, 31, 33, 64, 2560])
    def test_rejects_priv_that_is_not_a_32_byte_seed(self, length: int) -> None:
        # RFC 9964 Section 7.3: the seed length check MUST be performed. This
        # also refuses the 2560-byte expanded private key form.
        jwk = self.jwk()
        jwk["priv"] = base64url_encode(bytes(length)).decode()
        with pytest.raises(InvalidKeyError, match="32-byte seed"):
            MLDSAAlgorithm.from_jwk(jwk)

    def test_rejects_pub_that_does_not_match_priv(self) -> None:
        # RFC 9964 Section 7.4: mismatched AKP parameters.
        jwk = self.jwk()
        jwk["priv"] = base64url_encode(b"\x01" * 32).decode()
        with pytest.raises(InvalidKeyError, match="does not match"):
            MLDSAAlgorithm.from_jwk(jwk)

    def test_rejects_pub_from_another_parameter_set(self) -> None:
        jwk = self.jwk("ML-DSA-44")
        jwk["pub"] = self.jwk("ML-DSA-65")["pub"]
        with pytest.raises(InvalidKeyError, match="Invalid key parameter"):
            MLDSAAlgorithm.from_jwk(public_jwk(jwk))
        with pytest.raises(InvalidKeyError):
            MLDSAAlgorithm.from_jwk(jwk)

    @pytest.mark.parametrize("member", ["pub", "priv"])
    def test_rejects_invalid_base64url(self, member: str) -> None:
        jwk = self.jwk()
        jwk[member] = "a"
        with pytest.raises(InvalidKeyError, match="Invalid key parameter"):
            MLDSAAlgorithm.from_jwk(jwk)


@mldsa_required
class TestMLDSAWithPyJWT:
    @pytest.mark.parametrize("alg", ALGS)
    def test_encode_decode_with_key_objects(self, alg: str) -> None:
        private_key = generate(alg)
        token = jwt.encode({"sub": "agent"}, private_key, algorithm=alg)

        header = jwt.get_unverified_header(token)
        assert header == {"alg": alg, "typ": "JWT"}
        assert jwt.decode(token, private_key.public_key(), algorithms=[alg]) == {
            "sub": "agent"
        }

    @pytest.mark.parametrize("alg", ALGS)
    def test_encode_decode_with_pyjwk(self, alg: str) -> None:
        private_key = generate(alg)
        signing_key = PyJWK(MLDSAAlgorithm.to_jwk(private_key, as_dict=True))
        verifying_key = PyJWK(
            MLDSAAlgorithm.to_jwk(private_key.public_key(), as_dict=True)
        )

        token = jwt.encode({"sub": "agent"}, signing_key)

        assert jwt.get_unverified_header(token)["alg"] == alg
        assert jwt.decode(token, verifying_key) == {"sub": "agent"}

    def test_decode_rejects_token_signed_by_another_key(self) -> None:
        token = jwt.encode(
            {"sub": "agent"}, generate("ML-DSA-44"), algorithm="ML-DSA-44"
        )
        with pytest.raises(jwt.InvalidSignatureError):
            jwt.decode(
                token, generate("ML-DSA-44").public_key(), algorithms=["ML-DSA-44"]
            )

    def test_decode_rejects_key_from_another_parameter_set(self) -> None:
        token = jwt.encode(
            {"sub": "agent"}, generate("ML-DSA-44"), algorithm="ML-DSA-44"
        )
        with pytest.raises(InvalidKeyError):
            jwt.decode(
                token, generate("ML-DSA-65").public_key(), algorithms=["ML-DSA-44"]
            )

    def test_pyjwk_with_mismatched_algorithm_cannot_sign_or_verify(self) -> None:
        jwk = load_rfc_examples()["ML-DSA-44"]["jwk"]
        key = PyJWK(jwk, algorithm="ML-DSA-65")
        token = jwt.encode(
            {"sub": "agent"}, generate("ML-DSA-65"), algorithm="ML-DSA-65"
        )

        with pytest.raises(InvalidKeyError, match="is an ML-DSA-44 key"):
            jwt.encode({"sub": "agent"}, key)
        with pytest.raises(InvalidKeyError, match="is an ML-DSA-44 key"):
            jwt.decode(token, key)

    def test_pyjwk_requires_alg_for_akp_keys(self) -> None:
        jwk = public_jwk(load_rfc_examples()["ML-DSA-44"]["jwk"])
        del jwk["alg"]
        with pytest.raises(InvalidKeyError, match="alg is not found"):
            PyJWK(jwk)

    def test_jwk_set_with_ml_dsa_and_other_keys(self) -> None:
        examples = load_rfc_examples()
        with open(key_path("jwk_okp_pub_Ed25519.json")) as f:
            okp = json.load(f)
        jwks = PyJWKSet.from_dict(
            {"keys": [public_jwk(examples[alg]["jwk"]) for alg in ALGS] + [okp]}
        )

        assert [k.algorithm_name for k in jwks.keys] == ALGS + ["EdDSA"]
        for alg in ALGS:
            kid = examples[alg]["jwk"]["kid"]
            assert jwks[kid].key_type == "AKP"
            assert (
                PyJWS().decode(examples[alg]["jws"], jwks[kid], algorithms=[alg])
                == RFC_PAYLOAD
            )


@crypto_required
def test_jwk_set_skips_ml_dsa_keys_without_backend_support(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # Without ML-DSA support, AKP keys are skipped like other unusable keys
    # instead of making the whole set fail.
    monkeypatch.setattr("jwt.algorithms.has_mldsa", False)
    examples = load_rfc_examples()
    with open(key_path("jwk_okp_pub_Ed25519.json")) as f:
        okp = json.load(f)

    jwks = PyJWKSet.from_dict({"keys": [public_jwk(examples["ML-DSA-44"]["jwk"]), okp]})

    assert [k.algorithm_name for k in jwks.keys] == ["EdDSA"]
