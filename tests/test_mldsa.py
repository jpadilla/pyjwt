"""Tests for ML-DSA (FIPS 204) as profiled for JOSE by RFC 9964."""

from __future__ import annotations

import json
from typing import Any

import pytest

import jwt
from jwt.algorithms import get_default_algorithms, has_mldsa
from jwt.api_jwk import PyJWK
from jwt.exceptions import (
    InvalidAlgorithmError,
    InvalidKeyError,
    InvalidSignatureError,
    PyJWKError,
)
from jwt.utils import base64url_decode, base64url_encode

if has_mldsa:
    from cryptography.exceptions import UnsupportedAlgorithm
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import ec, mldsa, rsa


if has_mldsa:
    ALGORITHMS: list[tuple[str, Any, int]] = [
        ("ML-DSA-44", mldsa.MLDSA44PrivateKey, 1312),
        ("ML-DSA-65", mldsa.MLDSA65PrivateKey, 1952),
        ("ML-DSA-87", mldsa.MLDSA87PrivateKey, 2592),
    ]
else:  # pragma: no cover - the whole module is skipped
    ALGORITHMS = []


def _ml_dsa_supported() -> bool:
    if not has_mldsa:
        return False
    try:
        mldsa.MLDSA44PrivateKey.generate()
    except UnsupportedAlgorithm:  # pragma: no cover - backend dependent
        return False
    return True


pytestmark = pytest.mark.skipif(
    not _ml_dsa_supported(),
    reason="Requires cryptography>=47 with ML-DSA support",
)


def pem_pair(key: Any) -> tuple[bytes, bytes]:
    private_pem = key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    public_pem = key.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    return private_pem, public_pem


@pytest.mark.parametrize(("algorithm", "key_cls", "_size"), ALGORITHMS)
def test_algorithms_are_registered(algorithm: str, key_cls: Any, _size: int) -> None:
    assert algorithm in get_default_algorithms()
    assert algorithm in jwt.algorithms.requires_cryptography


@pytest.mark.parametrize(("algorithm", "key_cls", "_size"), ALGORITHMS)
def test_encode_decode_with_key_objects(
    algorithm: str, key_cls: Any, _size: int
) -> None:
    key = key_cls.generate()

    token = jwt.encode({"sub": "abc"}, key, algorithm=algorithm)

    assert jwt.decode(token, key.public_key(), algorithms=[algorithm]) == {"sub": "abc"}
    # Verification also accepts the private key and derives the public one.
    assert jwt.decode(token, key, algorithms=[algorithm]) == {"sub": "abc"}


@pytest.mark.parametrize(("algorithm", "key_cls", "_size"), ALGORITHMS)
def test_encode_decode_with_pem_keys(algorithm: str, key_cls: Any, _size: int) -> None:
    key = key_cls.generate()
    private_pem, public_pem = pem_pair(key)

    token = jwt.encode({"sub": "pem"}, private_pem, algorithm=algorithm)

    assert jwt.decode(token, public_pem, algorithms=[algorithm]) == {"sub": "pem"}


@pytest.mark.parametrize(("algorithm", "key_cls", "_size"), ALGORITHMS)
def test_encode_decode_with_der_keys(algorithm: str, key_cls: Any, _size: int) -> None:
    key = key_cls.generate()
    private_der = key.private_bytes(
        encoding=serialization.Encoding.DER,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    public_der = key.public_key().public_bytes(
        encoding=serialization.Encoding.DER,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )

    token = jwt.encode({"sub": "der"}, private_der, algorithm=algorithm)

    assert jwt.decode(token, public_der, algorithms=[algorithm]) == {"sub": "der"}


@pytest.mark.parametrize(("algorithm", "key_cls", "_size"), ALGORITHMS)
def test_tampered_payload_is_rejected(algorithm: str, key_cls: Any, _size: int) -> None:
    key = key_cls.generate()
    token = jwt.encode({"sub": "abc"}, key, algorithm=algorithm)
    header, _payload, signature = token.split(".")

    tampered = ".".join(
        [header, base64url_encode(b'{"sub":"attacker"}').decode(), signature]
    )

    with pytest.raises(InvalidSignatureError):
        jwt.decode(tampered, key.public_key(), algorithms=[algorithm])


@pytest.mark.parametrize(("algorithm", "key_cls", "_size"), ALGORITHMS)
def test_signature_from_other_key_is_rejected(
    algorithm: str, key_cls: Any, _size: int
) -> None:
    key = key_cls.generate()
    other_key = key_cls.generate()
    token = jwt.encode({"sub": "abc"}, key, algorithm=algorithm)

    with pytest.raises(InvalidSignatureError):
        jwt.decode(token, other_key.public_key(), algorithms=[algorithm])


def test_token_alg_cannot_be_substituted() -> None:
    key44 = mldsa.MLDSA44PrivateKey.generate()
    key65 = mldsa.MLDSA65PrivateKey.generate()
    token = jwt.encode({"sub": "abc"}, key44, algorithm="ML-DSA-44")

    with pytest.raises(InvalidAlgorithmError):
        jwt.decode(token, key65.public_key(), algorithms=["ML-DSA-65"])

    with pytest.raises(InvalidKeyError):
        # The header picks ML-DSA-44, but the supplied key is a ML-DSA-65 key.
        jwt.decode(
            token,
            key65.public_key(),
            algorithms=["ML-DSA-44", "ML-DSA-65"],
        )


@pytest.mark.parametrize(("algorithm", "key_cls", "public_key_size"), ALGORITHMS)
def test_token_matches_rfc9964_profile(
    algorithm: str, key_cls: Any, public_key_size: int
) -> None:
    key = key_cls.generate()
    token = jwt.encode({"sub": "abc"}, key, algorithm=algorithm)
    header, _payload, signature = token.split(".")

    assert json.loads(base64url_decode(header)) == {"alg": algorithm, "typ": "JWT"}
    signature_bytes = base64url_decode(signature)
    assert len(signature_bytes) in {2420, 3309, 4627}

    # The JWS signing input is passed to ML-DSA verbatim, with the empty
    # context string mandated by RFC 9964.
    signing_input, _signature = token.rsplit(".", 1)
    key.public_key().verify(signature_bytes, signing_input.encode("ascii"))


@pytest.mark.parametrize(("algorithm", "key_cls", "public_key_size"), ALGORITHMS)
def test_jwk_roundtrip(algorithm: str, key_cls: Any, public_key_size: int) -> None:
    key = key_cls.generate()
    algo = get_default_algorithms()[algorithm]

    private_jwk = algo.to_jwk(key, as_dict=True)
    assert private_jwk["kty"] == "AKP"
    assert private_jwk["alg"] == algorithm
    assert len(base64url_decode(private_jwk["pub"])) == public_key_size
    assert len(base64url_decode(private_jwk["priv"])) == 32

    loaded_private = algo.from_jwk(private_jwk)
    assert isinstance(loaded_private, key_cls)
    assert loaded_private.private_bytes_raw() == key.private_bytes_raw()

    public_jwk = algo.to_jwk(key.public_key(), as_dict=True)
    assert "priv" not in public_jwk
    assert len(base64url_decode(public_jwk["pub"])) == public_key_size
    loaded_public = algo.from_jwk(json.dumps(public_jwk))
    assert not isinstance(loaded_public, key_cls)


@pytest.mark.parametrize(("algorithm", "key_cls", "_size"), ALGORITHMS)
def test_pyjwk_encodes_and_decodes(algorithm: str, key_cls: Any, _size: int) -> None:
    key = key_cls.generate()
    algo = get_default_algorithms()[algorithm]

    private_jwk = PyJWK.from_dict(algo.to_jwk(key, as_dict=True))
    public_jwk = PyJWK.from_dict(algo.to_jwk(key.public_key(), as_dict=True))

    assert private_jwk.key_type == "AKP"
    assert private_jwk.algorithm_name == algorithm
    assert public_jwk.algorithm_name == algorithm

    token = jwt.encode({"sub": "jwk"}, private_jwk, algorithm=algorithm)

    assert jwt.decode(token, public_jwk) == {"sub": "jwk"}
    assert jwt.decode(token, public_jwk, algorithms=[algorithm]) == {"sub": "jwk"}


def test_pyjwk_requires_alg_for_akp() -> None:
    key = mldsa.MLDSA44PrivateKey.generate()
    jwk = get_default_algorithms()["ML-DSA-44"].to_jwk(key, as_dict=True)
    del jwk["alg"]

    with pytest.raises(InvalidKeyError, match='must have an "alg"'):
        PyJWK.from_dict(jwk)


def test_pyjwk_rejects_mismatched_algorithm() -> None:
    key = mldsa.MLDSA44PrivateKey.generate()
    jwk = get_default_algorithms()["ML-DSA-44"].to_jwk(key, as_dict=True)

    with pytest.raises(InvalidKeyError, match="does not match"):
        PyJWK.from_dict(jwk, algorithm="ML-DSA-65")


def test_pyjwk_rejects_unknown_akp_algorithm() -> None:
    key = mldsa.MLDSA44PrivateKey.generate()
    jwk = get_default_algorithms()["ML-DSA-44"].to_jwk(key, as_dict=True)
    jwk["alg"] = "ML-DSA-99"

    with pytest.raises(PyJWKError, match="ML-DSA-99"):
        PyJWK.from_dict(jwk)


def test_from_jwk_rejects_malformed_input() -> None:
    key = mldsa.MLDSA44PrivateKey.generate()
    algo = get_default_algorithms()["ML-DSA-44"]
    valid = algo.to_jwk(key, as_dict=True)

    wrong_kty = dict(valid, kty="OKP")
    missing_alg = {k: v for k, v in valid.items() if k != "alg"}
    missing_pub = {k: v for k, v in valid.items() if k != "pub"}
    short_pub = dict(valid, pub=base64url_encode(b"short").decode())
    short_priv = dict(valid, priv=base64url_encode(b"\x00" * 31).decode())

    other_key = mldsa.MLDSA44PrivateKey.generate()
    mismatched = dict(
        valid,
        pub=base64url_encode(other_key.public_key().public_bytes_raw()).decode(),
    )

    for jwk in (
        wrong_kty,
        missing_alg,
        missing_pub,
        short_pub,
        short_priv,
        mismatched,
    ):
        with pytest.raises(InvalidKeyError):
            algo.from_jwk(jwk)

    with pytest.raises(InvalidKeyError, match="not valid JSON"):
        algo.from_jwk("{not json")
    with pytest.raises(InvalidKeyError):
        algo.from_jwk({"kty": "AKP", "alg": "ML-DSA-44", "pub": 42})


def test_prepare_key_rejects_encrypted_private_key() -> None:
    key = mldsa.MLDSA65PrivateKey.generate()
    encrypted_pem = key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.BestAvailableEncryption(b"password"),
    )
    algo = get_default_algorithms()["ML-DSA-65"]

    with pytest.raises(InvalidKeyError, match="Could not load"):
        algo.prepare_key(encrypted_pem)


def test_pyjwk_algorithm_is_used_when_encoding() -> None:
    key = mldsa.MLDSA44PrivateKey.generate()
    private_jwk = PyJWK.from_dict(
        get_default_algorithms()["ML-DSA-44"].to_jwk(key, as_dict=True)
    )

    token = jwt.encode({"sub": "abc"}, private_jwk)

    assert jwt.get_unverified_header(token)["alg"] == "ML-DSA-44"
    assert jwt.decode(
        token, private_jwk.key.public_key(), algorithms=["ML-DSA-44"]
    ) == {"sub": "abc"}


def test_prepare_key_rejects_other_parameter_sets() -> None:
    algo = get_default_algorithms()["ML-DSA-44"]
    key65 = mldsa.MLDSA65PrivateKey.generate()

    with pytest.raises(InvalidKeyError):
        algo.prepare_key(key65)
    with pytest.raises(InvalidKeyError):
        algo.prepare_key(key65.public_key())


def test_prepare_key_rejects_other_key_types() -> None:
    algo = get_default_algorithms()["ML-DSA-44"]
    ec_key = ec.generate_private_key(ec.SECP256R1())
    rsa_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)

    for key in (ec_key, rsa_key, ec_key.public_key()):
        with pytest.raises(InvalidKeyError):
            algo.prepare_key(key)

    with pytest.raises(InvalidKeyError, match="Could not load"):
        algo.prepare_key(b"not a key")


def test_sign_requires_a_private_key() -> None:
    key = mldsa.MLDSA44PrivateKey.generate()
    algo = get_default_algorithms()["ML-DSA-44"]

    with pytest.raises(InvalidKeyError, match="private key"):
        algo.sign(b"message", key.public_key())


def test_verify_accepts_a_private_key() -> None:
    key = mldsa.MLDSA44PrivateKey.generate()
    algo = get_default_algorithms()["ML-DSA-44"]
    signature = algo.sign(b"message", key)

    assert algo.verify(b"message", key, signature)
    assert not algo.verify(b"message\x00", key, signature)


def test_to_jwk_rejects_other_key_types() -> None:
    algo = get_default_algorithms()["ML-DSA-44"]
    ec_key = ec.generate_private_key(ec.SECP256R1())

    with pytest.raises(InvalidKeyError):
        algo.to_jwk(ec_key)


def test_check_key_length_is_not_applicable() -> None:
    algo = get_default_algorithms()["ML-DSA-44"]
    key = mldsa.MLDSA44PrivateKey.generate()

    assert algo.check_key_length(key) is None


def test_ml_dsa_key_is_rejected_as_hmac_secret() -> None:
    key = mldsa.MLDSA44PrivateKey.generate()
    token = jwt.encode({"sub": "abc"}, key, algorithm="ML-DSA-44")

    with pytest.raises(InvalidKeyError):
        jwt.decode(token, "not-a-key", algorithms=["ML-DSA-44"])
