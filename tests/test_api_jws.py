import json
import pickle
import warnings
from collections import deque
from collections.abc import Callable, Iterator
from decimal import Decimal
from typing import Any, Optional, cast
from unittest import mock

import pytest

from jwt import Key, api_jws
from jwt.algorithms import HMACAlgorithm, NoneAlgorithm, has_crypto
from jwt.api_jwk import PyJWK
from jwt.api_jws import PyJWS
from jwt.api_jwt import PyJWT
from jwt.exceptions import (
    DecodeError,
    InvalidAlgorithmError,
    InvalidKeyError,
    InvalidSignatureError,
    InvalidTokenError,
)
from jwt.utils import base64url_decode, base64url_encode
from jwt.warnings import (
    InsecureAlgorithmsWarning,
    InsecureKeyLengthWarning,
    RemovedInPyjwt3Warning,
)

from .utils import (
    KeyCreatingMapping,
    crypto_required,
    key_path,
    no_crypto_required,
    not_string_like,
    recording_collections,
    string_like,
)

try:
    from cryptography.hazmat.primitives.serialization import (
        load_pem_private_key,
        load_pem_public_key,
        load_ssh_public_key,
    )
    from cryptography.hazmat.primitives.asymmetric.ec import (
        EllipticCurvePrivateKey,
        EllipticCurvePublicKey,
    )
    from cryptography.hazmat.primitives.asymmetric.rsa import (
        RSAPrivateKey,
        RSAPublicKey,
    )
except ModuleNotFoundError:
    pass


HS256_SECRET = Key.from_secret("secret", "HS256")


def load_key(filename: str, algorithm: str) -> Key:
    with open(key_path(filename)) as keyfile:
        return Key.load(keyfile.read(), algorithm)


def raw_key_warning() -> Any:
    """Expect the deprecation warning for a key that is not a Key or PyJWK."""
    return pytest.warns(RemovedInPyjwt3Warning, match="not a jwt.Key or PyJWK")


def str_algorithms_warning() -> Any:
    """Expect the deprecation warning for algorithms given as a str."""
    return pytest.warns(RemovedInPyjwt3Warning, match="not a str")


@pytest.fixture
def jws() -> PyJWS:
    return PyJWS()


@pytest.fixture
def payload() -> bytes:
    """Creates a sample jws claimset for use as a payload during tests"""
    return b"hello world"


class TestJWS:
    def test_register_algo_does_not_allow_duplicate_registration(
        self, jws: PyJWS
    ) -> None:
        jws.register_algorithm("AAA", NoneAlgorithm())

        with pytest.raises(ValueError):
            jws.register_algorithm("AAA", NoneAlgorithm())

    def test_register_algo_rejects_non_algorithm_obj(self, jws: PyJWS) -> None:
        with pytest.raises(TypeError):
            jws.register_algorithm(
                "AAA123",
                {},  # type: ignore[arg-type]
            )

    def test_unregister_algo_removes_algorithm(self, jws: PyJWS) -> None:
        supported = jws.get_algorithms()
        assert "none" in supported
        assert "HS256" in supported

        jws.unregister_algorithm("HS256")

        supported = jws.get_algorithms()
        assert "HS256" not in supported

    def test_unregister_algo_throws_error_if_not_registered(self, jws: PyJWS) -> None:
        with pytest.raises(KeyError):
            jws.unregister_algorithm("AAA")

    def test_algo_parameter_removes_alg_from_algorithms_list(self, jws: PyJWS) -> None:
        assert "none" in jws.get_algorithms()
        assert "HS256" in jws.get_algorithms()

        jws = PyJWS(algorithms=["HS256"])
        assert "none" not in jws.get_algorithms()
        assert "HS256" in jws.get_algorithms()

    def test_override_options(self) -> None:
        jws = PyJWS(options={"verify_signature": False})

        assert not jws.options["verify_signature"]

    def test_non_object_options_dont_persist(self, jws: PyJWS, payload: bytes) -> None:
        token = jws.encode(payload, HS256_SECRET)

        jws.decode(token, HS256_SECRET, options={"verify_signature": False})

        assert jws.options["verify_signature"]

    def test_options_must_be_dict(self) -> None:
        pytest.raises(TypeError, PyJWS, options=object())
        pytest.raises((TypeError, ValueError), PyJWS, options=("something"))

    def test_encode_decode(self, jws: PyJWS, payload: bytes) -> None:
        secret = HS256_SECRET
        jws_message = jws.encode(payload, secret, algorithm="HS256")
        decoded_payload = jws.decode(jws_message, secret, algorithms=["HS256"])

        assert decoded_payload == payload

    def test_decode_fails_when_alg_is_not_on_method_algorithms_param(
        self, jws: PyJWS, payload: bytes
    ) -> None:
        secret = HS256_SECRET
        jws_token = jws.encode(payload, secret, algorithm="HS256")
        jws.decode(jws_token, secret, algorithms=["HS256"])

        with pytest.raises(InvalidAlgorithmError):
            jws.decode(jws_token, secret, algorithms=["HS384"])

    def test_decode_works_with_unicode_token(self, jws: PyJWS) -> None:
        secret = HS256_SECRET
        unicode_jws = (
            "eyJhbGciOiAiSFMyNTYiLCAidHlwIjogIkpXVCJ9"
            ".eyJoZWxsbyI6ICJ3b3JsZCJ9"
            ".tvagLDLoaiJKxOKqpBXSEGy7SYSifZhjntgm9ctpyj8"
        )

        jws.decode(unicode_jws, secret, algorithms=["HS256"])

    def test_decode_missing_segments_throws_exception(self, jws: PyJWS) -> None:
        secret = HS256_SECRET
        example_jws = "eyJhbGciOiAiSFMyNTYiLCAidHlwIjogIkpXVCJ9.eyJoZWxsbyI6ICJ3b3JsZCJ9"  # Missing segment

        with pytest.raises(DecodeError) as context:
            jws.decode(example_jws, secret, algorithms=["HS256"])

        exception = context.value
        assert str(exception) == "Not enough segments"

    def test_decode_invalid_token_type_is_none(self, jws: PyJWS) -> None:
        example_jws = None
        example_secret = HS256_SECRET

        with pytest.raises(DecodeError) as context:
            jws.decode(
                example_jws,  # type: ignore[arg-type]
                example_secret,
                algorithms=["HS256"],
            )

        exception = context.value
        assert "Invalid token type" in str(exception)

    def test_decode_invalid_token_type_is_int(self, jws: PyJWS) -> None:
        example_jws = 123
        example_secret = HS256_SECRET

        with pytest.raises(DecodeError) as context:
            jws.decode(
                example_jws,  # type: ignore[arg-type]
                example_secret,
                algorithms=["HS256"],
            )

        exception = context.value
        assert "Invalid token type" in str(exception)

    def test_decode_with_non_mapping_header_throws_exception(self, jws: PyJWS) -> None:
        secret = HS256_SECRET
        example_jws = (
            "MQ"  # == 1
            ".eyJoZWxsbyI6ICJ3b3JsZCJ9"
            ".tvagLDLoaiJKxOKqpBXSEGy7SYSifZhjntgm9ctpyj8"
        )

        with pytest.raises(DecodeError) as context:
            jws.decode(example_jws, secret, algorithms=["HS256"])

        exception = context.value
        assert str(exception) == "Invalid header string: must be a json object"

    def test_encode_default_algorithm(self, jws: PyJWS, payload: bytes) -> None:
        key = HS256_SECRET
        msg = jws.encode(payload, key)
        decoded = jws.decode_complete(msg, key, algorithms=["HS256"])
        assert decoded == {
            "header": {"alg": "HS256", "typ": "JWT"},
            "payload": payload,
            "signature": (
                b"H\x8a\xf4\xdf3:\xe1\xac\x16E\xd3\xeb\x00\xcf\xfa\xd5\x05\xac"
                b"e\xc8@\xb6\x00\xd5\xde\x9aa|s\xcfZB"
            ),
        }

    def test_encode_algorithm_param_should_be_case_sensitive(
        self, jws: PyJWS, payload: bytes
    ) -> None:
        jws.encode(payload, HS256_SECRET, algorithm="HS256")

        with pytest.raises(NotImplementedError) as context, raw_key_warning():
            jws.encode(payload, "none", algorithm="hs256")

        exception = context.value
        assert str(exception) == "Algorithm not supported"

    def test_encode_with_headers_alg_none(self, jws: PyJWS, payload: bytes) -> None:
        msg = jws.encode(
            payload,
            # The type signature does not capture the fact that `key` may be
            # None when algorithm is "none".
            key=None,  # type: ignore[arg-type,unused-ignore]
            headers={"alg": "none"},
        )
        with pytest.raises(DecodeError) as context:
            jws.decode(msg, algorithms=["none"])
        assert str(context.value) == "Signature verification failed"

    @crypto_required
    def test_encode_with_headers_alg_es256(self, jws: PyJWS, payload: bytes) -> None:
        with open(key_path("testkey_ec.priv"), "rb") as ec_priv_file:
            priv_key = load_pem_private_key(ec_priv_file.read(), password=None)
        with open(key_path("testkey_ec.pub"), "rb") as ec_pub_file:
            pub_key = load_pem_public_key(ec_pub_file.read())

        assert isinstance(priv_key, EllipticCurvePrivateKey)
        assert isinstance(pub_key, EllipticCurvePublicKey)

        msg = jws.encode(payload, Key.load(priv_key, "ES256"), headers={"alg": "ES256"})
        assert b"hello world" == jws.decode(
            msg, Key.load(pub_key, "ES256"), algorithms=["ES256"]
        )

    @crypto_required
    def test_encode_with_alg_hs256_and_headers_alg_es256(
        self, jws: PyJWS, payload: bytes
    ) -> None:
        with open(key_path("testkey_ec.priv"), "rb") as ec_priv_file:
            priv_key = load_pem_private_key(ec_priv_file.read(), password=None)
        with open(key_path("testkey_ec.pub"), "rb") as ec_pub_file:
            pub_key = load_pem_public_key(ec_pub_file.read())

        assert isinstance(priv_key, EllipticCurvePrivateKey)
        assert isinstance(pub_key, EllipticCurvePublicKey)

        msg = jws.encode(
            payload,
            Key.load(priv_key, "ES256"),
            algorithm="HS256",
            headers={"alg": "ES256"},
        )
        assert b"hello world" == jws.decode(
            msg, Key.load(pub_key, "ES256"), algorithms=["ES256"]
        )

    def test_encode_with_jwk(self, jws: PyJWS, payload: bytes) -> None:
        jwk = PyJWK(
            {
                "kty": "oct",
                "alg": "HS256",
                "k": "c2VjcmV0",  # "secret"
            }
        )
        msg = jws.encode(payload, key=jwk)
        decoded = jws.decode_complete(msg, key=jwk, algorithms=["HS256"])
        assert decoded == {
            "header": {"alg": "HS256", "typ": "JWT"},
            "payload": payload,
            "signature": (
                b"H\x8a\xf4\xdf3:\xe1\xac\x16E\xd3\xeb\x00\xcf\xfa\xd5\x05\xac"
                b"e\xc8@\xb6\x00\xd5\xde\x9aa|s\xcfZB"
            ),
        }

    def test_encode_with_jwk_uses_key_algorithm(
        self, jws: PyJWS, payload: bytes
    ) -> None:
        """Test that encoding with a PyJWK key uses the key's algorithm
        when no algorithm is explicitly specified. Regression test for #1147."""
        jwk = PyJWK(
            {
                "kty": "oct",
                "alg": "HS384",
                "k": "c2VjcmV0",  # "secret"
            }
        )
        # Should use HS384 from the key, not default to HS256
        msg = jws.encode(payload, key=jwk)
        header = jws.get_unverified_header(msg)
        assert header["alg"] == "HS384"

        # Should also be decodable with the same key
        decoded = jws.decode(msg, key=jwk)
        assert decoded == payload

    def test_decode_algorithm_param_should_be_case_sensitive(self, jws: PyJWS) -> None:
        example_jws = (
            "eyJhbGciOiJoczI1NiIsInR5cCI6IkpXVCJ9"  # alg = hs256
            ".eyJoZWxsbyI6IndvcmxkIn0"
            ".5R_FEPE7SW2dT9GgIxPgZATjFGXfUDOSwo7TtO_Kd_g"
        )

        with pytest.raises(InvalidAlgorithmError) as context, raw_key_warning():
            jws.decode(example_jws, "secret", algorithms=["hs256"])

        exception = context.value
        assert str(exception) == "Algorithm not supported"

    def test_bad_secret(self, jws: PyJWS, payload: bytes) -> None:
        right_secret = Key.from_secret("foo", "HS256")
        bad_secret = Key.from_secret("bar", "HS256")
        jws_message = jws.encode(payload, right_secret)

        with pytest.raises(DecodeError) as excinfo:
            # Backward compat for ticket #315
            jws.decode(jws_message, bad_secret, algorithms=["HS256"])
        assert "Signature verification failed" == str(excinfo.value)

        with pytest.raises(InvalidSignatureError) as excinfo:
            jws.decode(jws_message, bad_secret, algorithms=["HS256"])
        assert "Signature verification failed" == str(excinfo.value)

    def test_decodes_valid_jws(self, jws: PyJWS, payload: bytes) -> None:
        example_secret = HS256_SECRET
        example_jws = (
            b"eyJ0eXAiOiJKV1QiLCJhbGciOiJIUzI1NiJ9."
            b"aGVsbG8gd29ybGQ."
            b"gEW0pdU4kxPthjtehYdhxB9mMOGajt1xCKlGGXDJ8PM"
        )

        decoded_payload = jws.decode(example_jws, example_secret, algorithms=["HS256"])

        assert decoded_payload == payload

    def test_decodes_complete_valid_jws(self, jws: PyJWS, payload: bytes) -> None:
        example_secret = HS256_SECRET
        example_jws = (
            b"eyJ0eXAiOiJKV1QiLCJhbGciOiJIUzI1NiJ9."
            b"aGVsbG8gd29ybGQ."
            b"gEW0pdU4kxPthjtehYdhxB9mMOGajt1xCKlGGXDJ8PM"
        )

        decoded = jws.decode_complete(example_jws, example_secret, algorithms=["HS256"])

        assert decoded == {
            "header": {"alg": "HS256", "typ": "JWT"},
            "payload": payload,
            "signature": (
                b"\x80E\xb4\xa5\xd58\x93\x13\xed\x86;^\x85\x87a\xc4"
                b"\x1ff0\xe1\x9a\x8e\xddq\x08\xa9F\x19p\xc9\xf0\xf3"
            ),
        }

    def test_decodes_with_jwk(self, jws: PyJWS, payload: bytes) -> None:
        jwk = PyJWK(
            {
                "kty": "oct",
                "alg": "HS256",
                "k": "c2VjcmV0",  # "secret"
            }
        )
        example_jws = (
            b"eyJ0eXAiOiJKV1QiLCJhbGciOiJIUzI1NiJ9."
            b"aGVsbG8gd29ybGQ."
            b"gEW0pdU4kxPthjtehYdhxB9mMOGajt1xCKlGGXDJ8PM"
        )

        decoded_payload = jws.decode(example_jws, jwk, algorithms=["HS256"])

        assert decoded_payload == payload

    def test_decodes_with_jwk_and_no_algorithm(
        self, jws: PyJWS, payload: bytes
    ) -> None:
        jwk = PyJWK(
            {
                "kty": "oct",
                "alg": "HS256",
                "k": "c2VjcmV0",  # "secret"
            }
        )
        example_jws = (
            b"eyJ0eXAiOiJKV1QiLCJhbGciOiJIUzI1NiJ9."
            b"aGVsbG8gd29ybGQ."
            b"gEW0pdU4kxPthjtehYdhxB9mMOGajt1xCKlGGXDJ8PM"
        )

        decoded_payload = jws.decode(example_jws, jwk)

        assert decoded_payload == payload

    def test_decodes_with_jwk_and_mismatched_algorithm(
        self, jws: PyJWS, payload: bytes
    ) -> None:
        jwk = PyJWK(
            {
                "kty": "oct",
                "alg": "HS512",
                "k": "c2VjcmV0",  # "secret"
            }
        )
        example_jws = (
            b"eyJ0eXAiOiJKV1QiLCJhbGciOiJIUzI1NiJ9."
            b"aGVsbG8gd29ybGQ."
            b"gEW0pdU4kxPthjtehYdhxB9mMOGajt1xCKlGGXDJ8PM"
        )

        with pytest.raises(InvalidAlgorithmError):
            jws.decode(example_jws, jwk)

    def test_decodes_with_jwk_rejects_header_alg_outside_jwk_alg(
        self, jws: PyJWS
    ) -> None:
        # Token header says HS256 and the caller's allow-list also accepts
        # HS256, but the PyJWK is bound to HS512. Even though the allow-list
        # would pass, verification must be locked to the PyJWK's algorithm
        # rather than the header's — otherwise an attacker who controls a
        # registered key can advertise a disallowed algorithm in the header
        # and have it accepted.
        jwk = PyJWK(
            {
                "kty": "oct",
                "alg": "HS512",
                "k": "c2VjcmV0",  # "secret"
            }
        )
        example_jws = (
            b"eyJ0eXAiOiJKV1QiLCJhbGciOiJIUzI1NiJ9."
            b"aGVsbG8gd29ybGQ."
            b"gEW0pdU4kxPthjtehYdhxB9mMOGajt1xCKlGGXDJ8PM"
        )

        with pytest.raises(
            InvalidAlgorithmError, match="does not match the key's algorithm"
        ):
            jws.decode(example_jws, jwk, algorithms=["HS256", "HS512"])

    # 'Control' Elliptic Curve jws created by another library.
    # Used to test for regressions that could affect both
    # encoding / decoding operations equally (causing tests
    # to still pass).
    @crypto_required
    def test_decodes_valid_es384_jws(self, jws: PyJWS) -> None:
        example_payload = {"hello": "world"}
        example_pubkey = load_key("testkey_ec.pub", "ES256")
        example_jws = (
            b"eyJhbGciOiJFUzI1NiIsInR5cCI6IkpXVCJ9."
            b"eyJoZWxsbyI6IndvcmxkIn0.TORyNQab_MoXM7DvNKaTwbrJr4UY"
            b"d2SsX8hhlnWelQFmPFSf_JzC2EbLnar92t-bXsDovzxp25ExazrVHkfPkQ"
        )
        decoded_payload = jws.decode(example_jws, example_pubkey, algorithms=["ES256"])
        json_payload = json.loads(decoded_payload)

        assert json_payload == example_payload

    # 'Control' RSA jws created by another library.
    # Used to test for regressions that could affect both
    # encoding / decoding operations equally (causing tests
    # to still pass).
    @crypto_required
    def test_decodes_valid_rs384_jws(self, jws: PyJWS) -> None:
        example_payload = {"hello": "world"}
        example_pubkey = load_key("testkey_rsa.pub", "RS384")
        example_jws = (
            b"eyJhbGciOiJSUzM4NCIsInR5cCI6IkpXVCJ9"
            b".eyJoZWxsbyI6IndvcmxkIn0"
            b".yNQ3nI9vEDs7lEh-Cp81McPuiQ4ZRv6FL4evTYYAh1X"
            b"lRTTR3Cz8pPA9Stgso8Ra9xGB4X3rlra1c8Jz10nTUju"
            b"O06OMm7oXdrnxp1KIiAJDerWHkQ7l3dlizIk1bmMA457"
            b"W2fNzNfHViuED5ISM081dgf_a71qBwJ_yShMMrSOfxDx"
            b"mX9c4DjRogRJG8SM5PvpLqI_Cm9iQPGMvmYK7gzcq2cJ"
            b"urHRJDJHTqIdpLWXkY7zVikeen6FhuGyn060Dz9gYq9t"
            b"uwmrtSWCBUjiN8sqJ00CDgycxKqHfUndZbEAOjcCAhBr"
            b"qWW3mSVivUfubsYbwUdUG3fSRPjaUPcpe8A"
        )
        decoded_payload = jws.decode(example_jws, example_pubkey, algorithms=["RS384"])
        json_payload = json.loads(decoded_payload)

        assert json_payload == example_payload

    def test_load_verify_valid_jws(self, jws: PyJWS, payload: bytes) -> None:
        example_secret = HS256_SECRET
        example_jws = (
            b"eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9."
            b"aGVsbG8gd29ybGQ."
            b"SIr03zM64awWRdPrAM_61QWsZchAtgDV3pphfHPPWkI"
        )

        decoded_payload = jws.decode(
            example_jws, key=example_secret, algorithms=["HS256"]
        )
        assert decoded_payload == payload

    def test_allow_skip_verification(self, jws: PyJWS, payload: bytes) -> None:
        right_secret = Key.from_secret("foo", "HS256")
        jws_message = jws.encode(payload, right_secret)
        decoded_payload = jws.decode(jws_message, options={"verify_signature": False})

        assert decoded_payload == payload

    def test_decode_with_optional_algorithms(self, jws: PyJWS) -> None:
        example_secret = "secret"
        example_jws = (
            b"eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9."
            b"aGVsbG8gd29ybGQ."
            b"SIr03zM64awWRdPrAM_61QWsZchAtgDV3pphfHPPWkI"
        )

        with pytest.raises(DecodeError) as exc, raw_key_warning():
            jws.decode(example_jws, key=example_secret)

        assert (
            'It is required that you pass in a value for the "algorithms" argument when calling decode().'
            in str(exc.value)
        )

    def test_decode_no_algorithms_verify_signature_false(self, jws: PyJWS) -> None:
        example_secret = "secret"
        example_jws = (
            b"eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9."
            b"aGVsbG8gd29ybGQ."
            b"SIr03zM64awWRdPrAM_61QWsZchAtgDV3pphfHPPWkI"
        )

        with raw_key_warning():
            jws.decode(
                example_jws,
                key=example_secret,
                options={"verify_signature": False},
            )

    def test_load_no_verification(self, jws: PyJWS, payload: bytes) -> None:
        right_secret = Key.from_secret("foo", "HS256")
        jws_message = jws.encode(payload, right_secret)

        decoded_payload = jws.decode(
            jws_message,
            # The type signature does not capture the fact that `key` is not
            # used when options["verify_signature"] is False.
            key=None,  # type: ignore[arg-type,unused-ignore]
            algorithms=["HS256"],
            options={"verify_signature": False},
        )

        assert decoded_payload == payload

    def test_no_secret(self, jws: PyJWS, payload: bytes) -> None:
        right_secret = Key.from_secret("foo", "HS256")
        jws_message = jws.encode(payload, right_secret)

        with pytest.raises(InvalidKeyError, match="must not be empty"):
            jws.decode(jws_message, algorithms=["HS256"])

    def test_verify_signature_with_no_secret(self, jws: PyJWS, payload: bytes) -> None:
        right_secret = Key.from_secret("foo", "HS256")
        jws_message = jws.encode(payload, right_secret)

        with pytest.raises(InvalidKeyError, match="must not be empty"):
            jws.decode(jws_message, algorithms=["HS256"])

    def test_verify_signature_with_no_algo_header_throws_exception(
        self, jws: PyJWS, payload: bytes
    ) -> None:
        example_jws = b"e30.eyJhIjo1fQ.KEh186CjVw_Q8FadjJcaVnE7hO5Z9nHBbU8TgbhHcBY"

        with pytest.raises(InvalidAlgorithmError):
            jws.decode(example_jws, HS256_SECRET, algorithms=["HS256"])

    def test_invalid_crypto_alg(self, jws: PyJWS, payload: bytes) -> None:
        with pytest.raises(NotImplementedError), raw_key_warning():
            jws.encode(payload, "secret", algorithm="HS1024")

    @no_crypto_required
    def test_missing_crypto_library_better_error_messages(
        self, jws: PyJWS, payload: bytes
    ) -> None:
        with pytest.raises(NotImplementedError) as excinfo, raw_key_warning():
            jws.encode(payload, "secret", algorithm="RS256")
            assert "cryptography" in str(excinfo.value)

    def test_unicode_secret(self, jws: PyJWS, payload: bytes) -> None:
        secret = "\xc2"
        with raw_key_warning():
            jws_message = jws.encode(payload, secret)
        with raw_key_warning():
            decoded_payload = jws.decode(jws_message, secret, algorithms=["HS256"])

        assert decoded_payload == payload

    def test_nonascii_secret(self, jws: PyJWS, payload: bytes) -> None:
        secret = "\xc2"  # char value that ascii codec cannot decode
        with raw_key_warning():
            jws_message = jws.encode(payload, secret)

        with raw_key_warning():
            decoded_payload = jws.decode(jws_message, secret, algorithms=["HS256"])

        assert decoded_payload == payload

    def test_bytes_secret(self, jws: PyJWS, payload: bytes) -> None:
        secret = b"\xc2"  # char value that ascii codec cannot decode
        with raw_key_warning():
            jws_message = jws.encode(payload, secret)

        with raw_key_warning():
            decoded_payload = jws.decode(jws_message, secret, algorithms=["HS256"])

        assert decoded_payload == payload

    @pytest.mark.parametrize("sort_headers", (False, True))
    def test_sorting_of_headers(
        self, jws: PyJWS, payload: bytes, sort_headers: bool
    ) -> None:
        jws_message = jws.encode(
            payload,
            key=Key.from_secret("\xc2", "HS256"),
            headers={"b": "1", "a": "2"},
            sort_headers=sort_headers,
        )
        header_json = base64url_decode(jws_message.split(".")[0])
        assert sort_headers == (header_json.index(b'"a"') < header_json.index(b'"b"'))

    def test_decode_invalid_header_padding(self, jws: PyJWS) -> None:
        example_jws = (
            "aeyJhbGciOiAiSFMyNTYiLCAidHlwIjogIkpXVCJ9"
            ".eyJoZWxsbyI6ICJ3b3JsZCJ9"
            ".tvagLDLoaiJKxOKqpBXSEGy7SYSifZhjntgm9ctpyj8"
        )
        example_secret = HS256_SECRET

        with pytest.raises(DecodeError) as exc:
            jws.decode(example_jws, example_secret, algorithms=["HS256"])

        assert "header padding" in str(exc.value)

    def test_decode_invalid_header_string(self, jws: PyJWS) -> None:
        example_jws = (
            "eyJhbGciOiAiSFMyNTbpIiwgInR5cCI6ICJKV1QifQ=="
            ".eyJoZWxsbyI6ICJ3b3JsZCJ9"
            ".tvagLDLoaiJKxOKqpBXSEGy7SYSifZhjntgm9ctpyj8"
        )
        example_secret = HS256_SECRET

        with pytest.raises(DecodeError) as exc:
            jws.decode(example_jws, example_secret, algorithms=["HS256"])

        assert "Invalid header" in str(exc.value)

    def test_decode_deeply_nested_header_throws_decode_error(self, jws: PyJWS) -> None:
        nested_header = b"[" * 1000 + b"]" * 1000
        example_jws = ".".join(
            (
                base64url_encode(nested_header).decode(),
                "eyJoZWxsbyI6ICJ3b3JsZCJ9",
                "tvagLDLoaiJKxOKqpBXSEGy7SYSifZhjntgm9ctpyj8",
            )
        )

        with pytest.raises(DecodeError, match="Invalid header"):
            jws.decode(example_jws, HS256_SECRET, algorithms=["HS256"])

    def test_decode_invalid_payload_padding(self, jws: PyJWS) -> None:
        example_jws = (
            "eyJhbGciOiAiSFMyNTYiLCAidHlwIjogIkpXVCJ9"
            ".aeyJoZWxsbyI6ICJ3b3JsZCJ9"
            ".tvagLDLoaiJKxOKqpBXSEGy7SYSifZhjntgm9ctpyj8"
        )
        example_secret = HS256_SECRET

        with pytest.raises(DecodeError) as exc:
            jws.decode(example_jws, example_secret, algorithms=["HS256"])

        assert "Invalid payload padding" in str(exc.value)

    def test_decode_invalid_crypto_padding(self, jws: PyJWS) -> None:
        example_jws = (
            "eyJhbGciOiAiSFMyNTYiLCAidHlwIjogIkpXVCJ9"
            ".eyJoZWxsbyI6ICJ3b3JsZCJ9"
            ".aatvagLDLoaiJKxOKqpBXSEGy7SYSifZhjntgm9ctpyj8"
        )
        example_secret = HS256_SECRET

        with pytest.raises(DecodeError) as exc:
            jws.decode(example_jws, example_secret, algorithms=["HS256"])

        assert "Invalid crypto padding" in str(exc.value)

    def test_decode_rejects_non_canonical_crypto_segment(
        self, jws: PyJWS, payload: bytes
    ) -> None:
        secret = Key.from_secret("a" * 32, "HS256")
        token = jws.encode(payload, secret, algorithm="HS256")
        header, encoded_payload, signature = token.split(".")
        mutated_token = ".".join((header, encoded_payload, f"{signature}!!!!"))

        with pytest.raises(DecodeError, match="Invalid crypto padding"):
            jws.decode(mutated_token, secret, algorithms=["HS256"])

    def test_decode_accepts_padded_crypto_segment(
        self, jws: PyJWS, payload: bytes
    ) -> None:
        secret = Key.from_secret("a" * 32, "HS256")
        token = jws.encode(payload, secret, algorithm="HS256")
        header, encoded_payload, signature = token.split(".")
        pad = "=" * ((4 - len(signature) % 4) % 4)
        assert pad, (
            "HS256 signatures should need padding when restored to 4-char groups"
        )
        padded_token = ".".join((header, encoded_payload, signature + pad))

        assert jws.decode(padded_token, secret, algorithms=["HS256"]) == payload

    def test_decode_rejects_embedded_padding_in_crypto_segment(
        self, jws: PyJWS, payload: bytes
    ) -> None:
        secret = Key.from_secret("a" * 32, "HS256")
        token = jws.encode(payload, secret, algorithm="HS256")
        header, encoded_payload, signature = token.split(".")
        mutated_token = ".".join(
            (header, encoded_payload, signature[:2] + "=" + signature[2:])
        )

        with pytest.raises(DecodeError, match="Invalid crypto padding"):
            jws.decode(mutated_token, secret, algorithms=["HS256"])

    @pytest.mark.parametrize(
        ("segment", "decoded"),
        [(b"Zg", b"f"), (b"Zg==", b"f"), (b"Zm8=", b"fo")],
    )
    def test_decode_accepts_canonical_base64url_padding(
        self, segment: bytes, decoded: bytes
    ) -> None:
        assert PyJWS._decode_base64url_segment(segment, "crypto") == decoded

    @pytest.mark.parametrize(
        "segment",
        [b"Zg===", b"Zg=", b"a", b"Z?==", b"Zh", b"Zh=="],
    )
    def test_decode_rejects_invalid_base64url_padding(self, segment: bytes) -> None:
        with pytest.raises(DecodeError, match="Invalid crypto padding"):
            PyJWS._decode_base64url_segment(segment, "crypto")

    def test_decode_with_algo_none_should_fail(
        self, jws: PyJWS, payload: bytes
    ) -> None:
        jws_message = jws.encode(
            payload,
            # The type signature does not capture the fact that `key` may be
            # None when algorithm is "none".
            key=None,  # type: ignore[arg-type,unused-ignore]
            algorithm="none",
        )

        with pytest.raises(DecodeError):
            jws.decode(jws_message, algorithms=["none"])

    def test_decode_with_algo_none_and_verify_false_should_pass(
        self, jws: PyJWS, payload: bytes
    ) -> None:
        jws_message = jws.encode(
            payload,
            # The type signature does not capture the fact that `key` may be
            # None when algorithm is "none".
            key=None,  # type: ignore[arg-type,unused-ignore]
            algorithm="none",
        )
        jws.decode(jws_message, options={"verify_signature": False})

    def test_get_unverified_header_returns_header_values(
        self, jws: PyJWS, payload: bytes
    ) -> None:
        jws_message = jws.encode(
            payload,
            key=HS256_SECRET,
            algorithm="HS256",
            headers={"kid": "toomanysecrets"},
        )

        header = jws.get_unverified_header(jws_message)

        assert "kid" in header
        assert header["kid"] == "toomanysecrets"

    def test_get_unverified_header_fails_on_bad_header_types(
        self, jws: PyJWS, payload: bytes
    ) -> None:
        # Contains a bad kid value (int 123 instead of string)
        example_jws = (
            "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCIsImtpZCI6MTIzfQ"
            ".eyJzdWIiOiIxMjM0NTY3ODkwIn0"
            ".vs2WY54jfpKP3JGC73Vq5YlMsqM5oTZ1ZydT77SiZSk"
        )

        with pytest.raises(InvalidTokenError) as exc:
            jws.get_unverified_header(example_jws)

        assert "Key ID header parameter must be a string" == str(exc.value)

    @pytest.mark.parametrize(
        "algo",
        [
            "RS256",
            "RS384",
            "RS512",
        ],
    )
    @crypto_required
    def test_encode_decode_rsa_related_algorithms(
        self, jws: PyJWS, payload: bytes, algo: str
    ) -> None:
        # PEM-formatted RSA key
        with open(key_path("testkey_rsa.priv"), "rb") as rsa_priv_file:
            priv_rsakey = load_pem_private_key(rsa_priv_file.read(), password=None)

        assert isinstance(priv_rsakey, RSAPrivateKey)

        jws_message = jws.encode(payload, Key.load(priv_rsakey, algo), algorithm=algo)

        with open(key_path("testkey_rsa.pub"), "rb") as rsa_pub_file:
            pub_rsakey = load_ssh_public_key(rsa_pub_file.read())

        assert isinstance(pub_rsakey, RSAPublicKey)

        jws.decode(jws_message, Key.load(pub_rsakey, algo), algorithms=[algo])

        # string-formatted key
        with open(key_path("testkey_rsa.priv")) as rsa_priv_file:
            priv_rsakey_str = rsa_priv_file.read()
            jws_message = jws.encode(
                payload, Key.load(priv_rsakey_str, algo), algorithm=algo
            )

        with open(key_path("testkey_rsa.pub")) as rsa_pub_file:
            pub_rsakey_str = rsa_pub_file.read()
            jws.decode(jws_message, Key.load(pub_rsakey_str, algo), algorithms=[algo])

    def test_rsa_related_algorithms(self, jws: PyJWS) -> None:
        jws = PyJWS()
        jws_algorithms = jws.get_algorithms()

        if has_crypto:
            assert "RS256" in jws_algorithms
            assert "RS384" in jws_algorithms
            assert "RS512" in jws_algorithms
            assert "PS256" in jws_algorithms
            assert "PS384" in jws_algorithms
            assert "PS512" in jws_algorithms

        else:
            assert "RS256" not in jws_algorithms
            assert "RS384" not in jws_algorithms
            assert "RS512" not in jws_algorithms
            assert "PS256" not in jws_algorithms
            assert "PS384" not in jws_algorithms
            assert "PS512" not in jws_algorithms

    @pytest.mark.parametrize(
        "algo,priv_key_file,pub_key_file",
        [
            ("ES256", "jwk_ec_key_P-256.json", "jwk_ec_pub_P-256.json"),
            ("ES256K", "jwk_ec_key_secp256k1.json", "jwk_ec_pub_secp256k1.json"),
            ("ES384", "jwk_ec_key_P-384.json", "jwk_ec_pub_P-384.json"),
            ("ES512", "jwk_ec_key_P-521.json", "jwk_ec_pub_P-521.json"),
        ],
    )
    @crypto_required
    def test_encode_decode_ecdsa_related_algorithms(
        self,
        jws: PyJWS,
        payload: bytes,
        algo: str,
        priv_key_file: str,
        pub_key_file: str,
    ) -> None:
        from jwt.algorithms import ECAlgorithm

        # Load keys from JWK files (each algorithm requires its specific curve)
        with open(key_path(priv_key_file)) as priv_file:
            priv_eckey = ECAlgorithm.from_jwk(priv_file.read())

        assert isinstance(priv_eckey, EllipticCurvePrivateKey)

        jws_message = jws.encode(payload, Key.load(priv_eckey, algo), algorithm=algo)

        with open(key_path(pub_key_file)) as pub_file:
            pub_eckey = ECAlgorithm.from_jwk(pub_file.read())

        assert isinstance(pub_eckey, EllipticCurvePublicKey)

        jws.decode(jws_message, Key.load(pub_eckey, algo), algorithms=[algo])

    def test_ecdsa_related_algorithms(self, jws: PyJWS) -> None:
        jws = PyJWS()
        jws_algorithms = jws.get_algorithms()

        if has_crypto:
            assert "ES256" in jws_algorithms
            assert "ES256K" in jws_algorithms
            assert "ES384" in jws_algorithms
            assert "ES512" in jws_algorithms
        else:
            assert "ES256" not in jws_algorithms
            assert "ES256K" not in jws_algorithms
            assert "ES384" not in jws_algorithms
            assert "ES512" not in jws_algorithms

    def test_skip_check_signature(self, jws: PyJWS) -> None:
        token = (
            "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9"
            ".eyJzb21lIjoicGF5bG9hZCJ9"
            ".4twFt5NiznN84AWoo1d7KO1T_yoc0Z6XOpOVswacPZA"
        )
        jws.decode(token, HS256_SECRET, options={"verify_signature": False})

    def test_decode_options_must_be_dict(self, jws: PyJWS, payload: bytes) -> None:
        key = HS256_SECRET
        token = jws.encode(payload, key)

        with pytest.raises(TypeError):
            jws.decode(token, key, options=object())  # type: ignore[arg-type]

        with pytest.raises((TypeError, ValueError)):
            jws.decode(token, key, options="something")  # type: ignore[arg-type]

    def test_custom_json_encoder(self, jws: PyJWS, payload: bytes) -> None:
        class CustomJSONEncoder(json.JSONEncoder):
            def default(self, o: object) -> str:
                assert isinstance(o, Decimal)
                return "it worked"

        data = {"some_decimal": Decimal("2.2")}

        with pytest.raises(TypeError):
            jws.encode(payload, HS256_SECRET, headers=data)

        token = jws.encode(
            payload, HS256_SECRET, headers=data, json_encoder=CustomJSONEncoder
        )

        header, *_ = token.split(".")
        header = json.loads(base64url_decode(header))

        assert "some_decimal" in header
        assert header["some_decimal"] == "it worked"

    def test_encode_headers_parameter_adds_headers(
        self, jws: PyJWS, payload: bytes
    ) -> None:
        headers = {"testheader": True}
        token = jws.encode(payload, HS256_SECRET, headers=headers)

        encoded_header = token[0 : token.index(".")].encode()
        decoded_header = base64url_decode(encoded_header)
        header = decoded_header.decode()

        header_obj = json.loads(header)

        assert "testheader" in header_obj
        assert header_obj["testheader"] == headers["testheader"]

    def test_encode_with_typ(self, jws: PyJWS) -> None:
        payload = """
        {
          "iss": "https://scim.example.com",
          "iat": 1458496404,
          "jti": "4d3559ec67504aaba65d40b0363faad8",
          "aud": [
            "https://scim.example.com/Feeds/98d52461fa5bbc879593b7754",
            "https://scim.example.com/Feeds/5d7604516b1d08641d7676ee7"
          ],
          "events": {
            "urn:ietf:params:scim:event:create": {
              "ref":
                  "https://scim.example.com/Users/44f6142df96bd6ab61e7521d9",
              "attributes": ["id", "name", "userName", "password", "emails"]
            }
          }
        }
        """
        token = jws.encode(
            payload.encode("utf-8"), HS256_SECRET, headers={"typ": "secevent+jwt"}
        )

        header = token[0 : token.index(".")].encode()
        header = base64url_decode(header)
        header_obj = json.loads(header)

        assert "typ" in header_obj
        assert header_obj["typ"] == "secevent+jwt"

    def test_encode_with_typ_empty_string(self, jws: PyJWS, payload: bytes) -> None:
        token = jws.encode(payload, HS256_SECRET, headers={"typ": ""})

        header = token[0 : token.index(".")].encode()
        header = base64url_decode(header)
        header_obj = json.loads(header)

        assert "typ" not in header_obj

    def test_encode_with_typ_none(self, jws: PyJWS, payload: bytes) -> None:
        token = jws.encode(payload, HS256_SECRET, headers={"typ": None})

        header = token[0 : token.index(".")].encode()
        header = base64url_decode(header)
        header_obj = json.loads(header)

        assert "typ" not in header_obj

    def test_encode_with_typ_without_keywords(self, jws: PyJWS, payload: bytes) -> None:
        headers = {"foo": "bar"}
        token = jws.encode(payload, HS256_SECRET, "HS256", headers, None)

        header = token[0 : token.index(".")].encode()
        header = base64url_decode(header)
        header_obj = json.loads(header)

        assert "foo" in header_obj
        assert header_obj["foo"] == "bar"

    def test_encode_fails_on_invalid_kid_types(
        self, jws: PyJWS, payload: bytes
    ) -> None:
        with pytest.raises(InvalidTokenError) as exc:
            jws.encode(payload, HS256_SECRET, headers={"kid": 123})

        assert "Key ID header parameter must be a string" == str(exc.value)

        with pytest.raises(InvalidTokenError) as exc:
            jws.encode(payload, HS256_SECRET, headers={"kid": None})

        assert "Key ID header parameter must be a string" == str(exc.value)

    def test_encode_decode_with_detached_content(
        self, jws: PyJWS, payload: bytes
    ) -> None:
        secret = HS256_SECRET
        jws_message = jws.encode(
            payload, secret, algorithm="HS256", is_payload_detached=True
        )

        jws.decode(jws_message, secret, algorithms=["HS256"], detached_payload=payload)

    def test_decode_rejects_detached_payload_for_attached_content(
        self, jws: PyJWS, payload: bytes
    ) -> None:
        secret = HS256_SECRET
        jws_message = jws.encode(payload, secret, algorithm="HS256")

        with pytest.raises(DecodeError, match="detached_payload.*b64.*false"):
            jws.decode(
                jws_message,
                secret,
                algorithms=["HS256"],
                detached_payload=b"different payload",
            )

    def test_encode_detached_content_with_b64_header(
        self, jws: PyJWS, payload: bytes
    ) -> None:
        secret = HS256_SECRET

        # Check that detached content is automatically detected when b64 is false
        headers = {"b64": False}
        token = jws.encode(payload, secret, "HS256", headers)

        msg_header, msg_payload, _ = token.split(".")
        msg_header_bytes = base64url_decode(msg_header.encode())
        msg_header_obj = json.loads(msg_header_bytes)

        assert "b64" in msg_header_obj
        assert msg_header_obj["b64"] is False
        # Check that the payload is not inside the token
        assert not msg_payload

        # Check that content is not detached and b64 header removed when b64 is true
        headers = {"b64": True}
        token = jws.encode(payload, secret, "HS256", headers)

        msg_header, msg_payload, _ = token.split(".")
        msg_header_bytes = base64url_decode(msg_header.encode())
        msg_header_obj = json.loads(msg_header_bytes)

        assert "b64" not in msg_header_obj
        assert msg_payload

    def test_encode_b64_false_auto_adds_b64_to_crit(
        self, jws: PyJWS, payload: bytes
    ) -> None:
        # RFC 7797 §3: producers MUST list "b64" in "crit" whenever "b64"
        # appears in the protected header.
        secret = HS256_SECRET
        token = jws.encode(payload, secret, algorithm="HS256", is_payload_detached=True)

        msg_header, _, _ = token.split(".")
        header_obj = json.loads(base64url_decode(msg_header.encode()))

        assert header_obj["b64"] is False
        assert "b64" in header_obj.get("crit", [])

    def test_encode_b64_false_preserves_existing_crit_entries(
        self, jws: PyJWS, payload: bytes
    ) -> None:
        secret = HS256_SECRET
        # Caller-supplied crit (containing a hypothetical extension that
        # PyJWT does support) should be preserved alongside the auto-added
        # "b64" marker.
        token = jws.encode(
            payload,
            secret,
            algorithm="HS256",
            headers={"b64": False, "crit": ["b64"]},
        )

        header_obj = json.loads(base64url_decode(token.split(".")[0].encode()))
        assert header_obj["crit"] == ["b64"]

    def test_decode_b64_false_rejects_non_empty_payload_segment(
        self, jws: PyJWS, payload: bytes
    ) -> None:
        # RFC 7515 Appendix F detached form: when b64=false, the compact-
        # serialization payload segment must be empty. PyJWT must reject a
        # non-empty middle segment without doing any base64-decoding work
        # on it — that decode used to be the unauthenticated DoS amplifier.
        secret = "secret"
        import hmac as _hmac
        import hashlib as _hashlib

        header_obj = {
            "typ": "JWT",
            "alg": "HS256",
            "b64": False,
            "crit": ["b64"],
        }
        header_b64 = base64url_encode(
            json.dumps(header_obj, separators=(",", ":")).encode()
        )
        # Stuff the middle segment with arbitrary attacker-controlled bytes.
        # This should be rejected without being base64-decoded.
        attacker_segment = b"A" * 1024
        signing_input = b".".join([header_b64, payload])
        sig = _hmac.new(secret.encode(), signing_input, _hashlib.sha256).digest()
        token = b".".join(
            [header_b64, attacker_segment, base64url_encode(sig)]
        ).decode()

        with pytest.raises(DecodeError, match="Payload segment must be empty"):
            jws.decode(
                token, HS256_SECRET, algorithms=["HS256"], detached_payload=payload
            )

    def test_decode_b64_false_without_crit_b64_is_rejected(
        self, jws: PyJWS, payload: bytes
    ) -> None:
        # Hand-craft a non-compliant token: header has b64=false but no
        # crit:["b64"]. Per RFC 7797 §3, such tokens are malformed and must
        # be rejected even though PyJWT understands b64.
        secret = "secret"
        import hmac as _hmac
        import hashlib as _hashlib

        header_obj = {"typ": "JWT", "alg": "HS256", "b64": False}
        header_b64 = base64url_encode(
            json.dumps(header_obj, separators=(",", ":")).encode()
        )
        signing_input = b".".join([header_b64, payload])
        sig = _hmac.new(secret.encode(), signing_input, _hashlib.sha256).digest()
        token = b".".join([header_b64, b"", base64url_encode(sig)]).decode()

        with pytest.raises(InvalidTokenError, match="b64.*crit"):
            jws.decode(
                token, HS256_SECRET, algorithms=["HS256"], detached_payload=payload
            )

    def test_decode_detached_content_without_proper_argument(
        self, jws: PyJWS, payload: bytes
    ) -> None:
        example_secret = HS256_SECRET
        example_jws = jws.encode(
            payload, example_secret, algorithm="HS256", is_payload_detached=True
        )

        with pytest.raises(DecodeError) as exc:
            jws.decode(example_jws, example_secret, algorithms=["HS256"])

        assert (
            'It is required that you pass in a value for the "detached_payload" argument to decode a message having the b64 header set to false.'
            in str(exc.value)
        )

    def test_decode_warns_on_unsupported_kwarg(
        self, jws: PyJWS, payload: bytes
    ) -> None:
        secret = HS256_SECRET
        jws_message = jws.encode(
            payload, secret, algorithm="HS256", is_payload_detached=True
        )

        with pytest.warns(RemovedInPyjwt3Warning) as record:
            jws.decode(
                jws_message,
                secret,
                algorithms=["HS256"],
                detached_payload=payload,
                foo="bar",  # type: ignore[arg-type]
            )
        deprecation_warnings = [
            w for w in record if issubclass(w.category, RemovedInPyjwt3Warning)
        ]
        assert len(deprecation_warnings) == 1
        assert "foo" in str(deprecation_warnings[0].message)

    def test_decode_complete_warns_on_unuspported_kwarg(
        self, jws: PyJWS, payload: bytes
    ) -> None:
        secret = HS256_SECRET
        jws_message = jws.encode(
            payload, secret, algorithm="HS256", is_payload_detached=True
        )

        with pytest.warns(RemovedInPyjwt3Warning) as record:
            jws.decode_complete(
                jws_message,
                secret,
                algorithms=["HS256"],
                detached_payload=payload,
                foo="bar",  # type: ignore[arg-type]
            )
        deprecation_warnings = [
            w for w in record if issubclass(w.category, RemovedInPyjwt3Warning)
        ]
        assert len(deprecation_warnings) == 1
        assert "foo" in str(deprecation_warnings[0].message)

    def test_decode_rejects_unknown_crit_extension(
        self, jws: PyJWS, payload: bytes
    ) -> None:
        secret = HS256_SECRET
        token = jws.encode(
            payload,
            secret,
            algorithm="HS256",
            headers={"crit": ["x-custom-policy"], "x-custom-policy": "require-mfa"},
        )

        with pytest.raises(InvalidTokenError, match="Unsupported critical extension"):
            jws.decode(token, secret, algorithms=["HS256"])

    def test_decode_rejects_empty_crit(self, jws: PyJWS, payload: bytes) -> None:
        secret = HS256_SECRET
        token = jws.encode(
            payload,
            secret,
            algorithm="HS256",
            headers={"crit": []},
        )

        with pytest.raises(InvalidTokenError, match="must be a non-empty list"):
            jws.decode(token, secret, algorithms=["HS256"])

    def test_decode_rejects_non_list_crit(self, jws: PyJWS, payload: bytes) -> None:
        secret = HS256_SECRET
        token = jws.encode(
            payload,
            secret,
            algorithm="HS256",
            headers={"crit": "b64"},
        )

        with pytest.raises(InvalidTokenError, match="must be a non-empty list"):
            jws.decode(token, secret, algorithms=["HS256"])

    def test_decode_rejects_crit_with_non_string_values(
        self, jws: PyJWS, payload: bytes
    ) -> None:
        secret = HS256_SECRET
        token = jws.encode(
            payload,
            secret,
            algorithm="HS256",
            headers={"crit": [123]},
        )

        with pytest.raises(InvalidTokenError, match="values must be strings"):
            jws.decode(token, secret, algorithms=["HS256"])

    def test_decode_rejects_crit_extension_missing_from_header(
        self, jws: PyJWS, payload: bytes
    ) -> None:
        secret = HS256_SECRET
        token = jws.encode(
            payload,
            secret,
            algorithm="HS256",
            headers={"crit": ["b64"]},
        )

        with pytest.raises(InvalidTokenError, match="missing from headers"):
            jws.decode(token, secret, algorithms=["HS256"])

    def test_decode_accepts_supported_crit_extension(
        self, jws: PyJWS, payload: bytes
    ) -> None:
        secret = HS256_SECRET
        token = jws.encode(
            payload,
            secret,
            algorithm="HS256",
            headers={"crit": ["b64"], "b64": False},
            is_payload_detached=True,
        )

        decoded = jws.decode(
            token,
            secret,
            algorithms=["HS256"],
            detached_payload=payload,
        )
        assert decoded == payload

    def test_get_unverified_header_rejects_unknown_crit(
        self, jws: PyJWS, payload: bytes
    ) -> None:
        secret = HS256_SECRET
        token = jws.encode(
            payload,
            secret,
            algorithm="HS256",
            headers={"crit": ["x-unknown"], "x-unknown": "value"},
        )

        with pytest.raises(InvalidTokenError, match="Unsupported critical extension"):
            jws.get_unverified_header(token)

    def test_pyjwk_rejects_empty_hmac_key(self) -> None:
        import jwt

        with pytest.raises(jwt.InvalidKeyError, match="must not be empty"):
            jwt.PyJWK.from_dict(
                {"kty": "oct", "k": "", "kid": "active", "alg": "HS256"}
            )

    @crypto_required
    def test_decodes_detached_payload_with_ec_jwk_dict(
        self, jws: PyJWS, payload: bytes
    ) -> None:
        with open(key_path("jwk_ec_key_P-256.json")) as f:
            priv_jwk = PyJWK.from_dict(json.load(f))
        with open(key_path("jwk_ec_pub_P-256.json")) as f:
            pub_jwk_dict = json.load(f)

        token = jws.encode(
            payload,
            priv_jwk,
            algorithm="ES256",
            headers={"jwk": pub_jwk_dict},
            is_payload_detached=True,
        )
        header_jwk = jws.get_unverified_header(token)["jwk"]

        with raw_key_warning():
            decoded = jws.decode(
                token,
                header_jwk,
                algorithms=["ES256"],
                options={"verify_signature": True},
                detached_payload=payload,
            )
        assert decoded == payload

        with pytest.raises(InvalidSignatureError), raw_key_warning():
            jws.decode(
                token,
                header_jwk,
                algorithms=["ES256"],
                detached_payload=b"tampered payload",
            )

    @crypto_required
    def test_decodes_with_asymmetric_jwk_dicts(
        self, jws: PyJWS, payload: bytes
    ) -> None:
        with open(key_path("jwk_rsa_key.json")) as f:
            rsa_priv = PyJWK.from_dict(json.load(f))
        with open(key_path("jwk_rsa_pub.json")) as f:
            rsa_pub_dict = json.load(f)

        for alg in ("RS256", "PS256"):
            token = jws.encode(payload, rsa_priv, algorithm=alg)
            with raw_key_warning():
                assert jws.decode(token, rsa_pub_dict, algorithms=[alg]) == payload

        with open(key_path("jwk_okp_key_Ed25519.json")) as f:
            okp_priv = PyJWK.from_dict(json.load(f))
        with open(key_path("jwk_okp_pub_Ed25519.json")) as f:
            okp_pub_dict = json.load(f)

        token = jws.encode(payload, okp_priv, algorithm="EdDSA")
        with raw_key_warning():
            assert jws.decode(token, okp_pub_dict, algorithms=["EdDSA"]) == payload

    def test_decodes_with_hmac_jwk_dict(self, jws: PyJWS, payload: bytes) -> None:
        with open(key_path("jwk_hmac.json")) as f:
            hmac_jwk_dict = json.load(f)

        token = jws.encode(payload, PyJWK.from_dict(hmac_jwk_dict), algorithm="HS256")
        with raw_key_warning():
            assert jws.decode(token, hmac_jwk_dict, algorithms=["HS256"]) == payload

    def test_decodes_with_jwk_dict_requires_algorithms(
        self, jws: PyJWS, payload: bytes
    ) -> None:
        with open(key_path("jwk_hmac.json")) as f:
            hmac_jwk_dict = json.load(f)

        token = jws.encode(payload, PyJWK.from_dict(hmac_jwk_dict), algorithm="HS256")
        with pytest.raises(DecodeError, match="algorithms"), raw_key_warning():
            jws.decode(token, hmac_jwk_dict)

    def test_decodes_with_jwk_dict_rejects_mismatched_jwk_alg(
        self, jws: PyJWS, payload: bytes
    ) -> None:
        jwk_dict = {
            "kty": "oct",
            "alg": "HS512",
            "k": "c2VjcmV0",  # "secret"
        }
        token = jws.encode(payload, Key.from_secret("secret", "HS256"))
        with (
            pytest.raises(
                InvalidAlgorithmError, match="does not match the key's algorithm"
            ),
            raw_key_warning(),
        ):
            jws.decode(token, jwk_dict, algorithms=["HS256", "HS512"])

    @crypto_required
    def test_decodes_with_jwk_dict_rejects_mismatched_ec_curve(
        self, jws: PyJWS, payload: bytes
    ) -> None:
        with open(key_path("jwk_ec_key_P-256.json")) as f:
            priv_jwk = PyJWK.from_dict(json.load(f))
        with open(key_path("jwk_ec_pub_secp256k1.json")) as f:
            wrong_curve_dict = json.load(f)

        token = jws.encode(payload, priv_jwk, algorithm="ES256")
        with (
            pytest.raises(InvalidKeyError, match="does not match the expected curve"),
            raw_key_warning(),
        ):
            jws.decode(token, wrong_curve_dict, algorithms=["ES256"])

    @crypto_required
    def test_decodes_with_jwk_dict_rejects_kty_algorithm_confusion(
        self, jws: PyJWS, payload: bytes
    ) -> None:
        with open(key_path("jwk_ec_pub_P-256.json")) as f:
            ec_pub_dict = json.load(f)

        token = jws.encode(payload, Key.from_secret("secret", "HS256"))
        with (
            pytest.raises(InvalidKeyError, match="Not an HMAC key"),
            raw_key_warning(),
        ):
            jws.decode(token, ec_pub_dict, algorithms=["HS256"])

    def test_decodes_with_malformed_jwk_dict_raises_invalid_key_error(
        self, jws: PyJWS, payload: bytes
    ) -> None:
        token = jws.encode(payload, Key.from_secret("secret", "HS256"))

        with (
            pytest.raises(InvalidKeyError, match='HMAC key should have "k" parameter'),
            raw_key_warning(),
        ):
            jws.decode(token, {"kty": "oct"}, algorithms=["HS256"])

        with (
            pytest.raises(InvalidKeyError, match="Unable to construct key from JWK"),
            raw_key_warning(),
        ):
            jws.decode(token, {"kty": "oct", "k": 123}, algorithms=["HS256"])

        none_token = jws.encode(payload, "", algorithm="none")
        with (
            pytest.raises(InvalidKeyError, match="Unable to construct key from JWK"),
            raw_key_warning(),
        ):
            jws.decode(
                none_token,
                {"kty": "oct", "k": "c2VjcmV0"},
                algorithms=["none"],
            )


class TestEncodeFalsyHeaderAlg:
    @pytest.mark.parametrize("alg", ["", None, 0, False])
    def test_token_alg_is_the_signing_alg(self, alg: Any) -> None:
        secret = "a" * 32
        jws = PyJWS()
        with raw_key_warning():
            token = jws.encode(
                b"payload", secret, algorithm="HS384", headers={"alg": alg}
            )

        assert jws.get_unverified_header(token)["alg"] == "HS384"
        key = Key.from_secret(secret, "HS384")
        assert jws.decode(token, key, algorithms=["HS384"]) == b"payload"

    def test_unsecured_token(self) -> None:
        jws = PyJWS()
        token = jws.encode(b"payload", "", algorithm=None, headers={"alg": None})

        assert jws.get_unverified_header(token)["alg"] == "none"


class TestMixedAlgorithmsDeprecation:
    """A str/bytes key with an algorithms list that mixes HMAC and asymmetric
    algorithms emits InsecureAlgorithmsWarning."""

    secret = b"0123456789abcdef0123456789abcdef"

    def _hs256_token(self) -> str:
        key = Key.from_secret(self.secret, "HS256")
        return PyJWS().encode(b"payload", key, algorithm="HS256")

    @crypto_required
    @pytest.mark.parametrize(
        "algorithms",
        [
            ["HS256", "RS256"],
            ["HS256", "PS256"],
            ["HS256", "ES256"],
            ["HS256", "EdDSA"],
            ["RS256", "HS256", "none"],
        ],
    )
    @pytest.mark.parametrize("as_str", [False, True])
    def test_raw_key_with_mixed_list_warns(
        self, algorithms: list[str], as_str: bool
    ) -> None:
        key = self.secret.decode() if as_str else self.secret

        with pytest.warns(
            InsecureAlgorithmsWarning, match=r"jwt\.Key\.load\(key, algorithm\)"
        ):
            assert PyJWS().decode(self._hs256_token(), key, algorithms) == b"payload"

    @crypto_required
    def test_warns_whatever_the_token_alg(self) -> None:
        private_key = load_key("testkey_rsa.priv", "RS256")
        rs256_token = PyJWS().encode(b"payload", private_key, algorithm="RS256")

        with pytest.raises(InvalidKeyError), pytest.warns(InsecureAlgorithmsWarning):
            PyJWS().decode(rs256_token, self.secret, ["HS256", "RS256"])

    @pytest.mark.parametrize(
        "algorithms", [["HS256"], ["HS256", "HS512"], ["HS256", "none"]]
    )
    def test_single_family_does_not_warn(self, algorithms: list[str]) -> None:
        token = self._hs256_token()
        with raw_key_warning():
            assert PyJWS().decode(token, self.secret, algorithms) == b"payload"

    @crypto_required
    @pytest.mark.parametrize("algorithms", ["RS256,HS256", "HS256 RS256"])
    def test_str_naming_both_families_warns(self, algorithms: str) -> None:
        # A str allow-list matches by substring, so it admits both families.
        token = self._hs256_token()
        with pytest.warns(InsecureAlgorithmsWarning), str_algorithms_warning():
            assert PyJWS().decode(token, self.secret, algorithms) == b"payload"

    def test_str_naming_one_family_does_not_warn(self) -> None:
        token = self._hs256_token()
        with raw_key_warning(), str_algorithms_warning():
            assert PyJWS().decode(token, self.secret, "HS256") == b"payload"

    @pytest.mark.parametrize(
        "make",
        [
            lambda: (name for name in ["HS256"]),
            lambda: map(str, ["HS256"]),
            lambda: filter(None, ["HS256"]),
            lambda: iter(["HS256"]),
            lambda: reversed(["HS256"]),
            lambda: iter(["HS256", "RS256"]),
        ],
    )
    @pytest.mark.filterwarnings(
        "ignore:algorithms should be a collection:jwt.warnings.RemovedInPyjwt3Warning"
    )
    def test_one_shot_iterables_are_not_consumed(self, make: Callable[[], Any]) -> None:
        token = self._hs256_token()
        with raw_key_warning():
            assert PyJWS().decode(token, self.secret, make()) == b"payload"

    @pytest.mark.filterwarnings(
        "ignore:algorithms should be a collection:jwt.warnings.RemovedInPyjwt3Warning"
    )
    def test_container_with_only_contains(self) -> None:
        class Allowed:
            def __init__(self, *names: str) -> None:
                self.names = names

            def __contains__(self, name: object) -> bool:
                return name in self.names

        token = self._hs256_token()

        with raw_key_warning():
            assert PyJWS().decode(token, self.secret, Allowed("HS256")) == b"payload"  # type: ignore[arg-type]
        if has_crypto:
            with pytest.warns(InsecureAlgorithmsWarning):
                PyJWS().decode(token, self.secret, Allowed("HS256", "RS256"))  # type: ignore[arg-type]

    @pytest.mark.filterwarnings(
        "ignore:algorithms should be a collection:jwt.warnings.RemovedInPyjwt3Warning"
    )
    def test_container_whose_membership_test_fails(self) -> None:
        class OnlyHS256:
            def __contains__(self, name: object) -> bool:
                if name != "HS256":
                    raise KeyError(name)
                return True

        token = self._hs256_token()
        with raw_key_warning():
            assert PyJWS().decode(token, self.secret, OnlyHS256()) == b"payload"  # type: ignore[arg-type]

    @pytest.mark.filterwarnings(
        "ignore:algorithms should be a collection:jwt.warnings.RemovedInPyjwt3Warning"
    )
    def test_iterable_without_membership_test_is_not_consumed(self) -> None:
        class OneShot:
            def __init__(self, *names: str) -> None:
                self.names = iter(names)

            def __iter__(self) -> Iterator[str]:
                return self.names

        token = self._hs256_token()

        with raw_key_warning():
            assert PyJWS().decode(token, self.secret, OneShot("HS256", "RS256")) == (  # type: ignore[arg-type]
                b"payload"
            )

    @crypto_required
    @pytest.mark.filterwarnings(
        "ignore:algorithms should be a collection:jwt.warnings.RemovedInPyjwt3Warning"
    )
    def test_container_failing_for_some_names_still_warns(self) -> None:
        class Strict:
            names = {"HS256", "RS256"}

            def __contains__(self, name: object) -> bool:
                if name not in self.names:
                    raise KeyError(name)
                return True

        with pytest.warns(InsecureAlgorithmsWarning):
            PyJWS().decode(self._hs256_token(), self.secret, Strict())  # type: ignore[arg-type]

    def test_registry_change_during_the_check(self) -> None:
        from jwt.algorithms import HMACAlgorithm

        jws = PyJWS()

        class Registering(list[str]):
            # Registers an algorithm the first time it is asked, as another
            # thread could while the check runs.
            def __contains__(self, name: object) -> bool:
                if "XH256" not in jws.get_algorithms():
                    jws.register_algorithm("XH256", HMACAlgorithm(HMACAlgorithm.SHA256))
                return super().__contains__(name)

        key = Key.from_secret(self.secret, "HS256")
        token = jws.encode(b"payload", key, algorithm="HS256")

        with raw_key_warning():
            assert jws.decode(token, self.secret, Registering(["HS256"])) == b"payload"

    def test_warning_is_shown_by_default(self) -> None:
        assert issubclass(InsecureAlgorithmsWarning, UserWarning)
        assert not issubclass(InsecureAlgorithmsWarning, DeprecationWarning)

    @pytest.mark.parametrize(
        "make",
        [
            lambda: (name for name in ["HS256"]),
            lambda: iter(["HS256"]),
            lambda: _ContainsOnly("HS256"),
            lambda: _IterableOnly("HS256"),
        ],
    )
    def test_non_collection_algorithms_are_deprecated(
        self, make: Callable[[], Any]
    ) -> None:
        key = Key.from_secret(self.secret, "HS256")
        with pytest.warns(
            RemovedInPyjwt3Warning, match="should be a collection"
        ) as record:
            assert PyJWS().decode(self._hs256_token(), key, make()) == b"payload"

        assert record[0].filename == __file__

    @pytest.mark.parametrize(
        "algorithms",
        [
            ["HS256"],
            ("HS256",),
            {"HS256"},
            frozenset(["HS256"]),
            {"HS256": None},
            {"HS256": None}.keys(),
            deque(["HS256"]),
        ],
    )
    def test_collections_are_not_deprecated(self, algorithms: Any) -> None:
        key = Key.from_secret(self.secret, "HS256")
        assert PyJWS().decode(self._hs256_token(), key, algorithms) == b"payload"

    def test_unhashable_entry(self) -> None:
        algorithms = cast(list[str], [["other"], "HS256"])

        token = self._hs256_token()
        with raw_key_warning():
            assert PyJWS().decode(token, self.secret, algorithms) == b"payload"

    @crypto_required
    def test_unregistered_asymmetric_name_does_not_warn(self) -> None:
        jws = PyJWS()
        jws.unregister_algorithm("RS256")

        token = self._hs256_token()
        with raw_key_warning():
            assert jws.decode(token, self.secret, ["HS256", "RS256"]) == b"payload"

    @crypto_required
    def test_asymmetric_only_does_not_warn(self) -> None:
        private_key = load_key("testkey_rsa.priv", "RS256")
        token = PyJWS().encode(b"payload", private_key, algorithm="RS256")
        with open(key_path("testkey_rsa.pub"), "rb") as f:
            public_key = f.read()

        with raw_key_warning():
            assert PyJWS().decode(token, public_key, ["RS256", "PS256"]) == b"payload"

    def test_unverified_decode_does_not_warn(self) -> None:
        token = self._hs256_token()
        with raw_key_warning():
            decoded = PyJWS().decode(
                token,
                self.secret,
                ["HS256", "RS256"],
                options={"verify_signature": False},
            )
        assert decoded == b"payload"

    @no_crypto_required
    def test_unregistered_asymmetric_algorithm_does_not_warn(self) -> None:
        # Without cryptography, RS256 is not registered, so the list does not
        # name an asymmetric algorithm this instance can use.
        token = self._hs256_token()
        with raw_key_warning():
            assert PyJWS().decode(token, self.secret, ["HS256", "RS256"]) == (
                b"payload"
            )

    @staticmethod
    def _custom_algorithm(asymmetric: Optional[bool]) -> Any:
        from jwt.algorithms import Algorithm

        class Custom(Algorithm):
            is_asymmetric = asymmetric

            def prepare_key(self, key: object) -> object:
                return key

            def sign(self, msg: bytes, key: object) -> bytes:
                return b""

            def verify(self, msg: bytes, key: object, sig: bytes) -> bool:
                return False

            @staticmethod
            def to_jwk(key_obj: object, as_dict: bool = False) -> Any:
                raise NotImplementedError

            @staticmethod
            def from_jwk(jwk: object) -> object:
                raise NotImplementedError

        return Custom()

    def test_built_in_algorithms_declare_is_asymmetric(self) -> None:
        from jwt.algorithms import get_default_algorithms, requires_cryptography

        algorithms = get_default_algorithms()

        assert all(alg.is_asymmetric is not None for alg in algorithms.values())
        assert {name for name, alg in algorithms.items() if alg.is_asymmetric} == (
            requires_cryptography if has_crypto else set()
        )

    @crypto_required
    def test_subclasses_of_built_in_algorithms_count(self) -> None:
        from jwt.algorithms import HMACAlgorithm, RSAAlgorithm

        class CustomHMAC(HMACAlgorithm):
            pass

        class CustomRSA(RSAAlgorithm):
            pass

        jws = PyJWS()
        jws.register_algorithm("XH256", CustomHMAC(CustomHMAC.SHA256))
        jws.register_algorithm("XR256", CustomRSA(CustomRSA.SHA256))
        token = self._hs256_token()
        xh256_key = Key.from_secret(self.secret, "XH256", jws=jws)
        hs_custom = jws.encode(b"payload", xh256_key, algorithm="XH256")

        with pytest.warns(InsecureAlgorithmsWarning):
            assert jws.decode(token, self.secret, ["HS256", "XR256"]) == b"payload"
        with pytest.warns(InsecureAlgorithmsWarning):
            assert jws.decode(hs_custom, self.secret, ["XH256", "RS256"]) == b"payload"

    @crypto_required
    def test_custom_algorithm_declared_asymmetric_counts(self) -> None:
        jws = PyJWS()
        jws.register_algorithm("XX", self._custom_algorithm(True))

        with pytest.warns(InsecureAlgorithmsWarning):
            assert jws.decode(self._hs256_token(), self.secret, ["HS256", "XX"]) == (
                b"payload"
            )

    @pytest.mark.parametrize("asymmetric", [False, None])
    def test_custom_algorithm_not_declared_asymmetric_does_not_count(
        self, asymmetric: Optional[bool]
    ) -> None:
        jws = PyJWS()
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", RemovedInPyjwt3Warning)
            jws.register_algorithm("XX", self._custom_algorithm(asymmetric))

        token = self._hs256_token()
        with raw_key_warning():
            assert jws.decode(token, self.secret, ["HS256", "XX"]) == b"payload"

    @pytest.mark.parametrize("value", ["yes", 1, 0])
    def test_registering_algorithm_with_non_bool_is_asymmetric_warns(
        self, value: Any
    ) -> None:
        jws = PyJWS()
        with pytest.warns(RemovedInPyjwt3Warning, match="not True or False"):
            jws.register_algorithm("XX", self._custom_algorithm(value))

        # Only True counts as asymmetric.
        token = self._hs256_token()
        with raw_key_warning():
            assert jws.decode(token, self.secret, ["HS256", "XX"]) == b"payload"

    def test_is_asymmetric_set_per_instance(self) -> None:
        from jwt.algorithms import Algorithm

        class PerInstance(Algorithm):
            def __init__(self, asymmetric: bool) -> None:
                self.is_asymmetric = asymmetric

            def prepare_key(self, key: object) -> object:
                return key

            def sign(self, msg: bytes, key: object) -> bytes:
                return b""

            def verify(self, msg: bytes, key: object, sig: bytes) -> bool:
                return False

            @staticmethod
            def to_jwk(key_obj: object, as_dict: bool = False) -> Any:
                raise NotImplementedError

            @staticmethod
            def from_jwk(jwk: object) -> object:
                raise NotImplementedError

        jws = PyJWS()
        jws.register_algorithm("XX", PerInstance(True))

        with pytest.warns(InsecureAlgorithmsWarning):
            jws.decode(self._hs256_token(), self.secret, ["HS256", "XX"])

    def test_registering_algorithm_without_is_asymmetric_warns(self) -> None:
        jws = PyJWS()

        with pytest.warns(RemovedInPyjwt3Warning, match="not True or False") as record:
            jws.register_algorithm("XX", self._custom_algorithm(None))

        assert record[0].filename == __file__
        assert "XX" in jws.get_algorithms()

    @pytest.mark.parametrize("asymmetric", [False, True])
    def test_registering_algorithm_with_is_asymmetric_does_not_warn(
        self, asymmetric: bool
    ) -> None:
        PyJWS().register_algorithm("XX", self._custom_algorithm(asymmetric))

    @crypto_required
    def test_registering_subclass_of_built_in_does_not_warn(self) -> None:
        from jwt.algorithms import HMACAlgorithm, RSAAlgorithm

        class CustomHMAC(HMACAlgorithm):
            pass

        class CustomRSA(RSAAlgorithm):
            pass

        jws = PyJWS()
        jws.register_algorithm("XH256", CustomHMAC(CustomHMAC.SHA256))
        jws.register_algorithm("XR256", CustomRSA(CustomRSA.SHA256))

    @crypto_required
    def test_typed_keys_do_not_warn(self) -> None:
        from jwt import Key

        with open(key_path("testkey_rsa.priv"), "rb") as f:
            private_key = cast(
                RSAPrivateKey, load_pem_private_key(f.read(), password=None)
            )
        rs256_token = PyJWS().encode(
            b"payload", Key.load(private_key, "RS256"), algorithm="RS256"
        )
        mixed = ["HS256", "RS256"]
        jwk = PyJWK.from_dict(
            {"kty": "oct", "alg": "HS256", "k": base64url_encode(self.secret).decode()}
        )

        assert PyJWS().decode(self._hs256_token(), jwk, mixed) == b"payload"
        assert (
            PyJWS().decode(self._hs256_token(), Key.from_secret(self.secret), mixed)
            == b"payload"
        )
        with raw_key_warning():
            assert (
                PyJWS().decode(rs256_token, private_key.public_key(), mixed)
                == b"payload"
            )

    @crypto_required
    def test_stacklevel_points_at_the_caller(self) -> None:
        import jwt

        key = Key.from_secret(self.secret, "HS256")
        token = jwt.encode({"some": "payload"}, key, algorithm="HS256")
        mixed = ["HS256", "RS256"]
        calls: list[Callable[[], object]] = [
            lambda: jwt.decode(token, self.secret, algorithms=mixed),
            lambda: jwt.decode_complete(token, self.secret, algorithms=mixed),
            lambda: jwt.PyJWT().decode(token, self.secret, algorithms=mixed),
            lambda: PyJWS().decode(token, self.secret, algorithms=mixed),
            lambda: PyJWS().decode_complete(token, self.secret, algorithms=mixed),
        ]

        for call in calls:
            with pytest.warns(InsecureAlgorithmsWarning) as record:
                call()
            assert len(record) == 1
            assert record[0].filename == __file__

    @crypto_required
    def test_warning_does_not_depend_on_the_working_directory(
        self, tmp_path: Any
    ) -> None:
        import os

        import jwt

        key = Key.from_secret(self.secret, "HS256")
        token = jwt.encode({"some": "payload"}, key, algorithm="HS256")
        # A caller whose code object has a relative filename, as in frozen
        # apps, bytecode-only installs and code run with exec().
        code = compile(
            "result = decode(token, key, algorithms=['HS256', 'RS256'])",
            "<string>",
            "exec",
        )
        namespace: dict[str, Any] = {
            "decode": jwt.decode,
            "token": token,
            "key": self.secret,
        }
        gone = tmp_path / "gone"
        gone.mkdir()
        cwd = os.getcwd()
        os.chdir(gone)
        try:
            try:
                gone.rmdir()
            except OSError:
                # Windows refuses to remove the working directory, so the
                # failure this test guards against cannot happen there.
                pytest.skip("the working directory cannot be removed here")
            with warnings.catch_warnings(record=True) as record:
                warnings.simplefilter("always")
                exec(code, namespace)
        finally:
            os.chdir(cwd)

        assert namespace["result"] == {"some": "payload"}
        assert [w.category for w in record] == [InsecureAlgorithmsWarning]
        assert record[0].filename == "<string>"


class _ContainsOnly:
    def __init__(self, *names: str) -> None:
        self.names = names

    def __contains__(self, name: object) -> bool:
        return name in self.names


class _IterableOnly:
    def __init__(self, *names: str) -> None:
        self.names = names

    def __iter__(self) -> Iterator[str]:
        return iter(self.names)


# Every algorithm name the tests below put in a token header.
ALGORITHM_NAMES = [
    "none",
    "HS256",
    "HS384",
    "HS512",
    "RS256",
    "RS384",
    "RS512",
    "PS256",
    "PS384",
    "PS512",
    "ES256",
    "ES256K",
    "ES384",
    "ES512",
    "ES521",
    "EdDSA",
]

# For each key type: the public and private JWK files (their "alg" is removed)
# and the algorithms a token may use with the public key when they are listed
# in ``algorithms``.
JWKS_WITHOUT_ALG = {
    "rsa": (
        "jwk_rsa_pub.json",
        "jwk_rsa_key.json",
        ["RS256", "RS384", "RS512", "PS256", "PS384", "PS512"],
    ),
    "oct": ("jwk_hmac.json", "jwk_hmac.json", ["HS256", "HS384", "HS512"]),
    "ec": ("jwk_ec_pub_P-256.json", "jwk_ec_key_P-256.json", ["ES256"]),
    "okp": ("jwk_okp_pub_Ed25519.json", "jwk_okp_key_Ed25519.json", ["EdDSA"]),
}

PAYLOAD = b"hello world"


def load_jwk_without_alg(key_file: str) -> dict[str, Any]:
    with open(key_path(key_file)) as keyfile:
        jwk_data: dict[str, Any] = json.load(keyfile)
    jwk_data.pop("alg", None)
    return jwk_data


def verifying_jwk(kind: str, algorithm: Optional[str] = None) -> PyJWK:
    return PyJWK(load_jwk_without_alg(JWKS_WITHOUT_ALG[kind][0]), algorithm)


def sign_for_jwk(kind: str, alg: str, payload: bytes = PAYLOAD, **kwargs: Any) -> str:
    signing_key = PyJWK(load_jwk_without_alg(JWKS_WITHOUT_ALG[kind][1]))
    return PyJWS().encode(
        payload, Key.load(signing_key.key, alg), algorithm=alg, **kwargs
    )


def token_with_alg(alg: str) -> str:
    header = base64url_encode(json.dumps({"alg": alg}).encode())
    return b".".join(
        [header, base64url_encode(PAYLOAD), base64url_encode(b"signature")]
    ).decode()


def kind_param(kind: str, alg: str) -> Any:
    marks = [] if kind == "oct" else [crypto_required]
    return pytest.param(kind, alg, id=f"{kind}-{alg}", marks=marks)


LISTED_ALGORITHMS = [
    kind_param(kind, alg)
    for kind, (_, _, algs) in JWKS_WITHOUT_ALG.items()
    for alg in algs
]
# Algorithms a key without "alg" never accepts: those of other key types, of
# other curves, and "none".
REJECTED_ALGORITHMS = [
    kind_param(kind, alg)
    for kind, (_, _, algs) in JWKS_WITHOUT_ALG.items()
    for alg in ALGORITHM_NAMES
    if alg not in algs
]
# A key type that accepts more than its derived algorithm, and one of the others.
OTHER_ACCEPTED_ALGORITHM = [kind_param("rsa", "PS256"), kind_param("oct", "HS384")]


class JWKWithoutSuperInit(PyJWK):
    def __init__(self, key: PyJWK) -> None:
        self.algorithm_name = key.algorithm_name
        self.Algorithm = key.Algorithm
        self.key = key.key


class JWKWithNoneForMissingAttributes(JWKWithoutSuperInit):
    def __getattr__(self, name: str) -> Any:
        return None


def oct_jwk_without_accepted_algorithms(source: str) -> PyJWK:
    """An oct key without a declared algorithm whose state was not set by
    PyJWK.__init__: it has no ``_accepted_algorithms``, or one that is not a
    frozenset."""
    key = verifying_jwk("oct")
    if source == "unpickled":
        # The state of a PyJWK pickled by a release before this attribute.
        del key._accepted_algorithms
        restored: PyJWK = pickle.loads(pickle.dumps(key))
        assert "_accepted_algorithms" not in vars(restored)
        return restored
    if source == "subclass":
        return JWKWithoutSuperInit(key)
    if source == "none-for-missing":
        return JWKWithNoneForMissingAttributes(key)
    if source == "list":
        key._accepted_algorithms = ["HS256", "HS384"]  # type: ignore[assignment]
        return key
    # A Mock specced on an instance has the attribute, as a Mock.
    spec = key if source == "mock-of-instance" else PyJWK
    return mock.Mock(
        spec=spec,
        algorithm_name=key.algorithm_name,
        Algorithm=key.Algorithm,
        key=key.key,
    )


class RegistryDroppingAfterLookup(dict[str, Any]):
    """An algorithm registry whose entry for ``name`` is removed right after
    it is looked up, as by unregister_algorithm() in another thread."""

    def __init__(self, registry: dict[str, Any], name: str) -> None:
        super().__init__(registry)
        self.name = name

    def _drop(self, key: object) -> None:
        if key == self.name:
            super().pop(self.name, None)

    def get(self, key: str, default: Any = None) -> Any:
        value = super().get(key, default)
        self._drop(key)
        return value

    def __contains__(self, key: object) -> bool:
        found = super().__contains__(key)
        self._drop(key)
        return found

    def __getitem__(self, key: str) -> Any:
        value = super().__getitem__(key)
        self._drop(key)
        return value


class KeyTypeObject:
    """A ``kty`` value from Python code rather than JSON: an object without a
    hash that compares equal to a key type name."""

    __hash__ = None  # type: ignore[assignment]

    def __init__(self, name: str) -> None:
        self.name = name

    def __eq__(self, other: object) -> bool:
        return other == self.name


class TestJWSWithJWKWithoutAlg:
    @pytest.mark.parametrize(("kind", "alg"), LISTED_ALGORITHMS)
    def test_decode_accepts_listed_algorithm_for_key_type(
        self, jws: PyJWS, kind: str, alg: str
    ) -> None:
        token = sign_for_jwk(kind, alg)

        decoded = jws.decode_complete(token, verifying_jwk(kind), algorithms=[alg])

        assert decoded["header"]["alg"] == alg
        assert decoded["payload"] == PAYLOAD
        assert jws.decode(token, verifying_jwk(kind), ALGORITHM_NAMES) == PAYLOAD

    @pytest.mark.parametrize(("kind", "alg"), LISTED_ALGORITHMS)
    def test_decode_verifies_signature_with_token_algorithm(
        self, jws: PyJWS, kind: str, alg: str
    ) -> None:
        header, payload, _ = sign_for_jwk(kind, alg).split(".")
        signature = sign_for_jwk(kind, alg, payload=b"other").split(".")[2]

        with pytest.raises(InvalidSignatureError):
            jws.decode(
                f"{header}.{payload}.{signature}",
                verifying_jwk(kind),
                algorithms=[alg],
            )

    @pytest.mark.parametrize(("kind", "alg"), REJECTED_ALGORITHMS)
    def test_decode_rejects_listed_algorithm_that_does_not_fit_key(
        self, jws: PyJWS, kind: str, alg: str
    ) -> None:
        with pytest.raises(
            InvalidAlgorithmError, match="does not match the key's algorithm"
        ):
            jws.decode(token_with_alg(alg), verifying_jwk(kind), ALGORITHM_NAMES)

    @pytest.mark.parametrize(("kind", "alg"), OTHER_ACCEPTED_ALGORITHM)
    @pytest.mark.parametrize("declared_in", ["jwk", "argument"])
    def test_declared_algorithm_rejects_other_listed_algorithm(
        self, jws: PyJWS, kind: str, alg: str, declared_in: str
    ) -> None:
        default = verifying_jwk(kind).algorithm_name
        if declared_in == "jwk":
            jwk_data = load_jwk_without_alg(JWKS_WITHOUT_ALG[kind][0])
            key = PyJWK(dict(jwk_data, alg=default))
        else:
            key = verifying_jwk(kind, algorithm=default)
        with pytest.raises(
            InvalidAlgorithmError, match="does not match the key's algorithm"
        ):
            jws.decode(sign_for_jwk(kind, alg), key, algorithms=[default, alg])
        assert jws.decode(sign_for_jwk(kind, default), key, [default, alg]) == PAYLOAD

    def test_empty_alg_accepts_listed_algorithm_like_missing_alg(
        self, jws: PyJWS
    ) -> None:
        key = PyJWK(dict(load_jwk_without_alg("jwk_hmac.json"), alg=""))

        assert jws.decode(sign_for_jwk("oct", "HS384"), key, ["HS384"]) == PAYLOAD

    @pytest.mark.parametrize(("kind", "alg"), OTHER_ACCEPTED_ALGORITHM)
    def test_decode_without_algorithms_accepts_only_derived_algorithm(
        self, jws: PyJWS, kind: str, alg: str
    ) -> None:
        key = verifying_jwk(kind)

        assert jws.decode(sign_for_jwk(kind, key.algorithm_name), key) == PAYLOAD
        with pytest.raises(InvalidAlgorithmError, match="not allowed"):
            jws.decode(sign_for_jwk(kind, alg), key)
        with pytest.raises(InvalidAlgorithmError, match="not allowed"):
            jws.decode_complete(sign_for_jwk(kind, alg), key, algorithms=None)

    @pytest.mark.parametrize(("kind", "alg"), OTHER_ACCEPTED_ALGORITHM)
    def test_decode_with_empty_algorithms_rejects_every_algorithm(
        self, jws: PyJWS, kind: str, alg: str
    ) -> None:
        key = verifying_jwk(kind)

        for token_alg in (key.algorithm_name, alg):
            with pytest.raises(InvalidAlgorithmError, match="not allowed"):
                jws.decode(sign_for_jwk(kind, token_alg), key, algorithms=[])

    @pytest.mark.parametrize(("kind", "alg"), OTHER_ACCEPTED_ALGORITHM)
    @pytest.mark.parametrize("collection", [list, tuple, set, frozenset])
    def test_decode_accepts_algorithms_collection(
        self, jws: PyJWS, kind: str, alg: str, collection: Any
    ) -> None:
        key = verifying_jwk(kind)
        algorithms = collection([key.algorithm_name, alg])

        assert jws.decode(sign_for_jwk(kind, alg), key, algorithms) == PAYLOAD

    @pytest.mark.parametrize(("kind", "alg"), OTHER_ACCEPTED_ALGORITHM)
    def test_decode_with_algorithms_string_accepts_only_that_name(
        self, jws: PyJWS, kind: str, alg: str
    ) -> None:
        key = verifying_jwk(kind)
        token = sign_for_jwk(kind, alg)

        with str_algorithms_warning():
            assert jws.decode(token, key, algorithms=alg) == PAYLOAD
        with pytest.raises(InvalidAlgorithmError, match="not allowed"):
            with str_algorithms_warning():
                jws.decode(token, key, algorithms=key.algorithm_name)

    @pytest.mark.parametrize("alg", ["HS256", "HS384"])
    def test_oct_key_rejects_hmac_algorithm_when_only_rsa_is_listed(
        self, jws: PyJWS, alg: str
    ) -> None:
        with pytest.raises(InvalidAlgorithmError, match="not allowed"):
            jws.decode(
                sign_for_jwk("oct", alg),
                verifying_jwk("oct"),
                algorithms=["RS256", "RS384", "RS512"],
            )

    @pytest.mark.parametrize(("kind", "alg"), OTHER_ACCEPTED_ALGORITHM)
    def test_decode_rejects_algorithm_not_registered_on_instance(
        self, kind: str, alg: str
    ) -> None:
        key = verifying_jwk(kind)
        default = key.algorithm_name
        restricted = PyJWS(algorithms=[default])
        unregistered = PyJWS()
        unregistered.unregister_algorithm(alg)

        for jws in (restricted, unregistered):
            with pytest.raises(InvalidAlgorithmError, match="not supported"):
                jws.decode(sign_for_jwk(kind, alg), key, algorithms=[default, alg])
            assert jws.decode(sign_for_jwk(kind, default), key, [default]) == PAYLOAD

    @pytest.mark.parametrize(("kind", "alg"), OTHER_ACCEPTED_ALGORITHM)
    def test_decode_rejects_algorithm_registered_for_other_key_type(
        self, kind: str, alg: str
    ) -> None:
        jws = PyJWS()
        jws.unregister_algorithm(alg)
        jws.register_algorithm(alg, NoneAlgorithm())

        with pytest.raises(InvalidAlgorithmError, match="not supported"):
            jws.decode(sign_for_jwk(kind, alg), verifying_jwk(kind), [alg])

    def test_decode_verifies_with_algorithm_registered_on_instance(self) -> None:
        class RejectingHMAC(HMACAlgorithm):
            def verify(self, msg: bytes, key: bytes, sig: bytes) -> bool:
                return False

        jws = PyJWS()
        jws.unregister_algorithm("HS384")
        jws.register_algorithm("HS384", RejectingHMAC(HMACAlgorithm.SHA384))

        with pytest.raises(InvalidSignatureError):
            jws.decode(sign_for_jwk("oct", "HS384"), verifying_jwk("oct"), ["HS384"])

    def test_decode_checks_key_length_for_token_algorithm(self) -> None:
        token = sign_for_jwk("oct", "HS512")
        key = verifying_jwk("oct")
        strict = PyJWS(options={"enforce_minimum_key_length": True})

        assert strict.decode(sign_for_jwk("oct", "HS256"), key, ["HS256"]) == PAYLOAD
        with pytest.warns(InsecureKeyLengthWarning, match="64 bytes"):
            PyJWS().decode(token, key, algorithms=["HS512"])
        with pytest.raises(InvalidKeyError, match="64 bytes"):
            strict.decode(token, key, algorithms=["HS512"])

    @pytest.mark.parametrize(("kind", "alg"), OTHER_ACCEPTED_ALGORITHM)
    def test_decode_detached_payload_with_listed_algorithm(
        self, jws: PyJWS, kind: str, alg: str
    ) -> None:
        token = sign_for_jwk(kind, alg, is_payload_detached=True)

        decoded = jws.decode_complete(
            token, verifying_jwk(kind), algorithms=[alg], detached_payload=PAYLOAD
        )

        assert decoded["payload"] == PAYLOAD
        with pytest.raises(InvalidAlgorithmError):
            jws.decode(token, verifying_jwk(kind), detached_payload=PAYLOAD)

    @pytest.mark.parametrize(("kind", "alg"), OTHER_ACCEPTED_ALGORITHM)
    def test_module_decode_functions_accept_listed_algorithm(
        self, kind: str, alg: str
    ) -> None:
        token = sign_for_jwk(kind, alg)

        assert api_jws.decode(token, verifying_jwk(kind), [alg]) == PAYLOAD
        decoded = api_jws.decode_complete(token, verifying_jwk(kind), [alg])
        assert decoded["header"]["alg"] == alg

    @pytest.mark.parametrize(("kind", "alg"), OTHER_ACCEPTED_ALGORITHM)
    def test_encode_uses_derived_algorithm(
        self, jws: PyJWS, kind: str, alg: str
    ) -> None:
        signing_key = PyJWK(load_jwk_without_alg(JWKS_WITHOUT_ALG[kind][1]))

        token = jws.encode(PAYLOAD, signing_key)

        assert signing_key.algorithm_name != alg
        assert jws.get_unverified_header(token)["alg"] == signing_key.algorithm_name
        assert jws.decode(token, verifying_jwk(kind)) == PAYLOAD

    @pytest.mark.parametrize(
        "source",
        [
            "unpickled",
            "subclass",
            "mock",
            "mock-of-instance",
            "none-for-missing",
            "list",
        ],
    )
    def test_key_without_accepted_algorithms_accepts_only_its_algorithm(
        self, jws: PyJWS, source: str
    ) -> None:
        key = oct_jwk_without_accepted_algorithms(source)
        token = sign_for_jwk("oct", "HS256")

        assert jws.decode(token, key) == PAYLOAD
        assert jws.decode(token, key, algorithms=["HS256", "HS384"]) == PAYLOAD
        for algorithms in (["HS256", "HS384"], ["HS384"]):
            with pytest.raises(
                InvalidAlgorithmError, match="does not match the key's algorithm"
            ):
                jws.decode(sign_for_jwk("oct", "HS384"), key, algorithms)
        hs384_only = PyJWS(algorithms=["HS384"])
        for token_alg in ("HS256", "HS384"):
            with pytest.raises(InvalidAlgorithmError, match="Algorithm not supported"):
                hs384_only.decode(
                    sign_for_jwk("oct", token_alg), key, ["HS256", "HS384"]
                )

    @pytest.mark.parametrize(("kind", "alg"), OTHER_ACCEPTED_ALGORITHM)
    @pytest.mark.parametrize("disabled_by", ["algorithms", "unregister"])
    def test_other_algorithm_verifies_when_derived_algorithm_is_disabled(
        self, kind: str, alg: str, disabled_by: str
    ) -> None:
        key = verifying_jwk(kind)
        derived = key.algorithm_name
        if disabled_by == "algorithms":
            jws = PyJWS(algorithms=[alg])
        else:
            jws = PyJWS()
            jws.unregister_algorithm(derived)

        assert jws.decode(sign_for_jwk(kind, alg), key, algorithms=[alg]) == PAYLOAD
        assert jws.decode(sign_for_jwk(kind, alg), key, [derived, alg]) == PAYLOAD
        for algorithms in ([derived, alg], None):
            with pytest.raises(InvalidAlgorithmError, match="Algorithm not supported"):
                jws.decode(sign_for_jwk(kind, derived), key, algorithms=algorithms)

    @pytest.mark.parametrize(("kind", "alg"), OTHER_ACCEPTED_ALGORITHM)
    def test_pyjwt_other_algorithm_verifies_when_derived_algorithm_is_disabled(
        self, kind: str, alg: str
    ) -> None:
        key = verifying_jwk(kind)
        derived = key.algorithm_name
        signing_key = PyJWK(load_jwk_without_alg(JWKS_WITHOUT_ALG[kind][1])).key
        claims = {"some": "payload"}
        pyjwt = PyJWT()
        pyjwt._jws.unregister_algorithm(derived)

        token = PyJWT().encode(claims, Key.load(signing_key, alg), algorithm=alg)
        assert pyjwt.decode(token, key, algorithms=[alg]) == claims
        token = PyJWT().encode(
            claims, Key.load(signing_key, derived), algorithm=derived
        )
        with pytest.raises(InvalidAlgorithmError, match="Algorithm not supported"):
            pyjwt.decode(token, key, algorithms=[derived, alg])

    @pytest.mark.parametrize(("kind", "alg"), OTHER_ACCEPTED_ALGORITHM)
    def test_other_algorithm_disabled_on_instance_is_refused(
        self, kind: str, alg: str
    ) -> None:
        key = verifying_jwk(kind)
        derived = key.algorithm_name
        neither = {"rsa": "RS512", "oct": "HS512"}[kind]

        for jws in (PyJWS(algorithms=[derived]), PyJWS(algorithms=[neither])):
            with pytest.raises(InvalidAlgorithmError, match="Algorithm not supported"):
                jws.decode(sign_for_jwk(kind, alg), key, algorithms=[derived, alg])

    @pytest.mark.parametrize(("kind", "alg"), OTHER_ACCEPTED_ALGORITHM)
    def test_unregister_algorithm_refuses_only_that_algorithm(
        self, kind: str, alg: str
    ) -> None:
        key = verifying_jwk(kind)
        derived = key.algorithm_name
        algorithms = [derived, alg]

        for removed, kept in ((derived, alg), (alg, derived)):
            jws = PyJWS()
            jws.unregister_algorithm(removed)
            with pytest.raises(InvalidAlgorithmError, match="Algorithm not supported"):
                jws.decode(sign_for_jwk(kind, removed), key, algorithms)
            assert jws.decode(sign_for_jwk(kind, kept), key, algorithms) == PAYLOAD

    @pytest.mark.parametrize(("kind", "alg"), OTHER_ACCEPTED_ALGORITHM)
    @pytest.mark.parametrize("declared_in", ["jwk", "argument"])
    def test_declared_algorithm_disabled_on_instance_is_refused(
        self, kind: str, alg: str, declared_in: str
    ) -> None:
        declared = verifying_jwk(kind).algorithm_name
        if declared_in == "jwk":
            jwk_data = load_jwk_without_alg(JWKS_WITHOUT_ALG[kind][0])
            key = PyJWK(dict(jwk_data, alg=declared))
        else:
            key = verifying_jwk(kind, algorithm=declared)
        jws = PyJWS(algorithms=[alg])

        for token_alg in (declared, alg):
            with pytest.raises(InvalidAlgorithmError, match="Algorithm not supported"):
                jws.decode(sign_for_jwk(kind, token_alg), key, [declared, alg])

    @pytest.mark.parametrize(("kind", "alg"), OTHER_ACCEPTED_ALGORITHM)
    def test_decode_looks_up_registered_algorithm_once(
        self, kind: str, alg: str
    ) -> None:
        jws = PyJWS()
        registry = RegistryDroppingAfterLookup(jws._algorithms, alg)
        jws._algorithms = registry

        assert jws.decode(sign_for_jwk(kind, alg), verifying_jwk(kind), [alg]) == (
            PAYLOAD
        )
        assert alg not in dict(registry)

    @pytest.mark.parametrize(("kind", "alg"), OTHER_ACCEPTED_ALGORITHM)
    def test_key_type_object_uses_derived_algorithm_family(
        self, jws: PyJWS, kind: str, alg: str
    ) -> None:
        jwk_data = load_jwk_without_alg(JWKS_WITHOUT_ALG[kind][0])
        jwk_data["kty"] = KeyTypeObject(jwk_data["kty"])
        key = PyJWK(jwk_data)

        assert key.algorithm_name == verifying_jwk(kind).algorithm_name
        assert jws.decode(sign_for_jwk(kind, alg), key, algorithms=[alg]) == PAYLOAD


class TestStrAlgorithmsDeprecation:
    """algorithms given as a str is matched by substring. It is deprecated,
    and PyJWT 3 raises TypeError for it."""

    secret = "a-secret-that-is-at-least-32-bytes-long"

    def _key(self) -> Key:
        return Key.from_secret(self.secret)

    @pytest.mark.parametrize(
        "decode",
        [
            lambda tok, key: PyJWS().decode(tok, key, algorithms="HS256"),
            lambda tok, key: PyJWS().decode_complete(tok, key, algorithms="HS256"),
            lambda tok, key: PyJWT().decode(tok, key, algorithms="HS256"),
            lambda tok, key: api_jws.decode(tok, key, algorithms="HS256"),
        ],
    )
    def test_decode_warns_once_at_the_caller(
        self, decode: Callable[[str, Key], Any]
    ) -> None:
        key = self._key()
        token = PyJWS().encode(b'{"a":1}', key)
        with warnings.catch_warnings(record=True) as record:
            warnings.simplefilter("always")
            decode(token, key)

        assert [w.category for w in record] == [RemovedInPyjwt3Warning]
        assert record[0].filename == __file__
        message = str(record[0].message)
        assert "not a str" in message
        assert "matched by substring" in message
        assert "TypeError in PyJWT 3" in message

    def test_message_does_not_include_the_value(self) -> None:
        key = self._key()
        token = PyJWS().encode(b"payload", key)
        with str_algorithms_warning() as record:
            PyJWS().decode(token, key, algorithms="HS256,unique-value")
        assert "unique-value" not in str(record[0].message)

    @crypto_required
    def test_substring_match_still_works_and_warns(self) -> None:
        # The hazard the warning is about: "ES256K" contains "ES256".
        key = load_key("testkey_ec.priv", "ES256")
        token = PyJWS().encode(b"payload", key)
        verifying = load_key("testkey_ec.pub", "ES256")

        with str_algorithms_warning():
            assert PyJWS().decode(token, verifying, algorithms="ES256K") == b"payload"

    def test_warns_without_verification(self) -> None:
        token = PyJWS().encode(b"payload", self._key())
        with str_algorithms_warning():
            PyJWS().decode(
                token, algorithms="HS256", options={"verify_signature": False}
            )

    def test_constructor_warns_at_the_caller(self) -> None:
        with str_algorithms_warning() as record:
            jws = PyJWS(algorithms="HS256")
        assert record[0].filename == __file__
        assert "split into characters" in str(record[0].message)
        # Unchanged behaviour: every multi-character name is disabled.
        assert sorted(jws.get_algorithms()) == ["2", "5", "6", "H", "S"]

    @string_like
    def test_string_like_algorithms_warn_like_a_str(self, make: Any) -> None:
        key = self._key()
        token = PyJWS().encode(b"payload", key)
        algorithms = make("HS256")
        with str_algorithms_warning() as record:
            assert PyJWS().decode(token, key, algorithms=algorithms) == b"payload"
        assert len(record) == 1
        assert record[0].filename == __file__

        with str_algorithms_warning() as record:
            PyJWS(algorithms=algorithms)
        assert "split into characters" in str(record[0].message)

    @not_string_like
    def test_values_not_equal_to_their_str_do_not_warn(self, cls: Any) -> None:
        key = self._key()
        token = PyJWS().encode(b"payload", key)
        algorithms = cls("HS256", "HS256")
        assert PyJWS().decode(token, key, algorithms=algorithms) == b"payload"
        assert PyJWS(algorithms=algorithms).get_algorithms() == ["HS256"]

    def test_key_creating_mapping_is_unchanged(self) -> None:
        key = self._key()
        token = PyJWS().encode(b"payload", key)
        algorithms: Any = KeyCreatingMapping(dict, {"HS256": True})
        assert PyJWS().decode(token, key, algorithms=algorithms) == b"payload"
        PyJWS(algorithms=algorithms)
        assert sorted(algorithms) == ["HS256"]

    def test_str_and_eq_are_never_called_on_a_collection(self) -> None:
        key = self._key()
        token = PyJWS().encode(b"payload", key)
        for algorithms in recording_collections("HS256"):
            assert PyJWS().decode(token, key, algorithms=algorithms) == b"payload"
            PyJWS(algorithms=algorithms)
            assert algorithms.calls == []

    @pytest.mark.parametrize("algorithms", [["HS256"], ("HS256",), {"HS256"}, None])
    def test_other_values_do_not_warn(self, algorithms: Any) -> None:
        key = self._key()
        token = PyJWS(algorithms=algorithms).encode(b"payload", key)
        assert PyJWS(algorithms=algorithms).decode(token, key, algorithms) == (
            b"payload"
        )
