import json
from decimal import Decimal

import pytest

from jwt.algorithms import NoneAlgorithm, has_crypto
from jwt.api_jwk import PyJWK
from jwt.api_jws import PyJWS
from jwt.exceptions import (
    DecodeError,
    InvalidAlgorithmError,
    InvalidKeyError,
    InvalidSignatureError,
    InvalidTokenError,
)
from jwt.utils import base64url_decode, base64url_encode
from jwt.warnings import RemovedInPyjwt3Warning

from .utils import crypto_required, key_path, no_crypto_required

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
        token = jws.encode(payload, "secret")

        jws.decode(token, "secret", options={"verify_signature": False})

        assert jws.options["verify_signature"]

    def test_options_must_be_dict(self) -> None:
        pytest.raises(TypeError, PyJWS, options=object())
        pytest.raises((TypeError, ValueError), PyJWS, options=("something"))

    def test_encode_decode(self, jws: PyJWS, payload: bytes) -> None:
        secret = "secret"
        jws_message = jws.encode(payload, secret, algorithm="HS256")
        decoded_payload = jws.decode(jws_message, secret, algorithms=["HS256"])

        assert decoded_payload == payload

    def test_decode_fails_when_alg_is_not_on_method_algorithms_param(
        self, jws: PyJWS, payload: bytes
    ) -> None:
        secret = "secret"
        jws_token = jws.encode(payload, secret, algorithm="HS256")
        jws.decode(jws_token, secret, algorithms=["HS256"])

        with pytest.raises(InvalidAlgorithmError):
            jws.decode(jws_token, secret, algorithms=["HS384"])

    def test_decode_works_with_unicode_token(self, jws: PyJWS) -> None:
        secret = "secret"
        unicode_jws = (
            "eyJhbGciOiAiSFMyNTYiLCAidHlwIjogIkpXVCJ9"
            ".eyJoZWxsbyI6ICJ3b3JsZCJ9"
            ".tvagLDLoaiJKxOKqpBXSEGy7SYSifZhjntgm9ctpyj8"
        )

        jws.decode(unicode_jws, secret, algorithms=["HS256"])

    def test_decode_missing_segments_throws_exception(self, jws: PyJWS) -> None:
        secret = "secret"
        example_jws = "eyJhbGciOiAiSFMyNTYiLCAidHlwIjogIkpXVCJ9.eyJoZWxsbyI6ICJ3b3JsZCJ9"  # Missing segment

        with pytest.raises(DecodeError) as context:
            jws.decode(example_jws, secret, algorithms=["HS256"])

        exception = context.value
        assert str(exception) == "Not enough segments"

    def test_decode_invalid_token_type_is_none(self, jws: PyJWS) -> None:
        example_jws = None
        example_secret = "secret"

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
        example_secret = "secret"

        with pytest.raises(DecodeError) as context:
            jws.decode(
                example_jws,  # type: ignore[arg-type]
                example_secret,
                algorithms=["HS256"],
            )

        exception = context.value
        assert "Invalid token type" in str(exception)

    def test_decode_with_non_mapping_header_throws_exception(self, jws: PyJWS) -> None:
        secret = "secret"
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
        msg = jws.encode(payload, "secret")
        decoded = jws.decode_complete(msg, "secret", algorithms=["HS256"])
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
        jws.encode(payload, "secret", algorithm="HS256")

        with pytest.raises(NotImplementedError) as context:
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

        msg = jws.encode(payload, priv_key, headers={"alg": "ES256"})
        assert b"hello world" == jws.decode(msg, pub_key, algorithms=["ES256"])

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

        msg = jws.encode(payload, priv_key, algorithm="HS256", headers={"alg": "ES256"})
        assert b"hello world" == jws.decode(msg, pub_key, algorithms=["ES256"])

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

        with pytest.raises(InvalidAlgorithmError) as context:
            jws.decode(example_jws, "secret", algorithms=["hs256"])

        exception = context.value
        assert str(exception) == "Algorithm not supported"

    def test_bad_secret(self, jws: PyJWS, payload: bytes) -> None:
        right_secret = "foo"
        bad_secret = "bar"
        jws_message = jws.encode(payload, right_secret)

        with pytest.raises(DecodeError) as excinfo:
            # Backward compat for ticket #315
            jws.decode(jws_message, bad_secret, algorithms=["HS256"])
        assert "Signature verification failed" == str(excinfo.value)

        with pytest.raises(InvalidSignatureError) as excinfo:
            jws.decode(jws_message, bad_secret, algorithms=["HS256"])
        assert "Signature verification failed" == str(excinfo.value)

    def test_decodes_valid_jws(self, jws: PyJWS, payload: bytes) -> None:
        example_secret = "secret"
        example_jws = (
            b"eyJ0eXAiOiJKV1QiLCJhbGciOiJIUzI1NiJ9."
            b"aGVsbG8gd29ybGQ."
            b"gEW0pdU4kxPthjtehYdhxB9mMOGajt1xCKlGGXDJ8PM"
        )

        decoded_payload = jws.decode(example_jws, example_secret, algorithms=["HS256"])

        assert decoded_payload == payload

    def test_decodes_complete_valid_jws(self, jws: PyJWS, payload: bytes) -> None:
        example_secret = "secret"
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
        with open(key_path("testkey_ec.pub")) as fp:
            example_pubkey = fp.read()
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
        with open(key_path("testkey_rsa.pub")) as fp:
            example_pubkey = fp.read()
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
        example_secret = "secret"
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
        right_secret = "foo"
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

        with pytest.raises(DecodeError) as exc:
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

        jws.decode(
            example_jws,
            key=example_secret,
            options={"verify_signature": False},
        )

    def test_load_no_verification(self, jws: PyJWS, payload: bytes) -> None:
        right_secret = "foo"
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
        right_secret = "foo"
        jws_message = jws.encode(payload, right_secret)

        with pytest.raises(InvalidKeyError, match="must not be empty"):
            jws.decode(jws_message, algorithms=["HS256"])

    def test_verify_signature_with_no_secret(self, jws: PyJWS, payload: bytes) -> None:
        right_secret = "foo"
        jws_message = jws.encode(payload, right_secret)

        with pytest.raises(InvalidKeyError, match="must not be empty"):
            jws.decode(jws_message, algorithms=["HS256"])

    def test_verify_signature_with_no_algo_header_throws_exception(
        self, jws: PyJWS, payload: bytes
    ) -> None:
        example_jws = b"e30.eyJhIjo1fQ.KEh186CjVw_Q8FadjJcaVnE7hO5Z9nHBbU8TgbhHcBY"

        with pytest.raises(InvalidAlgorithmError):
            jws.decode(example_jws, "secret", algorithms=["HS256"])

    def test_invalid_crypto_alg(self, jws: PyJWS, payload: bytes) -> None:
        with pytest.raises(NotImplementedError):
            jws.encode(payload, "secret", algorithm="HS1024")

    @no_crypto_required
    def test_missing_crypto_library_better_error_messages(
        self, jws: PyJWS, payload: bytes
    ) -> None:
        with pytest.raises(NotImplementedError) as excinfo:
            jws.encode(payload, "secret", algorithm="RS256")
            assert "cryptography" in str(excinfo.value)

    def test_unicode_secret(self, jws: PyJWS, payload: bytes) -> None:
        secret = "\xc2"
        jws_message = jws.encode(payload, secret)
        decoded_payload = jws.decode(jws_message, secret, algorithms=["HS256"])

        assert decoded_payload == payload

    def test_nonascii_secret(self, jws: PyJWS, payload: bytes) -> None:
        secret = "\xc2"  # char value that ascii codec cannot decode
        jws_message = jws.encode(payload, secret)

        decoded_payload = jws.decode(jws_message, secret, algorithms=["HS256"])

        assert decoded_payload == payload

    def test_bytes_secret(self, jws: PyJWS, payload: bytes) -> None:
        secret = b"\xc2"  # char value that ascii codec cannot decode
        jws_message = jws.encode(payload, secret)

        decoded_payload = jws.decode(jws_message, secret, algorithms=["HS256"])

        assert decoded_payload == payload

    @pytest.mark.parametrize("sort_headers", (False, True))
    def test_sorting_of_headers(
        self, jws: PyJWS, payload: bytes, sort_headers: bool
    ) -> None:
        jws_message = jws.encode(
            payload,
            key="\xc2",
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
        example_secret = "secret"

        with pytest.raises(DecodeError) as exc:
            jws.decode(example_jws, example_secret, algorithms=["HS256"])

        assert "header padding" in str(exc.value)

    def test_decode_invalid_header_string(self, jws: PyJWS) -> None:
        example_jws = (
            "eyJhbGciOiAiSFMyNTbpIiwgInR5cCI6ICJKV1QifQ=="
            ".eyJoZWxsbyI6ICJ3b3JsZCJ9"
            ".tvagLDLoaiJKxOKqpBXSEGy7SYSifZhjntgm9ctpyj8"
        )
        example_secret = "secret"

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
            jws.decode(example_jws, "secret", algorithms=["HS256"])

    def test_decode_invalid_payload_padding(self, jws: PyJWS) -> None:
        example_jws = (
            "eyJhbGciOiAiSFMyNTYiLCAidHlwIjogIkpXVCJ9"
            ".aeyJoZWxsbyI6ICJ3b3JsZCJ9"
            ".tvagLDLoaiJKxOKqpBXSEGy7SYSifZhjntgm9ctpyj8"
        )
        example_secret = "secret"

        with pytest.raises(DecodeError) as exc:
            jws.decode(example_jws, example_secret, algorithms=["HS256"])

        assert "Invalid payload padding" in str(exc.value)

    def test_decode_invalid_crypto_padding(self, jws: PyJWS) -> None:
        example_jws = (
            "eyJhbGciOiAiSFMyNTYiLCAidHlwIjogIkpXVCJ9"
            ".eyJoZWxsbyI6ICJ3b3JsZCJ9"
            ".aatvagLDLoaiJKxOKqpBXSEGy7SYSifZhjntgm9ctpyj8"
        )
        example_secret = "secret"

        with pytest.raises(DecodeError) as exc:
            jws.decode(example_jws, example_secret, algorithms=["HS256"])

        assert "Invalid crypto padding" in str(exc.value)

    def test_decode_rejects_non_canonical_crypto_segment(
        self, jws: PyJWS, payload: bytes
    ) -> None:
        secret = "a" * 32
        token = jws.encode(payload, secret, algorithm="HS256")
        header, encoded_payload, signature = token.split(".")
        mutated_token = ".".join((header, encoded_payload, f"{signature}!!!!"))

        with pytest.raises(DecodeError, match="Invalid crypto padding"):
            jws.decode(mutated_token, secret, algorithms=["HS256"])

    def test_decode_accepts_padded_crypto_segment(
        self, jws: PyJWS, payload: bytes
    ) -> None:
        secret = "a" * 32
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
        secret = "a" * 32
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
            key="secret",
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

        jws_message = jws.encode(payload, priv_rsakey, algorithm=algo)

        with open(key_path("testkey_rsa.pub"), "rb") as rsa_pub_file:
            pub_rsakey = load_ssh_public_key(rsa_pub_file.read())

        assert isinstance(pub_rsakey, RSAPublicKey)

        jws.decode(jws_message, pub_rsakey, algorithms=[algo])

        # string-formatted key
        with open(key_path("testkey_rsa.priv")) as rsa_priv_file:
            priv_rsakey_str = rsa_priv_file.read()
            jws_message = jws.encode(payload, priv_rsakey_str, algorithm=algo)

        with open(key_path("testkey_rsa.pub")) as rsa_pub_file:
            pub_rsakey_str = rsa_pub_file.read()
            jws.decode(jws_message, pub_rsakey_str, algorithms=[algo])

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

        jws_message = jws.encode(payload, priv_eckey, algorithm=algo)

        with open(key_path(pub_key_file)) as pub_file:
            pub_eckey = ECAlgorithm.from_jwk(pub_file.read())

        assert isinstance(pub_eckey, EllipticCurvePublicKey)

        jws.decode(jws_message, pub_eckey, algorithms=[algo])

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
        jws.decode(token, "secret", options={"verify_signature": False})

    def test_decode_options_must_be_dict(self, jws: PyJWS, payload: bytes) -> None:
        token = jws.encode(payload, "secret")

        with pytest.raises(TypeError):
            jws.decode(token, "secret", options=object())  # type: ignore[arg-type]

        with pytest.raises((TypeError, ValueError)):
            jws.decode(token, "secret", options="something")  # type: ignore[arg-type]

    def test_custom_json_encoder(self, jws: PyJWS, payload: bytes) -> None:
        class CustomJSONEncoder(json.JSONEncoder):
            def default(self, o: object) -> str:
                assert isinstance(o, Decimal)
                return "it worked"

        data = {"some_decimal": Decimal("2.2")}

        with pytest.raises(TypeError):
            jws.encode(payload, "secret", headers=data)

        token = jws.encode(
            payload, "secret", headers=data, json_encoder=CustomJSONEncoder
        )

        header, *_ = token.split(".")
        header = json.loads(base64url_decode(header))

        assert "some_decimal" in header
        assert header["some_decimal"] == "it worked"

    def test_encode_headers_parameter_adds_headers(
        self, jws: PyJWS, payload: bytes
    ) -> None:
        headers = {"testheader": True}
        token = jws.encode(payload, "secret", headers=headers)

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
            payload.encode("utf-8"), "secret", headers={"typ": "secevent+jwt"}
        )

        header = token[0 : token.index(".")].encode()
        header = base64url_decode(header)
        header_obj = json.loads(header)

        assert "typ" in header_obj
        assert header_obj["typ"] == "secevent+jwt"

    def test_encode_with_typ_empty_string(self, jws: PyJWS, payload: bytes) -> None:
        token = jws.encode(payload, "secret", headers={"typ": ""})

        header = token[0 : token.index(".")].encode()
        header = base64url_decode(header)
        header_obj = json.loads(header)

        assert "typ" not in header_obj

    def test_encode_with_typ_none(self, jws: PyJWS, payload: bytes) -> None:
        token = jws.encode(payload, "secret", headers={"typ": None})

        header = token[0 : token.index(".")].encode()
        header = base64url_decode(header)
        header_obj = json.loads(header)

        assert "typ" not in header_obj

    def test_encode_with_typ_without_keywords(self, jws: PyJWS, payload: bytes) -> None:
        headers = {"foo": "bar"}
        token = jws.encode(payload, "secret", "HS256", headers, None)

        header = token[0 : token.index(".")].encode()
        header = base64url_decode(header)
        header_obj = json.loads(header)

        assert "foo" in header_obj
        assert header_obj["foo"] == "bar"

    def test_encode_fails_on_invalid_kid_types(
        self, jws: PyJWS, payload: bytes
    ) -> None:
        with pytest.raises(InvalidTokenError) as exc:
            jws.encode(payload, "secret", headers={"kid": 123})

        assert "Key ID header parameter must be a string" == str(exc.value)

        with pytest.raises(InvalidTokenError) as exc:
            jws.encode(payload, "secret", headers={"kid": None})

        assert "Key ID header parameter must be a string" == str(exc.value)

    def test_encode_decode_with_detached_content(
        self, jws: PyJWS, payload: bytes
    ) -> None:
        secret = "secret"
        jws_message = jws.encode(
            payload, secret, algorithm="HS256", is_payload_detached=True
        )

        jws.decode(jws_message, secret, algorithms=["HS256"], detached_payload=payload)

    def test_decode_rejects_detached_payload_for_attached_content(
        self, jws: PyJWS, payload: bytes
    ) -> None:
        secret = "secret"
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
        secret = "secret"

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
        secret = "secret"
        token = jws.encode(payload, secret, algorithm="HS256", is_payload_detached=True)

        msg_header, _, _ = token.split(".")
        header_obj = json.loads(base64url_decode(msg_header.encode()))

        assert header_obj["b64"] is False
        assert "b64" in header_obj.get("crit", [])

    def test_encode_b64_false_preserves_existing_crit_entries(
        self, jws: PyJWS, payload: bytes
    ) -> None:
        secret = "secret"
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
            jws.decode(token, secret, algorithms=["HS256"], detached_payload=payload)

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
            jws.decode(token, secret, algorithms=["HS256"], detached_payload=payload)

    def test_decode_detached_content_without_proper_argument(
        self, jws: PyJWS, payload: bytes
    ) -> None:
        example_secret = "secret"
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
        secret = "secret"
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
        secret = "secret"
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
        secret = "secret"
        token = jws.encode(
            payload,
            secret,
            algorithm="HS256",
            headers={"crit": ["x-custom-policy"], "x-custom-policy": "require-mfa"},
        )

        with pytest.raises(InvalidTokenError, match="Unsupported critical extension"):
            jws.decode(token, secret, algorithms=["HS256"])

    def test_decode_rejects_empty_crit(self, jws: PyJWS, payload: bytes) -> None:
        secret = "secret"
        token = jws.encode(
            payload,
            secret,
            algorithm="HS256",
            headers={"crit": []},
        )

        with pytest.raises(InvalidTokenError, match="must be a non-empty list"):
            jws.decode(token, secret, algorithms=["HS256"])

    def test_decode_rejects_non_list_crit(self, jws: PyJWS, payload: bytes) -> None:
        secret = "secret"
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
        secret = "secret"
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
        secret = "secret"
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
        secret = "secret"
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
        secret = "secret"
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

        decoded = jws.decode(
            token,
            header_jwk,
            algorithms=["ES256"],
            options={"verify_signature": True},
            detached_payload=payload,
        )
        assert decoded == payload

        with pytest.raises(InvalidSignatureError):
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
            assert jws.decode(token, rsa_pub_dict, algorithms=[alg]) == payload

        with open(key_path("jwk_okp_key_Ed25519.json")) as f:
            okp_priv = PyJWK.from_dict(json.load(f))
        with open(key_path("jwk_okp_pub_Ed25519.json")) as f:
            okp_pub_dict = json.load(f)

        token = jws.encode(payload, okp_priv, algorithm="EdDSA")
        assert jws.decode(token, okp_pub_dict, algorithms=["EdDSA"]) == payload

    def test_decodes_with_hmac_jwk_dict(self, jws: PyJWS, payload: bytes) -> None:
        with open(key_path("jwk_hmac.json")) as f:
            hmac_jwk_dict = json.load(f)

        token = jws.encode(payload, PyJWK.from_dict(hmac_jwk_dict), algorithm="HS256")
        assert jws.decode(token, hmac_jwk_dict, algorithms=["HS256"]) == payload

    def test_decodes_with_jwk_dict_requires_algorithms(
        self, jws: PyJWS, payload: bytes
    ) -> None:
        with open(key_path("jwk_hmac.json")) as f:
            hmac_jwk_dict = json.load(f)

        token = jws.encode(payload, PyJWK.from_dict(hmac_jwk_dict), algorithm="HS256")
        with pytest.raises(DecodeError, match="algorithms"):
            jws.decode(token, hmac_jwk_dict)

    def test_decodes_with_jwk_dict_rejects_mismatched_jwk_alg(
        self, jws: PyJWS, payload: bytes
    ) -> None:
        jwk_dict = {
            "kty": "oct",
            "alg": "HS512",
            "k": "c2VjcmV0",  # "secret"
        }
        token = jws.encode(payload, "secret", algorithm="HS256")

        with pytest.raises(
            InvalidAlgorithmError, match="does not match the key's algorithm"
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
        with pytest.raises(InvalidKeyError, match="does not match the expected curve"):
            jws.decode(token, wrong_curve_dict, algorithms=["ES256"])

    @crypto_required
    def test_decodes_with_jwk_dict_rejects_kty_algorithm_confusion(
        self, jws: PyJWS, payload: bytes
    ) -> None:
        with open(key_path("jwk_ec_pub_P-256.json")) as f:
            ec_pub_dict = json.load(f)

        token = jws.encode(payload, "secret", algorithm="HS256")
        with pytest.raises(InvalidKeyError, match="Not an HMAC key"):
            jws.decode(token, ec_pub_dict, algorithms=["HS256"])

    def test_decodes_with_malformed_jwk_dict_raises_invalid_key_error(
        self, jws: PyJWS, payload: bytes
    ) -> None:
        token = jws.encode(payload, "secret", algorithm="HS256")

        with pytest.raises(InvalidKeyError, match="Unable to construct key from JWK"):
            jws.decode(token, {"kty": "oct"}, algorithms=["HS256"])

        with pytest.raises(InvalidKeyError, match="Unable to construct key from JWK"):
            jws.decode(token, {"kty": "oct", "k": 123}, algorithms=["HS256"])

        none_token = jws.encode(payload, "", algorithm="none")
        with pytest.raises(InvalidKeyError, match="Unable to construct key from JWK"):
            jws.decode(
                none_token,
                {"kty": "oct", "k": "c2VjcmV0"},
                algorithms=["none"],
            )
