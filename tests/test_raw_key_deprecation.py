"""Passing a key that is not a jwt.Key or a PyJWK to encode or decode is
deprecated. PyJWT 3 raises TypeError for it."""

import warnings
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from typing import Any

import pytest

import jwt
from jwt.algorithms import HMACAlgorithm, get_default_algorithms
from jwt.api_jwk import PyJWK
from jwt.api_jws import PyJWS
from jwt.api_jwt import PyJWT
from jwt.exceptions import (
    DecodeError,
    ExpiredSignatureError,
    InvalidAlgorithmError,
    InvalidAudienceError,
    InvalidKeyError,
    InvalidSignatureError,
    MissingRequiredClaimError,
)
from jwt.warnings import (
    InsecureAlgorithmsWarning,
    InsecureKeyLengthWarning,
    RemovedInPyjwt3Warning,
)

from .utils import crypto_required, key_path

try:
    from cryptography.hazmat.primitives.serialization import load_pem_private_key
except ModuleNotFoundError:
    pass

SECRET = "a-secret-that-is-at-least-32-bytes-long"
PAYLOAD = {"hello": "world"}
PAYLOAD_BYTES = b'{"hello":"world"}'


@contextmanager
def recorded() -> Iterator[list[warnings.WarningMessage]]:
    with warnings.catch_warnings(record=True) as record:
        warnings.simplefilter("always")
        yield record


def raw_key_warning() -> Any:
    return pytest.warns(RemovedInPyjwt3Warning, match="not a jwt.Key or PyJWK")


def raw_key_warnings(
    record: list[warnings.WarningMessage],
) -> list[warnings.WarningMessage]:
    return [w for w in record if issubclass(w.category, RemovedInPyjwt3Warning)]


def hs256_token() -> str:
    return jwt.encode(PAYLOAD, jwt.Key.from_secret(SECRET))


def nameless_secret() -> Any:
    """SECRET as a str subclass whose type's __name__ raises. HMAC accepts it,
    and building the raw-key warning must not read it."""

    class RaisingName(type):
        @property
        def __name__(cls) -> str:  # type: ignore[override]
            raise RuntimeError("name lookup")

    class Secret(str, metaclass=RaisingName):
        pass

    return Secret(SECRET)


ENCODERS: dict[str, Callable[[Any], Any]] = {
    "jwt.encode": lambda key: jwt.encode(PAYLOAD, key, algorithm="HS256"),
    "PyJWT.encode": lambda key: PyJWT().encode(PAYLOAD, key, algorithm="HS256"),
    "PyJWS.encode": lambda key: PyJWS().encode(PAYLOAD_BYTES, key, algorithm="HS256"),
    "jwt.api_jws.encode": lambda key: jwt.api_jws.encode(
        PAYLOAD_BYTES, key, algorithm="HS256"
    ),
}

DECODERS: dict[str, Callable[[str, Any], Any]] = {
    "jwt.decode": lambda tok, key: jwt.decode(tok, key, algorithms=["HS256"]),
    "jwt.decode_complete": lambda tok, key: jwt.decode_complete(
        tok, key, algorithms=["HS256"]
    ),
    "PyJWT.decode": lambda tok, key: PyJWT().decode(tok, key, algorithms=["HS256"]),
    "PyJWS.decode": lambda tok, key: PyJWS().decode(tok, key, algorithms=["HS256"]),
    "PyJWS.decode_complete": lambda tok, key: PyJWS().decode_complete(
        tok, key, algorithms=["HS256"]
    ),
}


class TestRawKeysWarn:
    @pytest.mark.parametrize("entry", ENCODERS)
    @pytest.mark.parametrize("key", [SECRET, SECRET.encode()])
    def test_encode_warns_once_at_the_caller(self, entry: str, key: Any) -> None:
        with recorded() as record:
            ENCODERS[entry](key)

        assert [w.category for w in record] == [RemovedInPyjwt3Warning]
        assert record[0].filename == __file__
        message = str(record[0].message)
        assert "not a jwt.Key or PyJWK is deprecated" in message
        assert "TypeError in PyJWT 3" in message
        assert "jwt.Key.load(key, algorithm)" in message

    @pytest.mark.parametrize("entry", DECODERS)
    @pytest.mark.parametrize("key", [SECRET, SECRET.encode()])
    def test_decode_warns_once_at_the_caller(self, entry: str, key: Any) -> None:
        token = hs256_token()
        with recorded() as record:
            DECODERS[entry](token, key)

        assert [w.category for w in record] == [RemovedInPyjwt3Warning]
        assert record[0].filename == __file__
        assert "TypeError in PyJWT 3" in str(record[0].message)

    def test_raw_key_still_works(self) -> None:
        with pytest.warns(RemovedInPyjwt3Warning):
            token = jwt.encode(PAYLOAD, SECRET, algorithm="HS256")
        with pytest.warns(RemovedInPyjwt3Warning):
            assert jwt.decode(token, SECRET, algorithms=["HS256"]) == PAYLOAD

    def test_warns_before_the_token_is_checked(self) -> None:
        # The warning is about the call, so a token that fails still warns.
        token = jwt.encode(PAYLOAD, jwt.Key.from_secret("x" * 32))
        with pytest.raises(InvalidSignatureError), pytest.warns(RemovedInPyjwt3Warning):
            jwt.decode(token, SECRET, algorithms=["HS256"])

    def test_decode_without_verification_still_warns_for_a_key(self) -> None:
        # A key that is passed is still the deprecated type, even if unused.
        with pytest.warns(RemovedInPyjwt3Warning):
            jwt.decode(hs256_token(), SECRET, options={"verify_signature": False})

    def test_custom_algorithm_key_warns(self) -> None:
        jws = PyJWS()
        jws.register_algorithm("XH256", HMACAlgorithm(HMACAlgorithm.SHA256))
        with raw_key_warning():
            jws.encode(PAYLOAD_BYTES, SECRET, algorithm="XH256")

    def test_str_subclass_that_claims_to_be_empty_warns(self) -> None:
        class FalsyStr(str):
            def __bool__(self) -> bool:
                return False

            def __len__(self) -> int:
                return 0

        with raw_key_warning():
            token = jwt.encode(PAYLOAD, FalsyStr(SECRET), algorithm="HS256")
        with pytest.warns(RemovedInPyjwt3Warning):
            assert jwt.decode(token, FalsyStr(SECRET), algorithms=["HS256"]) == (
                PAYLOAD
            )

    def test_bytes_subclass_whose_bool_raises_still_works(self) -> None:
        class Boom(bytes):
            def __bool__(self) -> bool:
                raise RuntimeError("bool() called on the key")

        with raw_key_warning():
            token = jwt.encode(PAYLOAD, Boom(SECRET.encode()), algorithm="HS256")
        with pytest.warns(RemovedInPyjwt3Warning):
            assert jwt.decode(token, Boom(SECRET.encode()), algorithms=["HS256"]) == (
                PAYLOAD
            )

    @crypto_required
    def test_pem_text_warns(self) -> None:
        with open(key_path("testkey_rsa.priv")) as f:
            pem = f.read()
        with open(key_path("testkey_rsa.pub")) as f:
            pub = f.read()

        with recorded() as record:
            token = jwt.encode(PAYLOAD, pem, algorithm="RS256")
            jwt.decode(token, pub, algorithms=["RS256"])

        assert [w.category for w in record] == [RemovedInPyjwt3Warning] * 2
        assert all(w.filename == __file__ for w in record)

    @crypto_required
    def test_cryptography_key_object_warns(self) -> None:
        with open(key_path("testkey_rsa.priv"), "rb") as f:
            private_key: Any = load_pem_private_key(f.read(), password=None)

        with recorded() as record:
            token = jwt.encode(PAYLOAD, private_key, algorithm="RS256")
            jwt.decode(token, private_key.public_key(), algorithms=["RS256"])

        assert [w.category for w in record] == [RemovedInPyjwt3Warning] * 2
        assert all("not a jwt.Key or PyJWK" in str(w.message) for w in record)

    @pytest.mark.parametrize("key", [SECRET, SECRET.encode()])
    def test_message_does_not_contain_the_key(self, key: Any) -> None:
        token = hs256_token()
        with recorded() as record:
            jwt.encode(PAYLOAD, key, algorithm="HS256")
            jwt.decode(token, key, algorithms=["HS256"])

        assert [w.category for w in record] == [RemovedInPyjwt3Warning] * 2
        assert all(SECRET not in str(w.message) for w in record)

    def test_encode_with_a_key_whose_type_name_raises(self) -> None:
        with recorded() as record:
            token = jwt.encode(PAYLOAD, nameless_secret(), algorithm="HS256")

        assert token == hs256_token()
        assert [w.category for w in record] == [RemovedInPyjwt3Warning]

    def test_unverified_decode_with_a_key_whose_type_name_raises(self) -> None:
        token = hs256_token()
        with recorded() as record:
            claims = jwt.decode(
                token, nameless_secret(), options={"verify_signature": False}
            )

        assert claims == PAYLOAD
        assert [w.category for w in record] == [RemovedInPyjwt3Warning]

    def test_alg_none_with_a_key_warns_and_is_refused(self) -> None:
        with pytest.raises(InvalidKeyError), raw_key_warning():
            jwt.encode(PAYLOAD, SECRET, algorithm="none")


class Proxy:
    """Like werkzeug's LocalProxy or Django's SimpleLazyObject: reports the
    wrapped object's class and forwards attribute access to it."""

    def __init__(self, wrapped: object) -> None:
        self._wrapped = wrapped

    @property  # type: ignore[misc]
    def __class__(self) -> type:
        return type(self._wrapped)

    def __getattr__(self, name: str) -> Any:
        return getattr(self._wrapped, name)


def secret_material() -> tuple[str, str, str]:
    return "HS256", SECRET, SECRET


def pem_material() -> tuple[str, str, str]:
    with open(key_path("testkey_rsa.priv")) as f:
        private_pem = f.read()
    with open(key_path("testkey_rsa.pub")) as f:
        public_pem = f.read()
    return "RS256", private_pem, public_pem


# Each takes the algorithm, the signing key, the verifying key and a token.
PROXY_CALLS: dict[str, Callable[[str, Any, Any, str], Any]] = {
    "encode": lambda alg, sign, _, __: jwt.encode(PAYLOAD, sign, algorithm=alg),
    "decode": lambda alg, _, verify, token: jwt.decode(token, verify, algorithms=[alg]),
    "decode_complete": lambda alg, _, verify, token: jwt.decode_complete(
        token, verify, algorithms=[alg]
    ),
    "decode unverified": lambda _, __, verify, token: jwt.decode(
        token, verify, options={"verify_signature": False}
    ),
}


class TestProxiedRawKeys:
    """A raw key behind a proxy that reports str as its class warns once and
    otherwise behaves as the plain key does."""

    @pytest.mark.parametrize("call", PROXY_CALLS)
    @pytest.mark.parametrize(
        "material",
        [
            pytest.param(secret_material, id="secret"),
            pytest.param(pem_material, id="pem", marks=crypto_required),
        ],
    )
    def test_same_result_as_the_plain_key(
        self, material: Callable[[], tuple[str, str, str]], call: str
    ) -> None:
        alg, signing, verifying = material()
        token = jwt.encode(PAYLOAD, jwt.Key.load(signing, alg))
        with pytest.warns(RemovedInPyjwt3Warning):
            expected = PROXY_CALLS[call](alg, signing, verifying, token)

        with recorded() as record:
            actual = PROXY_CALLS[call](alg, Proxy(signing), Proxy(verifying), token)

        assert actual == expected
        assert [w.category for w in record] == [RemovedInPyjwt3Warning]
        assert record[0].filename == __file__

    def test_unused_key_whose_class_lookup_fails(self) -> None:
        # Like a lazy proxy whose factory fails. The key is never used here,
        # so the call works as it did before the deprecation.
        class Unbound:
            @property  # type: ignore[misc]
            def __class__(self) -> type:
                raise RuntimeError("no value bound")

        key: Any = Unbound()
        with recorded() as record:
            claims = jwt.decode(hs256_token(), key, options={"verify_signature": False})

        assert claims == PAYLOAD
        assert [w.category for w in record] == [RemovedInPyjwt3Warning]


class TestMixedAlgorithmsWarnOnce:
    """A raw key with a mixed HMAC/asymmetric list gets one warning, the
    InsecureAlgorithmsWarning, not that and the raw-key one."""

    @crypto_required
    @pytest.mark.parametrize("key", [SECRET, SECRET.encode()])
    def test_one_insecure_algorithms_warning(self, key: Any) -> None:
        with recorded() as record:
            jwt.decode(hs256_token(), key, algorithms=["HS256", "RS256"])

        assert [w.category for w in record] == [InsecureAlgorithmsWarning]
        assert record[0].filename == __file__
        message = str(record[0].message)
        assert "Raw keys are deprecated" in message
        assert "TypeError in PyJWT 3" in message

    @crypto_required
    def test_cryptography_key_object_with_mixed_list(self) -> None:
        # Not a str/bytes key, so only the raw-key warning applies.
        with open(key_path("testkey_rsa.priv"), "rb") as f:
            private_key: Any = load_pem_private_key(f.read(), password=None)
        token = jwt.encode(PAYLOAD, jwt.Key.load(private_key, "RS256"))

        with recorded() as record:
            jwt.decode(token, private_key.public_key(), algorithms=["HS256", "RS256"])

        assert [w.category for w in record] == [RemovedInPyjwt3Warning]

    @crypto_required
    def test_mixed_list_without_verification_warns_as_a_raw_key(self) -> None:
        with recorded() as record:
            jwt.decode(
                hs256_token(),
                SECRET,
                algorithms=["HS256", "RS256"],
                options={"verify_signature": False},
            )

        assert [w.category for w in record] == [RemovedInPyjwt3Warning]


class TestNoWarning:
    def test_key(self) -> None:
        key = jwt.Key.from_secret(SECRET)
        with recorded() as record:
            token = jwt.encode(PAYLOAD, key)
            jwt.decode(token, key)
            PyJWS().decode_complete(token, key)
        assert raw_key_warnings(record) == []

    def test_pyjwk(self) -> None:
        with open(key_path("jwk_hmac.json")) as f:
            key = PyJWK.from_json(f.read())
        with recorded() as record:
            token = jwt.encode(PAYLOAD, key)
            jwt.decode(token, key)
        assert raw_key_warnings(record) == []

    @pytest.mark.parametrize("call", ["default", '""', "b''", "None"])
    def test_decode_without_verification_and_no_key(self, call: str) -> None:
        token = hs256_token()
        options: Any = {"verify_signature": False}
        with recorded() as record:
            if call == "default":
                jwt.decode(token, options=options)
                PyJWS().decode(token, options=options)
            else:
                key: Any = {'""': "", "b''": b"", "None": None}[call]
                jwt.decode(token, key, options=options)
                PyJWS().decode(token, key, options=options)
        assert record == []

    @pytest.mark.parametrize("key", [None, ""])
    def test_alg_none(self, key: Any) -> None:
        with recorded() as record:
            token = jwt.encode(PAYLOAD, key, algorithm="none")
            jwt.encode(PAYLOAD, key, algorithm=None)
            PyJWS().encode(PAYLOAD_BYTES, key, algorithm="none")
            with pytest.raises(InvalidSignatureError):
                jwt.decode(token, key, algorithms=["none"])
        assert record == []

    def test_get_unverified_header(self) -> None:
        with recorded() as record:
            jwt.get_unverified_header(hs256_token())
        assert record == []

    def test_loading_raw_material_is_not_deprecated(self) -> None:
        with recorded() as record:
            jwt.Key.from_secret(SECRET)
            jwt.Key.from_secret(SECRET.encode(), "HS512")
            jwt.Key.load(SECRET, "HS256")
            get_default_algorithms()["HS256"].prepare_key(SECRET)
        assert record == []

    @crypto_required
    def test_loading_asymmetric_material_is_not_deprecated(self) -> None:
        with open(key_path("testkey_rsa.priv")) as f:
            pem = f.read()
        with open(key_path("testkey_rsa.pub")) as f:
            pub = f.read()
        with recorded() as record:
            key = jwt.Key.load(pem, "RS256")
            loaded: Any = load_pem_private_key(pem.encode(), password=None)
            jwt.Key.load(loaded, "PS256")
            get_default_algorithms()["RS256"].prepare_key(pem)
            jwt.decode(jwt.encode(PAYLOAD, key), jwt.Key.load(pub, "RS256"))
        assert record == []


SHORT_SECRET = "short"


class TestRawKeysAreStillChecked:
    """Most tests pass a jwt.Key now. Raw keys still work in 2.x, so each
    check on the raw-key path keeps a test here."""

    @pytest.mark.parametrize("key", [SECRET, SECRET.encode()])
    def test_algorithms_allow_list(self, key: Any) -> None:
        token = hs256_token()

        with raw_key_warning():
            assert jwt.decode(token, key, algorithms=["HS256"]) == PAYLOAD
        with pytest.raises(InvalidAlgorithmError, match="not allowed"):
            with raw_key_warning():
                jwt.decode(token, key, algorithms=["HS384"])
        with pytest.raises(InvalidAlgorithmError, match="not allowed"):
            with raw_key_warning():
                PyJWS().decode(token, key, algorithms=["HS384", "HS512"])

    def test_token_without_alg_is_refused(self) -> None:
        # Header {}, payload {"a":5}, signed with HS256 and "secret".
        token = b"e30.eyJhIjo1fQ.KEh186CjVw_Q8FadjJcaVnE7hO5Z9nHBbU8TgbhHcBY"

        with pytest.raises(InvalidAlgorithmError, match="Algorithm not specified"):
            with raw_key_warning():
                PyJWS().decode(token, "secret", algorithms=["HS256"])

    def test_short_key_warns_on_encode_and_decode(self) -> None:
        with pytest.warns(InsecureKeyLengthWarning), raw_key_warning():
            token = jwt.encode(PAYLOAD, SHORT_SECRET, algorithm="HS256")
        with pytest.warns(InsecureKeyLengthWarning), raw_key_warning():
            assert jwt.decode(token, SHORT_SECRET, algorithms=["HS256"]) == PAYLOAD

    def test_short_key_is_refused_when_enforced(self) -> None:
        token = jwt.encode(PAYLOAD, jwt.Key.from_secret(SHORT_SECRET, "HS256"))
        strict = PyJWT(options={"enforce_minimum_key_length": True})

        with pytest.raises(InvalidKeyError, match="below"), raw_key_warning():
            strict.encode(PAYLOAD, SHORT_SECRET, algorithm="HS256")
        with pytest.raises(InvalidKeyError, match="below"), raw_key_warning():
            strict.decode(token, SHORT_SECRET, algorithms=["HS256"])

    def test_detached_payload_is_refused_for_attached_content(self) -> None:
        jws = PyJWS()
        token = jws.encode(PAYLOAD_BYTES, jwt.Key.from_secret(SECRET, "HS256"))

        with pytest.raises(DecodeError, match="detached_payload.*b64.*false"):
            with raw_key_warning():
                jws.decode(
                    token, SECRET, algorithms=["HS256"], detached_payload=b"other"
                )

    def test_claims_are_validated(self) -> None:
        signer = jwt.Key.from_secret(SECRET, "HS256")
        expired = jwt.encode({"exp": 1}, signer)
        other_audience = jwt.encode({"aud": "someone-else"}, signer)

        with pytest.raises(ExpiredSignatureError), raw_key_warning():
            jwt.decode(expired, SECRET, algorithms=["HS256"])
        with pytest.raises(InvalidAudienceError), raw_key_warning():
            jwt.decode(other_audience, SECRET, algorithms=["HS256"], audience="me")
        with pytest.raises(MissingRequiredClaimError), raw_key_warning():
            jwt.decode(
                other_audience,
                SECRET,
                algorithms=["HS256"],
                audience="someone-else",
                options={"require": ["exp"]},
            )
