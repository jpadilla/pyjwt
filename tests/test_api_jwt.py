import base64
import json
import sys
import time
from calendar import timegm
from collections import UserString, deque
from collections.abc import Iterator, MutableMapping
from datetime import datetime, timedelta, timezone
from decimal import Decimal
from enum import Enum
from types import MappingProxyType
from typing import Any, Optional, Union
from unittest import mock

import pytest

import jwt as pyjwt
from jwt.algorithms import get_default_algorithms
from jwt.api_jwk import PyJWK
from jwt.api_jwt import PyJWT
from jwt.exceptions import (
    DecodeError,
    ExpiredSignatureError,
    ImmatureSignatureError,
    InvalidAlgorithmError,
    InvalidAudienceError,
    InvalidIssuedAtError,
    InvalidIssuerError,
    InvalidJTIError,
    InvalidSignatureError,
    InvalidSubjectError,
    MissingRequiredClaimError,
)
from jwt.types import FullOptions, Options
from jwt.utils import base64url_decode, base64url_encode
from jwt.warnings import RemovedInPyjwt3Warning

from .utils import (
    AlwaysEqual,
    KeyCreatingMapping,
    NullObject,
    crypto_required,
    key_path,
    not_string_like,
    recording_collections,
    string_like,
    utc_timestamp,
)

SECRET = pyjwt.Key.from_secret("secret", "HS256")
LONG_SECRET = pyjwt.Key.from_secret("a" * 32, "HS256")


class AttrDict(dict[str, Any]):
    """A dict that reads its keys as attributes, so a missing attribute raises
    ``KeyError``, not ``AttributeError``."""

    def __getattr__(self, name: str) -> Any:
        return self[name]


@pytest.fixture
def jwt() -> PyJWT:
    return PyJWT()


@pytest.fixture
def payload() -> dict[str, object]:
    """Creates a sample JWT claimset for use as a payload during tests"""
    return {"iss": "jeff", "exp": utc_timestamp() + 15, "claim": "insanity"}


class TestJWT:
    def test_decode_does_not_mutate_options_when_signature_verification_is_disabled(
        self, jwt: PyJWT
    ) -> None:
        options: Options = {"verify_signature": False}
        token = jwt.encode({"claim": "value"}, LONG_SECRET, algorithm="HS256")
        original_options = options.copy()

        jwt.decode(token, options=options)

        assert options == original_options

    def test_reused_options_do_not_disable_claim_verification(self, jwt: PyJWT) -> None:
        options: Options = {"verify_signature": False}
        token = jwt.encode({"exp": utc_timestamp() - 1}, LONG_SECRET, algorithm="HS256")

        jwt.decode(token, options=options)
        options["verify_signature"] = True

        with pytest.raises(ExpiredSignatureError):
            jwt.decode(token, LONG_SECRET, algorithms=["HS256"], options=options)

    def test_decode_complete_preserves_mutable_mapping_input(self, jwt: PyJWT) -> None:
        class MappingWithoutCopy(MutableMapping[str, object]):
            def __init__(self, values: dict[str, object]) -> None:
                self._data = values

            def __getitem__(self, key: str) -> object:
                return self._data[key]

            def __setitem__(self, key: str, value: object) -> None:
                self._data[key] = value

            def __delitem__(self, key: str) -> None:
                del self._data[key]

            def __iter__(self) -> Iterator[str]:
                return iter(self._data)

            def __len__(self) -> int:
                return len(self._data)

        options = MappingWithoutCopy({"verify_signature": False})
        token = jwt.encode({"claim": "value"}, LONG_SECRET, algorithm="HS256")

        jwt.decode_complete(token, options=options)  # type: ignore[arg-type]

        assert dict(options) == {"verify_signature": False}

    def test_constructor_does_not_mutate_options_input(self, jwt: PyJWT) -> None:
        options: Options = {"verify_signature": False}

        PyJWT(options=options)

        assert options == {"verify_signature": False}

    def test_jwt_with_options(self) -> None:
        jwt = PyJWT(options={"verify_signature": False})
        assert jwt.options["verify_signature"] is False
        # assert that unrelated option is unchanged from default
        assert jwt.options["strict_aud"] is False
        # assert that verify_signature is respected unless verify_exp is overridden
        assert jwt.options["verify_exp"] is False

    @pytest.mark.parametrize(
        "call",
        [
            {"options": {"verify_signature": True}},
            {},
            {"options": {}},
            {"options": {"require": []}},
            {"verify": True},
        ],
        ids=[
            "verify-signature-option",
            "no-options",
            "empty-options",
            "other-options",
            "legacy-verify",
        ],
    )
    @pytest.mark.parametrize(
        ("claims", "error"),
        [
            ({"exp": 1}, ExpiredSignatureError),
            ({"nbf": 4102444800}, ImmatureSignatureError),
            ({"iat": "soon"}, InvalidIssuedAtError),
            ({"aud": "someone-else"}, InvalidAudienceError),
            ({"iss": "someone-else"}, InvalidIssuerError),
            ({"sub": "someone-else"}, InvalidSubjectError),
            ({"jti": 1}, InvalidJTIError),
        ],
    )
    def test_verifying_call_checks_claims_despite_constructor(
        self, claims: dict[str, Any], error: type[Exception], call: dict[str, Any]
    ) -> None:
        jwt = PyJWT(options={"verify_signature": False})
        valid = {"aud": "me", "iss": "me", "sub": "me"}
        token = jwt.encode({**valid, **claims}, SECRET, algorithm="HS256")

        with pytest.raises(error):
            jwt.decode(
                token,
                SECRET,
                algorithms=["HS256"],
                audience="me",
                issuer="me",
                subject="me",
                **call,
            )

    @pytest.mark.parametrize(
        "key",
        [
            LONG_SECRET,
            PyJWK(
                {
                    "kty": "oct",
                    "k": base64url_encode(b"a" * 32).decode(),
                    "alg": "HS256",
                }
            ),
        ],
        ids=["Key", "PyJWK"],
    )
    @pytest.mark.parametrize("method", ["decode", "decode_complete"])
    def test_verifying_call_without_algorithms_checks_claims_despite_constructor(
        self, method: str, key: Union[pyjwt.Key, PyJWK]
    ) -> None:
        jwt = PyJWT(options={"verify_signature": False})
        token = jwt.encode({"exp": 1}, LONG_SECRET)

        with pytest.raises(ExpiredSignatureError):
            getattr(jwt, method)(token, key)

    @pytest.mark.parametrize("options", [None, {}])
    def test_constructor_verify_signature_false_still_checks_signature(
        self, options: Optional[Options]
    ) -> None:
        jwt = PyJWT(options={"verify_signature": False})
        token = jwt.encode({"some": "payload"}, pyjwt.Key.from_secret("other", "HS256"))

        with pytest.raises(InvalidSignatureError):
            jwt.decode(token, SECRET, algorithms=["HS256"], options=options)

    @pytest.mark.parametrize("options", [{}, {"verify_signature": True}])
    def test_verifying_call_keeps_explicit_claim_options(
        self, options: Options
    ) -> None:
        jwt = PyJWT(options={"verify_signature": False, "verify_exp": False})
        token = jwt.encode({"exp": 1, "aud": "someone-else"}, SECRET)

        with pytest.raises(InvalidAudienceError):
            jwt.decode(
                token,
                SECRET,
                algorithms=["HS256"],
                audience="me",
                options=options,
            )
        payload = jwt.decode(
            token,
            SECRET,
            algorithms=["HS256"],
            options={**options, "verify_aud": False},
        )
        assert payload == {"exp": 1, "aud": "someone-else"}

    @pytest.mark.parametrize("options", [None, {"verify_signature": True}])
    def test_verifying_call_restores_lowered_derived_options(
        self, options: Optional[Options]
    ) -> None:
        jwt = PyJWT(options={"verify_signature": False})
        jwt.options["verify_aud"] = False
        token = jwt.encode({"aud": "someone-else"}, SECRET)

        with pytest.raises(InvalidAudienceError):
            jwt.decode(
                token, SECRET, algorithms=["HS256"], audience="me", options=options
            )

    @pytest.mark.parametrize("edit", ["set", "replace"])
    @pytest.mark.parametrize("options", [None, {"verify_signature": True}])
    @pytest.mark.parametrize("method", ["decode", "decode_complete"])
    @pytest.mark.parametrize(
        ("name", "claims", "error"),
        [
            ("verify_exp", {"exp": 1}, ExpiredSignatureError),
            ("verify_nbf", {"nbf": 4102444800}, ImmatureSignatureError),
            ("verify_iat", {"iat": "soon"}, InvalidIssuedAtError),
            ("verify_aud", {"aud": "someone-else"}, InvalidAudienceError),
            ("verify_iss", {"iss": "someone-else"}, InvalidIssuerError),
            ("verify_sub", {"sub": "someone-else"}, InvalidSubjectError),
            ("verify_jti", {"jti": 1}, InvalidJTIError),
        ],
    )
    def test_verifying_call_keeps_claim_option_turned_on_later(
        self,
        name: str,
        claims: dict[str, Any],
        error: type[Exception],
        method: str,
        options: Optional[Options],
        edit: str,
    ) -> None:
        class CheckOffByDefault(PyJWT):
            @staticmethod
            def _get_default_options() -> FullOptions:
                defaults = PyJWT._get_default_options()
                defaults[name] = False  # type: ignore[literal-required]
                return defaults

        jwt = CheckOffByDefault(options={"verify_signature": False})
        if edit == "set":
            jwt.options[name] = True  # type: ignore[literal-required]
        else:
            jwt.options = PyJWT._get_default_options()
        valid = {"aud": "me", "iss": "me", "sub": "me"}
        token = jwt.encode({**valid, **claims}, SECRET, algorithm="HS256")

        with pytest.raises(error):
            getattr(jwt, method)(
                token,
                SECRET,
                algorithms=["HS256"],
                audience="me",
                issuer="me",
                subject="me",
                options=options,
            )

    @pytest.mark.parametrize("options", [None, {"verify_signature": True}])
    def test_verifying_call_follows_subclass_claim_default(
        self, options: Optional[Options]
    ) -> None:
        class ExpOffByDefault(PyJWT):
            @staticmethod
            def _get_default_options() -> FullOptions:
                return {**PyJWT._get_default_options(), "verify_exp": False}

        jwt = ExpOffByDefault(options={"verify_signature": False})
        token = jwt.encode({"exp": 1, "aud": "someone-else"}, SECRET)

        with pytest.raises(InvalidAudienceError):
            jwt.decode(
                token, SECRET, algorithms=["HS256"], audience="me", options=options
            )

    def test_verifying_call_restores_truthy_subclass_claim_defaults(self) -> None:
        class ChecksOnAsOne(PyJWT):
            @staticmethod
            def _get_default_options() -> FullOptions:
                defaults = PyJWT._get_default_options()
                for name in (
                    "verify_exp",
                    "verify_nbf",
                    "verify_iat",
                    "verify_aud",
                    "verify_iss",
                    "verify_sub",
                    "verify_jti",
                ):
                    defaults[name] = 1  # type: ignore[typeddict-item]
                return defaults

        jwt = ChecksOnAsOne(options={"verify_signature": False})
        token = jwt.encode({"exp": 1}, SECRET)

        with pytest.raises(ExpiredSignatureError):
            jwt.decode(token, SECRET, algorithms=["HS256"])

    @pytest.mark.parametrize("options", [None, {"verify_signature": True}])
    def test_init_again_forgets_derived_claim_options(
        self, options: Optional[Options]
    ) -> None:
        jwt = PyJWT(options={"verify_signature": False})
        jwt.__init__({"verify_exp": False})  # type: ignore[misc]
        token = jwt.encode({"exp": 1}, SECRET)

        payload = jwt.decode(token, SECRET, algorithms=["HS256"], options=options)

        assert payload == {"exp": 1}

    def test_call_verify_signature_false_still_skips_constructor_claims(
        self,
    ) -> None:
        jwt = PyJWT(options={"verify_exp": True})
        token = jwt.encode({"exp": 1}, SECRET)

        payload = jwt.decode(token, options={"verify_signature": False})

        assert payload == {"exp": 1}

    @pytest.mark.parametrize(
        ("pairs", "claims", "error"),
        [
            ([("require", ["exp"])], {"some": "payload"}, MissingRequiredClaimError),
            ([("verify_signature", False)], {"exp": 1}, ExpiredSignatureError),
        ],
        ids=["require", "verify-signature-off"],
    )
    def test_constructor_reads_iterator_options_once(
        self,
        pairs: list[tuple[str, Any]],
        claims: dict[str, Any],
        error: type[Exception],
    ) -> None:
        jwt = PyJWT(iter(pairs))  # type: ignore[arg-type]
        token = jwt.encode(claims, SECRET)

        with pytest.raises(error):
            jwt.decode(token, SECRET, algorithms=["HS256"])

    def test_call_verify_signature_true_keeps_lowered_options(self) -> None:
        jwt = PyJWT()
        jwt.options["verify_aud"] = False
        token = jwt.encode({"aud": "someone-else"}, SECRET)

        payload = jwt.decode(
            token,
            SECRET,
            algorithms=["HS256"],
            audience="me",
            options={"verify_signature": True},
        )

        assert payload == {"aud": "someone-else"}

    @pytest.mark.parametrize("options", [None, {"verify_signature": True}])
    def test_constructor_verify_signature_true_keeps_lowered_options_on_subclass(
        self, options: Optional[Options]
    ) -> None:
        class ExpOffByDefault(PyJWT):
            @staticmethod
            def _get_default_options() -> FullOptions:
                return {**PyJWT._get_default_options(), "verify_exp": False}

        jwt = ExpOffByDefault(options={"verify_signature": True})
        jwt.options["verify_aud"] = False
        token = jwt.encode({"aud": "someone-else"}, SECRET)

        payload = jwt.decode(
            token, SECRET, algorithms=["HS256"], audience="me", options=options
        )

        assert payload == {"aud": "someone-else"}

    @pytest.mark.parametrize(
        "change", ["hook-sets-verify-exp", "hook-moves-verify-signature"]
    )
    def test_constructor_reads_options_before_merge_hook(self, change: str) -> None:
        class ChangesGivenOptions(PyJWT):
            def _merge_options(self, options: Optional[Options] = None) -> FullOptions:
                if options is not None and not options.get("verify_signature", True):
                    if change == "hook-sets-verify-exp":
                        options.setdefault("verify_exp", False)
                    else:
                        value = options.pop("verify_signature")
                        options = options.copy()
                        options["verify_signature"] = value
                return super()._merge_options(options)

        jwt = ChangesGivenOptions(options={"verify_signature": False})
        token = jwt.encode({"exp": 1}, SECRET)

        with pytest.raises(ExpiredSignatureError):
            jwt.decode(token, SECRET, algorithms=["HS256"])

    @pytest.mark.parametrize("options", [None, {"verify_signature": True}])
    @pytest.mark.parametrize("first", [True, False], ids=["truthy", "falsy"])
    def test_constructor_tests_verify_signature_once(
        self, first: bool, options: Optional[Options]
    ) -> None:
        class TruthChangesAfterFirstTest:
            tests = 0

            def __bool__(self) -> bool:
                self.tests += 1
                return first if self.tests == 1 else not first

        value = TruthChangesAfterFirstTest()
        jwt = PyJWT(options={"verify_signature": value})  # type: ignore[arg-type]
        token = jwt.encode({"exp": 1}, SECRET)

        with pytest.raises(ExpiredSignatureError):
            jwt.decode(token, SECRET, algorithms=["HS256"], options=options)
        assert value.tests == 1

    @pytest.mark.parametrize("value", [0, None])
    def test_constructor_verify_signature_falsy_value(self, value: Any) -> None:
        jwt = PyJWT(options={"verify_signature": value})
        token = jwt.encode({"exp": 1}, SECRET)

        assert jwt.options["verify_exp"] is False
        with pytest.raises(ExpiredSignatureError):
            jwt.decode(token, SECRET, algorithms=["HS256"])

    @pytest.mark.parametrize("value", [1, "yes"])
    def test_call_verify_signature_truthy_value_checks_claims(self, value: Any) -> None:
        jwt = PyJWT(options={"verify_signature": False})
        token = jwt.encode({"exp": 1}, SECRET)

        with pytest.raises(ExpiredSignatureError):
            jwt.decode(
                token,
                SECRET,
                algorithms=["HS256"],
                options={"verify_signature": value},
            )

    @pytest.mark.parametrize(
        "claims",
        [
            {"exp": 1},
            {"nbf": 4102444800},
            {"iat": "soon"},
            {"aud": "someone-else"},
            {"iss": "someone-else"},
            {"sub": "someone-else"},
            {"jti": 1},
        ],
    )
    def test_call_verify_signature_false_skips_claim_checks(
        self, jwt: PyJWT, claims: dict[str, Any]
    ) -> None:
        valid = {"aud": "me", "iss": "me", "sub": "me"}
        token = jwt.encode({**valid, **claims}, SECRET, algorithm="HS256")

        payload = jwt.decode(
            token,
            audience="me",
            issuer="me",
            subject="me",
            options={"verify_signature": False},
        )

        assert payload == {**valid, **claims}

    @pytest.mark.parametrize("read_only", [False, True], ids=["dict", "mappingproxy"])
    @pytest.mark.parametrize(
        "constructor",
        [None, {"verify_signature": False}],
        ids=["default", "verify-signature-off"],
    )
    def test_call_leaves_options_mapping_unchanged(
        self, constructor: Optional[Options], read_only: bool
    ) -> None:
        jwt = PyJWT(options=constructor)
        token = jwt.encode({"some": "payload"}, SECRET)
        given: dict[str, Any] = {"require": []}
        options: Any = MappingProxyType(given) if read_only else given

        payload = jwt.decode(token, SECRET, algorithms=["HS256"], options=options)
        complete = jwt.decode_complete(
            token, SECRET, algorithms=["HS256"], options=options
        )

        assert payload == complete["payload"] == {"some": "payload"}
        assert given == {"require": []}

    @pytest.mark.parametrize("options", [None, {"verify_signature": True}])
    def test_instance_without_record_keeps_earlier_claim_options(
        self, options: Optional[Options]
    ) -> None:
        # The state an earlier release pickles: options and _jws, no record.
        earlier = PyJWT(options={"verify_signature": False})
        jwt = PyJWT.__new__(PyJWT)
        vars(jwt).update(options=earlier.options, _jws=earlier._jws)
        assert "_derived_claim_checks" not in vars(jwt)
        token = jwt.encode({"exp": 1}, SECRET)
        other = jwt.encode({"exp": 1}, pyjwt.Key.from_secret("other", "HS256"))

        with pytest.raises(InvalidSignatureError):
            jwt.decode(other, SECRET, algorithms=["HS256"], options=options)
        payload = jwt.decode(token, SECRET, algorithms=["HS256"], options=options)

        assert payload == {"exp": 1}

    def test_encode_with_jwk_uses_key_algorithm(self, jwt: PyJWT) -> None:
        """Test that encoding with a PyJWK key uses the key's algorithm
        when no algorithm is explicitly specified. Regression test for #1147."""
        jwk = PyJWK(
            {
                "kty": "oct",
                "alg": "HS384",
                "k": "c2VjcmV0",  # "secret"
            }
        )
        payload = {"hello": "world"}
        # Should use HS384 from the key, not default to HS256
        token = jwt.encode(payload, jwk)
        header = jwt.decode_complete(token, jwk, algorithms=["HS384"])["header"]
        assert header["alg"] == "HS384"

    @crypto_required
    def test_decode_with_jwk_without_alg_accepts_listed_algorithm(
        self, jwt: PyJWT
    ) -> None:
        with open(key_path("jwk_rsa_key.json")) as keyfile:
            private_jwk = json.load(keyfile)
        with open(key_path("jwk_rsa_pub.json")) as keyfile:
            public_data = json.load(keyfile)
        public_jwk = PyJWK(public_data)
        payload = {"hello": "world"}
        token = jwt.encode(
            payload, pyjwt.Key.load(PyJWK(private_jwk).key, "PS256"), algorithm="PS256"
        )

        assert jwt.decode(token, public_jwk, algorithms=["RS256", "PS256"]) == payload
        assert pyjwt.decode(token, public_jwk, algorithms=["PS256"]) == payload
        decoded = pyjwt.decode_complete(token, public_jwk, algorithms=["PS256"])
        assert decoded["header"]["alg"] == "PS256"
        with pytest.raises(InvalidAlgorithmError):
            pyjwt.decode(token, public_jwk)
        with pytest.raises(InvalidAlgorithmError):
            pyjwt.decode(token, public_jwk, algorithms=["RS256"])
        declared = PyJWK(dict(public_data, alg="RS256"))
        with pytest.raises(InvalidAlgorithmError):
            pyjwt.decode(token, declared, algorithms=["RS256", "PS256"])

    def test_decode_with_jwk_without_alg_rejects_algorithm_of_other_key_type(
        self, jwt: PyJWT
    ) -> None:
        with open(key_path("jwk_hmac.json")) as keyfile:
            jwk_data = json.load(keyfile)
        del jwk_data["alg"]
        key = PyJWK(jwk_data)
        payload = {"hello": "world"}
        token = jwt.encode(
            payload, pyjwt.Key.from_secret(key.key, "HS384"), algorithm="HS384"
        )

        assert jwt.decode(token, key, algorithms=["HS384"]) == payload
        for alg in ("RS256", "PS256", "ES256", "EdDSA", "none"):
            header = json.dumps({"alg": alg}).encode()
            other = token.replace(
                token.split(".")[0], base64url_encode(header).decode()
            )
            with pytest.raises(InvalidAlgorithmError):
                pyjwt.decode(other, key, algorithms=[alg, "HS384"])

    def test_decodes_valid_jwt(self, jwt: PyJWT) -> None:
        example_payload = {"hello": "world"}
        example_secret = pyjwt.Key.from_secret("secret", "HS256")
        example_jwt = (
            b"eyJhbGciOiAiSFMyNTYiLCAidHlwIjogIkpXVCJ9"
            b".eyJoZWxsbyI6ICJ3b3JsZCJ9"
            b".tvagLDLoaiJKxOKqpBXSEGy7SYSifZhjntgm9ctpyj8"
        )
        decoded_payload = jwt.decode(example_jwt, example_secret, algorithms=["HS256"])

        assert decoded_payload == example_payload

    def test_decodes_complete_valid_jwt(self, jwt: PyJWT) -> None:
        example_payload = {"hello": "world"}
        example_secret = pyjwt.Key.from_secret("secret", "HS256")
        example_jwt = (
            b"eyJhbGciOiAiSFMyNTYiLCAidHlwIjogIkpXVCJ9"
            b".eyJoZWxsbyI6ICJ3b3JsZCJ9"
            b".tvagLDLoaiJKxOKqpBXSEGy7SYSifZhjntgm9ctpyj8"
        )
        decoded = jwt.decode_complete(example_jwt, example_secret, algorithms=["HS256"])

        assert decoded == {
            "header": {"alg": "HS256", "typ": "JWT"},
            "payload": example_payload,
            "signature": (
                b'\xb6\xf6\xa0,2\xe8j"J\xc4\xe2\xaa\xa4\x15\xd2'
                b"\x10l\xbbI\x84\xa2}\x98c\x9e\xd8&\xf5\xcbi\xca?"
            ),
        }

    def test_load_verify_valid_jwt(self, jwt: PyJWT) -> None:
        example_payload = {"hello": "world"}
        example_secret = pyjwt.Key.from_secret("secret", "HS256")
        example_jwt = (
            b"eyJhbGciOiAiSFMyNTYiLCAidHlwIjogIkpXVCJ9"
            b".eyJoZWxsbyI6ICJ3b3JsZCJ9"
            b".tvagLDLoaiJKxOKqpBXSEGy7SYSifZhjntgm9ctpyj8"
        )

        decoded_payload = jwt.decode(
            example_jwt, key=example_secret, algorithms=["HS256"]
        )

        assert decoded_payload == example_payload

    def test_decode_invalid_payload_string(self, jwt: PyJWT) -> None:
        example_jwt = (
            "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.aGVsb"
            "G8gd29ybGQ.SIr03zM64awWRdPrAM_61QWsZchAtgDV"
            "3pphfHPPWkI"
        )
        example_secret = pyjwt.Key.from_secret("secret", "HS256")

        with pytest.raises(DecodeError) as exc:
            jwt.decode(example_jwt, example_secret, algorithms=["HS256"])

        assert "Invalid payload string" in str(exc.value)

    def test_decode_payload_recursion_error_throws_decode_error(self) -> None:
        token = "eyJhbGciOiJub25lIiwidHlwIjoiSldUIn0.e30."

        with mock.patch(
            "jwt.api_jwt.json.loads",
            side_effect=[{"alg": "none", "typ": "JWT"}, RecursionError()],
        ):
            with pytest.raises(DecodeError, match="Invalid payload") as exc:
                pyjwt.decode(token, options={"verify_signature": False})

        assert isinstance(exc.value.__cause__, RecursionError)

    def test_decode_with_non_mapping_payload_throws_exception(self, jwt: PyJWT) -> None:
        secret = pyjwt.Key.from_secret("secret", "HS256")
        example_jwt = (
            "eyJ0eXAiOiJKV1QiLCJhbGciOiJIUzI1NiJ9."
            "MQ."  # == 1
            "AbcSR3DWum91KOgfKxUHm78rLs_DrrZ1CrDgpUFFzls"
        )

        with pytest.raises(DecodeError) as context:
            jwt.decode(example_jwt, secret, algorithms=["HS256"])

        exception = context.value
        assert str(exception) == "Invalid payload string: must be a json object"

    def test_decode_with_invalid_audience_param_throws_exception(
        self, jwt: PyJWT
    ) -> None:
        secret = pyjwt.Key.from_secret("secret", "HS256")
        example_jwt = (
            "eyJhbGciOiAiSFMyNTYiLCAidHlwIjogIkpXVCJ9"
            ".eyJoZWxsbyI6ICJ3b3JsZCJ9"
            ".tvagLDLoaiJKxOKqpBXSEGy7SYSifZhjntgm9ctpyj8"
        )

        with pytest.raises(TypeError) as context:
            jwt.decode(
                example_jwt,
                secret,
                audience=1,  # type: ignore[arg-type]
                algorithms=["HS256"],
            )

        exception = context.value
        assert (
            str(exception)
            == "audience must be a str, or a list, tuple, set or dict of str"
        )

    def test_decode_with_nonlist_aud_claim_throws_exception(self, jwt: PyJWT) -> None:
        secret = pyjwt.Key.from_secret("secret", "HS256")
        example_jwt = (
            "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9"
            ".eyJoZWxsbyI6IndvcmxkIiwiYXVkIjoxfQ"  # aud = 1
            ".Rof08LBSwbm8Z_bhA2N3DFY-utZR1Gi9rbIS5Zthnnc"
        )

        with pytest.raises(InvalidAudienceError) as context:
            jwt.decode(
                example_jwt,
                secret,
                audience="my_audience",
                algorithms=["HS256"],
            )

        exception = context.value
        assert str(exception) == "Invalid claim format in token"

    def test_decode_with_invalid_aud_list_member_throws_exception(
        self, jwt: PyJWT
    ) -> None:
        secret = pyjwt.Key.from_secret("secret", "HS256")
        example_jwt = (
            "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9"
            ".eyJoZWxsbyI6IndvcmxkIiwiYXVkIjpbMV19"
            ".iQgKpJ8shetwNMIosNXWBPFB057c2BHs-8t1d2CCM2A"
        )

        with pytest.raises(InvalidAudienceError) as context:
            jwt.decode(
                example_jwt,
                secret,
                audience="my_audience",
                algorithms=["HS256"],
            )

        exception = context.value
        assert str(exception) == "Invalid claim format in token"

    def test_encode_bad_type(self, jwt: PyJWT) -> None:
        types = ["string", tuple(), list(), 42, set()]

        for t in types:
            pytest.raises(
                TypeError,
                lambda t=t: jwt.encode(t, SECRET, algorithm="HS256"),
            )

    def test_encode_with_non_str_iss(self, jwt: PyJWT) -> None:
        """Regression test for Issue #1039."""
        with pytest.raises(TypeError):
            jwt.encode(
                {
                    "iss": 123,
                },
                key=SECRET,
            )

    def test_encode_with_typ(self, jwt: PyJWT) -> None:
        payload = {
            "iss": "https://scim.example.com",
            "iat": 1458496404,
            "jti": "4d3559ec67504aaba65d40b0363faad8",
            "aud": [
                "https://scim.example.com/Feeds/98d52461fa5bbc879593b7754",
                "https://scim.example.com/Feeds/5d7604516b1d08641d7676ee7",
            ],
            "events": {
                "urn:ietf:params:scim:event:create": {
                    "ref": "https://scim.example.com/Users/44f6142df96bd6ab61e7521d9",
                    "attributes": ["id", "name", "userName", "password", "emails"],
                }
            },
        }
        token = jwt.encode(
            payload, SECRET, algorithm="HS256", headers={"typ": "secevent+jwt"}
        )
        header = token[0 : token.index(".")].encode()
        header = base64url_decode(header)
        header_obj = json.loads(header)

        assert "typ" in header_obj
        assert header_obj["typ"] == "secevent+jwt"

    def test_decode_raises_exception_if_exp_is_not_int(self, jwt: PyJWT) -> None:
        # >>> jwt.encode({'exp': 'not-an-int'}, 'secret')
        example_jwt = (
            "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9."
            "eyJleHAiOiJub3QtYW4taW50In0."
            "P65iYgoHtBqB07PMtBSuKNUEIPPPfmjfJG217cEE66s"
        )

        with pytest.raises(DecodeError) as exc:
            jwt.decode(example_jwt, SECRET, algorithms=["HS256"])

        assert "exp" in str(exc.value)

    def test_decode_raises_exception_if_iat_is_not_int(self, jwt: PyJWT) -> None:
        # >>> jwt.encode({'iat': 'not-an-int'}, 'secret')
        example_jwt = (
            "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9."
            "eyJpYXQiOiJub3QtYW4taW50In0."
            "H1GmcQgSySa5LOKYbzGm--b1OmRbHFkyk8pq811FzZM"
        )

        with pytest.raises(InvalidIssuedAtError):
            jwt.decode(example_jwt, SECRET, algorithms=["HS256"])

    def test_decode_raises_exception_if_iat_is_greater_than_now(
        self, jwt: PyJWT, payload: dict[str, object]
    ) -> None:
        payload["iat"] = utc_timestamp() + 10
        secret = pyjwt.Key.from_secret("secret", "HS256")
        jwt_message = jwt.encode(payload, secret)

        with pytest.raises(ImmatureSignatureError):
            jwt.decode(jwt_message, secret, algorithms=["HS256"])

    def test_decode_works_if_iat_is_str_of_a_number(
        self, jwt: PyJWT, payload: dict[str, object]
    ) -> None:
        payload["iat"] = "1638202770"
        secret = pyjwt.Key.from_secret("secret", "HS256")
        jwt_message = jwt.encode(payload, secret)
        data = jwt.decode(jwt_message, secret, algorithms=["HS256"])
        assert data["iat"] == "1638202770"

    def test_decode_raises_exception_if_nbf_is_not_int(self, jwt: PyJWT) -> None:
        # >>> jwt.encode({'nbf': 'not-an-int'}, 'secret')
        example_jwt = (
            "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9."
            "eyJuYmYiOiJub3QtYW4taW50In0."
            "c25hldC8G2ZamC8uKpax9sYMTgdZo3cxrmzFHaAAluw"
        )

        with pytest.raises(DecodeError):
            jwt.decode(example_jwt, SECRET, algorithms=["HS256"])

    @pytest.mark.parametrize("claim", ["exp", "nbf", "iat"])
    @pytest.mark.parametrize("value", [[1], {"a": 1}, None, float("inf")])
    def test_decode_raises_clean_error_if_claim_is_non_numeric_type(
        self, jwt: PyJWT, claim: str, value: object
    ) -> None:
        # A structured/None exp/nbf/iat must raise a PyJWTError subclass, not
        # leak the runtime errors int() raises for unconvertible JSON values.
        secret = pyjwt.Key.from_secret("secret", "HS256")
        jwt_message = jwt.encode({claim: value}, secret)

        expected = InvalidIssuedAtError if claim == "iat" else DecodeError
        with pytest.raises(expected) as exc:
            jwt.decode(jwt_message, secret, algorithms=["HS256"])
        assert claim in str(exc.value)

    def test_decode_allows_aud_to_be_none(self, jwt: PyJWT) -> None:
        # >>> jwt.encode({'aud': None}, 'secret')
        example_jwt = (
            "eyJ0eXAiOiJKV1QiLCJhbGciOiJIUzI1NiJ9."
            "eyJhdWQiOm51bGx9."
            "-Peqc-pTugGvrc5C8Bnl0-X1V_5fv-aVb_7y7nGBVvQ"
        )
        decoded = jwt.decode(example_jwt, SECRET, algorithms=["HS256"])
        assert decoded["aud"] is None

    def test_encode_datetime(self, jwt: PyJWT) -> None:
        secret = pyjwt.Key.from_secret("secret", "HS256")
        current_datetime = datetime.now(tz=timezone.utc)
        payload = {
            "exp": current_datetime,
            "iat": current_datetime,
            "nbf": current_datetime,
        }
        jwt_message = jwt.encode(payload, secret)
        # This test is about encoding datetimes and not mutating the payload,
        # but "exp" is now, so the token is already expiring. leeway only has
        # to outlast the gap between encode and decode; at leeway=1 a busy
        # runner that stalls over a second fails the test for no real reason.
        decoded_payload = jwt.decode(
            jwt_message, secret, leeway=60, algorithms=["HS256"]
        )

        assert decoded_payload["exp"] == timegm(current_datetime.utctimetuple())
        assert decoded_payload["iat"] == timegm(current_datetime.utctimetuple())
        assert decoded_payload["nbf"] == timegm(current_datetime.utctimetuple())
        # payload is not mutated.
        assert payload == {
            "exp": current_datetime,
            "iat": current_datetime,
            "nbf": current_datetime,
        }

    # 'Control' Elliptic Curve JWT created by another library.
    # Used to test for regressions that could affect both
    # encoding / decoding operations equally (causing tests
    # to still pass).
    @crypto_required
    @pytest.mark.parametrize(
        "signature_padding", [b"", b"=="], ids=["compact", "alb-padded"]
    )
    def test_decodes_valid_es256_jwt(
        self, jwt: PyJWT, signature_padding: bytes
    ) -> None:
        example_payload = {"hello": "world"}
        with open(key_path("testkey_ec.pub")) as fp:
            example_pubkey = pyjwt.Key.load(fp.read(), "ES256")
        example_jwt = (
            b"eyJhbGciOiJFUzI1NiIsInR5cCI6IkpXVCJ9."
            b"eyJoZWxsbyI6IndvcmxkIn0.TORyNQab_MoXM7DvNKaTwbrJr4UY"
            b"d2SsX8hhlnWelQFmPFSf_JzC2EbLnar92t-bXsDovzxp25ExazrVHkfPkQ"
        )

        # AWS ALB can include standard padding on its ES256 signature (#1209).
        decoded_payload = jwt.decode(
            example_jwt + signature_padding, example_pubkey, algorithms=["ES256"]
        )
        assert decoded_payload == example_payload

    @crypto_required
    def test_decode_verifies_alb_style_padded_es256_token(self, jwt: PyJWT) -> None:
        # AWS ALB x-amzn-oidc-data tokens (#1209) are compact ES256 JWTs whose
        # Base64URL segments keep trailing '='. The signature covers that padded
        # header.payload as received, not an unpadded re-encoding.
        payload = {"email": "a@b.com", "exp": 9999999999, "sub": "user"}
        header = {"alg": "ES256", "kid": "alb1", "typ": "JWT"}
        with open(key_path("testkey_ec.priv")) as private_key_file:
            private_key = private_key_file.read()
        with open(key_path("testkey_ec.pub")) as public_key_file:
            public_key = pyjwt.Key.load(public_key_file.read(), "ES256")

        header_segment = base64.urlsafe_b64encode(
            json.dumps(header, separators=(",", ":"), sort_keys=True).encode()
        )
        payload_segment = base64.urlsafe_b64encode(
            json.dumps(payload, separators=(",", ":"), sort_keys=True).encode()
        )
        signing_input = b".".join((header_segment, payload_segment))
        algorithm = get_default_algorithms()["ES256"]
        signature = algorithm.sign(signing_input, algorithm.prepare_key(private_key))
        signature_segment = base64.urlsafe_b64encode(signature)
        assert header_segment.endswith(b"=")
        assert payload_segment.endswith(b"=")
        assert signature_segment.endswith(b"=")
        token = b".".join((header_segment, payload_segment, signature_segment)).decode()

        assert jwt.decode(token, public_key, algorithms=["ES256"]) == payload

        alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
        header_b64, payload_b64, signature_b64 = token.split(".")

        def flip_leading_char(segment: str) -> str:
            return (
                alphabet[(alphabet.index(segment[0]) + 1) % len(alphabet)] + segment[1:]
            )

        with pytest.raises(InvalidSignatureError):
            jwt.decode(
                ".".join((header_b64, flip_leading_char(payload_b64), signature_b64)),
                public_key,
                algorithms=["ES256"],
            )
        with pytest.raises(InvalidSignatureError):
            jwt.decode(
                ".".join((header_b64, payload_b64, flip_leading_char(signature_b64))),
                public_key,
                algorithms=["ES256"],
            )

    # 'Control' RSA JWT created by another library.
    # Used to test for regressions that could affect both
    # encoding / decoding operations equally (causing tests
    # to still pass).
    @crypto_required
    def test_decodes_valid_rs384_jwt(self, jwt: PyJWT) -> None:
        example_payload = {"hello": "world"}
        with open(key_path("testkey_rsa.pub")) as fp:
            example_pubkey = pyjwt.Key.load(fp.read(), "RS384")
        example_jwt = (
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
        decoded_payload = jwt.decode(example_jwt, example_pubkey, algorithms=["RS384"])

        assert decoded_payload == example_payload

    def test_decode_with_expiration(
        self, jwt: PyJWT, payload: dict[str, object]
    ) -> None:
        payload["exp"] = utc_timestamp() - 1
        secret = pyjwt.Key.from_secret("secret", "HS256")
        jwt_message = jwt.encode(payload, secret)

        with pytest.raises(ExpiredSignatureError):
            jwt.decode(jwt_message, secret, algorithms=["HS256"])

    def test_decode_with_notbefore(
        self, jwt: PyJWT, payload: dict[str, object]
    ) -> None:
        payload["nbf"] = utc_timestamp() + 10
        secret = pyjwt.Key.from_secret("secret", "HS256")
        jwt_message = jwt.encode(payload, secret)

        with pytest.raises(ImmatureSignatureError):
            jwt.decode(jwt_message, secret, algorithms=["HS256"])

    def test_decode_skip_expiration_verification(
        self, jwt: PyJWT, payload: dict[str, object]
    ) -> None:
        payload["exp"] = time.time() - 1
        secret = pyjwt.Key.from_secret("secret", "HS256")
        jwt_message = jwt.encode(payload, secret)

        jwt.decode(
            jwt_message,
            secret,
            algorithms=["HS256"],
            options={"verify_exp": False},
        )

    def test_decode_skip_notbefore_verification(
        self, jwt: PyJWT, payload: dict[str, object]
    ) -> None:
        payload["nbf"] = time.time() + 10
        secret = pyjwt.Key.from_secret("secret", "HS256")
        jwt_message = jwt.encode(payload, secret)

        jwt.decode(
            jwt_message,
            secret,
            algorithms=["HS256"],
            options={"verify_nbf": False},
        )

    def test_decode_with_expiration_with_leeway(
        self, jwt: PyJWT, payload: dict[str, object]
    ) -> None:
        payload["exp"] = utc_timestamp() - 2
        secret = pyjwt.Key.from_secret("secret", "HS256")
        jwt_message = jwt.encode(payload, secret)

        # With 5 seconds leeway, should be ok
        for leeway in (5, timedelta(seconds=5)):
            decoded = jwt.decode(
                jwt_message, secret, leeway=leeway, algorithms=["HS256"]
            )
            assert decoded == payload

        # With 1 seconds, should fail
        for leeway in (1, timedelta(seconds=1)):
            with pytest.raises(ExpiredSignatureError):
                jwt.decode(jwt_message, secret, leeway=leeway, algorithms=["HS256"])

    def test_decode_with_notbefore_with_leeway(
        self, jwt: PyJWT, payload: dict[str, object]
    ) -> None:
        payload["nbf"] = utc_timestamp() + 10
        secret = pyjwt.Key.from_secret("secret", "HS256")
        jwt_message = jwt.encode(payload, secret)

        # With 13 seconds leeway, should be ok
        jwt.decode(jwt_message, secret, leeway=13, algorithms=["HS256"])

        with pytest.raises(ImmatureSignatureError):
            jwt.decode(jwt_message, secret, leeway=1, algorithms=["HS256"])

    def test_check_audience_when_valid(self, jwt: PyJWT) -> None:
        payload = {"some": "payload", "aud": "urn:me"}
        token = jwt.encode(payload, SECRET)
        jwt.decode(token, SECRET, audience="urn:me", algorithms=["HS256"])

    def test_check_audience_list_when_valid(self, jwt: PyJWT) -> None:
        payload = {"some": "payload", "aud": "urn:me"}
        token = jwt.encode(payload, SECRET)
        jwt.decode(
            token,
            SECRET,
            audience=["urn:you", "urn:me"],
            algorithms=["HS256"],
        )

    def test_check_audience_none_specified(self, jwt: PyJWT) -> None:
        payload = {"some": "payload", "aud": "urn:me"}
        token = jwt.encode(payload, SECRET)
        with pytest.raises(InvalidAudienceError):
            jwt.decode(token, SECRET, algorithms=["HS256"])

    def test_raise_exception_invalid_audience_list(self, jwt: PyJWT) -> None:
        payload = {"some": "payload", "aud": "urn:me"}
        token = jwt.encode(payload, SECRET)
        with pytest.raises(InvalidAudienceError):
            jwt.decode(
                token,
                SECRET,
                audience=["urn:you", "urn:him"],
                algorithms=["HS256"],
            )

    def test_check_audience_in_array_when_valid(self, jwt: PyJWT) -> None:
        payload = {"some": "payload", "aud": ["urn:me", "urn:someone-else"]}
        token = jwt.encode(payload, SECRET)
        jwt.decode(token, SECRET, audience="urn:me", algorithms=["HS256"])

    def test_raise_exception_invalid_audience(self, jwt: PyJWT) -> None:
        payload = {"some": "payload", "aud": "urn:someone-else"}

        token = jwt.encode(payload, SECRET)

        with pytest.raises(InvalidAudienceError):
            jwt.decode(token, SECRET, audience="urn-me", algorithms=["HS256"])

    def test_raise_exception_audience_as_bytes(self, jwt: PyJWT) -> None:
        payload = {"some": "payload", "aud": ["urn:me", "urn:someone-else"]}
        token = jwt.encode(payload, SECRET)
        with pytest.raises(TypeError, match="audience must be a str"):
            jwt.decode(
                token,
                SECRET,
                audience=b"urn:me",  # type: ignore[arg-type]
                algorithms=["HS256"],
            )

    def test_raise_exception_invalid_audience_in_array(self, jwt: PyJWT) -> None:
        payload = {
            "some": "payload",
            "aud": ["urn:someone", "urn:someone-else"],
        }

        token = jwt.encode(payload, SECRET)

        with pytest.raises(InvalidAudienceError):
            jwt.decode(token, SECRET, audience="urn:me", algorithms=["HS256"])

    def test_raise_exception_token_without_issuer(self, jwt: PyJWT) -> None:
        issuer = "urn:wrong"

        payload = {"some": "payload"}

        token = jwt.encode(payload, SECRET)

        with pytest.raises(MissingRequiredClaimError) as exc:
            jwt.decode(token, SECRET, issuer=issuer, algorithms=["HS256"])

        assert exc.value.claim == "iss"

    def test_rasise_exception_on_partial_issuer_match(self, jwt: PyJWT) -> None:
        issuer = "urn:expected"

        payload = {"iss": "urn:"}

        token = jwt.encode(payload, SECRET)

        with pytest.raises(InvalidIssuerError):
            jwt.decode(token, SECRET, issuer=issuer, algorithms=["HS256"])

    def test_raise_exception_token_without_audience(self, jwt: PyJWT) -> None:
        payload = {"some": "payload"}
        token = jwt.encode(payload, SECRET)

        with pytest.raises(MissingRequiredClaimError) as exc:
            jwt.decode(token, SECRET, audience="urn:me", algorithms=["HS256"])

        assert exc.value.claim == "aud"

    def test_raise_exception_token_with_aud_none_and_without_audience(
        self, jwt: PyJWT
    ) -> None:
        payload = {"some": "payload", "aud": None}
        token = jwt.encode(payload, SECRET)

        with pytest.raises(MissingRequiredClaimError) as exc:
            jwt.decode(token, SECRET, audience="urn:me", algorithms=["HS256"])

        assert exc.value.claim == "aud"

    def test_check_issuer_when_valid(self, jwt: PyJWT) -> None:
        issuer = "urn:foo"
        payload = {"some": "payload", "iss": "urn:foo"}
        token = jwt.encode(payload, SECRET)
        jwt.decode(token, SECRET, issuer=issuer, algorithms=["HS256"])

    def test_check_issuer_list_when_valid(self, jwt: PyJWT) -> None:
        issuer = ["urn:foo", "urn:bar"]
        payload = {"some": "payload", "iss": "urn:foo"}
        token = jwt.encode(payload, SECRET)
        jwt.decode(token, SECRET, issuer=issuer, algorithms=["HS256"])

    def test_raise_exception_invalid_issuer(self, jwt: PyJWT) -> None:
        issuer = "urn:wrong"

        payload = {"some": "payload", "iss": "urn:foo"}

        token = jwt.encode(payload, SECRET)

        with pytest.raises(InvalidIssuerError):
            jwt.decode(token, SECRET, issuer=issuer, algorithms=["HS256"])

    def test_raise_exception_invalid_issuer_list(self, jwt: PyJWT) -> None:
        issuer = ["urn:wrong", "urn:bar", "urn:baz"]

        payload = {"some": "payload", "iss": "urn:foo"}

        token = jwt.encode(payload, SECRET)

        with pytest.raises(InvalidIssuerError):
            jwt.decode(token, SECRET, issuer=issuer, algorithms=["HS256"])

    def test_skip_check_audience(self, jwt: PyJWT) -> None:
        payload = {"some": "payload", "aud": "urn:me"}
        token = jwt.encode(payload, SECRET)
        jwt.decode(
            token,
            SECRET,
            options={"verify_aud": False},
            algorithms=["HS256"],
        )

    def test_skip_check_exp(self, jwt: PyJWT) -> None:
        payload = {
            "some": "payload",
            "exp": datetime.now(tz=timezone.utc) - timedelta(days=1),
        }
        token = jwt.encode(payload, SECRET)
        jwt.decode(
            token,
            SECRET,
            options={"verify_exp": False},
            algorithms=["HS256"],
        )

    def test_decode_should_raise_error_if_exp_required_but_not_present(
        self, jwt: PyJWT
    ) -> None:
        payload = {
            "some": "payload",
            # exp not present
        }
        token = jwt.encode(payload, SECRET)

        with pytest.raises(MissingRequiredClaimError) as exc:
            jwt.decode(
                token,
                SECRET,
                options={"require": ["exp"]},
                algorithms=["HS256"],
            )

        assert exc.value.claim == "exp"

    def test_decode_should_raise_error_if_iat_required_but_not_present(
        self, jwt: PyJWT
    ) -> None:
        payload = {
            "some": "payload",
            # iat not present
        }
        token = jwt.encode(payload, SECRET)

        with pytest.raises(MissingRequiredClaimError) as exc:
            jwt.decode(
                token,
                SECRET,
                options={"require": ["iat"]},
                algorithms=["HS256"],
            )

        assert exc.value.claim == "iat"

    def test_decode_should_raise_error_if_nbf_required_but_not_present(
        self, jwt: PyJWT
    ) -> None:
        payload = {
            "some": "payload",
            # nbf not present
        }
        token = jwt.encode(payload, SECRET)

        with pytest.raises(MissingRequiredClaimError) as exc:
            jwt.decode(
                token,
                SECRET,
                options={"require": ["nbf"]},
                algorithms=["HS256"],
            )

        assert exc.value.claim == "nbf"

    def test_skip_check_signature(self, jwt: PyJWT) -> None:
        token = (
            "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9"
            ".eyJzb21lIjoicGF5bG9hZCJ9"
            ".4twFt5NiznN84AWoo1d7KO1T_yoc0Z6XOpOVswacPZA"
        )
        jwt.decode(
            token,
            SECRET,
            options={"verify_signature": False},
            algorithms=["HS256"],
        )

    def test_skip_check_iat(self, jwt: PyJWT) -> None:
        payload = {
            "some": "payload",
            "iat": datetime.now(tz=timezone.utc) + timedelta(days=1),
        }
        token = jwt.encode(payload, SECRET)
        jwt.decode(
            token,
            SECRET,
            options={"verify_iat": False},
            algorithms=["HS256"],
        )

    def test_skip_check_nbf(self, jwt: PyJWT) -> None:
        payload = {
            "some": "payload",
            "nbf": datetime.now(tz=timezone.utc) + timedelta(days=1),
        }
        token = jwt.encode(payload, SECRET)
        jwt.decode(
            token,
            SECRET,
            options={"verify_nbf": False},
            algorithms=["HS256"],
        )

    def test_custom_json_encoder(self, jwt: PyJWT) -> None:
        class CustomJSONEncoder(json.JSONEncoder):
            def default(self, o: object) -> str:
                assert isinstance(o, Decimal)
                return "it worked"

        data = {"some_decimal": Decimal("2.2")}

        with pytest.raises(TypeError):
            jwt.encode(data, SECRET, algorithm="HS256")

        token = jwt.encode(data, SECRET, json_encoder=CustomJSONEncoder)
        payload = jwt.decode(token, SECRET, algorithms=["HS256"])

        assert payload == {"some_decimal": "it worked"}

    def test_decode_with_verify_exp_option(
        self, jwt: PyJWT, payload: dict[str, object]
    ) -> None:
        payload["exp"] = utc_timestamp() - 1
        secret = pyjwt.Key.from_secret("secret", "HS256")
        jwt_message = jwt.encode(payload, secret)

        jwt.decode(
            jwt_message,
            secret,
            algorithms=["HS256"],
            options={"verify_exp": False},
        )

        with pytest.raises(ExpiredSignatureError):
            jwt.decode(
                jwt_message,
                secret,
                algorithms=["HS256"],
                options={"verify_exp": True},
            )

    def test_decode_with_verify_exp_option_and_signature_off(
        self, jwt: PyJWT, payload: dict[str, object]
    ) -> None:
        payload["exp"] = utc_timestamp() - 1
        secret = pyjwt.Key.from_secret("secret", "HS256")
        jwt_message = jwt.encode(payload, secret)

        jwt.decode(
            jwt_message,
            options={"verify_signature": False},
        )

        with pytest.raises(ExpiredSignatureError):
            jwt.decode(
                jwt_message,
                options={"verify_signature": False, "verify_exp": True},
            )

    def test_decode_with_optional_algorithms(
        self, jwt: PyJWT, payload: dict[str, object]
    ) -> None:
        secret = "secret"
        jwt_message = jwt.encode(payload, SECRET)

        with pytest.raises(DecodeError) as exc, pytest.warns(RemovedInPyjwt3Warning):
            jwt.decode(jwt_message, secret)

        assert (
            'It is required that you pass in a value for the "algorithms" argument when calling decode().'
            in str(exc.value)
        )

    def test_decode_no_algorithms_verify_signature_false(
        self, jwt: PyJWT, payload: dict[str, object]
    ) -> None:
        secret = pyjwt.Key.from_secret("secret", "HS256")
        jwt_message = jwt.encode(payload, secret)

        jwt.decode(jwt_message, secret, options={"verify_signature": False})

    def test_decode_legacy_verify_warning(
        self, jwt: PyJWT, payload: dict[str, object]
    ) -> None:
        secret = pyjwt.Key.from_secret("secret", "HS256")
        jwt_message = jwt.encode(payload, secret)

        with pytest.deprecated_call():
            # The implicit default for options.verify_signature is True,
            # but the user sets verify to False.
            jwt.decode(jwt_message, secret, verify=False, algorithms=["HS256"])

        with pytest.deprecated_call():
            # The user explicitly sets verify=True,
            # but contradicts it in verify_signature.
            jwt.decode(
                jwt_message, secret, verify=True, options={"verify_signature": False}
            )

    def test_decode_no_options_mutation(
        self, jwt: PyJWT, payload: dict[str, object]
    ) -> None:
        options: Options = {"verify_signature": True}
        orig_options = options.copy()
        secret = pyjwt.Key.from_secret("secret", "HS256")
        jwt_message = jwt.encode(payload, secret)
        jwt.decode(
            jwt_message,
            secret,
            options=options,
            algorithms=["HS256"],
        )
        assert options == orig_options

    def test_decode_warns_on_unsupported_kwarg(
        self, jwt: PyJWT, payload: dict[str, object]
    ) -> None:
        secret = pyjwt.Key.from_secret("secret", "HS256")
        jwt_message = jwt.encode(payload, secret)

        with pytest.warns(RemovedInPyjwt3Warning) as record:
            jwt.decode(jwt_message, secret, algorithms=["HS256"], foo="bar")
        deprecation_warnings = [
            w for w in record if issubclass(w.category, RemovedInPyjwt3Warning)
        ]
        assert len(deprecation_warnings) == 1
        assert "foo" in str(deprecation_warnings[0].message)

    def test_decode_complete_warns_on_unsupported_kwarg(
        self, jwt: PyJWT, payload: dict[str, object]
    ) -> None:
        secret = pyjwt.Key.from_secret("secret", "HS256")
        jwt_message = jwt.encode(payload, secret)

        with pytest.warns(RemovedInPyjwt3Warning) as record:
            jwt.decode_complete(jwt_message, secret, algorithms=["HS256"], foo="bar")
        deprecation_warnings = [
            w for w in record if issubclass(w.category, RemovedInPyjwt3Warning)
        ]
        assert len(deprecation_warnings) == 1
        assert "foo" in str(deprecation_warnings[0].message)

    def test_decode_strict_aud_forbids_list_audience(
        self, jwt: PyJWT, payload: dict[str, object]
    ) -> None:
        secret = pyjwt.Key.from_secret("secret", "HS256")
        payload["aud"] = "urn:foo"
        jwt_message = jwt.encode(payload, secret)

        # Decodes without `strict_aud`.
        jwt.decode(
            jwt_message,
            secret,
            audience=["urn:foo", "urn:bar"],
            options={"strict_aud": False},
            algorithms=["HS256"],
        )

        # Fails with `strict_aud`.
        with pytest.raises(InvalidAudienceError, match=r"Invalid audience \(strict\)"):
            jwt.decode(
                jwt_message,
                secret,
                audience=["urn:foo", "urn:bar"],
                options={"strict_aud": True},
                algorithms=["HS256"],
            )

    def test_decode_strict_aud_forbids_list_claim(
        self, jwt: PyJWT, payload: dict[str, object]
    ) -> None:
        secret = pyjwt.Key.from_secret("secret", "HS256")
        payload["aud"] = ["urn:foo", "urn:bar"]
        jwt_message = jwt.encode(payload, secret)

        # Decodes without `strict_aud`.
        jwt.decode(
            jwt_message,
            secret,
            audience="urn:foo",
            options={"strict_aud": False},
            algorithms=["HS256"],
        )

        # Fails with `strict_aud`.
        with pytest.raises(
            InvalidAudienceError, match=r"Invalid claim format in token \(strict\)"
        ):
            jwt.decode(
                jwt_message,
                secret,
                audience="urn:foo",
                options={"strict_aud": True},
                algorithms=["HS256"],
            )

    def test_decode_strict_aud_does_not_match(
        self, jwt: PyJWT, payload: dict[str, object]
    ) -> None:
        secret = pyjwt.Key.from_secret("secret", "HS256")
        payload["aud"] = "urn:foo"
        jwt_message = jwt.encode(payload, secret)

        with pytest.raises(
            InvalidAudienceError, match=r"Audience doesn't match \(strict\)"
        ):
            jwt.decode(
                jwt_message,
                secret,
                audience="urn:bar",
                options={"strict_aud": True},
                algorithms=["HS256"],
            )

    def test_decode_strict_ok(self, jwt: PyJWT, payload: dict[str, object]) -> None:
        secret = pyjwt.Key.from_secret("secret", "HS256")
        payload["aud"] = "urn:foo"
        jwt_message = jwt.encode(payload, secret)

        jwt.decode(
            jwt_message,
            secret,
            audience="urn:foo",
            options={"strict_aud": True},
            algorithms=["HS256"],
        )

    # -------------------- Sub Claim Tests --------------------

    def test_encode_decode_sub_claim(self, jwt: PyJWT) -> None:
        payload = {
            "sub": "user123",
        }
        secret = pyjwt.Key.from_secret("your-256-bit-secret", "HS256")
        token = jwt.encode(payload, secret, algorithm="HS256")
        decoded = jwt.decode(token, secret, algorithms=["HS256"])

        assert decoded["sub"] == "user123"

    def test_decode_without_and_not_required_sub_claim(self, jwt: PyJWT) -> None:
        secret = pyjwt.Key.from_secret("your-256-bit-secret", "HS256")
        token = jwt.encode({}, secret, algorithm="HS256")

        decoded = jwt.decode(token, secret, algorithms=["HS256"])

        assert "sub" not in decoded

    def test_decode_missing_sub_but_required_claim(self, jwt: PyJWT) -> None:
        secret = pyjwt.Key.from_secret("your-256-bit-secret", "HS256")
        token = jwt.encode({}, secret, algorithm="HS256")

        with pytest.raises(MissingRequiredClaimError):
            jwt.decode(
                token, secret, algorithms=["HS256"], options={"require": ["sub"]}
            )

    def test_decode_invalid_int_sub_claim(self, jwt: PyJWT) -> None:
        payload = {
            "sub": 1224344,
        }
        secret = pyjwt.Key.from_secret("your-256-bit-secret", "HS256")
        token = jwt.encode(payload, secret, algorithm="HS256")

        with pytest.raises(InvalidSubjectError):
            jwt.decode(token, secret, algorithms=["HS256"])

    def test_decode_with_valid_sub_claim(self, jwt: PyJWT) -> None:
        payload = {
            "sub": "user123",
        }
        secret = pyjwt.Key.from_secret("your-256-bit-secret", "HS256")
        token = jwt.encode(payload, secret, algorithm="HS256")

        decoded = jwt.decode(token, secret, algorithms=["HS256"], subject="user123")

        assert decoded["sub"] == "user123"

    def test_decode_with_invalid_sub_claim(self, jwt: PyJWT) -> None:
        payload = {
            "sub": "user123",
        }
        secret = pyjwt.Key.from_secret("your-256-bit-secret", "HS256")
        token = jwt.encode(payload, secret, algorithm="HS256")

        with pytest.raises(InvalidSubjectError) as exc_info:
            jwt.decode(token, secret, algorithms=["HS256"], subject="user456")

        assert "Invalid subject" in str(exc_info.value)

    def test_decode_with_sub_claim_and_none_subject(self, jwt: PyJWT) -> None:
        payload = {
            "sub": "user789",
        }
        secret = pyjwt.Key.from_secret("your-256-bit-secret", "HS256")
        token = jwt.encode(payload, secret, algorithm="HS256")

        decoded = jwt.decode(token, secret, algorithms=["HS256"], subject=None)
        assert decoded["sub"] == "user789"

    @pytest.mark.parametrize("method", ["decode", "decode_complete"])
    def test_decode_missing_sub_with_subject(self, jwt: PyJWT, method: str) -> None:
        secret = pyjwt.Key.from_secret("your-256-bit-secret", "HS256")
        token = jwt.encode({"some": "payload"}, secret, algorithm="HS256")

        with pytest.raises(MissingRequiredClaimError) as exc:
            getattr(jwt, method)(token, secret, algorithms=["HS256"], subject="user")

        assert exc.value.claim == "sub"

    @pytest.mark.parametrize("subject", ["", 0])
    def test_decode_missing_sub_with_falsy_subject(
        self, jwt: PyJWT, subject: Any
    ) -> None:
        secret = pyjwt.Key.from_secret("your-256-bit-secret", "HS256")
        token = jwt.encode({"some": "payload"}, secret, algorithm="HS256")

        with pytest.raises(MissingRequiredClaimError) as exc:
            jwt.decode(token, secret, algorithms=["HS256"], subject=subject)

        assert exc.value.claim == "sub"

    @pytest.mark.parametrize(
        ("sub", "subject"), [(None, None), (None, "user"), (123, 123)]
    )
    def test_decode_non_string_sub(self, jwt: PyJWT, sub: Any, subject: Any) -> None:
        secret = pyjwt.Key.from_secret("your-256-bit-secret", "HS256")
        token = jwt.encode({"sub": sub}, secret, algorithm="HS256")

        with pytest.raises(InvalidSubjectError, match="Subject must be a string"):
            jwt.decode(token, secret, algorithms=["HS256"], subject=subject)

    def test_decode_missing_sub_with_subject_and_verify_sub_off(
        self, jwt: PyJWT
    ) -> None:
        secret = pyjwt.Key.from_secret("your-256-bit-secret", "HS256")
        token = jwt.encode({"some": "payload"}, secret, algorithm="HS256")

        decoded = jwt.decode(
            token,
            secret,
            algorithms=["HS256"],
            subject="user",
            options={"verify_sub": False},
        )

        assert "sub" not in decoded

    @pytest.mark.parametrize(
        ("options", "claim"),
        [
            ({"verify_signature": False}, None),
            ({"verify_signature": False, "verify_sub": True}, "sub"),
            ({"verify_signature": False, "verify_iss": True}, "iss"),
        ],
    )
    def test_decode_missing_sub_with_subject_without_signature_check(
        self, jwt: PyJWT, options: Options, claim: Optional[str]
    ) -> None:
        secret = pyjwt.Key.from_secret("your-256-bit-secret", "HS256")
        token = jwt.encode({"some": "payload"}, secret, algorithm="HS256")
        kwargs = {"subject": "user", "issuer": "urn:me", "options": options}

        if claim is None:
            assert jwt.decode(token, **kwargs) == {"some": "payload"}  # type: ignore[arg-type]
            return

        with pytest.raises(MissingRequiredClaimError) as exc:
            jwt.decode(token, **kwargs)  # type: ignore[arg-type]

        assert exc.value.claim == claim

    # -------------------- JTI Claim Tests --------------------

    def test_encode_decode_with_valid_jti_claim(self, jwt: PyJWT) -> None:
        payload = {
            "jti": "unique-id-456",
        }
        secret = pyjwt.Key.from_secret("your-256-bit-secret", "HS256")
        token = jwt.encode(payload, secret, algorithm="HS256")
        decoded = jwt.decode(token, secret, algorithms=["HS256"])

        assert decoded["jti"] == "unique-id-456"

    def test_decode_missing_jti_when_required_claim(self, jwt: PyJWT) -> None:
        payload = {"name": "Bob", "admin": False}
        secret = pyjwt.Key.from_secret("your-256-bit-secret", "HS256")
        token = jwt.encode(payload, secret, algorithm="HS256")

        with pytest.raises(MissingRequiredClaimError) as exc_info:
            jwt.decode(
                token, secret, algorithms=["HS256"], options={"require": ["jti"]}
            )

        assert "jti" in str(exc_info.value)

    def test_decode_missing_jti_claim(self, jwt: PyJWT) -> None:
        secret = pyjwt.Key.from_secret("your-256-bit-secret", "HS256")
        token = jwt.encode({}, secret, algorithm="HS256")

        decoded = jwt.decode(token, secret, algorithms=["HS256"])

        assert decoded.get("jti") is None

    def test_jti_claim_with_invalid_int_value(self, jwt: PyJWT) -> None:
        special_jti = 12223
        payload = {
            "jti": special_jti,
        }
        secret = pyjwt.Key.from_secret("your-256-bit-secret", "HS256")
        token = jwt.encode(payload, secret, algorithm="HS256")

        with pytest.raises(InvalidJTIError):
            jwt.decode(token, secret, algorithms=["HS256"])

    def test_validate_iss_with_container_of_str(self, jwt: PyJWT) -> None:
        """Check _validate_iss works with Container[str]."""
        payload = {
            "iss": "urn:expected",
        }
        # pytest.mark.parametrize triggers Untyped Decorator mypy issue,
        # so trying inline for now
        for issuer in (
            ["urn:expected", "urn:other"],
            ("urn:expected", "urn:other"),
            {"urn:expected", "urn:other"},
        ):
            jwt._validate_iss(payload, issuer=issuer)

    @pytest.mark.filterwarnings(
        "ignore:audience should be:jwt.warnings.RemovedInPyjwt3Warning"
    )
    @string_like
    def test_decode_with_string_like_audience_matches_exactly(
        self, jwt: PyJWT, make: Any
    ) -> None:
        audience = make("https://api.example")
        for aud in ("h", ["h"], "https://api"):
            token = jwt.encode({"aud": aud}, SECRET)
            with pytest.raises(InvalidAudienceError):
                jwt.decode(token, SECRET, audience=audience)

        for aud in ("https://api.example", ["urn:other", "https://api.example"]):
            token = jwt.encode({"aud": aud}, SECRET)
            jwt.decode(token, SECRET, audience=audience)

        token = jwt.encode({"aud": "https://api.example"}, SECRET)
        jwt.decode(token, SECRET, audience=audience, options={"strict_aud": True})

    @pytest.mark.filterwarnings(
        "ignore:audience should be:jwt.warnings.RemovedInPyjwt3Warning"
    )
    def test_decode_compares_an_always_equal_audience_as_its_text(
        self, jwt: PyJWT
    ) -> None:
        audience: Any = AlwaysEqual("https://api.example")
        for aud in ("urn:other", ["urn:other"]):
            token = jwt.encode({"aud": aud}, SECRET)
            with pytest.raises(InvalidAudienceError):
                jwt.decode(token, SECRET, audience=audience)
        token = jwt.encode({"aud": "https://api.example"}, SECRET)
        jwt.decode(token, SECRET, audience=audience)
        jwt.decode(token, SECRET, audience=audience, options={"strict_aud": True})

    @pytest.mark.filterwarnings(
        "ignore:audience should be:jwt.warnings.RemovedInPyjwt3Warning"
    )
    @not_string_like
    def test_decode_iterates_an_audience_unless_equal_to_its_str(
        self, jwt: PyJWT, cls: Any
    ) -> None:
        audience = cls("urn:text", "urn:member")
        token = jwt.encode({"aud": "urn:member"}, SECRET)
        jwt.decode(token, SECRET, audience=audience)
        token = jwt.encode({"aud": "urn:text"}, SECRET)
        with pytest.raises(InvalidAudienceError):
            jwt.decode(token, SECRET, audience=audience)

    @pytest.mark.filterwarnings(
        "ignore:audience should be:jwt.warnings.RemovedInPyjwt3Warning"
    )
    def test_decode_iterates_a_null_object_audience(self, jwt: PyJWT) -> None:
        audience: Any = NullObject()
        token = jwt.encode({"aud": [""]}, SECRET)
        with pytest.raises(InvalidAudienceError):
            jwt.decode(token, SECRET, audience=audience)

    def test_decode_leaves_a_key_creating_audience_mapping_unchanged(
        self, jwt: PyJWT
    ) -> None:
        for aud in ("casefold", ["casefold"]):
            token = jwt.encode({"aud": aud}, SECRET)
            for keys in ([], ["urn:expected"]):
                audience = KeyCreatingMapping(dict, dict.fromkeys(keys, {}))
                with pytest.raises(InvalidAudienceError):
                    jwt.decode(token, SECRET, audience=audience)
                assert sorted(audience) == keys

    def test_decode_never_calls_str_or_eq_on_an_audience_collection(
        self, jwt: PyJWT
    ) -> None:
        token = jwt.encode({"aud": "urn:expected"}, SECRET)
        other = jwt.encode({"aud": "urn:other"}, SECRET)
        for audience in recording_collections("urn:expected"):
            jwt.decode(token, SECRET, audience=audience)
            with pytest.raises(InvalidAudienceError):
                jwt.decode(other, SECRET, audience=audience)
            assert audience.calls == []

    @pytest.mark.filterwarnings(
        "ignore:audience should be:jwt.warnings.RemovedInPyjwt3Warning"
    )
    def test_decode_with_str_enum_class_audience_checks_each_member(
        self, jwt: PyJWT
    ) -> None:
        class Audiences(str, Enum):
            API = "https://api.example"
            OTHER = "urn:other"

        audience: Any = Audiences
        token = jwt.encode({"aud": "urn:other"}, SECRET)
        jwt.decode(token, SECRET, audience=audience)

    def test_validate_iss_with_set_and_mapping_does_not_warn(self, jwt: PyJWT) -> None:
        payload = {"iss": "urn:expected"}
        for issuer in (
            frozenset({"urn:expected"}),
            {"urn:expected": "config"},
            {"urn:expected": "config"}.keys(),
            AttrDict({"urn:expected": "config"}),
        ):
            jwt._validate_iss(payload, issuer=issuer)
        with pytest.raises(InvalidIssuerError):
            jwt._validate_iss({"iss": "urn:"}, issuer={"urn:expected": "config"})

    @string_like
    def test_validate_iss_with_string_like_matches_exactly(
        self, jwt: PyJWT, make: Any
    ) -> None:
        issuer = make("https://issuer.example")
        assert "issuer" in issuer
        warning = f"not {type(issuer).__name__}"
        for partial in ("", "issuer", "https://issuer.example/"):
            with (
                pytest.warns(RemovedInPyjwt3Warning, match=warning),
                pytest.raises(InvalidIssuerError, match="Invalid issuer"),
            ):
                jwt._validate_iss({"iss": partial}, issuer=issuer)
        with pytest.warns(RemovedInPyjwt3Warning, match=warning):
            jwt._validate_iss({"iss": "https://issuer.example"}, issuer=issuer)

    def test_validate_iss_compares_an_always_equal_issuer_as_its_text(
        self, jwt: PyJWT
    ) -> None:
        issuer: Any = AlwaysEqual("urn:expected")
        with (
            pytest.warns(RemovedInPyjwt3Warning, match="not AlwaysEqual"),
            pytest.raises(InvalidIssuerError, match="Invalid issuer"),
        ):
            jwt._validate_iss({"iss": "urn:other"}, issuer=issuer)
        with pytest.warns(RemovedInPyjwt3Warning, match="not AlwaysEqual"):
            jwt._validate_iss({"iss": "urn:expected"}, issuer=issuer)

    @not_string_like
    def test_validate_iss_checks_membership_unless_equal_to_its_str(
        self, jwt: PyJWT, cls: Any
    ) -> None:
        issuer = cls("urn:text", "urn:member")
        warning = f"not {cls.__name__}"
        with pytest.warns(RemovedInPyjwt3Warning, match=warning):
            jwt._validate_iss({"iss": "urn:member"}, issuer=issuer)
        with (
            pytest.warns(RemovedInPyjwt3Warning, match=warning),
            pytest.raises(InvalidIssuerError, match="Invalid issuer"),
        ):
            jwt._validate_iss({"iss": "urn:text"}, issuer=issuer)

    def test_validate_iss_with_null_object_checks_membership(self, jwt: PyJWT) -> None:
        issuer: Any = NullObject()
        with (
            pytest.warns(RemovedInPyjwt3Warning, match="not NullObject"),
            pytest.raises(InvalidIssuerError, match="Invalid issuer"),
        ):
            jwt._validate_iss({"iss": ""}, issuer=issuer)

    def test_decode_leaves_a_key_creating_issuer_mapping_unchanged(
        self, jwt: PyJWT
    ) -> None:
        token = jwt.encode({"iss": "casefold"}, SECRET)
        for keys in ([], ["urn:expected"]):
            issuer = KeyCreatingMapping(dict, dict.fromkeys(keys, {}))
            with pytest.raises(InvalidIssuerError, match="Invalid issuer"):
                jwt.decode(token, SECRET, issuer=issuer)
            assert sorted(issuer) == keys

    def test_validate_iss_never_calls_str_or_eq_on_a_collection(
        self, jwt: PyJWT
    ) -> None:
        for issuer in recording_collections("urn:expected"):
            jwt._validate_iss({"iss": "urn:expected"}, issuer=issuer)
            with pytest.raises(InvalidIssuerError, match="Invalid issuer"):
                jwt._validate_iss({"iss": "urn:other"}, issuer=issuer)
            assert issuer.calls == []

    @pytest.mark.skipif(
        sys.version_info < (3, 12),
        reason="Before 3.12 `in` on an Enum class raises TypeError for a str",
    )
    def test_validate_iss_with_str_enum_class_checks_membership(
        self, jwt: PyJWT
    ) -> None:
        class Issuers(str, Enum):
            EXPECTED = "urn:expected"

        issuer: Any = Issuers
        with pytest.warns(RemovedInPyjwt3Warning, match="not EnumType"):
            jwt._validate_iss({"iss": "urn:expected"}, issuer=issuer)

    def test_decode_with_user_string_issuer_matches_exactly(self, jwt: PyJWT) -> None:
        token = jwt.encode({"iss": "issuer"}, SECRET)
        with (
            pytest.warns(RemovedInPyjwt3Warning, match="not UserString") as record,
            pytest.raises(InvalidIssuerError),
        ):
            jwt.decode(token, SECRET, issuer=UserString("https://issuer.example"))  # type: ignore[arg-type]
        [deprecation] = [
            w for w in record if issubclass(w.category, RemovedInPyjwt3Warning)
        ]
        assert deprecation.filename == __file__

    def test_validate_iss_with_other_container_warns(self, jwt: PyJWT) -> None:
        payload = {"iss": "urn:expected"}
        with pytest.warns(RemovedInPyjwt3Warning, match="not deque"):
            jwt._validate_iss(payload, issuer=deque(["urn:expected"]))
        with (
            pytest.warns(RemovedInPyjwt3Warning, match="not deque"),
            pytest.raises(InvalidIssuerError, match="Invalid issuer"),
        ):
            jwt._validate_iss(payload, issuer=deque(["urn:other"]))
        with pytest.warns(RemovedInPyjwt3Warning, match="not generator"):
            jwt._validate_iss(payload, issuer=(i for i in ["urn:expected"]))  # type: ignore[arg-type]

    def test_validate_iss_warns_before_checking_the_claim(self, jwt: PyJWT) -> None:
        with (
            pytest.warns(RemovedInPyjwt3Warning, match="not UserString"),
            pytest.raises(MissingRequiredClaimError),
        ):
            jwt._validate_iss({}, issuer=UserString("urn:expected"))  # type: ignore[arg-type]

    def test_validate_iss_with_bytes_issuer_raises_type_error(self, jwt: PyJWT) -> None:
        with pytest.raises(TypeError, match="issuer must be a str"):
            jwt._validate_iss({"iss": "urn:expected"}, issuer=b"urn:expected")  # type: ignore[arg-type]

    def test_decode_with_other_audience_types_warns_like_issuer(
        self, jwt: PyJWT
    ) -> None:
        token = jwt.encode({"aud": "urn:expected"}, SECRET)
        cases: list[tuple[Any, str]] = [
            (deque(["urn:expected"]), "deque"),
            ((a for a in ["urn:expected"]), "generator"),
            (UserString("urn:expected"), "UserString"),
        ]
        for audience, name in cases:
            with pytest.warns(
                RemovedInPyjwt3Warning, match=f"audience should be .* not {name}"
            ):
                jwt.decode(token, SECRET, audience=audience)

    def test_decode_with_bytes_like_audience_raises_type_error(
        self, jwt: PyJWT
    ) -> None:
        token = jwt.encode({"aud": "urn:expected"}, SECRET)
        for audience in (b"urn:expected", bytearray(b"urn:expected")):
            for options in ({}, {"strict_aud": True}):
                with pytest.raises(TypeError, match="audience must be a str"):
                    jwt.decode(token, SECRET, audience=audience, options=options)  # type: ignore[arg-type]

    def test_decode_with_collection_audience_does_not_warn(self, jwt: PyJWT) -> None:
        token = jwt.encode({"aud": "urn:expected"}, SECRET)
        for audience in (
            ["urn:expected"],
            ("urn:expected",),
            frozenset({"urn:expected"}),
            {"urn:expected": "config"},
            {"urn:expected": "config"}.keys(),
        ):
            jwt.decode(token, SECRET, audience=audience)

    def test_decode_warns_for_audience_before_checking_the_claim(
        self, jwt: PyJWT
    ) -> None:
        token = jwt.encode({}, SECRET)
        with (
            pytest.warns(RemovedInPyjwt3Warning, match="not UserString"),
            pytest.raises(MissingRequiredClaimError),
        ):
            jwt.decode(token, SECRET, audience=UserString("urn:expected"))  # type: ignore[arg-type]

    def test_validate_iss_with_non_str(self, jwt: PyJWT) -> None:
        """Regression test for #1039"""
        payload = {
            "iss": 123,
        }
        with pytest.raises(InvalidIssuerError):
            jwt._validate_iss(payload, issuer="123")

    def test_validate_iss_with_non_container_issuer_raises_type_error(
        self, jwt: PyJWT
    ) -> None:
        for payload in ({"iss": "123"}, {}):
            with pytest.raises(TypeError, match="issuer must be a str"):
                jwt._validate_iss(
                    payload,
                    issuer=123,  # type: ignore[arg-type]
                )

    # -------------------- Crit Header Tests --------------------

    def test_decode_rejects_token_with_unknown_crit_extension(self, jwt: PyJWT) -> None:
        """RFC 7515 §4.1.11: tokens with unsupported critical extensions MUST be rejected."""
        from jwt.exceptions import InvalidTokenError

        secret = pyjwt.Key.from_secret("secret", "HS256")
        payload = {"sub": "attacker", "role": "admin"}
        token = jwt.encode(
            payload,
            secret,
            algorithm="HS256",
            headers={"crit": ["x-custom-policy"], "x-custom-policy": "require-mfa"},
        )

        with pytest.raises(InvalidTokenError, match="Unsupported critical extension"):
            jwt.decode(token, secret, algorithms=["HS256"])

    @crypto_required
    def test_decodes_jwt_with_jwk_dict(self, jwt: PyJWT) -> None:
        with open(key_path("jwk_ec_key_P-256.json")) as f:
            priv_jwk = PyJWK.from_dict(json.load(f))
        with open(key_path("jwk_ec_pub_P-256.json")) as f:
            pub_jwk_dict = json.load(f)

        payload = {"sub": "1234567890", "name": "Jane Doe"}
        token = jwt.encode(payload, priv_jwk, algorithm="ES256")

        with pytest.warns(RemovedInPyjwt3Warning):
            assert jwt.decode(token, pub_jwk_dict, algorithms=["ES256"]) == payload
