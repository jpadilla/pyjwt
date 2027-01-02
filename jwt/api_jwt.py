from __future__ import annotations

import json
import os
import warnings
from calendar import timegm
from collections.abc import Container, Iterable, Mapping, Sequence
from collections.abc import Set as AbstractSet
from datetime import datetime, timedelta, timezone
from typing import TYPE_CHECKING, Any, Union, cast

from .api_jws import PyJWS, _ALGORITHM_UNSET, _caller_stacklevel, _jws_global_obj
from .exceptions import (
    DecodeError,
    ExpiredSignatureError,
    ImmatureSignatureError,
    InvalidAudienceError,
    InvalidIssuedAtError,
    InvalidIssuerError,
    InvalidJTIError,
    InvalidSubjectError,
    MissingRequiredClaimError,
)
from .utils import str_like_text
from .warnings import RemovedInPyjwt3Warning

if TYPE_CHECKING or bool(os.getenv("SPHINX_BUILD", "")):
    import sys

    if sys.version_info >= (3, 10):
        from typing import TypeAlias
    else:
        # Python 3.9 and lower
        from typing_extensions import TypeAlias

    from .algorithms import AllowedPrivateKeys, AllowedPublicKeys
    from .api_jwk import PyJWK
    from .api_key import Key
    from .types import FullOptions, JWKDict, Options, SigOptions

    AllowedPrivateKeyTypes: TypeAlias = Union[
        AllowedPrivateKeys, PyJWK, Key, str, bytes
    ]
    AllowedPublicKeyTypes: TypeAlias = Union[
        AllowedPublicKeys, PyJWK, Key, JWKDict, str, bytes
    ]


_CLAIM_CHECKS = (
    "verify_exp",
    "verify_nbf",
    "verify_iat",
    "verify_aud",
    "verify_iss",
    "verify_sub",
    "verify_jti",
)


class PyJWT:
    # Claim checks the constructor turned off only because verify_signature
    # was off. A call that checks the signature restores them.
    _derived_claim_checks: frozenset[str] = frozenset()

    def __init__(self, options: Options | None = None) -> None:
        self._derived_claim_checks = frozenset()
        self.options: FullOptions
        self.options = defaults = self._get_default_options()
        if options is not None:
            options = cast("Options", dict(options))
            # Read what the options name before _merge_options() sees them.
            unset = [name for name in _CLAIM_CHECKS if name not in options]
            named = "verify_signature" in options
            self.options = self._merge_options(options)
            # A falsy verify_signature made _merge_options() turn off the
            # claim checks the options leave out. Read that from its result
            # rather than test the value's truth a second time. A check that
            # is False by default reads the same either way.
            if named and any(
                self.options.get(name) is False and defaults.get(name) is not False
                for name in unset
            ):
                self._derived_claim_checks = frozenset(unset)

        self._jws = PyJWS(options=self._get_sig_options())

    @staticmethod
    def _get_default_options() -> FullOptions:
        return {
            "verify_signature": True,
            "verify_exp": True,
            "verify_nbf": True,
            "verify_iat": True,
            "verify_aud": True,
            "verify_iss": True,
            "verify_sub": True,
            "verify_jti": True,
            "require": [],
            "strict_aud": False,
            "enforce_minimum_key_length": False,
        }

    def _get_sig_options(self) -> SigOptions:
        return {
            "verify_signature": self.options["verify_signature"],
            "enforce_minimum_key_length": self.options.get(
                "enforce_minimum_key_length", False
            ),
        }

    def _merge_options(self, options: Options | None = None) -> FullOptions:
        if options is None:
            return self.options

        merged_options = cast("Options", dict(options))

        # A claim check that is not given defaults to verify_signature.
        if "verify_signature" in merged_options:
            if not merged_options["verify_signature"]:
                for name in _CLAIM_CHECKS:
                    merged_options.setdefault(name, False)  # type: ignore[misc]
            elif self._derived_claim_checks:
                defaults: dict[str, Any] = dict(self._get_default_options())
                for name in self._derived_claim_checks:
                    # A check that is off by default stays on if it was
                    # turned on after construction.
                    value = defaults[name] or bool(self.options.get(name))
                    merged_options.setdefault(name, value)  # type: ignore[misc]
        return {**self.options, **merged_options}

    def encode(
        self,
        payload: dict[str, Any],
        key: AllowedPrivateKeyTypes,
        algorithm: str | None = _ALGORITHM_UNSET,  # type: ignore[assignment]
        headers: dict[str, Any] | None = None,
        json_encoder: type[json.JSONEncoder] | None = None,
        sort_headers: bool = True,
    ) -> str:
        """Encode the ``payload`` as JSON Web Token.

        :param payload: JWT claims, e.g. ``dict(iss=..., aud=..., sub=...)``
        :type payload: dict[str, typing.Any]
        :param key: the signing key, a :class:`Key` made with :meth:`Key.load`
            (for an HMAC secret too) or a :class:`PyJWK`.

            .. note:: Deprecated.
               Passing any other key, such as a ``str``/``bytes`` secret, PEM
               or OpenSSH text or a ``cryptography`` key object, emits
               :class:`~jwt.warnings.RemovedInPyjwt3Warning`. PyJWT 3 raises
               ``TypeError``. See :doc:`migrating`.

        :type key: Key or PyJWK
        :param algorithm: algorithm to sign the token with, e.g. ``"ES256"``.
            If ``headers`` includes ``alg``, it will be preferred to this parameter.
            If ``key`` is a :class:`PyJWK` or :class:`Key` object, by default the key algorithm will be used.
            For a :class:`Key`, a different algorithm raises ``InvalidAlgorithmError``.
        :type algorithm: str or None
        :param headers: additional JWT header fields, e.g. ``dict(kid="my-key-id")``.
        :type headers: dict[str, typing.Any] or None
        :param json_encoder: custom JSON encoder for ``payload`` and ``headers``
        :type json_encoder: json.JSONEncoder or None

        :rtype: str
        :returns: a JSON Web Token

        :raises TypeError: if ``payload`` is not a ``dict``
        """
        # Check that we get a dict
        if not isinstance(payload, dict):
            raise TypeError(
                "Expecting a dict object, as JWT only supports "
                "JSON objects as payloads."
            )

        # Payload
        payload = payload.copy()
        for time_claim in ["exp", "iat", "nbf"]:
            # Convert datetime to a intDate value in known time-format claims
            if isinstance(payload.get(time_claim), datetime):
                payload[time_claim] = timegm(payload[time_claim].utctimetuple())

        # Issue #1039, iss being set to non-string
        if "iss" in payload and not isinstance(payload["iss"], str):
            raise TypeError("Issuer (iss) must be a string.")

        json_payload = self._encode_payload(
            payload,
            headers=headers,
            json_encoder=json_encoder,
        )

        return self._jws.encode(
            json_payload,
            key,
            algorithm,
            headers,
            json_encoder,
            sort_headers=sort_headers,
        )

    def _encode_payload(
        self,
        payload: dict[str, Any],
        headers: dict[str, Any] | None = None,
        json_encoder: type[json.JSONEncoder] | None = None,
    ) -> bytes:
        """
        Encode a given payload to the bytes to be signed.

        This method is intended to be overridden by subclasses that need to
        encode the payload in a different way, e.g. compress the payload.
        """
        return json.dumps(
            payload,
            separators=(",", ":"),
            cls=json_encoder,
        ).encode("utf-8")

    def decode_complete(
        self,
        jwt: str | bytes,
        key: AllowedPublicKeyTypes = "",
        algorithms: Sequence[str] | None = None,
        options: Options | None = None,
        # deprecated arg, remove in pyjwt3
        verify: bool | None = None,
        # could be used as passthrough to api_jws, consider removal in pyjwt3
        detached_payload: bytes | None = None,
        # passthrough arguments to _validate_claims
        # consider putting in options
        audience: str | Iterable[str] | None = None,
        issuer: str | Container[str] | None = None,
        subject: str | None = None,
        leeway: float | timedelta = 0,
        # kwargs
        **kwargs: Any,
    ) -> dict[str, Any]:
        """Identical to ``jwt.decode`` except for return value which is a dictionary containing the token header (JOSE Header),
        the token payload (JWT Payload), and token signature (JWT Signature) on the keys "header", "payload",
        and "signature" respectively.

        :param jwt: the token to be decoded
        :type jwt: str or bytes
        :param key: the verifying key, a :class:`Key` made with
            :meth:`Key.load` (for an HMAC secret too) or a :class:`PyJWK`.

            .. note:: Deprecated.
               Passing any other key, such as a ``str``/``bytes`` secret, PEM
               or OpenSSH text, a JWK ``dict``, or a ``cryptography`` key
               object, emits :class:`~jwt.warnings.RemovedInPyjwt3Warning`, or
               :class:`~jwt.warnings.InsecureAlgorithmsWarning` for a
               ``str``/``bytes`` key with ``algorithms`` that mix HMAC and
               asymmetric algorithms. PyJWT 3 raises ``TypeError``. No key
               (the default) is still allowed when ``verify_signature`` is
               off. See :doc:`migrating`.
        :type key: Key or PyJWK

        :param algorithms: allowed algorithms, e.g. ``["ES256"]``
            If ``key`` is a :class:`PyJWK` or :class:`Key` object, allowed algorithms will default to the key algorithm.
            If the key's algorithm was derived from its type because the JWK has no ``alg``,
            the token may use any algorithm listed here for that key type: ``RS*`` or ``PS*``
            for an RSA key, ``HS*`` for an ``oct`` key.

            .. warning::

               Do **not** compute the ``algorithms`` parameter based on
               the ``alg`` from the token itself, or on any other data
               that an attacker may be able to influence, as that might
               expose you to various vulnerabilities (see `RFC 8725 §2.1
               <https://www.rfc-editor.org/rfc/rfc8725.html#section-2.1>`_). Instead,
               either hard-code a fixed value for ``algorithms``, or
               configure it in the same place you configure the
               ``key``. Make sure not to mix symmetric and asymmetric
               algorithms that interpret the ``key`` in different ways
               (e.g. HS\\* and RS\\*).

            .. note:: Deprecated.
               Passing a ``str``, such as ``algorithms="HS256"``, emits
               :class:`~jwt.warnings.RemovedInPyjwt3Warning`. A ``str`` is
               matched by substring, so ``"ES256K"`` also allows ``ES256``.
               PyJWT 3 raises ``TypeError``. Pass a list.
        :type algorithms: typing.Sequence[str] or None

        :param jwt.types.Options options: extended decoding and validation options
            Refer to :py:class:`jwt.types.Options` for more information.

        :param audience: optional, the value for ``verify_aud`` check: a
            ``str``, or a list, tuple, set or dict of ``str``, one of which the
            ``aud`` claim must contain. ``bytes`` raises ``TypeError``; other
            iterables are deprecated and emit
            :class:`~jwt.warnings.RemovedInPyjwt3Warning`, as for ``issuer``.
        :type audience: str or list[str] or tuple[str, ...] or set[str] or
            dict[str, typing.Any] or None
        :param issuer: optional, the value for ``verify_iss`` check: a
            ``str``, which the ``iss`` claim must equal, or a list, tuple, set
            or dict of ``str``, which must contain it. ``bytes``, and a value
            that is neither a container nor an iterable, raise ``TypeError``;
            other types are deprecated and emit
            :class:`~jwt.warnings.RemovedInPyjwt3Warning`;
            one that equals its own ``str()``, such as a
            ``collections.UserString``, is compared as that text.
        :type issuer: str or list[str] or tuple[str, ...] or set[str] or
            dict[str, typing.Any] or None
        :param subject: optional, the value for ``verify_sub`` check: a
            ``str``, which the ``sub`` claim must equal. With any value but
            ``None``, a token without ``sub`` raises
            :class:`~jwt.exceptions.MissingRequiredClaimError`.
        :type subject: str or None
        :param leeway: a time margin in seconds for the expiration check
        :type leeway: float or datetime.timedelta
        :rtype: dict[str, typing.Any]
        :returns: Decoded JWT with the JOSE Header on the key ``header``, the JWS
         Payload on the key ``payload``, and the JWS Signature on the key ``signature``.
        """
        if kwargs:
            warnings.warn(
                "passing additional kwargs to decode_complete() is deprecated "
                "and will be removed in pyjwt version 3. "
                f"Unsupported kwargs: {tuple(kwargs.keys())}",
                RemovedInPyjwt3Warning,
                stacklevel=2,
            )

        if options is None:
            verify_signature = True
        else:
            verify_signature = options.get("verify_signature", True)

        # If the user has set the legacy `verify` argument, and it doesn't match
        # what the relevant `options` entry for the argument is, inform the user
        # that they're likely making a mistake.
        if verify is not None and verify != verify_signature:
            warnings.warn(
                "The `verify` argument to `decode` does nothing in PyJWT 2.0 and newer. "
                "The equivalent is setting `verify_signature` to False in the `options` dictionary. "
                "This invocation has a mismatch between the kwarg and the option entry.",
                category=DeprecationWarning,
                stacklevel=2,
            )

        # The claim checks the call doesn't set follow the value that decides
        # the signature check, whether or not the call names it.
        call_options = cast("Options", {} if options is None else dict(options))
        call_options["verify_signature"] = verify_signature
        merged_options = self._merge_options(call_options)

        sig_options: SigOptions = {
            "verify_signature": verify_signature,
            "enforce_minimum_key_length": merged_options.get(
                "enforce_minimum_key_length", False
            ),
        }
        decoded = self._jws.decode_complete(
            jwt,
            key=key,
            algorithms=algorithms,
            options=sig_options,
            detached_payload=detached_payload,
        )

        payload = self._decode_payload(decoded)

        self._validate_claims(
            payload,
            merged_options,
            audience=audience,
            issuer=issuer,
            leeway=leeway,
            subject=subject,
        )

        decoded["payload"] = payload
        return decoded

    def _decode_payload(self, decoded: dict[str, Any]) -> dict[str, Any]:
        """
        Decode the payload from a JWS dictionary (payload, signature, header).

        This method is intended to be overridden by subclasses that need to
        decode the payload in a different way, e.g. decompress compressed
        payloads.
        """
        try:
            payload: dict[str, Any] = json.loads(decoded["payload"])
        except (ValueError, RecursionError) as e:
            raise DecodeError(f"Invalid payload string: {e}") from e
        if not isinstance(payload, dict):
            raise DecodeError("Invalid payload string: must be a json object")
        return payload

    def decode(
        self,
        jwt: str | bytes,
        key: AllowedPublicKeyTypes = "",
        algorithms: Sequence[str] | None = None,
        options: Options | None = None,
        # deprecated arg, remove in pyjwt3
        verify: bool | None = None,
        # could be used as passthrough to api_jws, consider removal in pyjwt3
        detached_payload: bytes | None = None,
        # passthrough arguments to _validate_claims
        # consider putting in options
        audience: str | Iterable[str] | None = None,
        subject: str | None = None,
        issuer: str | Container[str] | None = None,
        leeway: float | timedelta = 0,
        # kwargs
        **kwargs: Any,
    ) -> dict[str, Any]:
        """Verify the ``jwt`` token signature and return the token claims.

        :param jwt: the token to be decoded
        :type jwt: str or bytes
        :param key: the verifying key, a :class:`Key` made with
            :meth:`Key.load` (for an HMAC secret too) or a :class:`PyJWK`.

            .. note:: Deprecated.
               Passing any other key, such as a ``str``/``bytes`` secret, PEM
               or OpenSSH text, a JWK ``dict``, or a ``cryptography`` key
               object, emits :class:`~jwt.warnings.RemovedInPyjwt3Warning`, or
               :class:`~jwt.warnings.InsecureAlgorithmsWarning` for a
               ``str``/``bytes`` key with ``algorithms`` that mix HMAC and
               asymmetric algorithms. PyJWT 3 raises ``TypeError``. No key
               (the default) is still allowed when ``verify_signature`` is
               off. See :doc:`migrating`.
        :type key: Key or PyJWK

        :param algorithms: allowed algorithms, e.g. ``["ES256"]``
            If ``key`` is a :class:`PyJWK` or :class:`Key` object, allowed algorithms will default to the key algorithm.
            If the key's algorithm was derived from its type because the JWK has no ``alg``,
            the token may use any algorithm listed here for that key type: ``RS*`` or ``PS*``
            for an RSA key, ``HS*`` for an ``oct`` key.

            .. warning::

               Do **not** compute the ``algorithms`` parameter based on
               the ``alg`` from the token itself, or on any other data
               that an attacker may be able to influence, as that might
               expose you to various vulnerabilities (see `RFC 8725 §2.1
               <https://www.rfc-editor.org/rfc/rfc8725.html#section-2.1>`_). Instead,
               either hard-code a fixed value for ``algorithms``, or
               configure it in the same place you configure the
               ``key``. Make sure not to mix symmetric and asymmetric
               algorithms that interpret the ``key`` in different ways
               (e.g. HS\\* and RS\\*).

            .. note:: Deprecated.
               Passing a ``str``, such as ``algorithms="HS256"``, emits
               :class:`~jwt.warnings.RemovedInPyjwt3Warning`. A ``str`` is
               matched by substring, so ``"ES256K"`` also allows ``ES256``.
               PyJWT 3 raises ``TypeError``. Pass a list.
        :type algorithms: typing.Sequence[str] or None

        :param jwt.types.Options options: extended decoding and validation options
            Refer to :py:class:`jwt.types.Options` for more information.

        :param audience: optional, the value for ``verify_aud`` check: a
            ``str``, or a list, tuple, set or dict of ``str``, one of which the
            ``aud`` claim must contain. ``bytes`` raises ``TypeError``; other
            iterables are deprecated and emit
            :class:`~jwt.warnings.RemovedInPyjwt3Warning`, as for ``issuer``.
        :type audience: str or list[str] or tuple[str, ...] or set[str] or
            dict[str, typing.Any] or None
        :param subject: optional, the value for ``verify_sub`` check: a
            ``str``, which the ``sub`` claim must equal. With any value but
            ``None``, a token without ``sub`` raises
            :class:`~jwt.exceptions.MissingRequiredClaimError`.
        :type subject: str or None
        :param issuer: optional, the value for ``verify_iss`` check: a
            ``str``, which the ``iss`` claim must equal, or a list, tuple, set
            or dict of ``str``, which must contain it. ``bytes``, and a value
            that is neither a container nor an iterable, raise ``TypeError``;
            other types are deprecated and emit
            :class:`~jwt.warnings.RemovedInPyjwt3Warning`;
            one that equals its own ``str()``, such as a
            ``collections.UserString``, is compared as that text.
        :type issuer: str or list[str] or tuple[str, ...] or set[str] or
            dict[str, typing.Any] or None
        :param leeway: a time margin in seconds for the expiration check
        :type leeway: float or datetime.timedelta
        :rtype: dict[str, typing.Any]
        :returns: the JWT claims
        """
        if kwargs:
            warnings.warn(
                "passing additional kwargs to decode() is deprecated "
                "and will be removed in pyjwt version 3. "
                f"Unsupported kwargs: {tuple(kwargs.keys())}",
                RemovedInPyjwt3Warning,
                stacklevel=2,
            )
        decoded = self.decode_complete(
            jwt,
            key,
            algorithms,
            options,
            verify=verify,
            detached_payload=detached_payload,
            audience=audience,
            subject=subject,
            issuer=issuer,
            leeway=leeway,
        )
        return cast(dict[str, Any], decoded["payload"])

    def _validate_claims(
        self,
        payload: dict[str, Any],
        options: FullOptions,
        audience: Iterable[str] | str | None = None,
        issuer: Container[str] | str | None = None,
        subject: str | None = None,
        leeway: float | timedelta = 0,
    ) -> None:
        if isinstance(leeway, timedelta):
            leeway = leeway.total_seconds()

        if audience is not None and not isinstance(audience, (str, Iterable)):
            raise TypeError(_type_error("audience"))

        self._validate_required_claims(payload, options["require"])

        now = datetime.now(tz=timezone.utc).timestamp()

        if "iat" in payload and options["verify_iat"]:
            self._validate_iat(payload, now, leeway)

        if "nbf" in payload and options["verify_nbf"]:
            self._validate_nbf(payload, now, leeway)

        if "exp" in payload and options["verify_exp"]:
            self._validate_exp(payload, now, leeway)

        if options["verify_iss"]:
            self._validate_iss(payload, issuer)

        if options["verify_aud"]:
            self._validate_aud(
                payload, audience, strict=options.get("strict_aud", False)
            )

        if options["verify_sub"]:
            self._validate_sub(payload, subject)

        if options["verify_jti"]:
            self._validate_jti(payload)

    def _validate_required_claims(
        self,
        payload: dict[str, Any],
        claims: Iterable[str],
    ) -> None:
        for claim in claims:
            if payload.get(claim) is None:
                raise MissingRequiredClaimError(claim)

    def _validate_sub(
        self, payload: dict[str, Any], subject: str | None = None
    ) -> None:
        """
        Checks whether "sub" if in the payload is valid or not.
        This is an Optional claim, required when ``subject`` is given.

        :param payload(dict): The payload which needs to be validated
        :param subject(str): The subject of the token
        """

        if "sub" not in payload:
            if subject is None:
                return
            raise MissingRequiredClaimError("sub")

        if not isinstance(payload["sub"], str):
            raise InvalidSubjectError("Subject must be a string")

        if subject is not None:
            if payload.get("sub") != subject:
                raise InvalidSubjectError("Invalid subject")

    def _validate_jti(self, payload: dict[str, Any]) -> None:
        """
        Checks whether "jti" in the payload is valid or not
        This is an Optional claim

        :param payload(dict): The payload which needs to be validated
        """

        if "jti" not in payload:
            return

        if not isinstance(payload.get("jti"), str):
            raise InvalidJTIError("JWT ID must be a string")

    def _validate_iat(
        self,
        payload: dict[str, Any],
        now: float,
        leeway: float,
    ) -> None:
        try:
            iat = int(payload["iat"])
        except (ValueError, TypeError, OverflowError):
            raise InvalidIssuedAtError(
                "Issued At claim (iat) must be an integer."
            ) from None
        if iat > (now + leeway):
            raise ImmatureSignatureError("The token is not yet valid (iat)")

    def _validate_nbf(
        self,
        payload: dict[str, Any],
        now: float,
        leeway: float,
    ) -> None:
        try:
            nbf = int(payload["nbf"])
        except (ValueError, TypeError, OverflowError):
            raise DecodeError("Not Before claim (nbf) must be an integer.") from None

        if nbf > (now + leeway):
            raise ImmatureSignatureError("The token is not yet valid (nbf)")

    def _validate_exp(
        self,
        payload: dict[str, Any],
        now: float,
        leeway: float,
    ) -> None:
        try:
            exp = int(payload["exp"])
        except (ValueError, TypeError, OverflowError):
            raise DecodeError(
                "Expiration Time claim (exp) must be an integer."
            ) from None

        if exp <= (now - leeway):
            raise ExpiredSignatureError("Signature has expired")

    def _validate_aud(
        self,
        payload: dict[str, Any],
        audience: str | Iterable[str] | None,
        *,
        strict: bool = False,
    ) -> None:
        if audience is None:
            if "aud" not in payload or not payload["aud"]:
                return
            # Application did not specify an audience, but
            # the token has the 'aud' claim
            raise InvalidAudienceError("Invalid audience")

        audience = _expected_values("audience", audience)

        if "aud" not in payload or not payload["aud"]:
            # Application specified an audience, but it could not be
            # verified since the token does not contain a claim.
            raise MissingRequiredClaimError("aud")

        audience_claims = payload["aud"]

        # In strict mode, we forbid list matching: the supplied audience
        # must be a string, and it must exactly match the audience claim.
        if strict:
            # Only a single audience is allowed in strict mode.
            if not isinstance(audience, str):
                raise InvalidAudienceError("Invalid audience (strict)")

            # Only a single audience claim is allowed in strict mode.
            if not isinstance(audience_claims, str):
                raise InvalidAudienceError("Invalid claim format in token (strict)")

            if audience != audience_claims:
                raise InvalidAudienceError("Audience doesn't match (strict)")

            return

        if isinstance(audience_claims, str):
            audience_claims = [audience_claims]
        if not isinstance(audience_claims, list):
            raise InvalidAudienceError("Invalid claim format in token")
        if any(not isinstance(c, str) for c in audience_claims):
            raise InvalidAudienceError("Invalid claim format in token")

        if isinstance(audience, str):
            audience = [audience]

        if all(aud not in audience_claims for aud in audience):
            raise InvalidAudienceError("Audience doesn't match")

    def _validate_iss(
        self, payload: dict[str, Any], issuer: Container[str] | str | None
    ) -> None:
        if issuer is None:
            return

        issuer = _expected_values("issuer", issuer)

        if "iss" not in payload:
            raise MissingRequiredClaimError("iss")

        iss = payload["iss"]
        if not isinstance(iss, str):
            raise InvalidIssuerError("Payload Issuer (iss) must be a string")

        if isinstance(issuer, str):
            if iss != issuer:
                raise InvalidIssuerError("Invalid issuer")
            return

        try:
            found = iss in issuer
        except TypeError:
            raise TypeError(_type_error("issuer")) from None
        if not found:
            raise InvalidIssuerError("Invalid issuer")


# The types an issuer or audience may be besides ``str``: their ``in`` test
# and their iteration see their members. PyJWT 3 accepts only these.
_COLLECTIONS = (list, tuple, AbstractSet, Mapping)


def _type_error(name: str) -> str:
    return f"{name} must be a str, or a list, tuple, set or dict of str"


def _expected_values(name: str, value: Any) -> Any:
    """The ``issuer`` or ``audience`` to check a claim against: a ``str`` to
    equal, or a collection to search.

    A ``str`` or one of ``_COLLECTIONS`` is returned as it is. ``bytes``, and
    a value that is neither a container nor an iterable, raise ``TypeError``.
    Any other value emits ``RemovedInPyjwt3Warning``: one that equals its own
    ``str()``, such as a ``collections.UserString``, is returned as that text,
    because its ``in`` test is a substring test and it iterates by character;
    others are returned as they are.
    """
    if isinstance(value, (str, *_COLLECTIONS)):
        return value
    if isinstance(value, (bytes, bytearray)) or not isinstance(
        value, (Container, Iterable)
    ):
        raise TypeError(_type_error(name))
    # PyJWT 3 raises TypeError here instead. The message names only the type,
    # never the caller's value.
    warnings.warn(
        f"{name} should be a str, or a list, tuple, set or dict of str, not "
        f"{type(value).__name__}. Passing other types is deprecated and will "
        "raise TypeError in PyJWT 3.",
        RemovedInPyjwt3Warning,
        stacklevel=_caller_stacklevel(),
    )
    text = str_like_text(value)
    return value if text is None else text


_jwt_global_obj = PyJWT()
_jwt_global_obj._jws = _jws_global_obj
encode = _jwt_global_obj.encode
decode_complete = _jwt_global_obj.decode_complete
decode = _jwt_global_obj.decode
