from __future__ import annotations

import binascii
import json
import sys
import warnings
from collections.abc import Collection, Container, Iterator, Sequence
from typing import TYPE_CHECKING, Any

from .algorithms import (
    Algorithm,
    HMACAlgorithm,
    get_default_algorithms,
    has_crypto,
    requires_cryptography,
)
from .api_jwk import PyJWK
from .api_key import Key
from .exceptions import (
    DecodeError,
    InvalidAlgorithmError,
    InvalidKeyError,
    InvalidSignatureError,
    InvalidTokenError,
)
from .utils import base64url_decode, base64url_encode, str_like_text
from .warnings import (
    InsecureAlgorithmsWarning,
    InsecureKeyLengthWarning,
    RemovedInPyjwt3Warning,
)

if TYPE_CHECKING:
    from types import FrameType

    from .algorithms import AllowedPrivateKeys, AllowedPublicKeys
    from .types import JWKDict, SigOptions

_ALGORITHM_UNSET = object()

_PACKAGE = __name__.partition(".")[0]


def _mixes_hmac_and_asymmetric(
    algorithms: Sequence[str], registry: dict[str, Algorithm]
) -> bool:
    """Whether ``algorithms`` admits both an HMAC algorithm and an asymmetric
    one registered in ``registry``.

    Uses the same ``name in algorithms`` test as the signature check, so a
    ``str`` matches by substring there and here. An object without its own
    membership test is not checked, because ``in`` would iterate it and could
    consume it.
    """
    if isinstance(algorithms, Iterator) or not isinstance(algorithms, Container):
        return False
    algs = []
    # A copy, because a membership test or another thread can change the
    # registry while it is iterated.
    for name, alg in registry.copy().items():
        try:
            if name in algorithms:
                algs.append(alg)
        except Exception:
            # This name cannot be tested. The signature check still applies
            # its own test to the token's alg.
            continue
    return any(isinstance(alg, HMACAlgorithm) for alg in algs) and any(
        alg.is_asymmetric is True for alg in algs
    )


def _is_raw_key(key: object) -> bool:
    """Whether ``key`` is key material passed as is, rather than a
    :class:`Key`, a :class:`PyJWK` or no key at all (``None``, ``""`` or
    ``b""``).

    Never raises, so a call that worked before still works.
    """
    if key is None:
        return False
    # Only the built-in types can be "no key". A subclass or a proxy is key
    # material whatever its __len__ says.
    if type(key) is str or type(key) is bytes:
        return len(key) != 0
    try:
        return not isinstance(key, (Key, PyJWK))
    except Exception:
        # isinstance() reads key.__class__, which a lazy proxy computes.
        return True


def _warn_raw_key() -> None:
    # PyJWT 3 raises TypeError here instead. The message is fixed text, so
    # building it never reads the key.
    warnings.warn(
        "Passing a key that is not a jwt.Key or PyJWK is deprecated and will "
        "raise TypeError in PyJWT 3. Use jwt.Key.load(key, algorithm), for an "
        "HMAC secret too, or a PyJWK.",
        RemovedInPyjwt3Warning,
        stacklevel=_caller_stacklevel(),
    )


def _warn_str_algorithms(effect: str) -> None:
    # PyJWT 3 raises TypeError here instead. The message never includes the
    # caller's value, so a filter that records each message stays bounded.
    warnings.warn(
        "algorithms should be a list of names, such as ['HS256'], not a str. "
        f"{effect} Passing a str is deprecated and will raise TypeError in "
        "PyJWT 3.",
        RemovedInPyjwt3Warning,
        stacklevel=_caller_stacklevel(),
    )


def _same_algorithm(a: Algorithm, b: Algorithm) -> bool:
    """Whether ``a`` and ``b`` are the same algorithm: one object, or two
    objects of one class with equal attributes."""
    if a is b:
        return True
    return (
        type(a) is type(b)
        and hasattr(a, "__dict__")
        and hasattr(b, "__dict__")
        and vars(a) == vars(b)
    )


def _caller_stacklevel() -> int:
    """The ``stacklevel`` that points a warning raised by our caller at the
    first frame outside this package.

    Frames are matched by module name, not file path, so this never touches
    the file system and works for frozen or bytecode-only installs.
    """
    frame = sys._getframe(1)
    level = 1
    while frame.f_back is not None and _is_package_frame(frame):
        frame = frame.f_back
        level += 1
    return level


def _is_package_frame(frame: FrameType) -> bool:
    module = frame.f_globals.get("__name__")
    return isinstance(module, str) and module.partition(".")[0] == _PACKAGE


_BASE64URL_ALPHABET = (
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
)


class PyJWS:
    header_typ = "JWT"

    def __init__(
        self,
        algorithms: Sequence[str] | None = None,
        options: SigOptions | None = None,
    ) -> None:
        if isinstance(algorithms, str) or str_like_text(algorithms) is not None:
            _warn_str_algorithms(
                "A str is split into characters here, which disables every "
                "algorithm whose name is longer than one character."
            )
        self._algorithms = get_default_algorithms()
        self._valid_algs = (
            set(algorithms) if algorithms is not None else set(self._algorithms)
        )

        # Remove algorithms that aren't on the whitelist
        for key in list(self._algorithms.keys()):
            if key not in self._valid_algs:
                del self._algorithms[key]

        self.options: SigOptions = self._get_default_options()
        if options is not None:
            self.options = {**self.options, **options}

    @staticmethod
    def _get_default_options() -> SigOptions:
        return {"verify_signature": True, "enforce_minimum_key_length": False}

    def register_algorithm(self, alg_id: str, alg_obj: Algorithm) -> None:
        """
        Registers a new Algorithm for use when creating and verifying tokens.

        :param str alg_id: the ID of the Algorithm
        :param alg_obj: the Algorithm object
        :type alg_obj: Algorithm
        """
        if alg_id in self._algorithms:
            raise ValueError("Algorithm already has a handler.")

        if not isinstance(alg_obj, Algorithm):
            raise TypeError("Object is not of type `Algorithm`")

        if not isinstance(alg_obj.is_asymmetric, bool):
            # PyJWT 3 raises TypeError here instead.
            warnings.warn(
                f"{type(alg_obj).__name__}.is_asymmetric is "
                f"{alg_obj.is_asymmetric!r}, not True or False. Registering "
                "such an Algorithm is deprecated and will raise TypeError in "
                "PyJWT 3.",
                RemovedInPyjwt3Warning,
                stacklevel=2,
            )

        self._algorithms[alg_id] = alg_obj
        self._valid_algs.add(alg_id)

    def unregister_algorithm(self, alg_id: str) -> None:
        """
        Unregisters an Algorithm for use when creating and verifying tokens
        :param str alg_id: the ID of the Algorithm
        :raises KeyError: if algorithm is not registered.
        """
        if alg_id not in self._algorithms:
            raise KeyError(
                "The specified algorithm could not be removed"
                " because it is not registered."
            )

        del self._algorithms[alg_id]
        self._valid_algs.remove(alg_id)

    def _check_key_algorithm(self, key: Key) -> None:
        """Refuse a Key whose algorithm is not the one this instance has
        under the key's algorithm name."""
        registered = self._algorithms.get(key.algorithm_name)
        if registered is None or not _same_algorithm(registered, key.Algorithm):
            raise InvalidAlgorithmError(
                f"The key's {key.algorithm_name!r} algorithm is not the one "
                "this instance has under that name. Make the key with "
                "jws=<this instance>."
            )

    def get_algorithms(self) -> list[str]:
        """
        Returns a list of supported values for the `alg` parameter.

        :rtype: list[str]
        """
        return list(self._valid_algs)

    def get_algorithm_by_name(self, alg_name: str) -> Algorithm:
        """
        For a given string name, return the matching Algorithm object.

        Example usage:
        >>> jws_obj = PyJWS()
        >>> jws_obj.get_algorithm_by_name("RS256")

        :param alg_name: The name of the algorithm to retrieve
        :type alg_name: str
        :rtype: Algorithm
        """
        try:
            return self._algorithms[alg_name]
        except KeyError as e:
            if not has_crypto and alg_name in requires_cryptography:
                raise NotImplementedError(
                    f"Algorithm '{alg_name}' could not be found. Do you have cryptography installed?"
                ) from e
            raise NotImplementedError("Algorithm not supported") from e

    def encode(
        self,
        payload: bytes,
        key: AllowedPrivateKeys | PyJWK | Key | str | bytes,
        algorithm: str | None = _ALGORITHM_UNSET,  # type: ignore[assignment]
        headers: dict[str, Any] | None = None,
        json_encoder: type[json.JSONEncoder] | None = None,
        is_payload_detached: bool = False,
        sort_headers: bool = True,
    ) -> str:
        if _is_raw_key(key):
            _warn_raw_key()

        segments: list[bytes] = []

        # declare a new var to narrow the type for type checkers
        if algorithm is _ALGORITHM_UNSET:
            if isinstance(key, (PyJWK, Key)):
                algorithm_ = key.algorithm_name
            else:
                algorithm_ = "HS256"
        elif algorithm is None:
            if isinstance(key, (PyJWK, Key)):
                algorithm_ = key.algorithm_name
            else:
                algorithm_ = "none"
        else:
            algorithm_ = algorithm

        # Prefer headers values if present to function parameters.
        if headers:
            headers_alg = headers.get("alg")
            if headers_alg:
                algorithm_ = headers["alg"]

            headers_b64 = headers.get("b64")
            if headers_b64 is False:
                is_payload_detached = True

        if isinstance(key, Key):
            # A falsy header alg is skipped above but still written into the
            # token by header.update(headers), so check it as given.
            if headers and "alg" in headers:
                algorithm_ = headers["alg"]
        if isinstance(key, Key) and algorithm_ != key.algorithm_name:
            raise InvalidAlgorithmError(
                f"Algorithm {algorithm_!r} does not match the key's "
                f"algorithm {key.algorithm_name!r}"
            )

        # Header
        header: dict[str, Any] = {"typ": self.header_typ, "alg": algorithm_}

        if headers:
            self._validate_headers(headers, encoding=True)
            header.update(headers)
            # A falsy header alg is ignored above, so keep the alg that signs.
            header["alg"] = algorithm_

        if not header["typ"]:
            del header["typ"]

        if is_payload_detached:
            header["b64"] = False
            # RFC 7797 §3: producers MUST list "b64" in "crit" whenever
            # "b64" appears in the protected header, so b64-unaware
            # verifiers don't silently treat an unencoded payload as
            # base64-encoded.
            existing_crit = header.get("crit", [])
            if not isinstance(existing_crit, list):
                raise InvalidTokenError("Invalid 'crit' header: must be a list")
            if "b64" not in existing_crit:
                header["crit"] = [*existing_crit, "b64"]
        elif "b64" in header:
            # True is the standard value for b64, so no need for it
            del header["b64"]

        json_header = json.dumps(
            header, separators=(",", ":"), cls=json_encoder, sort_keys=sort_headers
        ).encode()

        segments.append(base64url_encode(json_header))

        if is_payload_detached:
            msg_payload = payload
        else:
            msg_payload = base64url_encode(payload)
        segments.append(msg_payload)

        # Segments
        signing_input = b".".join(segments)

        prepared_key: Any
        if isinstance(key, Key):
            if key.algorithm_name not in self._valid_algs:
                raise NotImplementedError("Algorithm not supported")
            self._check_key_algorithm(key)
            alg_obj = key.Algorithm
            # Already prepared by Key.from_secret() or Key.load().
            prepared_key = key.prepared
        else:
            alg_obj = self.get_algorithm_by_name(algorithm_)
            if isinstance(key, PyJWK):
                key = key.key
            prepared_key = alg_obj.prepare_key(key)

        key_length_msg = alg_obj.check_key_length(prepared_key)
        if key_length_msg:
            if self.options.get("enforce_minimum_key_length", False):
                raise InvalidKeyError(key_length_msg)
            else:
                warnings.warn(key_length_msg, InsecureKeyLengthWarning, stacklevel=2)

        signature = alg_obj.sign(signing_input, prepared_key)

        segments.append(base64url_encode(signature))

        # Don't put the payload content inside the encoded token when detached
        if is_payload_detached:
            segments[1] = b""
        encoded_string = b".".join(segments)

        return encoded_string.decode("utf-8")

    def decode_complete(
        self,
        jwt: str | bytes,
        key: AllowedPublicKeys | PyJWK | Key | JWKDict | str | bytes = "",
        algorithms: Sequence[str] | None = None,
        options: SigOptions | None = None,
        detached_payload: bytes | None = None,
        **kwargs: dict[str, Any],
    ) -> dict[str, Any]:
        if kwargs:
            warnings.warn(
                "passing additional kwargs to decode_complete() is deprecated "
                "and will be removed in pyjwt version 3. "
                f"Unsupported kwargs: {tuple(kwargs.keys())}",
                RemovedInPyjwt3Warning,
                stacklevel=2,
            )
        merged_options: SigOptions
        if options is None:
            merged_options = self.options
        else:
            merged_options = {**self.options, **options}

        verify_signature = merged_options["verify_signature"]

        if self._is_raw_key_with_mixed_algorithms(key, algorithms, verify_signature):
            # One warning, not this and the raw-key one. PyJWT 3 raises
            # TypeError for every raw key, so for this case too.
            warnings.warn(
                "Passing a str/bytes key with an algorithms list that mixes HMAC and "
                "asymmetric algorithms lets the token's alg header decide how the "
                "key is used. Raw keys are deprecated and will raise TypeError in "
                "PyJWT 3. Use jwt.Key.load(key, algorithm) to bind the key to "
                "one algorithm.",
                InsecureAlgorithmsWarning,
                stacklevel=_caller_stacklevel(),
            )
        elif _is_raw_key(key):
            _warn_raw_key()

        if isinstance(algorithms, str) or str_like_text(algorithms) is not None:
            _warn_str_algorithms(
                "A str is matched by substring, so algorithms='ES256K' also "
                "allows 'ES256'."
            )

        if verify_signature and not algorithms and not isinstance(key, (PyJWK, Key)):
            raise DecodeError(
                'It is required that you pass in a value for the "algorithms" argument when calling decode().'
            )

        if algorithms is not None and not isinstance(algorithms, Collection):
            # PyJWT 3 raises TypeError here instead.
            warnings.warn(
                "algorithms should be a collection, such as a list, tuple or "
                f"set, not {type(algorithms).__name__}. Passing other objects is "
                "deprecated and will raise TypeError in PyJWT 3.",
                RemovedInPyjwt3Warning,
                stacklevel=_caller_stacklevel(),
            )

        payload, signing_input, header, signature = self._load(jwt)

        self._validate_headers(header)

        if detached_payload is not None and header.get("b64", True) is not False:
            raise DecodeError(
                'It is only valid to pass "detached_payload" when the protected header has "b64" set to false.'
            )

        if header.get("b64", True) is False:
            # RFC 7797 §3: when "b64" is present in the protected header,
            # it MUST also appear in "crit". A token that sets b64=false
            # without declaring it critical is malformed.
            crit = header.get("crit") or []
            if not isinstance(crit, list) or "b64" not in crit:
                raise InvalidTokenError(
                    "The 'b64' header parameter requires 'b64' to be listed in 'crit'."
                )
            if detached_payload is None:
                raise DecodeError(
                    'It is required that you pass in a value for the "detached_payload" argument to decode a message having the b64 header set to false.'
                )
            payload = detached_payload
            signing_input = b".".join([signing_input.rsplit(b".", 1)[0], payload])

        if verify_signature:
            self._verify_signature(
                signing_input,
                header,
                signature,
                key,
                algorithms,
                options=merged_options,
            )

        return {
            "payload": payload,
            "header": header,
            "signature": signature,
        }

    def decode(
        self,
        jwt: str | bytes,
        key: AllowedPublicKeys | PyJWK | Key | JWKDict | str | bytes = "",
        algorithms: Sequence[str] | None = None,
        options: SigOptions | None = None,
        detached_payload: bytes | None = None,
        **kwargs: dict[str, Any],
    ) -> Any:
        if kwargs:
            warnings.warn(
                "passing additional kwargs to decode() is deprecated "
                "and will be removed in pyjwt version 3. "
                f"Unsupported kwargs: {tuple(kwargs.keys())}",
                RemovedInPyjwt3Warning,
                stacklevel=2,
            )
        decoded = self.decode_complete(
            jwt, key, algorithms, options, detached_payload=detached_payload
        )
        return decoded["payload"]

    def _is_raw_key_with_mixed_algorithms(
        self,
        key: object,
        algorithms: Sequence[str] | None,
        verify_signature: bool,
    ) -> bool:
        """Whether this decode lets the token's ``alg`` choose between HMAC
        and an asymmetric family for one untyped ``str``/``bytes`` key."""
        return bool(
            verify_signature
            and isinstance(key, (str, bytes))
            and algorithms
            and _mixes_hmac_and_asymmetric(algorithms, self._algorithms)
        )

    def get_unverified_header(self, jwt: str | bytes) -> dict[str, Any]:
        """Returns back the JWT header parameters as a `dict`

        Note: The signature is not verified so the header parameters
        should not be fully trusted until signature verification is complete
        """
        headers = self._load(jwt)[2]
        self._validate_headers(headers)

        return headers

    @staticmethod
    def _decode_base64url_segment(segment: bytes, name: str) -> bytes:
        # Accept trailing '=' used by some issuers (e.g. AWS ALB). Still
        # reject non-alphabet junk such as '!!!!' (GHSA-hxm8-2xgr-2p9m).
        padding = 0
        stripped = segment
        while stripped.endswith(b"="):
            stripped = stripped[:-1]
            padding += 1
            if padding > 2:
                raise DecodeError(f"Invalid {name} padding")

        if padding and len(segment) % 4 != 0:
            raise DecodeError(f"Invalid {name} padding")

        if len(stripped) % 4 == 1 or any(
            character not in _BASE64URL_ALPHABET for character in stripped
        ):
            raise DecodeError(f"Invalid {name} padding")

        try:
            decoded = base64url_decode(stripped)
        except (TypeError, binascii.Error) as err:
            raise DecodeError(f"Invalid {name} padding") from err

        if base64url_encode(decoded) != stripped:
            raise DecodeError(f"Invalid {name} padding")

        return decoded

    def _load(self, jwt: str | bytes) -> tuple[bytes, bytes, dict[str, Any], bytes]:
        if isinstance(jwt, str):
            jwt = jwt.encode("utf-8")

        if not isinstance(jwt, bytes):
            raise DecodeError(f"Invalid token type. Token must be a {bytes}")

        try:
            signing_input, crypto_segment = jwt.rsplit(b".", 1)
            header_segment, payload_segment = signing_input.split(b".", 1)
        except ValueError as err:
            raise DecodeError("Not enough segments") from err

        header_data = self._decode_base64url_segment(header_segment, "header")

        try:
            header: dict[str, Any] = json.loads(header_data)
        except (ValueError, RecursionError) as e:
            raise DecodeError(f"Invalid header string: {e}") from e

        if not isinstance(header, dict):
            raise DecodeError("Invalid header string: must be a json object")

        if header.get("b64", True) is False:
            # Detached payload form (RFC 7515 Appendix F): the compact-form
            # payload segment must be empty; the caller supplies the actual
            # payload via the `detached_payload` argument in decode_complete.
            # Skipping the base64 decode here removes an unauthenticated work
            # amplifier — otherwise an attacker can inflate the unused
            # segment to force CPU + memory cost before the signature is
            # even checked.
            if payload_segment:
                raise DecodeError("Payload segment must be empty when 'b64' is false.")
            payload = b""
        else:
            payload = self._decode_base64url_segment(payload_segment, "payload")

        signature = self._decode_base64url_segment(crypto_segment, "crypto")

        return (payload, signing_input, header, signature)

    def _verify_signature(
        self,
        signing_input: bytes,
        header: dict[str, Any],
        signature: bytes,
        key: AllowedPublicKeys | PyJWK | Key | JWKDict | str | bytes = "",
        algorithms: Sequence[str] | None = None,
        options: SigOptions | None = None,
    ) -> None:
        effective_options = options if options is not None else self.options

        if algorithms is None and isinstance(key, (PyJWK, Key)):
            algorithms = [key.algorithm_name]
        try:
            alg = header["alg"]
        except KeyError:
            raise InvalidAlgorithmError("Algorithm not specified") from None

        if not alg or (algorithms is not None and alg not in algorithms):
            raise InvalidAlgorithmError("The specified alg value is not allowed")

        if isinstance(key, Key):
            if key.algorithm_name not in self._valid_algs:
                raise InvalidAlgorithmError("Algorithm not supported")
            if alg != key.algorithm_name:
                raise InvalidAlgorithmError(
                    f"Token algorithm {alg!r} does not match the key's "
                    f"algorithm {key.algorithm_name!r}"
                )
            self._check_key_algorithm(key)
            alg_obj = key.Algorithm
            # Already prepared by Key.from_secret() or Key.load().
            prepared_key = key.prepared
        elif isinstance(key, PyJWK):
            # The PyJWK's algorithm is bound at construction time. Verification
            # uses that algorithm, or, when the key has no declared algorithm,
            # another algorithm of the key's type that the caller listed above.
            # The token header alone never selects the algorithm that verifies
            # the signature, and the algorithm that does must be enabled on this
            # instance. A PyJWK whose state was not set by PyJWK.__init__, such
            # as one unpickled from an earlier release, accepts only its own
            # algorithm.
            accepted = getattr(key, "_accepted_algorithms", None)
            if (
                alg != key.algorithm_name
                and isinstance(accepted, frozenset)
                and alg in accepted
            ):
                # Look the algorithm up once, so that unregister_algorithm()
                # in another thread cannot remove it between check and use.
                registered = self._algorithms.get(alg)
                if not isinstance(registered, type(key.Algorithm)):
                    raise InvalidAlgorithmError("Algorithm not supported")
                alg_obj = registered
            else:
                if key.algorithm_name not in self._valid_algs:
                    raise InvalidAlgorithmError("Algorithm not supported")
                if alg != key.algorithm_name:
                    raise InvalidAlgorithmError(
                        f"Token algorithm {alg!r} does not match the key's "
                        f"algorithm {key.algorithm_name!r}"
                    )
                alg_obj = key.Algorithm
            prepared_key = alg_obj.prepare_key(key.key)
        else:
            try:
                alg_obj = self.get_algorithm_by_name(alg)
            except NotImplementedError as e:
                raise InvalidAlgorithmError("Algorithm not supported") from e
            if isinstance(key, dict):
                jwk_alg = key.get("alg")
                if jwk_alg is not None and jwk_alg != alg:
                    raise InvalidAlgorithmError(
                        f"Token algorithm {alg!r} does not match the key's "
                        f"algorithm {jwk_alg!r}"
                    )
                try:
                    jwk_key = alg_obj.from_jwk(key)
                except (KeyError, NotImplementedError, TypeError, ValueError) as e:
                    raise InvalidKeyError(
                        f"Unable to construct key from JWK: {e}"
                    ) from e
                prepared_key = alg_obj.prepare_key(jwk_key)
            else:
                prepared_key = alg_obj.prepare_key(key)

        key_length_msg = alg_obj.check_key_length(prepared_key)
        if key_length_msg:
            if effective_options.get("enforce_minimum_key_length", False):
                raise InvalidKeyError(key_length_msg)
            else:
                warnings.warn(key_length_msg, InsecureKeyLengthWarning, stacklevel=4)

        if not alg_obj.verify(signing_input, prepared_key, signature):
            raise InvalidSignatureError("Signature verification failed")

    # Extensions that PyJWT actually understands and supports
    _supported_crit: set[str] = {"b64"}

    def _validate_headers(
        self, headers: dict[str, Any], *, encoding: bool = False
    ) -> None:
        if "kid" in headers:
            self._validate_kid(headers["kid"])
        if not encoding and "crit" in headers:
            self._validate_crit(headers)

    def _validate_kid(self, kid: Any) -> None:
        if not isinstance(kid, str):
            raise InvalidTokenError("Key ID header parameter must be a string")

    def _validate_crit(self, headers: dict[str, Any]) -> None:
        crit = headers["crit"]
        if not isinstance(crit, list) or len(crit) == 0:
            raise InvalidTokenError("Invalid 'crit' header: must be a non-empty list")
        for ext in crit:
            if not isinstance(ext, str):
                raise InvalidTokenError("Invalid 'crit' header: values must be strings")
            if ext not in self._supported_crit:
                raise InvalidTokenError(f"Unsupported critical extension: {ext}")
            if ext not in headers:
                raise InvalidTokenError(
                    f"Critical extension '{ext}' is missing from headers"
                )


_jws_global_obj = PyJWS()
encode = _jws_global_obj.encode
decode_complete = _jws_global_obj.decode_complete
decode = _jws_global_obj.decode
register_algorithm = _jws_global_obj.register_algorithm
unregister_algorithm = _jws_global_obj.unregister_algorithm
get_algorithm_by_name = _jws_global_obj.get_algorithm_by_name
get_unverified_header = _jws_global_obj.get_unverified_header
