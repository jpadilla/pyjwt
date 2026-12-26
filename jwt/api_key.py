from __future__ import annotations

import os
from typing import TYPE_CHECKING, Any, Union

from .algorithms import (
    Algorithm,
    HMACAlgorithm,
    NoneAlgorithm,
    has_crypto,
    requires_cryptography,
)
from .exceptions import InvalidKeyError, MissingCryptographyError

if has_crypto:
    from cryptography.exceptions import UnsupportedAlgorithm

    _LOAD_ERRORS: tuple[type[Exception], ...] = (
        TypeError,
        ValueError,
        UnsupportedAlgorithm,
    )
else:
    _LOAD_ERRORS = (TypeError, ValueError)

if TYPE_CHECKING or bool(os.getenv("SPHINX_BUILD", "")):
    from .algorithms import AllowedPrivateKeys, AllowedPublicKeys

    PreparedKey = Union[bytes, AllowedPublicKeys, AllowedPrivateKeys]

if TYPE_CHECKING:
    # api_jws imports this module, so these are imported only for typing.
    from .api_jws import PyJWS
    from .api_jwt import PyJWT


class Key:
    """A prepared key bound to one algorithm.

    Build one with :meth:`Key.load`, or with :meth:`Key.from_secret` for an
    HMAC secret that :meth:`Key.load` refuses, then pass it
    as the ``key`` to :func:`jwt.encode` and :func:`jwt.decode`. Encoding signs
    with the bound algorithm, and decoding accepts only tokens whose ``alg``
    header names it, so ``algorithms`` can be left out.
    """

    __slots__ = ("_algorithm", "_algorithm_name", "_prepared")
    _algorithm_name: str
    _algorithm: Algorithm
    _prepared: PreparedKey

    def __init__(self, *args: object, **kwargs: object) -> None:
        raise TypeError("Use Key.from_secret() or Key.load() to create a Key.")

    @classmethod
    def _create(
        cls, algorithm_name: str, algorithm: Algorithm, prepared: PreparedKey
    ) -> Key:
        # Skips __init__, which always raises.
        key = cls.__new__(cls)
        key._algorithm_name = algorithm_name
        key._algorithm = algorithm
        key._prepared = prepared
        return key

    @property
    def algorithm_name(self) -> str:
        """The name of the algorithm the key is bound to, e.g. ``"HS256"``."""
        return self._algorithm_name

    @property
    def Algorithm(self) -> Algorithm:
        """The :py:class:`~jwt.algorithms.Algorithm` the key is bound to."""
        return self._algorithm

    @property
    def prepared(self) -> PreparedKey:
        """The prepared key: ``bytes`` for HMAC, otherwise a ``cryptography`` key."""
        return self._prepared

    @classmethod
    def from_secret(
        cls,
        secret: str | bytes,
        algorithm: str = "HS256",
        *,
        jws: PyJWS | PyJWT | None = None,
    ) -> Key:
        """Use ``secret`` as an HMAC secret, exactly as given.

        The bytes are not inspected: a value that looks like a PEM, OpenSSH,
        DER or JWK key is still used as the secret, because the call declares
        it one. The key is bound to ``algorithm``, so it never verifies a token
        whose ``alg`` names another algorithm.

        Prefer ``Key.load(secret, "HS256")``, which refuses a secret that looks
        like a key. Use this method only for a secret that :meth:`Key.load`
        refuses.

        .. warning::

            Anyone who knows the secret can sign tokens with it. Do not pass a
            public key or any other value that is not kept secret.

        :param secret: The secret. A ``str`` is encoded as UTF-8.
        :type secret: str or bytes
        :param str algorithm: An HMAC algorithm: ``"HS256"`` (the default),
            ``"HS384"`` or ``"HS512"``, or with ``jws``, any algorithm
            registered on it whose class is
            ``HMACAlgorithm`` or a subclass.
        :param jws: A :py:class:`~jwt.api_jws.PyJWS` or
            :py:class:`~jwt.api_jwt.PyJWT` instance to take ``algorithm`` from,
            for an algorithm registered with ``PyJWS.register_algorithm()``.
            The algorithm's ``prepare_key()`` is not called, so the secret is
            used as given here too. By default, the algorithms of
            :func:`jwt.encode` and :func:`jwt.decode` are used: the built-in
            ones and any added with ``jwt.register_algorithm()``.
        :rtype: Key
        :raises InvalidKeyError: if ``algorithm`` is not an HMAC algorithm, or
            the secret is empty or not ``str``/``bytes``.
        """
        registry = _registry(jws)
        if not isinstance(algorithm, str):
            raise InvalidKeyError("The algorithm must be a str.")

        # Every built-in algorithm that needs cryptography is asymmetric, so
        # refuse it here rather than report cryptography as missing. Past
        # this point algorithm is a known name, so the error below can show it.
        alg_obj = (
            None
            if algorithm in requires_cryptography and algorithm not in registry
            else _resolve_algorithm(algorithm, registry)
        )
        if not isinstance(alg_obj, HMACAlgorithm):
            raise InvalidKeyError(
                f"Key.from_secret() needs an HMAC algorithm, not {algorithm!r}. "
                "Use Key.load() for other keys."
            )

        if isinstance(secret, str):
            try:
                secret_bytes = secret.encode("utf-8")
            except UnicodeEncodeError:
                raise InvalidKeyError(
                    "The secret cannot be encoded as UTF-8. Pass bytes instead."
                ) from None
        elif isinstance(secret, bytes):
            secret_bytes = secret
        else:
            raise InvalidKeyError("An HMAC secret must be str or bytes.")

        if not secret_bytes:
            raise InvalidKeyError("HMAC key must not be empty.")

        return cls._create(algorithm, alg_obj, secret_bytes)

    @classmethod
    def load(
        cls,
        data: str | bytes | AllowedPublicKeys | AllowedPrivateKeys,
        algorithm: str,
        *,
        jws: PyJWS | PyJWT | None = None,
    ) -> Key:
        """Load a key for ``algorithm``, detecting its format.

        ``data`` is prepared the way :func:`jwt.encode` and :func:`jwt.decode`
        prepare a raw key for ``algorithm``:

        * For RSA, EC and EdDSA algorithms, ``data`` is a PEM or OpenSSH key, or
          a ``cryptography`` key object of the matching family (and, for EC,
          curve).
        * For HMAC algorithms, ``data`` is ``str``/``bytes`` and is refused if it
          looks like an asymmetric key, a certificate or a JWK. Use
          :meth:`Key.from_secret` to skip that check.

        :param data: The key material.
        :param str algorithm: The algorithm to bind the key to, e.g. ``"RS256"``.
        :param jws: A :py:class:`~jwt.api_jws.PyJWS` or
            :py:class:`~jwt.api_jwt.PyJWT` instance to take ``algorithm`` from,
            for an algorithm registered with ``PyJWS.register_algorithm()``.
            Its ``prepare_key()`` prepares ``data``. By default, the
            algorithms of :func:`jwt.encode` and :func:`jwt.decode` are used:
            the built-in ones and any added with ``jwt.register_algorithm()``.
        :rtype: Key
        :raises InvalidKeyError: if the algorithm is unknown or ``"none"``, or
            ``data`` is not a valid key for it.
        :raises MissingCryptographyError: if the algorithm needs ``cryptography``
            and it is not installed.
        """
        alg_obj = _resolve_algorithm(algorithm, _registry(jws))
        if isinstance(alg_obj, HMACAlgorithm) and not isinstance(data, (str, bytes)):
            raise InvalidKeyError(
                f"{algorithm} needs a str or bytes secret, not {type(data).__name__}."
            )

        try:
            prepared: Any = alg_obj.prepare_key(data)
        except InvalidKeyError:
            raise
        except UnicodeError:
            # The error's message quotes part of the key.
            raise InvalidKeyError(
                f"Unable to load the key for {algorithm}: it cannot be encoded "
                "as UTF-8."
            ) from None
        except _LOAD_ERRORS as error:
            raise InvalidKeyError(
                f"Unable to load the key for {algorithm}: {error}"
            ) from error

        return cls._create(algorithm, alg_obj, prepared)

    def __repr__(self) -> str:
        return f"<Key algorithm={self._algorithm_name!r}>"


def _registry(jws: object) -> dict[str, Algorithm]:
    """The algorithms a Key can be bound to: those of the module-level
    functions, or those enabled or registered on a PyJWS or PyJWT instance."""
    from .api_jws import PyJWS, _jws_global_obj
    from .api_jwt import PyJWT

    if jws is None:
        # The instance behind jwt.encode(), jwt.decode() and
        # jwt.register_algorithm().
        jws = _jws_global_obj
    if isinstance(jws, PyJWT):
        jws = jws._jws
    if not isinstance(jws, PyJWS):
        raise TypeError(
            f"jws must be a PyJWS or PyJWT instance, not {type(jws).__name__}."
        )
    # A copy, so registering on the instance meanwhile cannot break iterating it.
    return jws._algorithms.copy()


def _resolve_algorithm(algorithm: str, algorithms: dict[str, Algorithm]) -> Algorithm:
    if not isinstance(algorithm, str):
        raise InvalidKeyError("The algorithm must be a str.")

    try:
        alg_obj = algorithms[algorithm]
    except KeyError:
        if not has_crypto and algorithm in requires_cryptography:
            raise MissingCryptographyError(
                f"{algorithm} requires 'cryptography' to be installed."
            ) from None
        # Not echoed: with swapped arguments, algorithm holds the key.
        names = ", ".join(name for name in algorithms if name != "none")
        raise InvalidKeyError(
            f"Unsupported algorithm. The algorithm is the second argument and "
            f"must be one of: {names}."
        ) from None

    if isinstance(alg_obj, NoneAlgorithm):
        raise InvalidKeyError('A Key cannot use the "none" algorithm.')

    return alg_obj
