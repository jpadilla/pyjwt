import os
from calendar import timegm
from collections import UserString, defaultdict
from collections.abc import Iterator
from datetime import datetime, timezone
from typing import Any

import pytest

from jwt.algorithms import has_crypto
from jwt.utils import to_base64url_uint


class StrWrapper:
    """Forwards ``str()``, ``==``, ``hash()``, ``in``, iteration and ``len()``
    to its target and nothing else, so it has none of the ``str`` methods."""

    def __init__(self, target: Any) -> None:
        self._target = target

    def __str__(self) -> str:
        return str(self._target)

    def __eq__(self, other: object) -> bool:
        return bool(self._target == other)

    def __hash__(self) -> int:
        return hash(self._target)

    def __contains__(self, item: object) -> bool:
        return item in self._target

    def __iter__(self) -> Iterator[Any]:
        yield from self._target

    def __len__(self) -> int:
        return len(self._target)


class GetattrProxy(StrWrapper):
    """Stands in for a proxy such as Babel's ``LazyProxy`` or Django's
    ``SimpleLazyObject``: it also forwards other attributes through
    ``__getattr__``."""

    def __getattr__(self, name: str) -> Any:
        return getattr(self._target, name)


class GetattributeProxy(StrWrapper):
    """Forwards every attribute but ``__class__`` through
    ``__getattribute__``."""

    def __getattribute__(self, name: str) -> Any:
        if name in ("_target", "__class__"):
            return object.__getattribute__(self, name)
        return getattr(object.__getattribute__(self, "_target"), name)


# Values that equal their own str(), which PyJWT compares as that text.
string_like = pytest.mark.parametrize(
    "make",
    [
        UserString,
        StrWrapper,
        GetattrProxy,
        lambda value: GetattrProxy(UserString(value)),
        GetattributeProxy,
    ],
    ids=[
        "user-string",
        "wrapper",
        "getattr-proxy",
        "getattr-proxy-user-string",
        "getattribute-proxy",
    ],
)


class AlwaysEqual:
    """Equals any value. Its ``str()`` is ``text`` and it iterates as
    ``text``."""

    def __init__(self, text: str) -> None:
        self._text = text

    def __str__(self) -> str:
        return self._text

    def __eq__(self, other: object) -> bool:
        return True

    def __hash__(self) -> int:
        return 0

    def __iter__(self) -> Iterator[str]:
        return iter(self._text)


class NullObject:
    """Stands in for a null object such as ``jinja2.ChainableUndefined``:
    every attribute and call returns it, its ``str()`` is empty, it iterates
    as empty and it equals only another ``NullObject``."""

    def __getattr__(self, name: str) -> Any:
        return self

    def __call__(self, *args: Any, **kwargs: Any) -> Any:
        return self

    def __str__(self) -> str:
        return ""

    def __eq__(self, other: object) -> bool:
        return type(self) is type(other)

    def __hash__(self) -> int:
        return id(type(self))

    def __iter__(self) -> Iterator[Any]:
        return iter(())

    def __len__(self) -> int:
        return 0


class Members:
    """Its ``str()`` is ``text``, but ``==`` is identity, and ``in`` and
    iteration see only ``members``."""

    def __init__(self, text: str, *members: str) -> None:
        self._text = text
        self._members = members

    def __str__(self) -> str:
        return self._text

    def __contains__(self, item: object) -> bool:
        return item in self._members

    def __iter__(self) -> Iterator[str]:
        return iter(self._members)

    def __len__(self) -> int:
        return len(self._members)


class MembersWithFailingStr(Members):
    def __str__(self) -> str:
        raise RuntimeError("str() failed")


class _Ambiguous:
    def __bool__(self) -> bool:
        raise ValueError("ambiguous truth value")


class MembersWithAmbiguousEq(Members):
    """``==`` returns an object whose truth value raises, as a NumPy array's
    does."""

    def __eq__(self, other: object) -> Any:
        return _Ambiguous()


# Values that do not equal their own str(), or whose str() or == raises, so
# PyJWT uses their ``in`` test or iterates them.
not_string_like = pytest.mark.parametrize(
    "cls", [Members, MembersWithFailingStr, MembersWithAmbiguousEq]
)


class KeyCreatingMapping(defaultdict[str, Any]):
    """Stands in for a dot-access mapping such as ``dotmap.DotMap``: reading
    a missing attribute adds that key."""

    def __getattr__(self, name: str) -> Any:
        if name.startswith("__"):
            raise AttributeError(name)
        return self[name]


class RecordsStrAndEq:
    """Records each ``str()`` and ``==`` on the object in ``calls``."""

    calls: list[str]

    def __str__(self) -> str:
        self.calls.append("str")
        return super().__str__()

    def __eq__(self, other: object) -> bool:
        self.calls.append("==")
        return super().__eq__(other)


class RecordingList(RecordsStrAndEq, list[str]):
    pass


class RecordingTuple(RecordsStrAndEq, tuple[str, ...]):
    pass


class RecordingFrozenset(RecordsStrAndEq, frozenset[str]):
    pass


class RecordingDict(RecordsStrAndEq, dict[str, Any]):
    pass


def recording_collections(*items: str) -> list[Any]:
    """A list, tuple, frozenset and dict of ``items`` that record each
    ``str()`` and ``==`` on them."""
    collections: list[Any] = [
        RecordingList(items),
        RecordingTuple(items),
        RecordingFrozenset(items),
        RecordingDict.fromkeys(items),
    ]
    for collection in collections:
        collection.calls = []
    return collections


def utc_timestamp() -> int:
    return timegm(datetime.now(tz=timezone.utc).utctimetuple())


def key_path(key_name: str) -> str:
    return os.path.join(os.path.dirname(os.path.realpath(__file__)), "keys", key_name)


def rsa_private_jwk(n: int, e: int, d: int) -> dict[str, str]:
    """Build an RSA private JWK that has only the n, e and d members."""
    return {
        "kty": "RSA",
        "n": to_base64url_uint(n).decode(),
        "e": to_base64url_uint(e).decode(),
        "d": to_base64url_uint(d).decode(),
    }


no_crypto_required = pytest.mark.skipif(
    has_crypto,
    reason="Requires cryptography library not installed",
)


crypto_required = pytest.mark.skipif(
    not has_crypto,
    reason="Requires cryptography library installed",
)


def _p192_supported() -> bool:
    if not has_crypto:
        return False
    from cryptography.hazmat.backends.openssl import backend
    from cryptography.hazmat.primitives.asymmetric.ec import SECP192R1

    # Without cryptography installed this module is untyped, so the call is
    # Any and the declared bool return would be a no-any-return error.
    return bool(backend.elliptic_curve_supported(SECP192R1()))


p192_required = pytest.mark.skipif(
    not _p192_supported(),
    reason="Requires a cryptography backend that supports SECP192R1",
)
