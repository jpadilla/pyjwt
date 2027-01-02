from contextlib import nullcontext

import pytest

from contextlib import AbstractContextManager

from jwt.utils import (
    force_bytes,
    from_base64url_uint,
    is_ssh_key,
    number_to_bytes,
    to_base64url_uint,
)


@pytest.mark.parametrize(
    "inputval,expected",
    [
        (0, nullcontext(b"AA")),
        (1, nullcontext(b"AQ")),
        (255, nullcontext(b"_w")),
        (65537, nullcontext(b"AQAB")),
        (123456789, nullcontext(b"B1vNFQ")),
        (-1, pytest.raises(ValueError)),
    ],
)
def test_to_base64url_uint(
    inputval: int, expected: AbstractContextManager[bytes]
) -> None:
    with expected as e:
        actual = to_base64url_uint(inputval)
        assert actual == e


@pytest.mark.parametrize(
    "inputval,expected",
    [
        (b"AA", 0),
        (b"AQ", 1),
        (b"_w", 255),
        (b"AQAB", 65537),
        (b"B1vNFQ", 123456789),
    ],
)
def test_from_base64url_uint(inputval: bytes, expected: int) -> None:
    actual = from_base64url_uint(inputval)
    assert actual == expected


def test_force_bytes_raises_error_on_invalid_object() -> None:
    with pytest.raises(TypeError):
        force_bytes({})  # type: ignore[arg-type]


@pytest.mark.parametrize(
    "num,num_bytes,expected",
    [
        (0, 0, nullcontext(b"")),
        (0, 1, nullcontext(b"\x00")),
        (0, 4, nullcontext(b"\x00\x00\x00\x00")),
        (1, 1, nullcontext(b"\x01")),
        (255, 1, nullcontext(b"\xff")),
        (256, 2, nullcontext(b"\x01\x00")),
        (256, 1, pytest.raises(OverflowError)),
        (4096, 1, pytest.raises(OverflowError)),
        (-1, 2, pytest.raises(OverflowError)),
        (0, -1, pytest.raises(ValueError)),
    ],
)
def test_number_to_bytes(
    num: int, num_bytes: int, expected: AbstractContextManager[bytes]
) -> None:
    with expected as e:
        actual = number_to_bytes(num, num_bytes)
        assert actual == e


@pytest.mark.parametrize(
    "key_format",
    (
        b"ssh-ed25519",
        b"ssh-rsa",
        b"ssh-dss",
        b"ecdsa-sha2-nistp256",
        b"ecdsa-sha2-nistp384",
        b"ecdsa-sha2-nistp521",
    ),
)
def test_is_ssh_key(key_format: bytes) -> None:
    assert is_ssh_key(key_format + b" any") is True
    assert is_ssh_key(b"not a ssh key") is False
