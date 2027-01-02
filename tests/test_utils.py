from contextlib import nullcontext

import pytest

from contextlib import AbstractContextManager

from jwt.utils import force_bytes, from_base64url_uint, is_ssh_key, to_base64url_uint

from .utils import crypto_required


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
    "key_format",
    (
        b"ssh-ed25519",
        b"ssh-rsa",
        b"ssh-dss",
        b"ecdsa-sha2-nistp256",
        b"ecdsa-sha2-nistp384",
        b"ecdsa-sha2-nistp521",
        b"sk-ssh-ed25519@openssh.com",
        b"sk-ecdsa-sha2-nistp256@openssh.com",
        b"ssh-mldsa44-ed25519",
    ),
)
def test_is_ssh_key(key_format: bytes) -> None:
    assert is_ssh_key(key_format + b" any") is True
    assert is_ssh_key(b"not a ssh key") is False


def test_hmac_key_guard_docs_list_every_detected_format() -> None:
    from pathlib import Path

    from jwt.utils import _PEMS, _SSH_KEY_FORMATS

    docs = Path(__file__).parent.parent / "docs" / "algorithms.rst"
    if not docs.exists():
        pytest.skip("docs are not available")
    text = " ".join(docs.read_text(encoding="utf-8").split())

    for name in sorted(_PEMS | set(_SSH_KEY_FORMATS)):
        assert f"``{name.decode()}``" in text


@crypto_required
def test_is_ssh_key_covers_every_type_cryptography_loads() -> None:
    from cryptography.hazmat.primitives.serialization import ssh

    # A private table, so this skips if cryptography renames it.
    key_formats = getattr(ssh, "_KEY_FORMATS", None)
    if not isinstance(key_formats, dict):
        pytest.skip("this cryptography has no OpenSSH key type table")

    assert [name for name in key_formats if not is_ssh_key(name + b" any")] == []
