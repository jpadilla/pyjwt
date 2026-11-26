import inspect

import jwt
from jwt import exceptions
from jwt.exceptions import MissingRequiredClaimError


def test_missing_required_claim_error_has_proper_str() -> None:
    exc = MissingRequiredClaimError("abc")

    assert str(exc) == 'Token is missing the "abc" claim'


def test_every_exception_is_exported_from_the_jwt_package() -> None:
    names = [
        name
        for name, obj in inspect.getmembers(exceptions, inspect.isclass)
        if issubclass(obj, Exception) and obj.__module__ == exceptions.__name__
    ]

    assert "InvalidSubjectError" in names
    for name in names:
        assert getattr(jwt, name) is getattr(exceptions, name)
        assert name in jwt.__all__
