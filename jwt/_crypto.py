"""
Finds out whether ``cryptography`` is available, without importing it where
PEP 810 lazy imports (Python 3.15+) are in effect.
"""

import functools
import importlib
import importlib.util
import sys

#: Every ``cryptography`` module that PyJWT imports from. Modules that list
#: these in ``__lazy_modules__`` only import them when a name from them is
#: first used (Python 3.15+).
CRYPTO_MODULES = [
    "cryptography",
    "cryptography.exceptions",
    "cryptography.hazmat.backends",
    "cryptography.hazmat.primitives",
    "cryptography.hazmat.primitives.asymmetric",
    "cryptography.hazmat.primitives.asymmetric.ec",
    "cryptography.hazmat.primitives.asymmetric.ed448",
    "cryptography.hazmat.primitives.asymmetric.ed25519",
    "cryptography.hazmat.primitives.asymmetric.rsa",
    "cryptography.hazmat.primitives.asymmetric.utils",
    "cryptography.hazmat.primitives.serialization",
]

#: Whether the imports of :data:`CRYPTO_MODULES` are lazy.
LAZY_IMPORTS = getattr(sys, "get_lazy_imports", lambda: "none")() != "none"


@functools.cache
def crypto_modules_importable() -> bool:
    """
    Imports every module in :data:`CRYPTO_MODULES`, and returns whether they
    all exist. An incomplete installation (an old version without one of them,
    or a leftover ``cryptography`` folder) counts as not installed, as it did
    before lazy imports.
    """
    try:
        for name in CRYPTO_MODULES:
            importlib.import_module(name)
    except ModuleNotFoundError:
        return False
    return True


def _cryptography_found() -> bool:
    try:
        return importlib.util.find_spec("cryptography") is not None
    except ValueError:
        # sys.modules["cryptography"] is a module without a __spec__.
        return True


#: Whether ``cryptography`` is installed, found without importing it where
#: imports are lazy. Use it only to decide whether to import names from
#: ``cryptography``: where imports are lazy, the installation may turn out to
#: be incomplete when they are first used, so check :func:`crypto_available`
#: before using them.
crypto_installed = _cryptography_found() and (
    LAZY_IMPORTS or crypto_modules_importable()
)


def crypto_available() -> bool:
    """
    Whether ``cryptography`` is installed and complete. Where imports are lazy,
    the first call imports it.
    """
    return crypto_installed and crypto_modules_importable()
