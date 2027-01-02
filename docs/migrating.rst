Migrating to PyJWT 3
====================

PyJWT 3 will accept only keys that were loaded explicitly: a
:class:`jwt.Key` or a :class:`jwt.PyJWK`. PyJWT 2 still accepts other keys,
but emits a warning for each deprecated use, so you can find and fix them
before you upgrade.

What is deprecated
------------------

.. list-table::
   :header-rows: 1

   * - Deprecated in PyJWT 2
     - Warning
     - Use instead
   * - A ``str`` or ``bytes`` HMAC secret passed to ``encode`` or ``decode``
     - ``RemovedInPyjwt3Warning``
     - ``jwt.Key.load(secret, "HS256")``
   * - PEM or OpenSSH text passed to ``encode`` or ``decode``
     - ``RemovedInPyjwt3Warning``
     - ``jwt.Key.load(pem, "RS256")``
   * - A ``cryptography`` key object passed to ``encode`` or ``decode``
     - ``RemovedInPyjwt3Warning``
     - ``jwt.Key.load(key_object, "ES256")``
   * - A ``str`` or ``bytes`` key decoded with an ``algorithms`` list that
       mixes HMAC and asymmetric algorithms
     - ``InsecureAlgorithmsWarning``
     - One ``jwt.Key`` per algorithm (see below)
   * - ``algorithms`` given as a ``str``, such as ``algorithms="HS256"``, or
       as another value that equals its own ``str()``, such as a
       ``collections.UserString``, to ``decode`` or ``PyJWS()``
     - ``RemovedInPyjwt3Warning``
     - A list: ``algorithms=["HS256"]``
   * - ``issuer`` or ``audience`` given as anything other than a ``str`` or
       a list, tuple, set or dict of ``str``, such as a
       ``collections.UserString``, a lazy string or a generator
     - ``RemovedInPyjwt3Warning``
     - A ``str``, or a list: ``issuer=["urn:a", "urn:b"]``

PyJWT 3 raises ``TypeError`` for each of these.

These are not deprecated and do not warn:

* :meth:`jwt.Key.from_secret` and :meth:`jwt.Key.load`, which take the raw
  key material.
* :class:`jwt.PyJWK`, :class:`jwt.PyJWKSet` and :class:`jwt.PyJWKClient`.
* :meth:`jwt.algorithms.Algorithm.prepare_key`.
* Calls that pass no key: decoding with ``verify_signature`` turned off and
  no ``key`` argument, and encoding with ``algorithm="none"`` and a ``None``
  or ``""`` key. Passing a key with ``verify_signature`` turned off still
  warns, because the key argument itself is what PyJWT 3 rejects.

Finding deprecated calls
------------------------

``InsecureAlgorithmsWarning`` is a ``UserWarning``, so Python shows it by
default. ``RemovedInPyjwt3Warning`` is a ``DeprecationWarning``, which Python
hides outside ``__main__``. To see every one, turn both into errors when your
tests run. With pytest, add them to ``filterwarnings`` in ``pyproject.toml``:

.. code-block:: toml

    [tool.pytest.ini_options]
    filterwarnings = [
        "error::jwt.warnings.RemovedInPyjwt3Warning",
        "error::jwt.warnings.InsecureAlgorithmsWarning",
    ]

Otherwise, call ``warnings.simplefilter``:

.. code-block:: python

    import warnings

    import jwt.warnings

    warnings.simplefilter("error", jwt.warnings.RemovedInPyjwt3Warning)
    warnings.simplefilter("error", jwt.warnings.InsecureAlgorithmsWarning)

Make these calls in ``setUp()``, in an autouse pytest fixture, or at the
start of your program. pytest and ``unittest`` set their own warning filters
when the tests start, after they import your test modules, so the calls have
no effect at the top of a test module or of ``conftest.py``.

Each warning points at the line in your code that called PyJWT.

HMAC secrets
------------

Here ``secret`` is a ``str`` or ``bytes`` of at least 32 bytes for HS256.

Before:

.. code-block:: python

    token = jwt.encode(payload, secret, algorithm="HS256")
    claims = jwt.decode(token, secret, algorithms=["HS256"])

After:

.. code-block:: python

    key = jwt.Key.load(secret, "HS256")
    token = jwt.encode(payload, key)
    claims = jwt.decode(token, key)

A ``Key`` is bound to one algorithm, so ``algorithm`` and ``algorithms`` can
be left out. If you pass them, they must agree with the key.

:meth:`~jwt.Key.load` makes the same check as passing the secret today: it
refuses a secret that looks like a PEM, OpenSSH, DER or JWK key, because
such a value is usually a public key passed by mistake, and anyone who has a
public key could sign tokens with it.

If your secret really does look like a key, use
``jwt.Key.from_secret(secret, "HS256")``. It uses the secret exactly as
given, with no check, and only accepts HMAC algorithms.

PEM, OpenSSH and ``cryptography`` keys
--------------------------------------

Before:

.. code-block:: python

    token = jwt.encode(payload, private_pem, algorithm="RS256")
    claims = jwt.decode(token, public_pem, algorithms=["RS256"])

After:

.. code-block:: python

    token = jwt.encode(payload, jwt.Key.load(private_pem, "RS256"))
    claims = jwt.decode(token, jwt.Key.load(public_pem, "RS256"))

:meth:`~jwt.Key.load` takes PEM or OpenSSH text, or a ``cryptography`` key
object of the right family. Load each key once, when your application starts,
and reuse it.

.. _one-key-several-algorithms:

One key for several algorithms
------------------------------

A ``Key`` is bound to a single algorithm. If you accept several algorithms
with one key material, such as ``algorithms=["RS256", "PS256"]``, make one
``Key`` per algorithm and pick it by the token's ``alg`` header. This is safe,
because each ``Key`` verifies only tokens that use its own algorithm. The
header is not verified yet, so check that ``alg`` is a ``str`` before looking
it up:

.. code-block:: python

    keys = {alg: jwt.Key.load(public_pem, alg) for alg in ("RS256", "PS256")}

    alg = jwt.get_unverified_header(token).get("alg")
    if not isinstance(alg, str) or alg not in keys:
        raise jwt.InvalidAlgorithmError("The specified alg value is not allowed")
    claims = jwt.decode(token, keys[alg])

Never put an HMAC algorithm and an asymmetric algorithm in that set for the
same key material. That is the case ``InsecureAlgorithmsWarning`` is about:
the token's ``alg`` header would decide whether a public key is used as an
HMAC secret.

Custom algorithms
-----------------

For an algorithm added with ``jwt.register_algorithm()``, use
``jwt.Key.load(key, "MY-ALG")``. For one registered on your own ``PyJWS`` or
``PyJWT`` instance, pass that instance as ``jws=``. See
:ref:`loading-keys-explicitly`.

``algorithms`` as a list
------------------------

``algorithms`` is checked with ``alg in algorithms``. For a ``str`` that is a
substring test, so ``algorithms="ES256K"`` also allows a token whose ``alg``
is ``ES256``. ``PyJWS(algorithms="HS256")`` splits the ``str`` into characters, which
disables every algorithm. Pass a list, tuple or set instead:

.. code-block:: python

    claims = jwt.decode(token, key, algorithms=["ES256K"])

``issuer`` and ``audience`` as a ``str`` or a collection
---------------------------------------------------------

``issuer`` and ``audience`` follow one rule. A ``str`` ``issuer`` must equal
the token's ``iss`` claim, and a ``str`` ``audience`` must be in its ``aud``
claim. A list, tuple, set or dict of ``str`` means any one of its members.
``bytes``, and a value that is neither a container nor an iterable, raise
``TypeError``. Any other value warns. For a ``collections.UserString`` or a lazy string,
``in`` is a substring test and iteration yields characters, so PyJWT 2
compares another object that equals its own ``str()``, as these do, as that
text. Any other value is still checked as before. Pass ``str(value)``, or a
list, tuple, set or dict of ``str``:

.. code-block:: python

    claims = jwt.decode(token, key, issuer=["urn:a", "urn:b"])
