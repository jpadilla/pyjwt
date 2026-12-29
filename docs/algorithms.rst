Digital Signature Algorithms
============================

The JWT specification supports several algorithms for cryptographic signing.
This library currently supports:

* HS256 - HMAC using SHA-256 hash algorithm (default)
* HS384 - HMAC using SHA-384 hash algorithm
* HS512 - HMAC using SHA-512 hash algorithm
* ES256 - ECDSA signature algorithm using SHA-256 hash algorithm
* ES256K - ECDSA signature algorithm with secp256k1 curve using SHA-256 hash algorithm
* ES384 - ECDSA signature algorithm using SHA-384 hash algorithm
* ES512 - ECDSA signature algorithm using SHA-512 hash algorithm
* RS256 - RSASSA-PKCS1-v1_5 signature algorithm using SHA-256 hash algorithm
* RS384 - RSASSA-PKCS1-v1_5 signature algorithm using SHA-384 hash algorithm
* RS512 - RSASSA-PKCS1-v1_5 signature algorithm using SHA-512 hash algorithm
* PS256 - RSASSA-PSS signature using SHA-256 and MGF1 padding with SHA-256
* PS384 - RSASSA-PSS signature using SHA-384 and MGF1 padding with SHA-384
* PS512 - RSASSA-PSS signature using SHA-512 and MGF1 padding with SHA-512
* EdDSA - Both Ed25519 signature using SHA-512 and Ed448 signature using SHA-3 are supported. Ed25519 and Ed448 provide 128-bit and 224-bit security respectively.

Minimum Key Length Requirements
-------------------------------

PyJWT enforces minimum key lengths per industry standards. Keys below these
minimums will trigger an ``InsecureKeyLengthWarning`` by default, or raise
``InvalidKeyError`` if ``enforce_minimum_key_length`` is enabled.

.. list-table::
   :header-rows: 1
   :widths: auto

   * - Algorithm
     - Minimum Key Length
     - Standard
   * - HS256
     - 32 bytes (256 bits)
     - RFC 7518 Section 3.2
   * - HS384
     - 48 bytes (384 bits)
     - RFC 7518 Section 3.2
   * - HS512
     - 64 bytes (512 bits)
     - RFC 7518 Section 3.2
   * - RS256/384/512
     - 2048 bits
     - NIST SP 800-131A
   * - PS256/384/512
     - 2048 bits
     - NIST SP 800-131A

See :ref:`key-length-validation` for configuration details.

Asymmetric (Public-key) Algorithms
----------------------------------
Usage of RSA (RS\*) and EC (EC\*) algorithms require a basic understanding
of how public-key cryptography is used with regards to digital signatures.
If you are unfamiliar, you may want to read
`this article <https://en.wikipedia.org/wiki/Public-key_cryptography>`_.

When using the RSASSA-PKCS1-v1_5 algorithms, load the ``key`` for
``jwt.encode()`` and ``jwt.decode()`` with :meth:`jwt.Key.load` from an RSA
public or private key in PEM or SSH format. The type of key (private or
public) depends on whether you are signing or verifying a token.

When using the ECDSA algorithms, load the ``key`` with :meth:`jwt.Key.load`
from an Elliptic Curve public or private key in PEM format. The type of key
(private or public) depends on whether you are signing or verifying.

.. _hmac-key-guard:

HMAC Secrets Given as ``str`` or ``bytes``
------------------------------------------
A ``str`` or ``bytes`` key carries no type, so for the HMAC algorithms
(HS\*) PyJWT refuses a key it detects as one of the formats below, and raises
``InvalidKeyError``. The list is closed: any other input is used as the
secret, even if some key or certificate loader would accept it.

* A PEM block, anywhere in the key: a ``BEGIN`` line followed later by the
  matching ``END`` line, with one of these labels: ``CERTIFICATE``,
  ``TRUSTED CERTIFICATE``, ``PRIVATE KEY``, ``PUBLIC KEY``,
  ``ENCRYPTED PRIVATE KEY``, ``OPENSSH PRIVATE KEY``, ``DSA PRIVATE KEY``,
  ``RSA PRIVATE KEY``, ``RSA PUBLIC KEY``, ``EC PRIVATE KEY``,
  ``DH PARAMETERS``, ``NEW CERTIFICATE REQUEST``, ``CERTIFICATE REQUEST``,
  ``SSH2 PUBLIC KEY``, ``SSH2 ENCRYPTED PRIVATE KEY``, ``X509 CRL`` or
  ``X509 CERTIFICATE``.
* An OpenSSH public key that starts at the first byte with one of these key
  types: ``ssh-ed25519``, ``ssh-rsa``, ``ssh-dss``, ``ecdsa-sha2-nistp256``,
  ``ecdsa-sha2-nistp384``, ``ecdsa-sha2-nistp521``,
  ``sk-ssh-ed25519@openssh.com``, ``sk-ecdsa-sha2-nistp256@openssh.com`` or
  ``ssh-mldsa44-ed25519``.
* DER, only when ``cryptography`` is installed: a key whose whole content
  parses as a public key or an X.509 certificate. Without ``cryptography``,
  DER is not detected.
* JSON that contains an object with a ``"kty"`` member, at any depth. JSON
  nested too deeply to parse is refused if it starts with ``{``, or starts
  with ``[`` and has a ``"kty"`` member.

The check does not look for keys wrapped in, or mixed with, other bytes.
``jwt.Key.load(secret, "HS256")`` makes this check too. It is a best-effort
guard against mistakes, not a security boundary: key material can be written
in more ways than any list covers, and PyJWT does not extend the list for
each new one. What protects you is binding the key to its algorithm. A
:class:`jwt.Key` refuses every algorithm but its own, so a
``Key.load(public_key, "RS256")`` is never used as an HMAC secret, however
its bytes look. Passing a ``str`` or ``bytes`` key to ``jwt.encode()`` or
``jwt.decode()`` is deprecated and will raise ``TypeError`` in PyJWT 3: use
a :class:`jwt.Key`, which says what the key is and binds it to one algorithm
(see :ref:`loading-keys-explicitly` and :doc:`migrating`). Decoding with
such a key and an ``algorithms`` list that mixes HMAC with asymmetric
algorithms emits :class:`~jwt.warnings.InsecureAlgorithmsWarning`, because
the token's ``alg`` header would choose how the key is used. To accept
several algorithms, make one ``Key`` per algorithm instead (see
:ref:`one-key-several-algorithms`).

Specifying an Algorithm
-----------------------
A :class:`jwt.Key` signs with the algorithm it was made for. You can also
name that algorithm with the `algorithm` parameter; naming a different one
raises ``InvalidAlgorithmError``:

.. code-block:: pycon

    >>> import jwt
    >>> key = jwt.Key.load(
    ...     b"a-64-byte-or-longer-shared-secret-for-HS512-signing-and-verifying", "HS512"
    ... )
    >>> encoded = jwt.encode({"some": "payload"}, key, algorithm="HS512")
    >>> print(encoded)
    eyJhbGciOiJIUzUxMiIsInR5cCI6IkpXVCJ9.eyJzb21lIjoicGF5bG9hZCJ9.yt4gHMSxeq9rpsnrbxB1oVr1HjwUxZKsSMBAt0N3v9kUyHEKrIe_XDApuhAZHXyEBxW5bmDQnxMVRdG30S8Nmw

When decoding, you can also specify which algorithms you would like to permit
when validating the JWT by using the `algorithms` parameter which takes a list
of allowed algorithms:

.. code-block:: pycon

    >>> jwt.decode(encoded, key, algorithms=["HS512", "HS256"])
    {'some': 'payload'}

In the above case, if the JWT has any value for its alg header other than
HS512 or HS256, the claim will be rejected with an ``InvalidAlgorithmError``.
A ``Key`` also rejects any algorithm but its own, so this key verifies only
HS512 tokens. With a ``Key`` you can leave ``algorithms`` out.

.. warning::

   Do **not** compute the ``algorithms`` parameter based on the
   ``alg`` from the token itself, or on any other data that an
   attacker may be able to influence, as that might expose you to
   various vulnerabilities (see `RFC 8725 §2.1
   <https://www.rfc-editor.org/rfc/rfc8725.html#section-2.1>`_). Instead,
   either hard-code a fixed value for ``algorithms``, or configure it
   in the same place you configure the ``key``. Make sure not to mix
   symmetric and asymmetric algorithms that interpret the ``key`` in
   different ways (e.g. HS\* and RS\*).
