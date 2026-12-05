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
* ML-DSA-44, ML-DSA-65 and ML-DSA-87 (post-quantum signatures, described below)

Post-Quantum Signatures (ML-DSA)
--------------------------------

``ML-DSA-44``, ``ML-DSA-65`` and ``ML-DSA-87`` are the ML-DSA signature
algorithms of `FIPS 204 <https://csrc.nist.gov/pubs/fips/204/final>`__, as
specified for JOSE in :rfc:`9964`. They provide NIST security categories 2, 3
and 5 respectively. Signatures use pure ML-DSA with an empty context string.

They need ``cryptography>=48`` built against a backend that supports ML-DSA,
such as OpenSSL 3.5 or later. When the backend
does not support ML-DSA, these algorithms are not registered, and ML-DSA keys
in a JWK Set are skipped like other unusable keys. ``jwt.algorithms.has_mldsa``
reports whether they are available.

In JWK form, ML-DSA keys use the ``AKP`` (Algorithm Key Pair) key type. The
``alg`` member is required, ``pub`` holds the public key, and ``priv`` holds
the 32-byte seed. Expanded private keys are not accepted, and a ``priv`` that
does not match ``pub`` is rejected.

ML-DSA public keys and signatures are much larger than ECDSA or EdDSA ones. An
ML-DSA-44 signature is 2,420 bytes, so a signed token is over 3 KB.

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

When using the RSASSA-PKCS1-v1_5 algorithms, the `key` argument in both
``jwt.encode()`` and ``jwt.decode()`` (``"secret"`` in the examples) is expected to
be either an RSA public or private key in PEM or SSH format. The type of key
(private or public) depends on whether you are signing or verifying a token.

When using the ECDSA algorithms, the ``key`` argument is expected to
be an Elliptic Curve public or private key in PEM format. The type of key
(private or public) depends on whether you are signing or verifying.

Specifying an Algorithm
-----------------------
You can specify which algorithm you would like to use to sign the JWT
by using the `algorithm` parameter:

.. code-block:: pycon

    >>> encoded = jwt.encode({"some": "payload"}, "secret", algorithm="HS512")
    >>> print(encoded)
    eyJhbGciOiJIUzUxMiIsInR5cCI6IkpXVCJ9.eyJzb21lIjoicGF5bG9hZCJ9.WTzLzFO079PduJiFIyzrOah54YaM8qoxH9fLMQoQhKtw3_fMGjImIOokijDkXVbyfBqhMo2GCNu4w9v7UXvnpA

When decoding, you can also specify which algorithms you would like to permit
when validating the JWT by using the `algorithms` parameter which takes a list
of allowed algorithms:

.. code-block:: pycon

    >>> jwt.decode(encoded, "secret", algorithms=["HS512", "HS256"])
    {'some': 'payload'}

In the above case, if the JWT has any value for its alg header other than
HS512 or HS256, the claim will be rejected with an ``InvalidAlgorithmError``.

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
