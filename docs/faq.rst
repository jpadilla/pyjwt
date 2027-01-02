Frequently Asked Questions
==========================

How can I extract a public key from a x509 certificate?
-------------------------------------------------------

The ``load_pem_x509_certificate()`` function from ``cryptography`` can be used to
extract the public key from a x509 certificate in PEM format. A certificate
does not contain a private key. Load the public key with :meth:`jwt.Key.load`
for the algorithm the tokens use:

.. code-block:: python

    import jwt
    from cryptography.x509 import load_pem_x509_certificate

    cert_str = b"-----BEGIN CERTIFICATE-----MIIDETCCAfm..."
    cert_obj = load_pem_x509_certificate(cert_str)
    public_key = jwt.Key.load(cert_obj.public_key(), algorithm="RS256")
