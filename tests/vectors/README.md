# JOSE test vectors

`tests/test_jose_vectors.py` runs these files. They are vendored so the tests
run offline. Do not edit them by hand.

## Wycheproof

`wycheproof/` holds two files from
[C2SP/wycheproof](https://github.com/C2SP/wycheproof) `testvectors_v1/` at
commit `cb2308fa39a7451e03405ef4796d62dc9924d82d`, unmodified, under the
Apache License 2.0 (`wycheproof/LICENSE`):

- `json_web_signature_test.json`: 401 compact JWS verification vectors.
- `json_web_key_test.json`: 26 JWK Set vectors.

The JWE vectors are not used, because PyJWT has no JWE.

To update, download both files from a newer commit, update the commit above,
and run the tests. Add a `KNOWN_FAILURES` entry for each new vector that PyJWT
does not meet, or an `UPSTREAM_ERRATA` entry for a vector whose expectation
contradicts the RFCs or another vector.

## RFC examples

`rfc/jose_rfc_examples.json` holds example keys and JWSs extracted from the
RFC text, under the Revised BSD License of the IETF Trust Legal Provisions
(`rfc/LICENSE`). Each entry names its section and figure:

- RFC 7515 Appendices A.1 to A.5 (HS256, RS256, ES256, ES512, unsecured) and
  Appendix E (unknown `crit` parameter).
- RFC 7517 Appendices A.1 to A.3 (JWK Sets) and Appendix B (`x5c`).
- RFC 7520 Sections 3.1 to 3.6 (JWKs) and 4.1 to 4.5 (RS256, PS384, ES512,
  HS256, detached content).
- RFC 8037 Appendices A.1, A.2, A.4 and A.5 (Ed25519).

Not used: JWS JSON Serialization examples (PyJWT reads compact JWSs only),
JWE examples, RFC 7518 (its examples are JWE only), RFC 7638 and RFC 8037
Appendix A.3 (PyJWT has no JWK thumbprint API), and RFC 8812 (it has no
examples).

The values were cut from the RFC text by a script, not retyped. The tests
check each one: every JWS must verify with its key, and HMAC, RSA PKCS #1
v1.5 and Ed25519 signatures must be reproduced exactly from the private key.
