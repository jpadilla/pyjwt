import json
import subprocess
import sys
import textwrap

import pytest

from jwt.algorithms import has_crypto
from jwt.api_jwk import PyJWK, PyJWKSet
from jwt.exceptions import (
    InvalidKeyError,
    MissingCryptographyError,
    PyJWKError,
    PyJWKSetError,
)

from .utils import crypto_required, key_path, mldsa_required, no_crypto_required

if has_crypto:
    from jwt.algorithms import ECAlgorithm, HMACAlgorithm, OKPAlgorithm, RSAAlgorithm


class TestPyJWK:
    @crypto_required
    def test_should_load_key_from_jwk_data_dict(self) -> None:
        algo = RSAAlgorithm(RSAAlgorithm.SHA256)

        with open(key_path("jwk_rsa_pub.json")) as keyfile:
            pub_key = algo.from_jwk(keyfile.read())

        key_data_str = algo.to_jwk(pub_key)
        key_data = json.loads(key_data_str)

        # TODO Should `to_jwk` set these?
        key_data["alg"] = "RS256"
        key_data["use"] = "sig"
        key_data["kid"] = "keyid-abc123"

        jwk = PyJWK.from_dict(key_data)

        assert jwk.key_type == "RSA"
        assert jwk.key_id == "keyid-abc123"
        assert jwk.public_key_use == "sig"

    @crypto_required
    def test_should_load_key_from_jwk_data_json_string(self) -> None:
        algo = RSAAlgorithm(RSAAlgorithm.SHA256)

        with open(key_path("jwk_rsa_pub.json")) as keyfile:
            pub_key = algo.from_jwk(keyfile.read())

        key_data_str = algo.to_jwk(pub_key)
        key_data = json.loads(key_data_str)

        # TODO Should `to_jwk` set these?
        key_data["alg"] = "RS256"
        key_data["use"] = "sig"
        key_data["kid"] = "keyid-abc123"

        jwk = PyJWK.from_json(json.dumps(key_data))

        assert jwk.key_type == "RSA"
        assert jwk.key_id == "keyid-abc123"
        assert jwk.public_key_use == "sig"

    @crypto_required
    def test_should_load_key_without_alg_from_dict(self) -> None:
        with open(key_path("jwk_rsa_pub.json")) as keyfile:
            key_data = json.loads(keyfile.read())

        jwk = PyJWK.from_dict(key_data)

        assert jwk.key_type == "RSA"
        assert isinstance(jwk.Algorithm, RSAAlgorithm)
        assert jwk.Algorithm.hash_alg == RSAAlgorithm.SHA256
        assert jwk.algorithm_name == "RS256"

    @crypto_required
    def test_should_load_key_from_dict_with_algorithm(self) -> None:
        with open(key_path("jwk_rsa_pub.json")) as keyfile:
            key_data = json.loads(keyfile.read())

        jwk = PyJWK.from_dict(key_data, algorithm="RS256")

        assert jwk.key_type == "RSA"
        assert isinstance(jwk.Algorithm, RSAAlgorithm)
        assert jwk.Algorithm.hash_alg == RSAAlgorithm.SHA256
        assert jwk.algorithm_name == "RS256"

    @crypto_required
    def test_should_load_key_ec_p256_from_dict(self) -> None:
        with open(key_path("jwk_ec_pub_P-256.json")) as keyfile:
            key_data = json.loads(keyfile.read())

        jwk = PyJWK.from_dict(key_data)

        assert jwk.key_type == "EC"
        assert isinstance(jwk.Algorithm, ECAlgorithm)
        assert jwk.Algorithm.hash_alg == ECAlgorithm.SHA256
        assert jwk.algorithm_name == "ES256"

    @crypto_required
    def test_should_load_key_ec_p384_from_dict(self) -> None:
        with open(key_path("jwk_ec_pub_P-384.json")) as keyfile:
            key_data = json.loads(keyfile.read())

        jwk = PyJWK.from_dict(key_data)

        assert jwk.key_type == "EC"
        assert isinstance(jwk.Algorithm, ECAlgorithm)
        assert jwk.Algorithm.hash_alg == ECAlgorithm.SHA384
        assert jwk.algorithm_name == "ES384"

    @crypto_required
    def test_should_load_key_ec_p521_from_dict(self) -> None:
        with open(key_path("jwk_ec_pub_P-521.json")) as keyfile:
            key_data = json.loads(keyfile.read())

        jwk = PyJWK.from_dict(key_data)

        assert jwk.key_type == "EC"
        assert isinstance(jwk.Algorithm, ECAlgorithm)
        assert jwk.Algorithm.hash_alg == ECAlgorithm.SHA512
        assert jwk.algorithm_name == "ES512"

    @crypto_required
    def test_should_load_key_ec_secp256k1_from_dict(self) -> None:
        with open(key_path("jwk_ec_pub_secp256k1.json")) as keyfile:
            key_data = json.loads(keyfile.read())

        jwk = PyJWK.from_dict(key_data)

        assert jwk.key_type == "EC"
        assert isinstance(jwk.Algorithm, ECAlgorithm)
        assert jwk.Algorithm.hash_alg == ECAlgorithm.SHA256
        assert jwk.algorithm_name == "ES256K"

    @crypto_required
    def test_should_load_key_hmac_from_dict(self) -> None:
        with open(key_path("jwk_hmac.json")) as keyfile:
            key_data = json.loads(keyfile.read())

        jwk = PyJWK.from_dict(key_data)

        assert jwk.key_type == "oct"
        assert isinstance(jwk.Algorithm, HMACAlgorithm)
        assert jwk.Algorithm.hash_alg == HMACAlgorithm.SHA256
        assert jwk.algorithm_name == "HS256"

    @crypto_required
    def test_should_load_key_hmac_without_alg_from_dict(self) -> None:
        with open(key_path("jwk_hmac.json")) as keyfile:
            key_data = json.loads(keyfile.read())

        del key_data["alg"]
        jwk = PyJWK.from_dict(key_data)

        assert jwk.key_type == "oct"
        assert isinstance(jwk.Algorithm, HMACAlgorithm)
        assert jwk.Algorithm.hash_alg == HMACAlgorithm.SHA256
        assert jwk.algorithm_name == "HS256"

    @crypto_required
    def test_should_load_key_okp_without_alg_from_dict(self) -> None:
        with open(key_path("jwk_okp_pub_Ed25519.json")) as keyfile:
            key_data = json.loads(keyfile.read())

        jwk = PyJWK.from_dict(key_data)

        assert jwk.key_type == "OKP"
        assert isinstance(jwk.Algorithm, OKPAlgorithm)
        assert jwk.algorithm_name == "EdDSA"

    @crypto_required
    def test_from_dict_should_throw_exception_if_arg_is_invalid(self) -> None:
        with open(key_path("jwk_rsa_pub.json")) as keyfile:
            valid_rsa_pub = json.loads(keyfile.read())
        with open(key_path("jwk_ec_pub_P-256.json")) as keyfile:
            valid_ec_pub = json.loads(keyfile.read())
        with open(key_path("jwk_okp_pub_Ed25519.json")) as keyfile:
            valid_okp_pub = json.loads(keyfile.read())

        # Unknown algorithm
        with pytest.raises(PyJWKError):
            PyJWK.from_dict(valid_rsa_pub, algorithm="unknown")

        # Missing kty
        v = valid_rsa_pub.copy()
        del v["kty"]
        with pytest.raises(InvalidKeyError):
            PyJWK.from_dict(v)

        # Unknown kty
        v = valid_rsa_pub.copy()
        v["kty"] = "unknown"
        with pytest.raises(InvalidKeyError):
            PyJWK.from_dict(v)

        # Unknown EC crv
        v = valid_ec_pub.copy()
        v["crv"] = "unknown"
        with pytest.raises(InvalidKeyError):
            PyJWK.from_dict(v)

        # Unknown OKP crv
        v = valid_okp_pub.copy()
        v["crv"] = "unknown"
        with pytest.raises(InvalidKeyError):
            PyJWK.from_dict(v)

        # Missing OKP crv
        v = valid_okp_pub.copy()
        del v["crv"]
        with pytest.raises(InvalidKeyError):
            PyJWK.from_dict(v)

    @no_crypto_required
    def test_missing_crypto_library_good_error_message(self) -> None:
        with pytest.raises(PyJWKError) as exc:
            PyJWK({"kty": "dummy"}, algorithm="RS256")
            assert "cryptography" in str(exc.value)

    @no_crypto_required
    def test_missing_crypto_library_raises_missing_cryptography_error(self) -> None:
        with pytest.raises(MissingCryptographyError):
            PyJWK({"kty": "dummy"}, algorithm="RS256")


class TestPyJWKSet:
    @crypto_required
    def test_should_skip_malformed_rsa_key_and_load_remaining_keys(self) -> None:
        with open(key_path("jwk_rsa_key.json")) as keyfile:
            malformed_key = json.loads(keyfile.read())

        malformed_key["d"] = "AAAAAA"
        for parameter in ("p", "q", "dp", "dq", "qi"):
            del malformed_key[parameter]

        with open(key_path("jwk_rsa_pub.json")) as keyfile:
            valid_key = json.loads(keyfile.read())

        jwk_set = PyJWKSet.from_dict({"keys": [malformed_key, valid_key]})

        assert len(jwk_set.keys) == 1
        assert jwk_set.keys[0].key_type == "RSA"

    @crypto_required
    def test_should_load_keys_from_jwk_data_dict(self) -> None:
        algo = RSAAlgorithm(RSAAlgorithm.SHA256)

        with open(key_path("jwk_rsa_pub.json")) as keyfile:
            pub_key = algo.from_jwk(keyfile.read())

        key_data_str = algo.to_jwk(pub_key)
        key_data = json.loads(key_data_str)

        # TODO Should `to_jwk` set these?
        key_data["alg"] = "RS256"
        key_data["use"] = "sig"
        key_data["kid"] = "keyid-abc123"

        jwk_set = PyJWKSet.from_dict({"keys": [key_data]})
        jwk = jwk_set.keys[0]

        assert jwk.key_type == "RSA"
        assert jwk.key_id == "keyid-abc123"
        assert jwk.public_key_use == "sig"

    @crypto_required
    def test_should_load_keys_from_jwk_data_json_string(self) -> None:
        algo = RSAAlgorithm(RSAAlgorithm.SHA256)

        with open(key_path("jwk_rsa_pub.json")) as keyfile:
            pub_key = algo.from_jwk(keyfile.read())

        key_data_str = algo.to_jwk(pub_key)
        key_data = json.loads(key_data_str)

        # TODO Should `to_jwk` set these?
        key_data["alg"] = "RS256"
        key_data["use"] = "sig"
        key_data["kid"] = "keyid-abc123"

        jwk_set = PyJWKSet.from_json(json.dumps({"keys": [key_data]}))
        jwk = jwk_set.keys[0]

        assert jwk.key_type == "RSA"
        assert jwk.key_id == "keyid-abc123"
        assert jwk.public_key_use == "sig"

    @crypto_required
    def test_keyset_should_index_by_kid(self) -> None:
        algo = RSAAlgorithm(RSAAlgorithm.SHA256)

        with open(key_path("jwk_rsa_pub.json")) as keyfile:
            pub_key = algo.from_jwk(keyfile.read())

        key_data_str = algo.to_jwk(pub_key)
        key_data = json.loads(key_data_str)

        # TODO Should `to_jwk` set these?
        key_data["alg"] = "RS256"
        key_data["use"] = "sig"
        key_data["kid"] = "keyid-abc123"

        jwk_set = PyJWKSet.from_dict({"keys": [key_data]})

        jwk = jwk_set.keys[0]
        assert jwk == jwk_set["keyid-abc123"]

        with pytest.raises(KeyError):
            _ = jwk_set["this-kid-does-not-exist"]

    @crypto_required
    def test_keyset_iterator(self) -> None:
        algo = RSAAlgorithm(RSAAlgorithm.SHA256)

        with open(key_path("jwk_rsa_pub.json")) as keyfile:
            pub_key = algo.from_jwk(keyfile.read())

        key_data_str = algo.to_jwk(pub_key)
        key_data = json.loads(key_data_str)

        jwk_set = PyJWKSet.from_dict({"keys": [key_data]})

        assert jwk_set.keys == [jwk for jwk in jwk_set]

    @crypto_required
    def test_keyset_skips_members_that_are_not_objects(self) -> None:
        # A JWKS member that isn't a JSON object is an unusable key, not a
        # reason to fail the whole set with an uncaught AttributeError.
        algo = RSAAlgorithm(RSAAlgorithm.SHA256)
        with open(key_path("jwk_rsa_pub.json")) as keyfile:
            pub_key = algo.from_jwk(keyfile.read())

        key_data = json.loads(algo.to_jwk(pub_key))
        key_data["alg"] = "RS256"
        key_data["kid"] = "usable"

        keyset = PyJWKSet.from_dict({"keys": [None, "nope", 7, key_data]})

        assert [key.key_id for key in keyset.keys] == ["usable"]

    @crypto_required
    def test_keyset_of_only_non_object_members_raises_set_error(self) -> None:
        with pytest.raises(PyJWKSetError):
            PyJWKSet.from_dict({"keys": [None]})

    @crypto_required
    def test_keyset_skips_members_with_invalid_component_types(self) -> None:
        # RSA components must be strings; a number is unusable and must not
        # surface as an uncaught TypeError.
        with pytest.raises(PyJWKSetError):
            PyJWKSet.from_dict({"keys": [{"kty": "RSA", "n": 1, "e": "AQAB"}]})

    @crypto_required
    def test_jwk_with_invalid_component_type_raises_invalid_key_error(self) -> None:
        with pytest.raises(InvalidKeyError):
            PyJWK({"kty": "RSA", "alg": "RS256", "n": 1, "e": "AQAB"})

    @crypto_required
    def test_keyset_with_unknown_alg(self) -> None:
        # first keyset with unusable key and usable key
        with open(key_path("jwk_keyset_with_unknown_alg.json")) as keyfile:
            jwks_text = keyfile.read()
        jwks = json.loads(jwks_text)
        assert len(jwks.get("keys")) == 2
        keyset = PyJWKSet.from_json(jwks_text)
        assert len(keyset.keys) == 1

        # second keyset with only unusable key -> catch exception
        with open(key_path("jwk_keyset_only_unknown_alg.json")) as keyfile:
            jwks_text = keyfile.read()
            jwks = json.loads(jwks_text)
            assert len(jwks.get("keys")) == 1
            with pytest.raises(PyJWKSetError):
                _ = PyJWKSet.from_json(jwks_text)

    @crypto_required
    def test_invalid_keys_list(self) -> None:
        with pytest.raises(PyJWKSetError) as err:
            PyJWKSet(keys="string")  # type: ignore[arg-type]
        assert str(err.value) == "Invalid JWK Set value"

    @crypto_required
    def test_empty_keys_list(self) -> None:
        with pytest.raises(PyJWKSetError) as err:
            PyJWKSet(keys=[])
        assert str(err.value) == "The JWK Set did not contain any keys"

    @no_crypto_required
    def test_missing_crypto_library_raises_when_required(self) -> None:
        with pytest.raises(MissingCryptographyError):
            PyJWKSet(keys=[{"kty": "RSA"}])

    @crypto_required
    def test_mldsa_key_skipped_when_cryptography_lacks_mldsa(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        import jwt.api_jwk
        from jwt.algorithms import get_default_algorithms

        default_algorithms = get_default_algorithms()
        monkeypatch.setattr(jwt.api_jwk, "has_mldsa", False)
        monkeypatch.setattr(
            jwt.api_jwk,
            "get_default_algorithms",
            lambda: {
                k: v
                for k, v in default_algorithms.items()
                if not k.startswith("ML-DSA")
            },
        )

        with open(key_path("jwk_rsa_pub.json")) as keyfile:
            rsa_key = json.load(keyfile)
        with open(key_path("jwk_akp_pub_ML-DSA-65.json")) as keyfile:
            mldsa_key = json.load(keyfile)

        jwk_set = PyJWKSet(keys=[rsa_key, mldsa_key])
        assert [k.key_type for k in jwk_set] == ["RSA"]

        with pytest.raises(PyJWKError, match="cryptography build with ML-DSA support"):
            PyJWK(mldsa_key)

    @mldsa_required
    @pytest.mark.parametrize("detection", ("is_supported", "probe"))
    def test_mldsa_disabled_when_backend_lacks_mldsa(self, detection: str) -> None:
        # cryptography >= 48 built against OpenSSL < 3.5 imports the mldsa
        # module fine but raises UnsupportedAlgorithm on first use. jwt must
        # detect this at import time, leave ML-DSA unregistered, and still
        # load the other keys of a JWKS that also holds an ML-DSA key. Runs in
        # a subprocess because the detection happens when jwt is imported.
        #
        # "is_supported" simulates cryptography >= 52, which reports support
        # through mldsa.is_supported(). "probe" simulates older versions,
        # where jwt falls back to building a key.
        script = textwrap.dedent(
            """
            import json, sys

            from cryptography.exceptions import UnsupportedAlgorithm
            from cryptography.hazmat.primitives.asymmetric import mldsa

            detection, rsa_path, mldsa_path = sys.argv[1:4]

            if detection == "is_supported":
                mldsa.is_supported = lambda: False
            else:
                if hasattr(mldsa, "is_supported"):
                    del mldsa.is_supported

                def unsupported(*args, **kwargs):
                    raise UnsupportedAlgorithm("ML-DSA is not supported")

                for cls in (
                    mldsa.MLDSA44PrivateKey,
                    mldsa.MLDSA65PrivateKey,
                    mldsa.MLDSA87PrivateKey,
                ):
                    cls.from_seed_bytes = classmethod(unsupported)

            import jwt
            from jwt.algorithms import get_default_algorithms, has_mldsa
            from jwt.exceptions import PyJWKError

            assert has_mldsa is False
            assert not any(a.startswith("ML-DSA") for a in get_default_algorithms())

            with open(rsa_path) as f:
                rsa_key = json.load(f)
            with open(mldsa_path) as f:
                mldsa_key = json.load(f)

            jwk_set = jwt.PyJWKSet([rsa_key, mldsa_key])
            assert [k.key_type for k in jwk_set] == ["RSA"], list(jwk_set)

            try:
                jwt.PyJWK(mldsa_key)
            except PyJWKError:
                pass
            else:
                raise AssertionError("PyJWK should raise PyJWKError")

            try:
                jwt.encode({}, "key", algorithm="ML-DSA-44")
            except NotImplementedError as e:
                assert "ML-DSA support" in str(e), e
            else:
                raise AssertionError("encode should raise NotImplementedError")
            """
        )
        result = subprocess.run(
            [
                sys.executable,
                "-c",
                script,
                detection,
                key_path("jwk_rsa_pub.json"),
                key_path("jwk_akp_key_ML-DSA-44.json"),
            ],
            capture_output=True,
            text=True,
        )
        assert result.returncode == 0, result.stderr

    @mldsa_required
    def test_mldsa_enabled_by_is_supported_without_probing(self) -> None:
        # When cryptography has mldsa.is_supported() (>= 52), jwt relies on it
        # and doesn't build a test key. Building one is made to fail here, so
        # ML-DSA can only end up enabled if is_supported() decided it. Runs in
        # a subprocess because the detection happens when jwt is imported.
        script = textwrap.dedent(
            """
            from cryptography.exceptions import UnsupportedAlgorithm
            from cryptography.hazmat.primitives.asymmetric import mldsa

            def unsupported(*args, **kwargs):
                raise UnsupportedAlgorithm("ML-DSA is not supported")

            mldsa.is_supported = lambda: True
            mldsa.MLDSA44PrivateKey.from_seed_bytes = classmethod(unsupported)

            from jwt.algorithms import get_default_algorithms, has_mldsa

            assert has_mldsa is True
            assert "ML-DSA-44" in get_default_algorithms()
            """
        )
        result = subprocess.run(
            [sys.executable, "-c", script], capture_output=True, text=True
        )
        assert result.returncode == 0, result.stderr

    @mldsa_required
    def test_akp_jwk_without_alg_raises_invalid_key(self) -> None:
        with open(key_path("jwk_akp_pub_ML-DSA-65.json")) as keyfile:
            key_data = json.load(keyfile)
        del key_data["alg"]
        with pytest.raises(InvalidKeyError, match='must specify "alg"'):
            PyJWK(key_data)

    @mldsa_required
    def test_akp_jwk_algorithm_override_mismatch_raises(self) -> None:
        with open(key_path("jwk_akp_pub_ML-DSA-65.json")) as keyfile:
            key_data = json.load(keyfile)
        with pytest.raises(InvalidKeyError, match="does not match AKP key alg"):
            PyJWK(key_data, algorithm="ML-DSA-44")

    @mldsa_required
    def test_akp_jwk_matching_algorithm_override_is_accepted(self) -> None:
        with open(key_path("jwk_akp_pub_ML-DSA-65.json")) as keyfile:
            key_data = json.load(keyfile)
        assert PyJWK(key_data, algorithm="ML-DSA-65").algorithm_name == "ML-DSA-65"
