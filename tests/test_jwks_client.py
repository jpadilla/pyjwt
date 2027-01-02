import contextlib
import copy
import http.client
import io
import json
import ssl
import threading
import time
from collections.abc import Iterator
from concurrent.futures import Future, ThreadPoolExecutor
from typing import Any, Optional, Union
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from unittest import mock
from urllib.error import HTTPError, URLError
from email.message import Message

import pytest

import jwt
from jwt import PyJWKClient
from jwt.jwks_client import _NoRedirectHandler
from jwt.api_jwk import PyJWK, PyJWKSet
from jwt.exceptions import (
    DecodeError,
    InvalidAlgorithmError,
    PyJWKClientConnectionError,
    PyJWKClientError,
    PyJWKSetError,
)
from jwt.jwk_set_cache import JWKSetCache

from .utils import crypto_required, key_path

RESPONSE_DATA_WITH_MATCHING_KID = {
    "keys": [
        {
            "alg": "RS256",
            "kty": "RSA",
            "use": "sig",
            "n": "0wtlJRY9-ru61LmOgieeI7_rD1oIna9QpBMAOWw8wTuoIhFQFwcIi7MFB7IEfelCPj08vkfLsuFtR8cG07EE4uvJ78bAqRjMsCvprWp4e2p7hqPnWcpRpDEyHjzirEJle1LPpjLLVaSWgkbrVaOD0lkWkP1T1TkrOset_Obh8BwtO-Ww-UfrEwxTyz1646AGkbT2nL8PX0trXrmira8GnrCkFUgTUS61GoTdb9bCJ19PLX9Gnxw7J0BtR0GubopXq8KlI0ThVql6ZtVGN2dvmrCPAVAZleM5TVB61m0VSXvGWaF6_GeOhbFoyWcyUmFvzWhBm8Q38vWgsSI7oHTkEw",
            "e": "AQAB",
            "kid": "NEE1QURBOTM4MzI5RkFDNTYxOTU1MDg2ODgwQ0UzMTk1QjYyRkRFQw",
            "x5t": "NEE1QURBOTM4MzI5RkFDNTYxOTU1MDg2ODgwQ0UzMTk1QjYyRkRFQw",
            "x5c": [
                "MIIDBzCCAe+gAwIBAgIJNtD9Ozi6j2jJMA0GCSqGSIb3DQEBCwUAMCExHzAdBgNVBAMTFmRldi04N2V2eDlydS5hdXRoMC5jb20wHhcNMTkwNjIwMTU0NDU4WhcNMzMwMjI2MTU0NDU4WjAhMR8wHQYDVQQDExZkZXYtODdldng5cnUuYXV0aDAuY29tMIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA0wtlJRY9+ru61LmOgieeI7/rD1oIna9QpBMAOWw8wTuoIhFQFwcIi7MFB7IEfelCPj08vkfLsuFtR8cG07EE4uvJ78bAqRjMsCvprWp4e2p7hqPnWcpRpDEyHjzirEJle1LPpjLLVaSWgkbrVaOD0lkWkP1T1TkrOset/Obh8BwtO+Ww+UfrEwxTyz1646AGkbT2nL8PX0trXrmira8GnrCkFUgTUS61GoTdb9bCJ19PLX9Gnxw7J0BtR0GubopXq8KlI0ThVql6ZtVGN2dvmrCPAVAZleM5TVB61m0VSXvGWaF6/GeOhbFoyWcyUmFvzWhBm8Q38vWgsSI7oHTkEwIDAQABo0IwQDAPBgNVHRMBAf8EBTADAQH/MB0GA1UdDgQWBBQlGXpmYaXFB7Q3eG69Uhjd4cFp/jAOBgNVHQ8BAf8EBAMCAoQwDQYJKoZIhvcNAQELBQADggEBAIzQOF/h4T5WWAdjhcIwdNS7hS2Deq+UxxkRv+uavj6O9mHLuRG1q5onvSFShjECXaYT6OGibn7Ufw/JSm3+86ZouMYjBEqGh4OvWRkwARy1YTWUVDGpT2HAwtIq3lfYvhe8P4VfZByp1N4lfn6X2NcJflG+Q+mfXNmRFyyft3Oq51PCZyyAkU7bTun9FmMOyBtmJvQjZ8RXgBLvu9nUcZB8yTVoeUEg4cLczQlli/OkiFXhWgrhVr8uF0/9klslMFXtm78iYSgR8/oC+k1pSNd1+ESSt7n6+JiAQ2Co+ZNKta7LTDGAjGjNDymyoCrZpeuYQwwnHYEHu/0khjAxhXo="
            ],
        }
    ]
}

RESPONSE_DATA_NO_MATCHING_KID = {
    "keys": [
        {
            "alg": "RS256",
            "kty": "RSA",
            "use": "sig",
            "n": "39SJ39VgrQ0qMNK74CaueUBlyYsUyuA7yWlHYZ-jAj6tlFKugEVUTBUVbhGF44uOr99iL_cwmr-srqQDEi-jFHdkS6WFkYyZ03oyyx5dtBMtzrXPieFipSGfQ5EGUGloaKDjL-Ry9tiLnysH2VVWZ5WDDN-DGHxuCOWWjiBNcTmGfnj5_NvRHNUh2iTLuiJpHbGcPzWc5-lc4r-_ehw9EFfp2XsxE9xvtbMZ4SouJCiv9xnrnhe2bdpWuu34hXZCrQwE8DjRY3UR8LjyMxHHPLzX2LWNMHjfN3nAZMteS-Ok11VYDFI-4qCCVGo_WesBCAeqCjPLRyZoV27x1YGsUQ",
            "e": "AQAB",
            "kid": "MLYHNMMhwCNXw9roHIILFsK4nLs=",
        }
    ]
}


def matching_key_with_kid(kid: str) -> dict[str, Any]:
    return {**RESPONSE_DATA_WITH_MATCHING_KID["keys"][0], "kid": kid}


@contextlib.contextmanager
def mocked_success_response(data: object) -> Iterator[mock.Mock]:
    with mock.patch("urllib.request.build_opener") as build_opener_mock:
        opener = mock.Mock()
        build_opener_mock.return_value = opener
        urlopen_mock = opener.open
        response = mock.Mock()
        response.__enter__ = mock.Mock(return_value=response)
        response.__exit__ = mock.Mock()
        response.read.side_effect = [json.dumps(data)]
        urlopen_mock.return_value = response
        yield urlopen_mock


@contextlib.contextmanager
def mocked_failed_response() -> Iterator[mock.Mock]:
    with mock.patch("urllib.request.build_opener") as build_opener_mock:
        opener = mock.Mock()
        build_opener_mock.return_value = opener
        urlopen_mock = opener.open
        urlopen_mock.side_effect = URLError("Fail to process the request.")
        yield urlopen_mock


@contextlib.contextmanager
def mocked_first_call_wrong_kid_second_call_correct_kid(
    response_data_one: object, response_data_two: object
) -> Iterator[mock.Mock]:
    with mock.patch("urllib.request.build_opener") as build_opener_mock:
        opener = mock.Mock()
        build_opener_mock.return_value = opener
        urlopen_mock = opener.open
        response = mock.Mock()
        response.__enter__ = mock.Mock(return_value=response)
        response.__exit__ = mock.Mock()
        response.read.side_effect = [
            json.dumps(response_data_one),
            json.dumps(response_data_two),
        ]
        urlopen_mock.return_value = response
        yield urlopen_mock


@contextlib.contextmanager
def mocked_timeout() -> Iterator[mock.Mock]:
    with mock.patch("urllib.request.build_opener") as build_opener_mock:
        opener = mock.Mock()
        build_opener_mock.return_value = opener
        urlopen_mock = opener.open
        urlopen_mock.side_effect = TimeoutError("timed out")
        yield urlopen_mock


@contextlib.contextmanager
def mocked_incomplete_read_response() -> Iterator[mock.Mock]:
    # The connection drops partway through the body, which surfaces as
    # http.client.IncompleteRead when json.load() reads the response.
    with mock.patch("urllib.request.build_opener") as build_opener_mock:
        opener = mock.Mock()
        build_opener_mock.return_value = opener
        urlopen_mock = opener.open
        response = mock.Mock()
        response.__enter__ = mock.Mock(return_value=response)
        # A truthy __exit__ return value tells the `with` statement to
        # suppress whatever exception was raised in its body, which would
        # hide the IncompleteRead below before fetch_data() ever sees it.
        response.__exit__ = mock.Mock(return_value=False)
        response.read.side_effect = http.client.IncompleteRead(partial=b"", expected=1)
        urlopen_mock.return_value = response
        yield urlopen_mock


@contextlib.contextmanager
def mocked_non_json_response(body: bytes) -> Iterator[mock.Mock]:
    with mock.patch("urllib.request.build_opener") as build_opener_mock:
        opener = mock.Mock()
        build_opener_mock.return_value = opener
        urlopen_mock = opener.open
        response = mock.Mock()
        response.__enter__ = mock.Mock(return_value=response)
        # Let exceptions raised while parsing the body propagate.
        response.__exit__ = mock.Mock(return_value=False)
        response.read.side_effect = [body]
        urlopen_mock.return_value = response
        yield urlopen_mock


@contextlib.contextmanager
def mocked_connection_reset_response() -> Iterator[mock.Mock]:
    # The server resets the connection while the body is being read. urllib
    # only wraps errors raised while opening the URL in URLError, so this
    # surfaces as a bare ConnectionResetError when json.load() reads it.
    with mock.patch("urllib.request.build_opener") as build_opener_mock:
        opener = mock.Mock()
        build_opener_mock.return_value = opener
        urlopen_mock = opener.open
        response = mock.Mock()
        response.__enter__ = mock.Mock(return_value=response)
        response.__exit__ = mock.Mock(return_value=False)
        response.read.side_effect = ConnectionResetError(54, "Connection reset by peer")
        urlopen_mock.return_value = response
        yield urlopen_mock


@contextlib.contextmanager
def mocked_http_error_response() -> Iterator[tuple[mock.Mock, HTTPError]]:
    with mock.patch("urllib.request.build_opener") as build_opener_mock:
        opener = mock.Mock()
        build_opener_mock.return_value = opener
        urlopen_mock = opener.open
        http_error = HTTPError(
            url="https://example.com",
            code=401,
            msg="Unauthorized",
            hdrs=Message(),
            fp=io.BytesIO(b""),
        )
        urlopen_mock.side_effect = http_error
        yield urlopen_mock, http_error


@crypto_required
class TestPyJWKClient:
    def test_fetch_data_rejects_redirect_without_contacting_destination(self) -> None:
        destination_requests = 0

        class RedirectHandler(BaseHTTPRequestHandler):
            def do_GET(self) -> None:  # noqa: N802 - stdlib handler API
                nonlocal destination_requests
                if self.path == "/start":
                    self.send_response(302)
                    self.send_header("Location", f"{base_url}/destination")
                    self.end_headers()
                else:
                    destination_requests += 1
                    self.send_response(200)
                    self.end_headers()

            def log_message(self, _format: str, *args: object) -> None:
                return

        server = ThreadingHTTPServer(("127.0.0.1", 0), RedirectHandler)
        base_url = f"http://127.0.0.1:{server.server_port}"
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            client = PyJWKClient(
                f"{base_url}/start", headers={"Authorization": "secret"}
            )
            with pytest.raises(PyJWKClientConnectionError):
                client.fetch_data()
            assert destination_requests == 0
        finally:
            server.shutdown()
            server.server_close()
            thread.join()

    def test_redirect_handler_does_not_follow_redirects(self) -> None:
        handler = _NoRedirectHandler()

        assert (
            handler.redirect_request(
                mock.Mock(), mock.Mock(), 302, "Found", {}, "https://other.test"
            )
            is None
        )

    def test_fetch_data_forwards_headers_to_correct_url(self) -> None:
        url = "https://dev-87evx9ru.auth0.com/.well-known/jwks.json"

        with mocked_success_response(RESPONSE_DATA_WITH_MATCHING_KID) as mock_request:
            custom_headers = {"User-agent": "my-custom-agent"}
            jwks_client = PyJWKClient(url, headers=custom_headers)
            jwk_set = jwks_client.get_jwk_set()
            request_params = mock_request.call_args[0][0]
            assert request_params.full_url == url
            assert request_params.headers == custom_headers

        assert len(jwk_set.keys) == 1

    def test_get_jwk_set(self) -> None:
        url = "https://dev-87evx9ru.auth0.com/.well-known/jwks.json"

        with mocked_success_response(RESPONSE_DATA_WITH_MATCHING_KID):
            jwks_client = PyJWKClient(url)
            jwk_set = jwks_client.get_jwk_set()

        assert len(jwk_set.keys) == 1

    def test_get_signing_keys(self) -> None:
        url = "https://dev-87evx9ru.auth0.com/.well-known/jwks.json"

        with mocked_success_response(RESPONSE_DATA_WITH_MATCHING_KID):
            jwks_client = PyJWKClient(url)
            signing_keys = jwks_client.get_signing_keys()

        assert len(signing_keys) == 1
        assert isinstance(signing_keys[0], PyJWK)

    def test_get_signing_keys_if_no_use_provided(self) -> None:
        url = "https://dev-87evx9ru.auth0.com/.well-known/jwks.json"

        mocked_key = RESPONSE_DATA_WITH_MATCHING_KID["keys"][0].copy()
        del mocked_key["use"]
        response = {"keys": [mocked_key]}

        with mocked_success_response(response):
            jwks_client = PyJWKClient(url)
            signing_keys = jwks_client.get_signing_keys()

        assert len(signing_keys) == 1
        assert isinstance(signing_keys[0], PyJWK)

    def test_get_signing_keys_raises_if_none_found(self) -> None:
        url = "https://dev-87evx9ru.auth0.com/.well-known/jwks.json"

        mocked_key = RESPONSE_DATA_WITH_MATCHING_KID["keys"][0].copy()
        mocked_key["use"] = "enc"
        response = {"keys": [mocked_key]}
        with mocked_success_response(response):
            jwks_client = PyJWKClient(url)

            with pytest.raises(PyJWKClientError) as exc:
                jwks_client.get_signing_keys()

        assert "The JWKS endpoint did not contain any signing keys" in str(exc.value)

    def test_get_signing_key(self) -> None:
        url = "https://dev-87evx9ru.auth0.com/.well-known/jwks.json"
        kid = "NEE1QURBOTM4MzI5RkFDNTYxOTU1MDg2ODgwQ0UzMTk1QjYyRkRFQw"

        with mocked_success_response(RESPONSE_DATA_WITH_MATCHING_KID):
            jwks_client = PyJWKClient(url)
            signing_key = jwks_client.get_signing_key(kid)

        assert isinstance(signing_key, PyJWK)
        assert signing_key.key_type == "RSA"
        assert signing_key.key_id == kid
        assert signing_key.public_key_use == "sig"

    def test_get_signing_key_caches_result(self) -> None:
        url = "https://dev-87evx9ru.auth0.com/.well-known/jwks.json"
        kid = "NEE1QURBOTM4MzI5RkFDNTYxOTU1MDg2ODgwQ0UzMTk1QjYyRkRFQw"

        jwks_client = PyJWKClient(url, cache_keys=True)

        with mocked_success_response(RESPONSE_DATA_WITH_MATCHING_KID):
            jwks_client.get_signing_key(kid)

        # mocked_response does not allow urllib.request.urlopen to be called twice
        # so a second mock is needed
        with mocked_success_response(RESPONSE_DATA_WITH_MATCHING_KID) as repeated_call:
            jwks_client.get_signing_key(kid)

        assert repeated_call.call_count == 0

    def test_get_signing_key_does_not_cache_opt_out(self) -> None:
        url = "https://dev-87evx9ru.auth0.com/.well-known/jwks.json"
        kid = "NEE1QURBOTM4MzI5RkFDNTYxOTU1MDg2ODgwQ0UzMTk1QjYyRkRFQw"

        jwks_client = PyJWKClient(url, cache_jwk_set=False)

        with mocked_success_response(RESPONSE_DATA_WITH_MATCHING_KID):
            jwks_client.get_signing_key(kid)

        # mocked_response does not allow urllib.request.urlopen to be called twice
        # so a second mock is needed
        with mocked_success_response(RESPONSE_DATA_WITH_MATCHING_KID) as repeated_call:
            jwks_client.get_signing_key(kid)

        assert repeated_call.call_count == 1

    def test_get_signing_key_from_jwt(self) -> None:
        token = "eyJ0eXAiOiJKV1QiLCJhbGciOiJSUzI1NiIsImtpZCI6Ik5FRTFRVVJCT1RNNE16STVSa0ZETlRZeE9UVTFNRGcyT0Rnd1EwVXpNVGsxUWpZeVJrUkZRdyJ9.eyJpc3MiOiJodHRwczovL2Rldi04N2V2eDlydS5hdXRoMC5jb20vIiwic3ViIjoiYVc0Q2NhNzl4UmVMV1V6MGFFMkg2a0QwTzNjWEJWdENAY2xpZW50cyIsImF1ZCI6Imh0dHBzOi8vZXhwZW5zZXMtYXBpIiwiaWF0IjoxNTcyMDA2OTU0LCJleHAiOjE1NzIwMDY5NjQsImF6cCI6ImFXNENjYTc5eFJlTFdVejBhRTJINmtEME8zY1hCVnRDIiwiZ3R5IjoiY2xpZW50LWNyZWRlbnRpYWxzIn0.PUxE7xn52aTCohGiWoSdMBZGiYAHwE5FYie0Y1qUT68IHSTXwXVd6hn02HTah6epvHHVKA2FqcFZ4GGv5VTHEvYpeggiiZMgbxFrmTEY0csL6VNkX1eaJGcuehwQCRBKRLL3zKmA5IKGy5GeUnIbpPHLHDxr-GXvgFzsdsyWlVQvPX2xjeaQ217r2PtxDeqjlf66UYl6oY6AqNS8DH3iryCvIfCcybRZkc_hdy-6ZMoKT6Piijvk_aXdm7-QQqKJFHLuEqrVSOuBqqiNfVrG27QzAPuPOxvfXTVLXL2jek5meH6n-VWgrBdoMFH93QEszEDowDAEhQPHVs0xj7SIzA"
        url = "https://dev-87evx9ru.auth0.com/.well-known/jwks.json"

        with mocked_success_response(RESPONSE_DATA_WITH_MATCHING_KID):
            jwks_client = PyJWKClient(url)
            signing_key = jwks_client.get_signing_key_from_jwt(token)

        data = jwt.decode(
            token,
            signing_key,
            algorithms=["RS256"],
            audience="https://expenses-api",
            options={"verify_exp": False},
        )

        assert data == {
            "iss": "https://dev-87evx9ru.auth0.com/",
            "sub": "aW4Cca79xReLWUz0aE2H6kD0O3cXBVtC@clients",
            "aud": "https://expenses-api",
            "iat": 1572006954,
            "exp": 1572006964,
            "azp": "aW4Cca79xReLWUz0aE2H6kD0O3cXBVtC",
            "gty": "client-credentials",
        }

    def test_get_signing_key_from_jwt_rejects_payload_recursion_error(self) -> None:
        token = "eyJhbGciOiJSUzI1NiIsImtpZCI6InRlc3Qta2V5In0.e30."

        with mocked_success_response(RESPONSE_DATA_WITH_MATCHING_KID) as open_mock:
            jwks_client = PyJWKClient("https://example.test/.well-known/jwks.json")
            with mock.patch(
                "jwt.api_jwt.json.loads",
                side_effect=[
                    {"alg": "RS256", "kid": "test-key"},
                    RecursionError(),
                ],
            ):
                with pytest.raises(DecodeError, match="Invalid payload") as exc:
                    jwks_client.get_signing_key_from_jwt(token)

        assert isinstance(exc.value.__cause__, RecursionError)
        assert open_mock.call_count == 0

    def test_get_jwk_set_caches_result(self) -> None:
        url = "https://dev-87evx9ru.auth0.com/.well-known/jwks.json"

        jwks_client = PyJWKClient(url)
        assert jwks_client.jwk_set_cache is not None

        with mocked_success_response(RESPONSE_DATA_WITH_MATCHING_KID):
            jwks_client.get_jwk_set()

        # mocked_response does not allow urllib.request.urlopen to be called twice
        # so a second mock is needed
        with mocked_success_response(RESPONSE_DATA_WITH_MATCHING_KID) as repeated_call:
            jwks_client.get_jwk_set()

        assert repeated_call.call_count == 0

    def test_get_jwk_set_returns_pyjwkset_cached_by_the_client(self) -> None:
        # Regression for #914: whatever the client itself stores in the JWK
        # Set cache must be readable back out of it on the next call.
        url = "https://dev-87evx9ru.auth0.com/.well-known/jwks.json"

        jwks_client = PyJWKClient(url)
        with mocked_success_response(RESPONSE_DATA_WITH_MATCHING_KID):
            first = jwks_client.get_jwk_set()

        with mocked_success_response(RESPONSE_DATA_WITH_MATCHING_KID) as repeated_call:
            second = jwks_client.get_jwk_set()

        assert repeated_call.call_count == 0
        assert isinstance(second, PyJWKSet)
        assert [key.key_id for key in second.keys] == [key.key_id for key in first.keys]

    def test_get_jwk_set_accepts_externally_cached_pyjwkset(self) -> None:
        # Regression for #914: `JWKSetCache.put()` documents `PyJWKSet` as the
        # cached value, so callers may pre-populate the cache with one to skip
        # the network round-trip. Reading it back used to raise
        # PyJWKClientError("The JWKS endpoint did not return a JSON object").
        url = "https://dev-87evx9ru.auth0.com/.well-known/jwks.json"
        kid = "NEE1QURBOTM4MzI5RkFDNTYxOTU1MDg2ODgwQ0UzMTk1QjYyRkRFQw"

        jwks_client = PyJWKClient(url)
        assert jwks_client.jwk_set_cache is not None
        jwks_client.jwk_set_cache.put(
            PyJWKSet.from_dict(RESPONSE_DATA_WITH_MATCHING_KID)
        )

        with mocked_success_response(RESPONSE_DATA_WITH_MATCHING_KID) as call:
            jwk_set = jwks_client.get_jwk_set()

        assert call.call_count == 0
        assert isinstance(jwk_set, PyJWKSet)
        assert jwk_set[kid].key_id == kid

    def test_client_caches_the_parsed_jwk_set(self) -> None:
        # The cache stores the parsed `PyJWKSet`, not the raw payload, so
        # every cache hit is served without re-parsing each key.
        url = "https://dev-87evx9ru.auth0.com/.well-known/jwks.json"

        jwks_client = PyJWKClient(url)
        with mocked_success_response(RESPONSE_DATA_WITH_MATCHING_KID):
            jwks_client.get_jwk_set()

        assert jwks_client.jwk_set_cache is not None
        assert isinstance(jwks_client.jwk_set_cache.get(), PyJWKSet)

    def test_get_jwk_set_reuses_the_cached_instance(self) -> None:
        url = "https://dev-87evx9ru.auth0.com/.well-known/jwks.json"

        jwks_client = PyJWKClient(url)
        with mocked_success_response(RESPONSE_DATA_WITH_MATCHING_KID):
            first = jwks_client.get_jwk_set()

        assert jwks_client.jwk_set_cache is not None
        assert jwks_client.jwk_set_cache.get() is first

        with mocked_success_response(RESPONSE_DATA_WITH_MATCHING_KID) as repeated_call:
            second = jwks_client.get_jwk_set()

        assert second is first
        assert repeated_call.call_count == 0

    def test_fetch_data_override_result_is_cached(self) -> None:
        # A subclass may filter or transform `fetch_data()`'s result. That
        # final value has to be what later cache hits serve, otherwise a key
        # the subclass removed reappears on the second call.
        url = "https://dev-87evx9ru.auth0.com/.well-known/jwks.json"
        dropped = "SECOND-KEY-KID"

        two_keys = copy.deepcopy(RESPONSE_DATA_WITH_MATCHING_KID)
        second_key = copy.deepcopy(two_keys["keys"][0])
        second_key["kid"] = dropped
        two_keys["keys"].append(second_key)

        class FilteringClient(PyJWKClient):
            def fetch_data(self) -> Any:
                data = super().fetch_data()
                return {"keys": [k for k in data["keys"] if k["kid"] != dropped]}

        jwks_client = FilteringClient(url)
        with mocked_success_response(two_keys):
            first = [key.key_id for key in jwks_client.get_jwk_set().keys]

        # No second mock: a cache hit must not reach the network.
        second = [key.key_id for key in jwks_client.get_jwk_set().keys]

        assert dropped not in first
        assert second == first

    @pytest.mark.parametrize("cache_keys", [False, True])
    @pytest.mark.parametrize(
        ("rejection", "error"),
        [
            ("filters out every key", PyJWKSetError),
            ("raises", PyJWKClientError),
            ("returns a non-object", PyJWKClientError),
        ],
    )
    def test_fetch_data_override_rejection_is_not_undone_by_the_cache(
        self, rejection: str, error: type[Exception], cache_keys: bool
    ) -> None:
        # When a `fetch_data()` override raises, or returns something that
        # isn't a usable key set, the lookup fails. The payload the override
        # received from the endpoint must not be cached either, or the next
        # lookup is served the key the override refused.
        url = "https://dev-87evx9ru.auth0.com/.well-known/jwks.json"
        kid = "NEE1QURBOTM4MzI5RkFDNTYxOTU1MDg2ODgwQ0UzMTk1QjYyRkRFQw"

        class RejectingClient(PyJWKClient):
            def fetch_data(self) -> Any:
                data = super().fetch_data()
                if rejection == "filters out every key":
                    return {"keys": [k for k in data["keys"] if k["kid"] != kid]}
                if rejection == "raises":
                    raise PyJWKClientError("Refusing the fetched key set")
                return [data]

        jwks_client = RejectingClient(url, cache_keys=cache_keys)
        for _ in range(2):
            with mocked_success_response(RESPONSE_DATA_WITH_MATCHING_KID) as call:
                with pytest.raises(error):
                    jwks_client.get_signing_key(kid)
            # Every lookup goes back through the override.
            assert call.call_count == 1

        assert jwks_client.jwk_set_cache is not None
        assert jwks_client.jwk_set_cache.get() is None

    def test_fetch_data_override_rejecting_a_refresh_keeps_the_cached_set(
        self,
    ) -> None:
        # A lookup for a `kid` that isn't cached forces a refresh. When the
        # `fetch_data()` override rejects what the refresh fetched, the key
        # set cached before it stays: later lookups are neither served the
        # rejected payload nor left with an empty cache.
        url = "https://dev-87evx9ru.auth0.com/.well-known/jwks.json"
        kid = "NEE1QURBOTM4MzI5RkFDNTYxOTU1MDg2ODgwQ0UzMTk1QjYyRkRFQw"
        excluded = "EXCLUDED-KEY-KID"

        class FilteringClient(PyJWKClient):
            def fetch_data(self) -> Any:
                data = super().fetch_data()
                return {"keys": [k for k in data["keys"] if k["kid"] != excluded]}

        jwks_client = FilteringClient(url, cooldown_duration=0)
        with mocked_success_response(RESPONSE_DATA_WITH_MATCHING_KID):
            cached = jwks_client.get_jwk_set()

        # The endpoint now publishes only the excluded key, so the filtered
        # refresh is empty.
        only_excluded = {"keys": [matching_key_with_kid(excluded)]}
        for _ in range(2):
            with mocked_success_response(only_excluded) as call:
                with pytest.raises(PyJWKSetError):
                    jwks_client.get_signing_key(excluded)
            assert call.call_count == 1

        assert jwks_client.jwk_set_cache is not None
        assert jwks_client.jwk_set_cache.get() is cached
        with mocked_success_response(RESPONSE_DATA_WITH_MATCHING_KID) as call:
            assert jwks_client.get_signing_key(kid).key_id == kid
        assert call.call_count == 0

    def test_fetch_data_override_payload_is_not_cached_while_it_runs(self) -> None:
        # While a `fetch_data()` override is still running, the cache keeps
        # what it held before the fetch, not the unfiltered payload the
        # override is about to filter.
        url = "https://dev-87evx9ru.auth0.com/.well-known/jwks.json"
        dropped = "SECOND-KEY-KID"
        two_keys = {
            "keys": [
                *RESPONSE_DATA_WITH_MATCHING_KID["keys"],
                matching_key_with_kid(dropped),
            ]
        }
        seen: list[object] = []

        class FilteringClient(PyJWKClient):
            def fetch_data(self) -> Any:
                data = super().fetch_data()
                assert self.jwk_set_cache is not None
                seen.append(self.jwk_set_cache.get())
                return {"keys": [k for k in data["keys"] if k["kid"] != dropped]}

        jwks_client = FilteringClient(url)
        with mocked_success_response(two_keys):
            first = jwks_client.get_jwk_set()
        with mocked_success_response(two_keys):
            jwks_client.get_jwk_set(refresh=True)

        assert len(seen) == 2
        assert seen[0] is None
        assert seen[1] is first

    @pytest.mark.parametrize(
        "override", ["subclass", "instance attribute", "reentrant property"]
    )
    def test_fetch_data_override_filtered_key_is_never_cached(
        self, override: str
    ) -> None:
        # However the filtering `fetch_data` is installed, the key it drops
        # never reaches the cache, whether the client looks keys up or the
        # override is called directly. The property resolves to the base
        # method again while the filter calls it.
        url = "https://dev-87evx9ru.auth0.com/.well-known/jwks.json"
        kid = "NEE1QURBOTM4MzI5RkFDNTYxOTU1MDg2ODgwQ0UzMTk1QjYyRkRFQw"

        def without_kid(data: Any) -> dict[str, Any]:
            return {"keys": [k for k in data["keys"] if k["kid"] != kid]}

        class SubclassClient(PyJWKClient):
            def fetch_data(self) -> Any:
                return without_kid(super().fetch_data())

        class PropertyClient(PyJWKClient):
            filtering = False

            @property
            def fetch_data(self) -> Any:
                return super().fetch_data if self.filtering else self.filter_keys

            def filter_keys(self) -> Any:
                self.filtering = True
                try:
                    return without_kid(self.fetch_data())
                finally:
                    self.filtering = False

        jwks_client: PyJWKClient
        if override == "subclass":
            jwks_client = SubclassClient(url)
        elif override == "reentrant property":
            jwks_client = PropertyClient(url)
        else:
            jwks_client = PyJWKClient(url)
            fetch_from_endpoint = jwks_client.fetch_data
            jwks_client.fetch_data = lambda: without_kid(  # type: ignore[method-assign]
                fetch_from_endpoint()
            )

        with mocked_success_response(RESPONSE_DATA_WITH_MATCHING_KID):
            assert jwks_client.fetch_data() == {"keys": []}
        assert jwks_client.jwk_set_cache is not None
        assert jwks_client.jwk_set_cache.get() is None

        for _ in range(2):
            with mocked_success_response(RESPONSE_DATA_WITH_MATCHING_KID) as call:
                with pytest.raises(PyJWKSetError):
                    jwks_client.get_signing_key(kid)
            assert call.call_count == 1
        assert jwks_client.jwk_set_cache.get() is None

    def test_fetch_data_override_calling_super_starts_the_refresh_cooldown(
        self,
    ) -> None:
        # A key set fetched through an override's `super().fetch_data()` and
        # cached by `get_jwk_set()` starts the refresh cooldown like any
        # other, so a lookup for an unknown `kid` right after it doesn't
        # refresh the key set.
        url = "https://dev-87evx9ru.auth0.com/.well-known/jwks.json"
        kid = "NEE1QURBOTM4MzI5RkFDNTYxOTU1MDg2ODgwQ0UzMTk1QjYyRkRFQw"

        class PassThroughClient(PyJWKClient):
            def fetch_data(self) -> Any:
                return super().fetch_data()

        jwks_client = PassThroughClient(url, cooldown_duration=300)
        with mocked_success_response(RESPONSE_DATA_WITH_MATCHING_KID) as call:
            assert jwks_client.get_signing_key(kid).key_id == kid
        assert call.call_count == 1

        with mocked_success_response(RESPONSE_DATA_WITH_MATCHING_KID) as call:
            with pytest.raises(PyJWKClientError, match="Unable to find"):
                jwks_client.get_signing_key("UNKNOWN-KID")
        assert call.call_count == 0

    def test_fetch_data_override_rejection_without_jwk_set_cache(self) -> None:
        # Without the JWK Set cache, every lookup fetches and runs the
        # override, so a key set the override refuses is refused every time.
        url = "https://dev-87evx9ru.auth0.com/.well-known/jwks.json"
        kid = "NEE1QURBOTM4MzI5RkFDNTYxOTU1MDg2ODgwQ0UzMTk1QjYyRkRFQw"

        class RejectingClient(PyJWKClient):
            def fetch_data(self) -> Any:
                super().fetch_data()
                raise PyJWKClientError("Refusing the fetched key set")

        jwks_client = RejectingClient(url, cache_jwk_set=False)
        for _ in range(2):
            with mocked_success_response(RESPONSE_DATA_WITH_MATCHING_KID) as call:
                with pytest.raises(PyJWKClientError, match="Refusing"):
                    jwks_client.get_signing_key(kid)
            assert call.call_count == 1

    def test_get_jwk_set_is_the_only_jwk_set_cache_writer(self) -> None:
        # `fetch_data()` returns the response without caching it. Only
        # `get_jwk_set()` writes the cache, with the key set it parsed, so
        # `get_jwk_set(refresh=True)` is how to warm the cache.
        url = "https://dev-87evx9ru.auth0.com/.well-known/jwks.json"
        kid = "NEE1QURBOTM4MzI5RkFDNTYxOTU1MDg2ODgwQ0UzMTk1QjYyRkRFQw"
        puts: list[object] = []

        class RecordingCache(JWKSetCache):
            def put(self, jwk_set: Optional[Union[PyJWKSet, dict[str, Any]]]) -> None:
                puts.append(jwk_set)
                super().put(jwk_set)

        jwks_client = PyJWKClient(url)
        jwks_client.jwk_set_cache = RecordingCache(300)
        with mocked_success_response(RESPONSE_DATA_WITH_MATCHING_KID):
            assert jwks_client.fetch_data() == RESPONSE_DATA_WITH_MATCHING_KID
        assert puts == []
        assert jwks_client.jwk_set_cache.get() is None

        with mocked_success_response(RESPONSE_DATA_WITH_MATCHING_KID) as call:
            jwk_set = jwks_client.get_jwk_set(refresh=True)
        assert call.call_count == 1
        assert puts == [jwk_set]

        with mocked_success_response(RESPONSE_DATA_WITH_MATCHING_KID) as call:
            assert jwks_client.get_signing_key(kid).key_id == kid
        assert call.call_count == 0

    def test_fetch_data_rejects_a_set_without_usable_keys(self) -> None:
        # With the JWK Set cache enabled, `fetch_data()` raises
        # PyJWKSetError for a response without usable keys and caches
        # nothing. Without the cache it returns the response as-is.
        url = "https://dev-87evx9ru.auth0.com/.well-known/jwks.json"
        no_keys: dict[str, list[object]] = {"keys": []}

        jwks_client = PyJWKClient(url)
        for _ in range(2):
            with mocked_success_response(no_keys):
                with pytest.raises(PyJWKSetError):
                    jwks_client.fetch_data()
            with mocked_success_response(no_keys):
                with pytest.raises(PyJWKSetError):
                    jwks_client.get_jwk_set()
        assert jwks_client.jwk_set_cache is not None
        assert jwks_client.jwk_set_cache.get() is None

        uncached_client = PyJWKClient(url, cache_jwk_set=False)
        with mocked_success_response(no_keys):
            assert uncached_client.fetch_data() == no_keys

    @pytest.mark.parametrize("response", [{}, {"error": "temporarily_unavailable"}])
    def test_fetch_data_override_gets_jwk_set_error_for_a_malformed_response(
        self, response: dict[str, Any]
    ) -> None:
        # An override that reads `data["keys"]` from `super().fetch_data()`
        # gets PyJWKSetError for a response without a key list, not a
        # KeyError from its own code.
        url = "https://dev-87evx9ru.auth0.com/.well-known/jwks.json"
        kid = "NEE1QURBOTM4MzI5RkFDNTYxOTU1MDg2ODgwQ0UzMTk1QjYyRkRFQw"

        class FilteringClient(PyJWKClient):
            def fetch_data(self) -> Any:
                data = super().fetch_data()
                return {"keys": [k for k in data["keys"] if k["kid"] == kid]}

        jwks_client = FilteringClient(url)
        with mocked_success_response(response):
            with pytest.raises(PyJWKSetError):
                jwks_client.get_signing_key(kid)

    def test_rejected_refresh_does_not_start_the_refresh_cooldown(self) -> None:
        # A forced refresh that fetches a key set without usable keys isn't
        # cached, so it doesn't start the cooldown either: once the endpoint
        # publishes the rotated key, the next lookup refreshes and finds it.
        url = "https://dev-87evx9ru.auth0.com/.well-known/jwks.json"
        rotated = "ROTATED-KEY-KID"

        jwks_client = PyJWKClient(url, cooldown_duration=0.05)
        with mocked_success_response(RESPONSE_DATA_WITH_MATCHING_KID):
            jwks_client.get_jwk_set()
        time.sleep(0.1)

        with mocked_success_response({"keys": []}) as call:
            with pytest.raises(PyJWKSetError):
                jwks_client.get_signing_key(rotated)
        assert call.call_count == 1

        with mocked_success_response(
            {"keys": [matching_key_with_kid(rotated)]}
        ) as call:
            assert jwks_client.get_signing_key(rotated).key_id == rotated
        assert call.call_count == 1

    def test_direct_fetch_data_does_not_start_the_refresh_cooldown(self) -> None:
        # Calling `fetch_data()` directly doesn't update the cache, so it
        # doesn't start the refresh cooldown: a lookup for a `kid` the
        # cached key set lacks still refreshes and finds it.
        url = "https://dev-87evx9ru.auth0.com/.well-known/jwks.json"
        rotated = "ROTATED-KEY-KID"
        rotated_set = {"keys": [matching_key_with_kid(rotated)]}

        jwks_client = PyJWKClient(url, cooldown_duration=0.05)
        with mocked_success_response(RESPONSE_DATA_WITH_MATCHING_KID):
            jwks_client.get_jwk_set()
        time.sleep(0.1)

        with mocked_success_response(rotated_set):
            jwks_client.fetch_data()
        with mocked_success_response(rotated_set) as call:
            assert jwks_client.get_signing_key(rotated).key_id == rotated
        assert call.call_count == 1

    def test_cache_put_rejects_a_value_that_is_not_a_jwk_set(self) -> None:
        cache = JWKSetCache(300)

        with pytest.raises(PyJWKSetError, match="Invalid JWK Set value"):
            cache.put("not a jwk set")  # type: ignore[arg-type]

    def test_cache_put_none_clears_the_cache(self) -> None:
        cache = JWKSetCache(300)
        cache.put(RESPONSE_DATA_WITH_MATCHING_KID)
        assert cache.get() is not None

        cache.put(None)

        assert cache.get() is None

    def test_get_jwk_set_raises_when_endpoint_does_not_return_an_object(self) -> None:
        url = "https://dev-87evx9ru.auth0.com/.well-known/jwks.json"

        jwks_client = PyJWKClient(url)
        with mocked_success_response([{"kty": "RSA"}]):
            with pytest.raises(PyJWKClientError, match="did not return a JSON object"):
                jwks_client.get_jwk_set()

    @pytest.mark.parametrize(
        "body",
        [
            b"<html><body>Service Unavailable</body></html>",
            b"",
            b'{"keys": "\xff"}',
        ],
    )
    def test_get_jwk_set_raises_when_endpoint_does_not_return_json(
        self, body: bytes
    ) -> None:
        url = "https://dev-87evx9ru.auth0.com/.well-known/jwks.json"

        jwks_client = PyJWKClient(url)
        with mocked_non_json_response(body):
            with pytest.raises(
                PyJWKClientError, match="did not return a JSON object"
            ) as exc:
                jwks_client.get_jwk_set()

        assert isinstance(exc.value.__cause__, ValueError)

    def test_get_jwt_set_cache_expired_result(self) -> None:
        url = "https://dev-87evx9ru.auth0.com/.well-known/jwks.json"

        jwks_client = PyJWKClient(url, lifespan=1)
        with mocked_success_response(RESPONSE_DATA_WITH_MATCHING_KID):
            jwks_client.get_jwk_set()

        time.sleep(2)

        # mocked_response does not allow urllib.request.urlopen to be called twice
        # so a second mock is needed
        with mocked_success_response(RESPONSE_DATA_WITH_MATCHING_KID) as repeated_call:
            jwks_client.get_jwk_set()

        assert repeated_call.call_count == 1

    def test_get_jwt_set_cache_disabled(self) -> None:
        url = "https://dev-87evx9ru.auth0.com/.well-known/jwks.json"

        jwks_client = PyJWKClient(url, cache_jwk_set=False)
        assert jwks_client.jwk_set_cache is None

        with mocked_success_response(RESPONSE_DATA_WITH_MATCHING_KID):
            jwks_client.get_jwk_set()

        assert jwks_client.jwk_set_cache is None

        time.sleep(2)

        # mocked_response does not allow urllib.request.urlopen to be called twice
        # so a second mock is needed
        with mocked_success_response(RESPONSE_DATA_WITH_MATCHING_KID) as repeated_call:
            jwks_client.get_jwk_set()

        assert repeated_call.call_count == 1

    def test_get_jwt_set_failed_refresh_preserves_cached_jwks(self) -> None:
        # Regression: a transient fetch failure used to clear the cache via
        # the previous `finally: put(jwk_set=None)` pattern, turning one bad
        # request from the JWKS endpoint into application-wide auth failure.
        # The cache must survive.
        url = "https://dev-87evx9ru.auth0.com/.well-known/jwks.json"

        jwks_client = PyJWKClient(url)
        with mocked_success_response(RESPONSE_DATA_WITH_MATCHING_KID):
            jwks_client.get_jwk_set()

        assert jwks_client.jwk_set_cache is not None
        assert jwks_client.jwk_set_cache.get() is not None

        with pytest.raises(PyJWKClientError):
            with mocked_failed_response():
                jwks_client.get_jwk_set(refresh=True)

        cached = jwks_client.jwk_set_cache.get()
        assert cached is not None
        # Subsequent reads still serve from cache without another fetch.
        with mocked_success_response(RESPONSE_DATA_WITH_MATCHING_KID) as call:
            jwks_client.get_jwk_set()
        assert call.call_count == 0

    def test_failed_request_should_raise_connection_error(self) -> None:
        token = "eyJ0eXAiOiJKV1QiLCJhbGciOiJSUzI1NiIsImtpZCI6Ik5FRTFRVVJCT1RNNE16STVSa0ZETlRZeE9UVTFNRGcyT0Rnd1EwVXpNVGsxUWpZeVJrUkZRdyJ9.eyJpc3MiOiJodHRwczovL2Rldi04N2V2eDlydS5hdXRoMC5jb20vIiwic3ViIjoiYVc0Q2NhNzl4UmVMV1V6MGFFMkg2a0QwTzNjWEJWdENAY2xpZW50cyIsImF1ZCI6Imh0dHBzOi8vZXhwZW5zZXMtYXBpIiwiaWF0IjoxNTcyMDA2OTU0LCJleHAiOjE1NzIwMDY5NjQsImF6cCI6ImFXNENjYTc5eFJlTFdVejBhRTJINmtEME8zY1hCVnRDIiwiZ3R5IjoiY2xpZW50LWNyZWRlbnRpYWxzIn0.PUxE7xn52aTCohGiWoSdMBZGiYAHwE5FYie0Y1qUT68IHSTXwXVd6hn02HTah6epvHHVKA2FqcFZ4GGv5VTHEvYpeggiiZMgbxFrmTEY0csL6VNkX1eaJGcuehwQCRBKRLL3zKmA5IKGy5GeUnIbpPHLHDxr-GXvgFzsdsyWlVQvPX2xjeaQ217r2PtxDeqjlf66UYl6oY6AqNS8DH3iryCvIfCcybRZkc_hdy-6ZMoKT6Piijvk_aXdm7-QQqKJFHLuEqrVSOuBqqiNfVrG27QzAPuPOxvfXTVLXL2jek5meH6n-VWgrBdoMFH93QEszEDowDAEhQPHVs0xj7SIzA"
        url = "https://dev-87evx9ru.auth0.com/.well-known/jwks.json"

        jwks_client = PyJWKClient(url)
        with pytest.raises(PyJWKClientConnectionError):
            with mocked_failed_response():
                jwks_client.get_signing_key_from_jwt(token)

    def test_incomplete_read_should_raise_connection_error(self) -> None:
        url = "https://dev-87evx9ru.auth0.com/.well-known/jwks.json"

        jwks_client = PyJWKClient(url)
        with pytest.raises(PyJWKClientConnectionError):
            with mocked_incomplete_read_response():
                jwks_client.get_jwk_set()

    def test_connection_reset_should_raise_connection_error(self) -> None:
        url = "https://dev-87evx9ru.auth0.com/.well-known/jwks.json"

        jwks_client = PyJWKClient(url)
        with pytest.raises(PyJWKClientConnectionError) as exc:
            with mocked_connection_reset_response():
                jwks_client.get_jwk_set()

        assert isinstance(exc.value.__cause__, ConnectionResetError)

    def test_get_jwt_set_refresh_cache(self) -> None:
        url = "https://dev-87evx9ru.auth0.com/.well-known/jwks.json"
        jwks_client = PyJWKClient(url, cooldown_duration=0)

        kid = "NEE1QURBOTM4MzI5RkFDNTYxOTU1MDg2ODgwQ0UzMTk1QjYyRkRFQw"

        # The first call will return response with no matching kid,
        # the function should make another call to try to refresh the cache.
        with mocked_first_call_wrong_kid_second_call_correct_kid(
            RESPONSE_DATA_NO_MATCHING_KID, RESPONSE_DATA_WITH_MATCHING_KID
        ) as call_data:
            jwks_client.get_signing_key(kid)

        assert call_data.call_count == 2

    def test_get_jwt_set_no_matching_kid_after_second_attempt(self) -> None:
        url = "https://dev-87evx9ru.auth0.com/.well-known/jwks.json"
        jwks_client = PyJWKClient(url)

        kid = "NEE1QURBOTM4MzI5RkFDNTYxOTU1MDg2ODgwQ0UzMTk1QjYyRkRFQw"

        with pytest.raises(PyJWKClientError):
            with mocked_first_call_wrong_kid_second_call_correct_kid(
                RESPONSE_DATA_NO_MATCHING_KID, RESPONSE_DATA_NO_MATCHING_KID
            ):
                jwks_client.get_signing_key(kid)

    def test_unknown_kid_refresh_is_cooled_down(self) -> None:
        url = "https://dev-87evx9ru.auth0.com/.well-known/jwks.json"
        kid = "unknown-kid"
        jwks_client = PyJWKClient(url, cooldown_duration=30)

        with mock.patch("urllib.request.build_opener") as build_opener_mock:
            opener = mock.Mock()
            build_opener_mock.return_value = opener
            response = mock.Mock()
            response.__enter__ = mock.Mock(return_value=response)
            response.__exit__ = mock.Mock()
            response.read.return_value = json.dumps(RESPONSE_DATA_NO_MATCHING_KID)
            opener.open.return_value = response

            for _ in range(2):
                with pytest.raises(PyJWKClientError, match="matches"):
                    jwks_client.get_signing_key(kid)

        assert opener.open.call_count == 1

    def test_unknown_kid_refresh_runs_again_after_cooldown(self) -> None:
        url = "https://dev-87evx9ru.auth0.com/.well-known/jwks.json"
        kid = "unknown-kid"
        jwks_client = PyJWKClient(url, cooldown_duration=0.01)

        with mock.patch("urllib.request.build_opener") as build_opener_mock:
            opener = mock.Mock()
            build_opener_mock.return_value = opener
            response = mock.Mock()
            response.__enter__ = mock.Mock(return_value=response)
            response.__exit__ = mock.Mock()
            response.read.return_value = json.dumps(RESPONSE_DATA_NO_MATCHING_KID)
            opener.open.return_value = response

            clock = [0.0]
            with mock.patch(
                "jwt.jwks_client.time.monotonic", side_effect=lambda: clock[0]
            ):
                with pytest.raises(PyJWKClientError, match="matches"):
                    jwks_client.get_signing_key(kid)
                clock[0] = 0.02
                with pytest.raises(PyJWKClientError, match="matches"):
                    jwks_client.get_signing_key(kid)

        assert opener.open.call_count == 2

    def test_unknown_kid_refresh_serializes_concurrent_misses(self) -> None:
        url = "https://dev-87evx9ru.auth0.com/.well-known/jwks.json"
        kid = "unknown-kid"
        jwks_client = PyJWKClient(url, cooldown_duration=30)
        refresh_started = threading.Event()
        second_done = threading.Event()
        release_refresh = threading.Event()

        with mock.patch("urllib.request.build_opener") as build_opener_mock:
            opener = mock.Mock()
            build_opener_mock.return_value = opener
            response = mock.Mock()
            response.__enter__ = mock.Mock(return_value=response)
            response.__exit__ = mock.Mock()
            response.read.return_value = json.dumps(RESPONSE_DATA_NO_MATCHING_KID)

            opener.open.return_value = response
            jwks_client.get_jwk_set()
            jwks_client._last_successful_fetch = 0

            def open_response(*args: object, **kwargs: object) -> mock.Mock:
                if opener.open.call_count == 1:
                    refresh_started.set()
                    release_refresh.wait(timeout=5)
                return response

            opener.open.reset_mock()
            opener.open.side_effect = open_response
            errors: list[Exception] = []

            def lookup() -> None:
                try:
                    jwks_client.get_signing_key(kid)
                except PyJWKClientError as error:
                    errors.append(error)

            first = threading.Thread(target=lookup)

            def second_lookup() -> None:
                lookup()
                second_done.set()

            second = threading.Thread(target=second_lookup)
            with mock.patch("jwt.jwks_client.time.monotonic", return_value=31):
                first.start()
                assert refresh_started.wait(timeout=5)
                second.start()
                assert not second_done.wait(timeout=0.1)
                release_refresh.set()
                first.join(timeout=5)
                second.join(timeout=5)

        assert len(errors) == 2
        assert not first.is_alive()
        assert not second.is_alive()
        assert opener.open.call_count == 1

    def test_unknown_kid_refresh_ignores_cooldown_when_cache_disabled(self) -> None:
        url = "https://dev-87evx9ru.auth0.com/.well-known/jwks.json"
        kid = "unknown-kid"
        jwks_client = PyJWKClient(url, cache_jwk_set=False, cooldown_duration=30)

        with mock.patch("urllib.request.build_opener") as build_opener_mock:
            opener = mock.Mock()
            build_opener_mock.return_value = opener
            response = mock.Mock()
            response.__enter__ = mock.Mock(return_value=response)
            response.__exit__ = mock.Mock()
            response.read.side_effect = [
                json.dumps(RESPONSE_DATA_NO_MATCHING_KID),
                json.dumps(RESPONSE_DATA_NO_MATCHING_KID),
                json.dumps(RESPONSE_DATA_NO_MATCHING_KID),
                json.dumps(RESPONSE_DATA_NO_MATCHING_KID),
            ]
            opener.open.return_value = response

            for _ in range(2):
                with pytest.raises(PyJWKClientError, match="matches"):
                    jwks_client.get_signing_key(kid)

        assert opener.open.call_count == 4

    @pytest.mark.parametrize(
        "cooldown_duration", [float("nan"), float("inf"), float("-inf")]
    )
    def test_unknown_kid_refresh_rejects_non_finite_cooldown(
        self, cooldown_duration: float
    ) -> None:
        url = "https://dev-87evx9ru.auth0.com/.well-known/jwks.json"

        with pytest.raises(PyJWKClientError, match="Cooldown duration"):
            PyJWKClient(url, cooldown_duration=cooldown_duration)

    def test_get_jwt_set_invalid_lifespan(self) -> None:
        url = "https://dev-87evx9ru.auth0.com/.well-known/jwks.json"

        with pytest.raises(PyJWKClientError):
            jwks_client = PyJWKClient(url, lifespan=-1)
            assert jwks_client is None

    @pytest.mark.parametrize(
        "uri",
        [
            "file:///etc/passwd",
            "ftp://example.org/keys.json",
            'data:application/json,{"keys":[]}',
            "/etc/passwd",  # urlparse gives scheme="" — also rejected
            "ldap://internal.test/jwks",
        ],
    )
    def test_pyjwkclient_rejects_non_http_schemes(self, uri: str) -> None:
        # urllib's default OpenerDirector handles file://, ftp://, and data:
        # URIs. PyJWKClient must reject these so callers can't be tricked
        # into reading attacker-controlled local files or other unintended
        # schemes via a manipulated URI.
        with pytest.raises(PyJWKClientError, match="Invalid JWKS URI scheme"):
            PyJWKClient(uri)

    @pytest.mark.parametrize(
        "uri",
        [
            "http://localhost/jwks.json",
            "https://example.test/jwks.json",
            "HTTPS://Example.Test/jwks.json",  # case-insensitive
        ],
    )
    def test_pyjwkclient_accepts_http_https_schemes(self, uri: str) -> None:
        # Construction succeeds; no fetch is made until get_jwk_set().
        PyJWKClient(uri)

    def test_get_jwt_set_timeout(self) -> None:
        url = "https://dev-87evx9ru.auth0.com/.well-known/jwks.json"
        jwks_client = PyJWKClient(url, timeout=5)

        with pytest.raises(PyJWKClientError) as exc:
            with mocked_timeout():
                jwks_client.get_jwk_set()

        assert 'Fail to fetch data from the url, err: "timed out"' in str(exc.value)

    def test_get_jwt_set_sslcontext_default(self) -> None:
        url = "https://dev-87evx9ru.auth0.com/.well-known/jwks.json"
        ssl_ctx = ssl.create_default_context()
        jwks_client = PyJWKClient(url, ssl_context=ssl_ctx)

        with mock.patch("urllib.request.build_opener") as build_opener_mock:
            opener = mock.Mock()
            build_opener_mock.return_value = opener
            response = mock.Mock()
            response.__enter__ = mock.Mock(return_value=response)
            response.__exit__ = mock.Mock()
            response.read.return_value = json.dumps(RESPONSE_DATA_WITH_MATCHING_KID)
            opener.open.return_value = response
            jwk_set = jwks_client.get_jwk_set()
            handlers = build_opener_mock.call_args.args
            assert any(
                getattr(handler, "_context", None) is ssl_ctx for handler in handlers
            )

        assert jwk_set is not None

    def test_get_jwt_set_sslcontext_no_ca(self) -> None:
        url = "https://dev-87evx9ru.auth0.com/.well-known/jwks.json"
        jwks_client = PyJWKClient(
            url, ssl_context=ssl.SSLContext(protocol=ssl.PROTOCOL_TLS_CLIENT)
        )

        with mock.patch("urllib.request.build_opener") as build_opener_mock:
            build_opener_mock.return_value.open.side_effect = URLError(
                ssl.SSLCertVerificationError("certificate verify failed")
            )
            with pytest.raises(PyJWKClientError):
                jwks_client.get_jwk_set()

    def test_http_error_is_closed_on_connection_failure(self) -> None:
        url = "https://dev-87evx9ru.auth0.com/.well-known/jwks.json"
        jwks_client = PyJWKClient(url)

        with mocked_http_error_response() as (_, http_error):
            with pytest.raises(PyJWKClientConnectionError):
                jwks_client.get_jwk_set()

            assert http_error.closed


@pytest.mark.parametrize(
    "unusable",
    [
        pytest.param({"kty": "oct", "kid": "unusable"}, id="oct-without-k"),
        pytest.param(
            {"kty": "oct", "alg": "none", "k": "c2VjcmV0", "kid": "unusable"},
            id="alg-none",
        ),
        pytest.param(
            {"kty": "oct", "alg": ["HS256"], "k": "c2VjcmV0", "kid": "unusable"},
            id="alg-list",
        ),
    ],
)
def test_client_skips_unusable_jwk_set_member(unusable: dict[str, Any]) -> None:
    with open(key_path("jwk_hmac.json")) as keyfile:
        usable = json.load(keyfile)
    token = jwt.encode(
        {"sub": "user"},
        PyJWK.from_dict(usable),
        algorithm="HS256",
        headers={"kid": usable["kid"]},
    )

    with mocked_success_response({"keys": [unusable, usable]}) as urlopen_mock:
        jwks_client = PyJWKClient("https://example.test/.well-known/jwks.json")
        signing_key = jwks_client.get_signing_key_from_jwt(token)
        assert jwks_client.get_signing_key(usable["kid"]).key_id == usable["kid"]

    assert urlopen_mock.call_count == 1
    assert signing_key.key_id == usable["kid"]
    assert jwt.decode(token, signing_key, algorithms=["HS256"]) == {"sub": "user"}


def _hmac_jwk_without_use(**members: Any) -> dict[str, Any]:
    with open(key_path("jwk_hmac.json")) as keyfile:
        jwk: dict[str, Any] = json.load(keyfile)
    del jwk["use"]
    jwk.update(members)
    return jwk


@pytest.mark.parametrize(
    "members",
    [
        pytest.param({"key_ops": ["encrypt"]}, id="encrypt"),
        pytest.param({"use": "sig", "key_ops": ["encrypt"]}, id="use-sig-encrypt"),
        pytest.param({"key_ops": ["sign"]}, id="sign-only"),
        pytest.param({"key_ops": []}, id="empty"),
        pytest.param({"key_ops": ["Verify"]}, id="wrong-case"),
        pytest.param({"key_ops": ["verify "]}, id="trailing-space"),
        pytest.param({"key_ops": ["unverified"]}, id="similar-word"),
        pytest.param({"key_ops": ["preverify"]}, id="contains-verify"),
        pytest.param({"key_ops": "verify"}, id="string-not-list"),
        pytest.param({"key_ops": {"verify": True}}, id="object"),
        pytest.param({"key_ops": ["verify", 1]}, id="non-string-member"),
        pytest.param({"key_ops": ["verify", "verify"]}, id="duplicate-verify"),
        pytest.param({"key_ops": ["verify", "sign", "sign"]}, id="duplicate-other"),
    ],
)
def test_client_skips_key_whose_key_ops_do_not_allow_verify(
    members: dict[str, Any],
) -> None:
    restricted = _hmac_jwk_without_use(**members)
    other = _hmac_jwk_without_use(kid="other-key")
    token = jwt.encode(
        {"sub": "user"},
        PyJWK.from_dict(restricted),
        algorithm="HS256",
        headers={"kid": restricted["kid"]},
    )
    unknown_kid_token = jwt.encode(
        {"sub": "user"},
        PyJWK.from_dict(restricted),
        algorithm="HS256",
        headers={"kid": "unknown-key"},
    )

    with mocked_success_response({"keys": [restricted, other]}):
        jwks_client = PyJWKClient("https://example.test/.well-known/jwks.json")
        signing_keys = jwks_client.get_signing_keys()

        with pytest.raises(PyJWKClientError) as unknown:
            jwks_client.get_signing_key_from_jwt(unknown_kid_token)
        with pytest.raises(PyJWKClientError) as restricted_error:
            jwks_client.get_signing_key_from_jwt(token)

    assert [key.key_id for key in signing_keys] == ["other-key"]
    assert type(restricted_error.value) is type(unknown.value)
    assert str(restricted_error.value) == str(unknown.value).replace(
        "unknown-key", restricted["kid"]
    )


def test_client_raises_when_only_key_ops_restricted_keys_are_present() -> None:
    restricted = _hmac_jwk_without_use(key_ops=["encrypt"])

    with mocked_success_response({"keys": [restricted]}):
        jwks_client = PyJWKClient("https://example.test/.well-known/jwks.json")
        with pytest.raises(PyJWKClientError, match="did not contain any signing keys"):
            jwks_client.get_signing_keys()


@pytest.mark.parametrize(
    "members",
    [
        pytest.param({}, id="no-key-ops"),
        pytest.param({"key_ops": ["verify"]}, id="verify"),
        pytest.param({"key_ops": ["sign", "verify"]}, id="sign-and-verify"),
        pytest.param({"key_ops": ["verify", "encrypt"]}, id="verify-and-encrypt"),
        pytest.param({"key_ops": None}, id="null-as-absent"),
        pytest.param({"use": "sig", "key_ops": ["verify"]}, id="use-sig-and-verify"),
    ],
)
def test_client_keeps_key_whose_key_ops_allow_verify(members: dict[str, Any]) -> None:
    usable = _hmac_jwk_without_use(**members)
    token = jwt.encode(
        {"sub": "user"},
        PyJWK.from_dict(usable),
        algorithm="HS256",
        headers={"kid": usable["kid"]},
    )

    with mocked_success_response({"keys": [usable]}):
        jwks_client = PyJWKClient("https://example.test/.well-known/jwks.json")
        signing_key = jwks_client.get_signing_key_from_jwt(token)

    assert signing_key.key_id == usable["kid"]
    assert jwt.decode(token, signing_key, algorithms=["HS256"]) == {"sub": "user"}


def test_client_lists_keys_without_jwk_data_as_before() -> None:
    class KeySetDouble:
        keys = [
            mock.Mock(
                spec=["public_key_use", "key_id"], public_key_use=None, key_id="a"
            ),
            mock.Mock(public_key_use="sig", key_id="b", _jwk_data=["not", "a", "dict"]),
        ]

    class Client(PyJWKClient):
        def get_jwk_set(self, refresh: bool = False) -> Any:
            return KeySetDouble()

    jwks_client = Client("https://example.test/.well-known/jwks.json")

    assert [key.key_id for key in jwks_client.get_signing_keys()] == ["a", "b"]


def test_client_still_skips_enc_key_that_allows_verify() -> None:
    restricted = _hmac_jwk_without_use(use="enc", key_ops=["verify"])
    other = _hmac_jwk_without_use(kid="other-key")

    with mocked_success_response({"keys": [restricted, other]}):
        jwks_client = PyJWKClient("https://example.test/.well-known/jwks.json")
        signing_keys = jwks_client.get_signing_keys()

    assert [key.key_id for key in signing_keys] == ["other-key"]


@crypto_required
@pytest.mark.parametrize("declared_alg", [None, "RS256"])
def test_client_key_without_alg_verifies_listed_algorithm(
    declared_alg: Optional[str],
) -> None:
    with open(key_path("jwk_rsa_key.json")) as keyfile:
        private_jwk = json.load(keyfile)
    with open(key_path("jwk_rsa_pub.json")) as keyfile:
        public_jwk = json.load(keyfile)
    if declared_alg is not None:
        public_jwk["alg"] = declared_alg
    token = jwt.encode(
        {"sub": "user"},
        jwt.Key.load(PyJWK.from_dict(private_jwk).key, "PS256"),
        algorithm="PS256",
        headers={"kid": public_jwk["kid"]},
    )

    with mocked_success_response({"keys": [public_jwk]}):
        jwks_client = PyJWKClient("https://example.test/.well-known/jwks.json")
        signing_key = jwks_client.get_signing_key_from_jwt(token)

    with pytest.raises(InvalidAlgorithmError):
        jwt.decode(token, signing_key, algorithms=["RS256"])
    with pytest.raises(InvalidAlgorithmError):
        jwt.decode(token, signing_key)
    if declared_alg is None:
        decoded = jwt.decode(token, signing_key, algorithms=["RS256", "PS256"])
        assert decoded == {"sub": "user"}
    else:
        with pytest.raises(InvalidAlgorithmError):
            jwt.decode(token, signing_key, algorithms=["RS256", "PS256"])


def test_fetch_data_override_filtered_oct_key_is_never_cached() -> None:
    # Runs without `cryptography`: a filtering override's dropped `oct` key
    # is rejected on every lookup, not served from the cache afterwards.
    url = "https://example.com/.well-known/jwks.json"
    kid = "dropped-hmac-key"
    oct_keys = {
        "keys": [
            {"kty": "oct", "use": "sig", "alg": "HS256", "kid": kid, "k": "c2VjcmV0"}
        ]
    }

    class FilteringClient(PyJWKClient):
        def fetch_data(self) -> Any:
            data = super().fetch_data()
            return {"keys": [k for k in data["keys"] if k["kid"] != kid]}

    jwks_client = FilteringClient(url)
    for _ in range(2):
        with mocked_success_response(oct_keys) as call:
            with pytest.raises(PyJWKSetError):
                jwks_client.get_signing_key(kid)
        assert call.call_count == 1

    assert jwks_client.jwk_set_cache is not None
    assert jwks_client.jwk_set_cache.get() is None


OCT_KEY_SET = {
    "keys": [{"kty": "oct", "use": "sig", "alg": "HS256", "kid": "k", "k": "c2VjcmV0"}]
}


@pytest.mark.parametrize("method", ["get", "is_expired"])
def test_cache_read_survives_a_concurrent_clear(method: str) -> None:
    # Another thread may clear the cache with `put(None)` while a read is
    # in progress. The read finishes without AttributeError.
    class ClearedDuringReadCache(JWKSetCache):
        clear_on_read = False

        def __getattribute__(self, name: str) -> Any:
            value = super().__getattribute__(name)
            if name == "jwk_set_with_timestamp" and self.clear_on_read:
                self.clear_on_read = False
                self.put(None)
            return value

    cache = ClearedDuringReadCache(300)
    cache.put(OCT_KEY_SET)
    cache.clear_on_read = True
    if method == "get":
        cache.get()
    else:
        assert cache.is_expired() is False
    assert cache.get() is None


def test_cache_get_on_an_empty_cache_does_not_ask_is_expired() -> None:
    # `get()` on an empty cache returns None without calling `is_expired()`,
    # so an override may assume an entry exists.
    class EntryAssumingCache(JWKSetCache):
        def is_expired(self) -> bool:
            assert self.jwk_set_with_timestamp is not None
            return super().is_expired()

    cache = EntryAssumingCache(300)
    assert cache.get() is None
    cache.put(OCT_KEY_SET)
    assert cache.get() is not None


ROTATED_KID = "ROTATED-KEY-KID"
CACHED_KID = "k"
URL = "https://dev-87evx9ru.auth0.com/.well-known/jwks.json"


def oct_key_set(*kids: str) -> dict[str, Any]:
    return {"keys": [{**OCT_KEY_SET["keys"][0], "kid": kid} for kid in kids]}


class GatedClient(PyJWKClient):
    # `fetch_data()` waits for `gate` to open, then returns `response`, or
    # raises it if it is an exception. `fetches` counts the calls.
    def __init__(self, *args: Any, **kwargs: Any) -> None:
        super().__init__(URL, *args, **kwargs)
        self.fetches = 0
        self.fetch_started = threading.Event()
        self.gate = threading.Event()
        self.gate.set()
        self.response: object = OCT_KEY_SET
        self._fetches_lock = threading.Lock()

    def fetch_data(self) -> Any:
        gate, response = self.gate, self.response
        with self._fetches_lock:
            self.fetches += 1
        self.fetch_started.set()
        assert gate.wait(timeout=5), "the test never opened the fetch gate"
        if isinstance(response, BaseException):
            raise response
        return copy.deepcopy(response)

    def hold_fetches(self) -> threading.Event:
        # Make the next fetch wait for the returned gate.
        self.fetch_started.clear()
        self.gate = threading.Event()
        return self.gate

    def open_fetches(self, response: object) -> None:
        # Later fetches return `response` without waiting.
        self.response = response
        self.gate = threading.Event()
        self.gate.set()


class CountingLock:
    # Wraps the client lock and releases `entered` each time a lookup asks
    # for it, so a test knows a lookup has queued before it ends a fetch.
    def __init__(self, lock: Any) -> None:
        self.lock = lock
        self.entered = threading.Semaphore(0)

    def __enter__(self) -> None:
        self.entered.release()
        self.lock.acquire()

    def __exit__(self, *exc_info: object) -> None:
        self.lock.release()


@contextlib.contextmanager
def fetch_waiters(client: PyJWKClient) -> Iterator[threading.Semaphore]:
    lock = CountingLock(client._client_lock)
    with mock.patch.object(client, "_client_lock", lock):
        yield lock.entered


def start_lookups_behind_a_held_fetch(
    pool: ThreadPoolExecutor,
    client: PyJWKClient,
    joined: threading.Semaphore,
    kids: list[str],
) -> list["Future[PyJWK]"]:
    assert isinstance(client, GatedClient)
    lookups = [pool.submit(client.get_signing_key, kids[0])]
    assert client.fetch_started.wait(timeout=5)
    assert joined.acquire(timeout=5)
    lookups += [pool.submit(client.get_signing_key, kid) for kid in kids[1:]]
    for _ in kids[1:]:
        assert joined.acquire(timeout=5)
    return lookups


def test_cached_kid_lookup_does_not_wait_for_a_refresh() -> None:
    client = GatedClient(cooldown_duration=0)
    client.get_jwk_set()
    gate = client.hold_fetches()

    with ThreadPoolExecutor() as pool:
        refresh = pool.submit(client.get_signing_key, "UNKNOWN-KID")
        assert client.fetch_started.wait(timeout=5)

        assert client.get_signing_key(CACHED_KID).key_id == CACHED_KID
        assert not refresh.done()

        gate.set()
        with pytest.raises(PyJWKClientError, match="Unable to find"):
            refresh.result(timeout=5)
    assert client.fetches == 2


def test_concurrent_refreshes_share_one_failed_fetch() -> None:
    # Lookups that queue while a refresh is in flight use its result
    # instead of each fetching, even when it fails. A failed fetch doesn't
    # start the cooldown, so the next lookup fetches again.
    client = GatedClient(cooldown_duration=30)
    client.get_jwk_set()
    client._last_successful_fetch = None
    gate = client.hold_fetches()
    client.response = PyJWKClientConnectionError("endpoint unavailable")
    kids = [f"UNKNOWN-{i}" for i in range(5)]

    with fetch_waiters(client) as joined, ThreadPoolExecutor(6) as pool:
        lookups = start_lookups_behind_a_held_fetch(pool, client, joined, kids)
        cached = pool.submit(client.get_signing_key, CACHED_KID)
        assert cached.result(timeout=5).key_id == CACHED_KID
        gate.set()
        errors = [lookup.exception(timeout=5) for lookup in lookups]
    assert client.fetches == 2
    assert type(errors[0]) is PyJWKClientConnectionError
    assert all("Unable to find" in str(error) for error in errors[1:])

    client.open_fetches(oct_key_set(ROTATED_KID))
    assert client.get_signing_key(ROTATED_KID).key_id == ROTATED_KID
    assert client.fetches == 3


def test_concurrent_refreshes_share_one_successful_fetch() -> None:
    client = GatedClient(cooldown_duration=0)
    client.get_jwk_set()
    gate = client.hold_fetches()
    client.response = oct_key_set(ROTATED_KID)

    with fetch_waiters(client) as joined, ThreadPoolExecutor(5) as pool:
        lookups = start_lookups_behind_a_held_fetch(
            pool, client, joined, [ROTATED_KID] * 5
        )
        gate.set()
        keys = [lookup.result(timeout=5).key_id for lookup in lookups]
    assert keys == [ROTATED_KID] * 5
    assert client.fetches == 2


def test_lookups_waiting_on_a_refresh_get_keys_through_get_signing_keys() -> None:
    # A subclass that drops a key in `get_signing_keys()` keeps it out of
    # lookups that waited on a refresh, as for the lookup that ran it.
    class DroppingClient(GatedClient):
        def get_signing_keys(self, refresh: bool = False) -> list[PyJWK]:
            keys = super().get_signing_keys(refresh)
            return [key for key in keys if key.key_id != "dropped"]

    client = DroppingClient(cooldown_duration=0)
    client.get_jwk_set()
    gate = client.hold_fetches()
    client.response = oct_key_set(CACHED_KID, "dropped")

    with fetch_waiters(client) as joined, ThreadPoolExecutor(4) as pool:
        lookups = start_lookups_behind_a_held_fetch(
            pool, client, joined, ["dropped"] * 4
        )
        gate.set()
        for lookup in lookups:
            with pytest.raises(PyJWKClientError, match="Unable to find"):
                lookup.result(timeout=5)
    assert client.fetches == 2


def test_refresh_is_shared_when_get_jwk_set_is_overridden() -> None:
    # A `get_jwk_set()` override that doesn't call super still makes one
    # forced refresh for concurrent unknown key IDs, and the refresh starts
    # the cooldown.
    class OwnCacheClient(GatedClient):
        def get_jwk_set(self, refresh: bool = False) -> PyJWKSet:
            assert self.jwk_set_cache is not None
            cached = None if refresh else self.jwk_set_cache.get()
            if cached is not None:
                return cached
            jwk_set = PyJWKSet.from_dict(self.fetch_data())
            self.jwk_set_cache.put(jwk_set)
            return jwk_set

    client = OwnCacheClient(cooldown_duration=0)
    client.get_jwk_set()
    gate = client.hold_fetches()
    kids = [f"UNKNOWN-{i}" for i in range(5)]

    with fetch_waiters(client) as joined, ThreadPoolExecutor(5) as pool:
        lookups = start_lookups_behind_a_held_fetch(pool, client, joined, kids)
        gate.set()
        for lookup in lookups:
            with pytest.raises(PyJWKClientError, match="Unable to find"):
                lookup.result(timeout=5)
    assert client.fetches == 2

    client.cooldown_duration = 30
    with pytest.raises(PyJWKClientError, match="Unable to find"):
        client.get_signing_key("UNKNOWN-AFTER")
    assert client.fetches == 2


def test_get_jwk_set_override_may_call_super_on_another_thread() -> None:
    # A lookup that needs a fetch holds the client lock while it calls
    # `get_jwk_set()`. An override that runs super on another thread
    # doesn't wait for that lock.
    class WorkerClient(GatedClient):
        pool = ThreadPoolExecutor(1)

        def get_jwk_set(self, refresh: bool = False) -> PyJWKSet:
            future = self.pool.submit(super().get_jwk_set, refresh)
            return future.result(timeout=5)

    client = WorkerClient(cooldown_duration=0)
    try:
        assert client.get_signing_key(CACHED_KID).key_id == CACHED_KID
        with pytest.raises(PyJWKClientError, match="Unable to find"):
            client.get_signing_key("UNKNOWN-KID")
    finally:
        client.pool.shutdown()
    assert client.fetches == 2


def test_lookup_rereads_the_key_set_a_refresh_just_updated() -> None:
    # If a refresh lands between a lookup's read of the key set and its
    # cooldown check, the lookup reads the key set again and finds the
    # rotated key instead of rejecting it.
    class RacingClient(GatedClient):
        race = False

        def get_signing_keys(self, refresh: bool = False) -> list[PyJWK]:
            keys = super().get_signing_keys(refresh)
            if self.race:
                self.race = False
                self.open_fetches(oct_key_set(CACHED_KID, ROTATED_KID))
                self.get_jwk_set(refresh=True)
            return keys

    client = RacingClient(cooldown_duration=30)
    client.get_jwk_set()
    client.race = True
    assert client.get_signing_key(ROTATED_KID).key_id == ROTATED_KID
    assert client.fetches == 2


def test_concurrent_lookups_on_an_empty_cache_share_one_fetch() -> None:
    client = GatedClient()
    gate = client.hold_fetches()

    with fetch_waiters(client) as joined, ThreadPoolExecutor(5) as pool:
        lookups = start_lookups_behind_a_held_fetch(
            pool, client, joined, [CACHED_KID] * 5
        )
        gate.set()
        keys = [lookup.result(timeout=5).key_id for lookup in lookups]
    assert keys == [CACHED_KID] * 5
    assert client.fetches == 1


def test_concurrent_lookups_on_an_empty_cache_share_one_failed_fetch() -> None:
    # Lookups that queue behind a failed fetch of an empty cache don't each
    # fetch again. The next lookup does.
    client = GatedClient()
    gate = client.hold_fetches()
    client.response = PyJWKClientConnectionError("endpoint unavailable")

    with fetch_waiters(client) as joined, ThreadPoolExecutor(5) as pool:
        lookups = start_lookups_behind_a_held_fetch(
            pool, client, joined, [CACHED_KID] * 5
        )
        gate.set()
        errors = [lookup.exception(timeout=5) for lookup in lookups]
    assert client.fetches == 1
    assert all(type(error) is PyJWKClientConnectionError for error in errors)
    assert "unavailable" in str(errors[0])

    client.open_fetches(OCT_KEY_SET)
    assert client.get_signing_key(CACHED_KID).key_id == CACHED_KID
    assert client.fetches == 2


def test_cached_lookup_parses_a_jwk_set_payload_from_a_replacement_cache() -> None:
    # A replacement `jwk_set_cache` may return the raw payload from `get()`.
    class PayloadCache(JWKSetCache):
        def get(self) -> Any:
            return OCT_KEY_SET

    client = GatedClient()
    client.jwk_set_cache = PayloadCache(300)
    assert client.get_signing_key(CACHED_KID).key_id == CACHED_KID
    assert client.fetches == 0
