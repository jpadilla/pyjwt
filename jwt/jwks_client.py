from __future__ import annotations

import http.client
import json
import math
import threading
import time
import urllib.request
from collections.abc import Mapping
from functools import lru_cache
from ssl import SSLContext
from typing import Any
from collections.abc import Iterable
from urllib.error import HTTPError, URLError
from urllib.parse import urlparse

from .api_jwk import PyJWK, PyJWKSet
from .api_jwt import decode_complete as decode_token
from .exceptions import PyJWKClientConnectionError, PyJWKClientError
from .jwk_set_cache import JWKSetCache


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(
        self,
        req: urllib.request.Request,
        fp: Any,
        code: int,
        msg: str,
        headers: Any,
        newurl: str,
    ) -> urllib.request.Request | None:
        return None


class PyJWKClient:
    def __init__(
        self,
        uri: str,
        cache_keys: bool = False,
        max_cached_keys: int = 16,
        cache_jwk_set: bool = True,
        lifespan: float = 300,
        headers: dict[str, Any] | None = None,
        timeout: float = 30,
        ssl_context: SSLContext | None = None,
        cooldown_duration: float = 30,
        allowed_schemes: Iterable[str] = ("http", "https"),
    ):
        """A client for retrieving signing keys from a JWKS endpoint.

        ``PyJWKClient`` uses a two-tier caching system to avoid unnecessary
        network requests:

        **Tier 1 — JWK Set cache** (enabled by default):
        Caches the entire JSON Web Key Set response from the endpoint.
        Controlled by:

        - ``cache_jwk_set``: Set to ``True`` (the default) to enable this
          cache. When enabled, the JWK Set is fetched from the network only
          when the cache is empty or expired.
        - ``lifespan``: Time in seconds before the cached JWK Set expires.
          Defaults to ``300`` (5 minutes). Must be greater than 0.

        Unknown key IDs can trigger one forced refresh after the cooldown
        period configured by ``cooldown_duration``. Every fetch that updates
        the JWK Set cache starts this cooldown, including the initial fetch
        and cache-expiry fetches. A newly rotated key may therefore wait for the cooldown
        period before it is fetched; set ``cooldown_duration`` to ``0`` to
        disable this behavior. The cooldown is bypassed when
        ``cache_jwk_set`` is ``False``.

        **Tier 2 — Signing key cache** (disabled by default):
        Caches individual signing keys (looked up by ``kid``) using an LRU
        cache with **no time-based expiration**. Keys are evicted only when
        the cache reaches its maximum size. Controlled by:

        - ``cache_keys``: Set to ``True`` to enable this cache.
          Defaults to ``False``.
        - ``max_cached_keys``: Maximum number of signing keys to keep in
          the LRU cache. Defaults to ``16``.

        :param uri: The URL of the JWKS endpoint.
        :type uri: str
        :param cache_keys: Enable the per-key LRU cache (Tier 2).
        :type cache_keys: bool
        :param max_cached_keys: Max entries in the signing key LRU cache.
        :type max_cached_keys: int
        :param cache_jwk_set: Enable the JWK Set response cache (Tier 1).
        :type cache_jwk_set: bool
        :param lifespan: TTL in seconds for the JWK Set cache.
        :type lifespan: float
        :param headers: Optional HTTP headers to include in requests.
        :type headers: dict or None
        :param timeout: HTTP request timeout in seconds.
        :type timeout: float
        :param ssl_context: Optional SSL context for the request.
        :type ssl_context: ssl.SSLContext or None
        :param cooldown_duration: Minimum time in seconds between forced
            refreshes after an unknown key ID. Defaults to ``30``.
        :type cooldown_duration: float
        :param allowed_schemes: Iterable of allowed URI schemes. Defaults to
            ``("http", "https")``. The parsed scheme from ``uri`` is normalized
            to lowercase before comparison, so values should be provided in
            lowercase.
        :type allowed_schemes: Iterable[str]
        """
        if headers is None:
            headers = {}
        # urllib's default OpenerDirector also handles file://, ftp://, and
        # data: URIs. Reject anything that isn't in allowed_schemes eagerly
        # so a caller passing an attacker-influenced URL (e.g. taken from a
        # `jku` token header) can't read local files or reach other unintended
        # schemes.
        if isinstance(allowed_schemes, str):
            allowed_schemes = {allowed_schemes}
        else:
            allowed_schemes = set(allowed_schemes)
        scheme = urlparse(uri).scheme.lower()
        if scheme not in allowed_schemes:
            raise PyJWKClientError(
                f"Invalid JWKS URI scheme {scheme!r}: only "
                f"{' and '.join(allowed_schemes)} are supported."
            )
        self.uri = uri
        self.jwk_set_cache: JWKSetCache | None = None
        self.headers = headers
        self.timeout = timeout
        self.ssl_context = ssl_context
        if cooldown_duration < 0:
            raise PyJWKClientError(
                "Cooldown duration must be greater than or equal to 0, "
                f'the input is "{cooldown_duration}"'
            )
        if not math.isfinite(cooldown_duration):
            raise PyJWKClientError(
                f'Cooldown duration must be finite, the input is "{cooldown_duration}"'
            )
        self.cooldown_duration = cooldown_duration
        self._last_successful_fetch: float | None = None
        self._client_lock = threading.RLock()
        # Counts the unknown-kid refreshes that have finished, failed or not.
        self._refreshes = 0
        # Counts the key set reads under the lock that raised. On an empty
        # or expired cache, such a read is a failed fetch.
        self._failed_reads = 0

        if cache_jwk_set:
            # Init jwt set cache with default or given lifespan.
            # Default lifespan is 300 seconds (5 minutes).
            if lifespan <= 0:
                raise PyJWKClientError(
                    f'Lifespan must be greater than 0, the input is "{lifespan}"'
                )
            self.jwk_set_cache = JWKSetCache(lifespan)
        else:
            self.jwk_set_cache = None

        if cache_keys:
            # Cache signing keys
            get_signing_key = lru_cache(maxsize=max_cached_keys)(self.get_signing_key)
            # Ignore mypy (https://github.com/python/mypy/issues/2427)
            self.get_signing_key = get_signing_key  # type: ignore[method-assign]

    def fetch_data(self) -> Any:
        """Fetch the JWK Set from the JWKS endpoint.

        Makes an HTTP request to the configured ``uri`` and returns the
        parsed JSON response. It does not write the JWK Set cache or start
        the refresh cooldown: :meth:`get_jwk_set` caches the key set it
        builds from the value this method returns, so an override can
        filter or reject the response before anything is cached. Call
        ``get_jwk_set(refresh=True)`` to warm or refresh the cache.

        :returns: The parsed JWK Set as a dictionary.
        :raises PyJWKClientConnectionError: If the HTTP request fails.
        :raises PyJWKClientError: If the endpoint does not return a JSON
            object.
        :raises PyJWKSetError: If the JWK Set cache is enabled and the
            response contains no usable keys.
        """
        try:
            r = urllib.request.Request(url=self.uri, headers=self.headers)
            handlers: list[Any] = [_NoRedirectHandler()]
            if self.ssl_context is not None:
                handlers.append(urllib.request.HTTPSHandler(context=self.ssl_context))
            opener = urllib.request.build_opener(*handlers)
            with opener.open(r, timeout=self.timeout) as response:
                jwk_set = json.load(response)
        except (URLError, TimeoutError, http.client.HTTPException) as e:
            if isinstance(e, HTTPError):
                e.close()
            raise PyJWKClientConnectionError(
                f'Fail to fetch data from the url, err: "{e}"'
            ) from e

        # Report an endpoint returning something that isn't a JSON object as
        # such, rather than as a malformed JWK Set.
        jwk_set = self._as_jwk_set_payload(jwk_set)

        # Reject a response without usable keys here, as before the cache
        # write moved to `get_jwk_set()`, so an override calling
        # `super().fetch_data()` still gets `PyJWKSetError` for it. The
        # parsed result is discarded: nothing is cached here.
        if self.jwk_set_cache is not None:
            PyJWKSet.from_dict(jwk_set)

        return jwk_set

    def get_jwk_set(self, refresh: bool = False) -> PyJWKSet:
        """Return the JWK Set, using the cache when available.

        :param refresh: Force a fresh fetch from the endpoint, bypassing
            the cache.
        :type refresh: bool
        :returns: The JWK Set.
        :rtype: PyJWKSet
        :raises PyJWKClientError: If the endpoint does not return a JSON
            object.
        :raises PyJWKSetError: If the fetched JWK Set contains no usable
            keys.
        """
        data = None
        fetched = False
        if self.jwk_set_cache is not None and not refresh:
            data = self.jwk_set_cache.get()

        if data is None:
            data = self.fetch_data()
            fetched = True

        # A cache hit is already parsed, so serve it as-is. Only a fresh
        # fetch reaches the check below, which still matters because
        # `fetch_data()` may be overridden by a subclass.
        if isinstance(data, PyJWKSet):
            jwk_set = data
        else:
            jwk_set = PyJWKSet.from_dict(self._as_jwk_set_payload(data))

        # This is the only write to the JWK Set cache. It happens after
        # `fetch_data()`, which an override may use to filter, transform or
        # reject the response, has returned and its result has parsed. A
        # failed fetch or parse leaves the cache as it was, so a previously
        # cached key set is kept, and doesn't start the refresh cooldown.
        if fetched and self.jwk_set_cache is not None:
            self.jwk_set_cache.put(jwk_set)
            self._last_successful_fetch = time.monotonic()

        return jwk_set

    @staticmethod
    def _as_jwk_set_payload(data: Any) -> dict[str, Any]:
        if not isinstance(data, dict):
            raise PyJWKClientError("The JWKS endpoint did not return a JSON object")

        return data

    def get_signing_keys(self, refresh: bool = False) -> list[PyJWK]:
        """Return all signing keys from the JWK Set.

        Filters the JWK Set to keys that have a ``kid``, whose ``use`` is
        ``"sig"`` (or unspecified), and whose ``key_ops``, if present and
        not null, is a list of distinct strings that includes ``"verify"``.

        :param refresh: Force a fresh fetch from the endpoint, bypassing
            the cache.
        :type refresh: bool
        :returns: A list of signing keys.
        :rtype: list[PyJWK]
        :raises PyJWKClientError: If no signing keys are found.
        """
        jwk_set = self.get_jwk_set(refresh)
        return self._get_signing_keys_from_jwk_set(jwk_set)

    @staticmethod
    def _get_signing_keys_from_jwk_set(jwk_set: PyJWKSet) -> list[PyJWK]:
        signing_keys = [
            jwk_set_key
            for jwk_set_key in jwk_set.keys
            if jwk_set_key.public_key_use in ["sig", None]
            and PyJWKClient._key_ops_allow_verify(jwk_set_key)
            and jwk_set_key.key_id
        ]

        if not signing_keys:
            raise PyJWKClientError("The JWKS endpoint did not contain any signing keys")

        return signing_keys

    @staticmethod
    def _key_ops_allow_verify(jwk: PyJWK) -> bool:
        jwk_data = getattr(jwk, "_jwk_data", None)
        if not isinstance(jwk_data, Mapping):
            return True
        key_ops = jwk_data.get("key_ops")
        # A null key_ops counts as absent, like a null use.
        if key_ops is None:
            return True
        # A key_ops that isn't a list of distinct strings doesn't allow verify.
        return (
            isinstance(key_ops, list)
            and all(isinstance(op, str) for op in key_ops)
            and len(set(key_ops)) == len(key_ops)
            and "verify" in key_ops
        )

    def get_signing_key(self, kid: str) -> PyJWK:
        """Return the signing key matching the given ``kid``.

        If no match is found in the current JWK Set, the set is refreshed
        from the endpoint and the lookup is retried once when the refresh
        cooldown permits it. A lookup the cached JWK Set answers doesn't
        wait for a refresh. With the JWK Set cache enabled, lookups that
        wait for a fetch to finish use its result instead of fetching
        again, even when it failed.

        :param kid: The key ID to look up.
        :type kid: str
        :returns: The matching signing key.
        :rtype: PyJWK
        :raises PyJWKClientError: If no matching key is found after
            refreshing.
        """
        refreshes = self._refreshes
        failed_reads = self._failed_reads

        # A refresh holds the lock while it fetches. A lookup the cached JWK
        # Set can answer doesn't wait for it.
        if self.jwk_set_cache is not None and self.jwk_set_cache.get() is not None:
            signing_key = self.match_kid(self.get_signing_keys(), kid)
            if signing_key:
                return signing_key

        with self._client_lock:
            # A read that found the cache empty or expired and failed for
            # another lookup while this one waited for the lock was this
            # lookup's fetch too. If the cache is still empty, don't repeat
            # it. A failed refresh doesn't count here: a `get_jwk_set()`
            # override that keeps its own cache can still answer after one.
            if (
                self._failed_reads != failed_reads
                and self.jwk_set_cache is not None
                and self.jwk_set_cache.get() is None
            ):
                raise PyJWKClientConnectionError(
                    "Fail to fetch data from the url: the fetch this lookup "
                    "waited for failed"
                )
            try:
                signing_keys = self.get_signing_keys()
            except BaseException:
                self._failed_reads += 1
                raise
            signing_key = self.match_kid(signing_keys, kid)

            if not signing_key:
                cooling_down = (
                    self.jwk_set_cache is not None
                    and self._last_successful_fetch is not None
                    and time.monotonic() - self._last_successful_fetch
                    < self.cooldown_duration
                )
                # A refresh that finished while this lookup waited for the
                # lock already fetched for it, whether it succeeded or not,
                # so lookups queued behind a refresh don't each fetch.
                if not cooling_down and self._refreshes == refreshes:
                    try:
                        signing_keys = self.get_signing_keys(refresh=True)
                    finally:
                        self._refreshes += 1
                    self._last_successful_fetch = time.monotonic()
                    signing_key = self.match_kid(signing_keys, kid)

                if not signing_key:
                    raise PyJWKClientError(
                        f'Unable to find a signing key that matches: "{kid}"'
                    )

            return signing_key

    def get_signing_key_from_jwt(self, token: str | bytes) -> PyJWK:
        """Return the signing key for a JWT by reading its ``kid`` header.

        Extracts the ``kid`` from the token's unverified header and
        delegates to :meth:`get_signing_key`.

        :param token: The encoded JWT.
        :type token: str or bytes
        :returns: The matching signing key.
        :rtype: PyJWK
        """
        unverified = decode_token(token, options={"verify_signature": False})
        header = unverified["header"]
        return self.get_signing_key(header.get("kid"))

    @staticmethod
    def match_kid(signing_keys: list[PyJWK], kid: str) -> PyJWK | None:
        """Find a key in *signing_keys* that matches *kid*.

        :param signing_keys: The list of keys to search.
        :type signing_keys: list[PyJWK]
        :param kid: The key ID to match.
        :type kid: str
        :returns: The matching key, or ``None`` if not found.
        :rtype: PyJWK or None
        """
        signing_key = None

        for key in signing_keys:
            if key.key_id == kid:
                signing_key = key
                break

        return signing_key
