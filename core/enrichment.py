# SentinelTrap IP Intelligence Enrichment (enrichment.py)
# -------------------------------------------------------------------------
# Phase 8: IP intelligence and enrichment.
#
# Design principles (per build plan):
#   - Provider-independent interface: any enrichment provider
#     implements EnrichmentProvider.lookup(ip) -> dict or None.
#   - Failure tolerance: provider outages, timeouts, rate limits,
#     and missing data NEVER interrupt event capture. All errors
#     are caught and returned as None with a reason recorded.
#   - Caching: results are cached in memory and persisted to the
#     enrichment table in SQLite to reduce repeated lookups.
#   - Traceability: every stored record names its provider source
#     and the lookup time.
#   - Labelled estimates: third-party data is clearly marked as
#     third-party estimates, never treated as proof of malice.
#   - Privacy: private/reserved addresses (127.x, 10.x, 192.168.x,
#     etc.) are never sent to external providers.
# -------------------------------------------------------------------------

import json
import ipaddress
import urllib.request
from datetime import datetime, timezone

from database import db

DEFAULT_TIMEOUT_SECONDS = 5
CACHE_TTL_SECONDS = 7 * 24 * 3600  # one week

ENRICHMENT_DISCLAIMER = (
    "Third-party estimate. Geolocation and reputation data are "
    "provided by an external service and must not be treated as "
    "proof of malicious activity."
)


# =====================================================
# PRIVATE / RESERVED ADDRESS HANDLING
# =====================================================

def is_enrichable_ip(value):
    """
    Return True when the value is a global (public) IP address that
    may legitimately be enriched. Private, loopback, link-local,
    multicast, and unparseable values are never enriched.
    """
    if not isinstance(value, str):
        return False

    try:
        address = ipaddress.ip_address(value)
    except ValueError:
        return False

    # is_global alone is not sufficient on Python 3.12: multicast
    # (224.0.0.0/4) reports is_global=True but must never be sent
    # to a provider. Exclude every non-unicast/special range.
    if (
        address.is_multicast
        or address.is_loopback
        or address.is_private
        or address.is_link_local
        or address.is_reserved
        or address.is_unspecified
    ):
        return False

    return address.is_global


# =====================================================
# PROVIDER INTERFACE
# =====================================================

class EnrichmentProvider:
    """
    Base class for enrichment providers.

    Subclasses implement lookup(ip) and return a dict with any of
    the following optional keys, or None when the IP has no data:

        country, region, city, latitude, longitude,
        asn, as_name, organisation,
        reputation (score or label), reputation_source

    Providers must raise nothing out of lookup(): any exception
    means "no data available" for that call.
    """

    name = "base"

    def lookup(self, ip):
        raise NotImplementedError


class HTTPProviderMixin:
    """
    Shared HTTP plumbing for providers that use a URL-based API.
    Subclasses set `url_template` (with {ip} placeholder) and
    optionally override transform(raw, ip) to extract fields.
    """

    url_template = ""
    timeout_seconds = DEFAULT_TIMEOUT_SECONDS

    def fetch_raw(self, ip):
        url = self.url_template.format(ip=ip)

        with urllib.request.urlopen(
            url,
            timeout=self.timeout_seconds,
        ) as response:
            return json.loads(response.read().decode("utf-8"))

    def transform(self, raw, ip):
        """Default: pass the raw payload through unchanged."""
        return raw

    def lookup(self, ip):
        return self.transform(self.fetch_raw(ip), ip)


# =====================================================
# BUILT-IN PROVIDER: ip-api.com (free, no key required)
# =====================================================

class IpApiProvider(HTTPProviderMixin, EnrichmentProvider):
    """
    Geolocation + ASN via http://ip-api.com (free tier, 45
    requests/minute). Use only where provider terms are reviewed.

    NOTE: the free endpoint is HTTP-only; an HTTPS deployment
    should swap in a paid/HTTPS provider implementing the same
    interface.
    """

    name = "ip-api.com"

    url_template = "http://ip-api.com/json/{ip}"

    def transform(self, raw, ip):
        if not isinstance(raw, dict) or raw.get("status") != "success":
            return None

        return {
            "country": raw.get("country"),
            "region": raw.get("regionName"),
            "city": raw.get("city"),
            "latitude": raw.get("lat"),
            "longitude": raw.get("lon"),
            "asn": raw.get("as"),
            "organisation": raw.get("isp"),
        }


# =====================================================
# CACHED ENRICHMENT SERVICE
# =====================================================

class EnrichmentService:
    """
    Orchestrates providers, caching, and failure tolerance.

    Usage:
        service = EnrichmentService(IpApiProvider())
        result = service.enrich("203.0.113.10")

    Result is always a dict (possibly with "status": "unavailable")
    so callers never need error handling for enrichment.
    """

    def __init__(
        self,
        providers,
        cache_ttl_seconds=CACHE_TTL_SECONDS,
        timeout_seconds=DEFAULT_TIMEOUT_SECONDS,
        db_file=None,
    ):
        # Accept either a single provider or a list of providers.
        if isinstance(providers, EnrichmentProvider):
            providers = [providers]

        self.providers = list(providers)
        self.cache_ttl_seconds = cache_ttl_seconds
        self.timeout_seconds = timeout_seconds
        self.db_file = db_file

        # Ensure the schema exists when a database file is specified.
        if self.db_file is not None:
            db.init_database(self.db_file)

        self._memory_cache = {}

    # -------------------------------------------------
    # CACHING
    # -------------------------------------------------

    def _cache_fresh(self, record):
        age = _age_seconds(record.get("looked_up_at"))
        return age is not None and age < self.cache_ttl_seconds

    def _memory_get(self, ip):
        record = self._memory_cache.get(ip)

        if record is not None and self._cache_fresh(record):
            return record

        return None

    # -------------------------------------------------
    # MAIN ENTRY POINT
    # -------------------------------------------------

    def enrich(self, ip, persist=True):
        """
        Enrich a source IP.

        Order of preference:
        1. Fresh in-memory cache.
        2. Fresh persisted cache (SQLite enrichment table).
        3. Provider lookup (first provider that yields data wins).

        Returns a result dict:

            {
              "ip": ..., "status": "enriched" | "private" |
                                  "unavailable" | "no_data",
              "source": provider name (when enriched),
              "looked_up_at": ISO timestamp (when enriched),
              "estimate": True (third-party data label),
              "disclaimer": ...,
              "data": {provider-specific fields},
            }
        """
        result = {
            "ip": ip,
            "estimate": True,
            "disclaimer": ENRICHMENT_DISCLAIMER,
        }

        if not is_enrichable_ip(ip):
            result["status"] = "private"
            result["note"] = (
                "Private or reserved address; not sent to "
                "external providers."
            )
            return result

        cached = self._memory_get(ip)

        if cached is None and self.db_file is not None:
            cached = load_enrichment(ip, db_file=self.db_file)

        if cached is not None and self._cache_fresh(cached):
            self._memory_cache[ip] = cached
            cached["status"] = "enriched"
            cached["cache_hit"] = True
            return cached

        # --- Provider lookup ---------------------------
        for provider in self.providers:

            data = self._safe_lookup(provider, ip)

            if data is None:
                continue

            record = {
                "ip": ip,
                "source": provider.name,
                "looked_up_at": _now_iso(),
                "estimate": True,
                "disclaimer": ENRICHMENT_DISCLAIMER,
                "data": data,
            }

            self._memory_cache[ip] = record

            if persist and self.db_file is not None:
                store_enrichment(
                    ip,
                    provider.name,
                    data,
                    db_file=self.db_file,
                )

            record["status"] = "enriched"
            record["cache_hit"] = False
            return record

        result["status"] = "unavailable"
        result["note"] = (
            "No provider returned data; enrichment is optional "
            "and event capture is unaffected."
        )
        return result

    def _safe_lookup(self, provider, ip):
        """
        Call a provider, converting ANY failure (timeout, rate
        limit, outage, malformed response) into None.
        """
        try:
            return provider.lookup(ip)
        except Exception as error:
            print(
                f"[!] Enrichment provider '{provider.name}' failed "
                f"for {ip}: {type(error).__name__}"
            )
            return None


# =====================================================
# PERSISTENCE (SQLite enrichment table)
# =====================================================

def _now_iso():
    return datetime.now(timezone.utc).isoformat()


def _age_seconds(iso_value):
    """Age of a stored record in seconds; None when unparsable."""
    try:
        looked_up = datetime.fromisoformat(
            iso_value.replace("Z", "+00:00")
        )
    except (ValueError, AttributeError, TypeError):
        return None

    if looked_up.tzinfo is None:
        looked_up = looked_up.replace(tzinfo=timezone.utc)

    return (
        datetime.now(timezone.utc) - looked_up
    ).total_seconds()


def store_enrichment(ip, source, data, db_file=None, looked_up_at=None):
    """Persist an enrichment result keyed by IP."""
    return db.store_enrichment(
        ip=ip,
        source=source,
        looked_up_at=looked_up_at or _now_iso(),
        payload=data,
        db_file=db_file,
    )


def load_enrichment(ip, db_file=None):
    """
    Load a cached enrichment record, or None.

    Uses the dedicated reader in database/db.py so the SQLite
    format stays encapsulated.
    """
    return db.load_enrichment(ip, db_file=db_file)
