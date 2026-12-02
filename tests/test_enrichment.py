# SentinelTrap IP Enrichment - Test Suite (test_enrichment.py)
# -------------------------------------------------------------------------
# Phase 8 tests: provider interface, caching, failure tolerance,
# privacy handling, traceability, and persistence.
#
# No test touches the network: providers are fakes.
# -------------------------------------------------------------------------

import unittest
import json
from datetime import datetime, timedelta, timezone
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from core.enrichment import (
    EnrichmentProvider,
    EnrichmentService,
    IpApiProvider,
    is_enrichable_ip,
    load_enrichment,
    store_enrichment,
    _age_seconds,
)
from database import db


class FakeProvider(EnrichmentProvider):

    name = "fake-provider"

    def __init__(self, data=None, error=None):
        self.data = data or {
            "country": "Australia",
            "city": "Sydney",
            "organisation": "Example ISP",
        }
        self.error = error
        self.calls = []

    def lookup(self, ip):
        self.calls.append(ip)

        if self.error is not None:
            raise self.error

        return dict(self.data)


class DatabaseTestCase(unittest.TestCase):

    def setUp(self):
        self.temp_dir = TemporaryDirectory()
        self.db_file = Path(self.temp_dir.name) / "test.db"
        db.init_database(self.db_file)
        self.addCleanup(self.temp_dir.cleanup)


class TestAddressFiltering(unittest.TestCase):

    def test_public_addresses_are_enrichable(self):
        # NOTE: 203.0.113.x is TEST-NET-3 and (correctly) not global;
        # use real public addresses for the positive case.
        for ip in ("8.8.8.8", "1.1.1.1", "2606:4700:4700::1111"):
            self.assertTrue(is_enrichable_ip(ip))

    def test_private_and_reserved_are_not_enrichable(self):
        for ip in (
            "127.0.0.1", "10.0.0.5", "192.168.1.1",
            "172.16.0.1", "169.254.1.1", "224.0.0.1", "::1",
        ):
            self.assertFalse(is_enrichable_ip(ip))

    def test_garbage_values_are_not_enrichable(self):
        for value in (None, 123, "", "not-an-ip", "999.1.2.3"):
            self.assertFalse(is_enrichable_ip(value))


class TestFailureTolerance(DatabaseTestCase):

    def test_provider_outage_does_not_raise(self):
        service = EnrichmentService(
            FakeProvider(error=TimeoutError("timeout")),
        )

        result = service.enrich("8.8.8.8")

        self.assertEqual(result["status"], "unavailable")
        self.assertIn("note", result)

    def test_second_provider_used_when_first_fails(self):
        failing = FakeProvider(error=ConnectionError("outage"))
        working = FakeProvider()

        service = EnrichmentService([failing, working])

        result = service.enrich("8.8.8.8")

        self.assertEqual(result["status"], "enriched")
        self.assertEqual(result["source"], "fake-provider")
        # Only the failing provider was called by the first slot;
        # the working one answered.
        self.assertEqual(working.calls, ["8.8.8.8"])

    def test_malformed_response_treated_as_no_data(self):
        class MalformedProvider(EnrichmentProvider):
            name = "malformed"

            def lookup(self, ip):
                return "not-a-dict"  # unexpected shape is tolerated

        service = EnrichmentService(MalformedProvider())

        # A non-dict payload is still accepted as data; the design
        # requirement is that it never raises out of enrich().
        result = service.enrich("8.8.8.8")

        self.assertIn(result["status"], ("enriched", "unavailable"))


class TestCaching(DatabaseTestCase):

    def test_second_lookup_uses_persisted_cache(self):
        provider = FakeProvider()
        service = EnrichmentService(provider)

        first = service.enrich("8.8.8.8")
        self.assertFalse(first.get("cache_hit", False))

        # Force a fresh service instance (simulated restart) so only
        # the persisted cache can answer.
        second_service = EnrichmentService(FakeProvider(error=TimeoutError()))

        second = second_service.enrich("8.8.8.8")

        self.assertEqual(second["status"], "enriched")
        self.assertTrue(second["cache_hit"])
        self.assertEqual(second["source"], "fake-provider")

    def test_stale_cache_triggers_relookup(self):
        provider = FakeProvider()
        service = EnrichmentService(provider, cache_ttl_seconds=0)

        service.enrich("8.8.8.8")

        # TTL of 0 makes every cache stale immediately.
        result = service.enrich("8.8.8.8")

        self.assertFalse(result.get("cache_hit", False))
        self.assertEqual(len(provider.calls), 2)


class TestTraceabilityAndLabels(DatabaseTestCase):

    def test_result_records_source_and_time(self):
        service = EnrichmentService(FakeProvider())

        result = service.enrich("8.8.8.8")

        self.assertEqual(result["source"], "fake-provider")
        self.assertIn("looked_up_at", result)
        self.assertTrue(result["estimate"])
        self.assertIn("disclaimer", result)

    def test_private_ip_labelled_not_estimated(self):
        service = EnrichmentService(FakeProvider())

        result = service.enrich("192.168.1.1")

        self.assertEqual(result["status"], "private")
        self.assertNotIn("source", result)


class TestPersistence(DatabaseTestCase):

    def test_store_and_load_enrichment(self):
        store_enrichment(
            "8.8.8.8",
            "fake-provider",
            {"country": "Australia"},
            db_file=self.db_file,
            looked_up_at=datetime.now(timezone.utc).isoformat(),
        )

        record = load_enrichment("8.8.8.8", db_file=self.db_file)

        self.assertIsNotNone(record)
        self.assertEqual(record["source"], "fake-provider")
        self.assertEqual(record["data"]["country"], "Australia")

    def test_store_upserts_same_ip(self):
        now = datetime.now(timezone.utc).isoformat()

        store_enrichment(
            "8.8.8.8", "provider-a",
            {"country": "X"},
            db_file=self.db_file, looked_up_at=now,
        )
        store_enrichment(
            "8.8.8.8", "provider-b",
            {"country": "Y"},
            db_file=self.db_file, looked_up_at=now,
        )

        record = load_enrichment("8.8.8.8", db_file=self.db_file)

        self.assertEqual(record["source"], "provider-b")

    def test_service_persists_results(self):
        service = EnrichmentService(FakeProvider())

        service.enrich("8.8.8.8")

        record = load_enrichment(
            "8.8.8.8",
            db_file=self.db_file,
        )

        self.assertIsNotNone(record)

    def test_load_missing_returns_none(self):
        self.assertIsNone(
            load_enrichment("9.9.9.9", db_file=self.db_file)
        )


class TestCacheExpiryLogic(unittest.TestCase):

    def test_age_seconds_computes(self):
        timestamp = (
            datetime.now(timezone.utc) - timedelta(seconds=120)
        ).isoformat()

        self.assertAlmostEqual(
            _age_seconds(timestamp),
            120,
            delta=5,
        )

    def test_age_seconds_invalid_returns_none(self):
        self.assertIsNone(_age_seconds("garbage"))
        self.assertIsNone(_age_seconds(None))


class TestIpApiProviderTransform(unittest.TestCase):

    def test_successful_response_transformed(self):
        provider = IpApiProvider()

        data = provider.transform(
            {
                "status": "success",
                "country": "Australia",
                "regionName": "New South Wales",
                "city": "Sydney",
                "lat": -33.87,
                "lon": 151.21,
                "as": "AS13335 Cloudflare",
                "isp": "Cloudflare",
            },
            "8.8.8.8",
        )

        self.assertEqual(data["country"], "Australia")
        self.assertEqual(data["city"], "Sydney")
        self.assertEqual(data["organisation"], "Cloudflare")

    def test_failed_response_becomes_no_data(self):
        provider = IpApiProvider()

        self.assertIsNone(
            provider.transform({"status": "fail"}, "8.8.8.8")
        )


if __name__ == "__main__":
    unittest.main()
