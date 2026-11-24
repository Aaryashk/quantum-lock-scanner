"""Checks for the web-app (App Service) and Front Door reader - using pre-written Azure answers."""

import unittest

from qlock.azure_cli import AzureError
from qlock.azure_scan import CDN_API, normalize_tls_version, scan_web_settings
from qlock.cbom import build_cbom
from qlock.locks import AMBER, GREEN, HANDSHAKE, RED, UNKNOWN, Lock, judge_lock, rank_urgency

APP = "/subscriptions/s/resourceGroups/g/providers/Microsoft.Web/sites/"
GATE = "/subscriptions/s/resourceGroups/g/providers/Microsoft.Cdn/profiles/frontgate"

FAKE_ANSWERS = {
    ("webapp", "list"): [
        {"id": APP + "shop", "name": "shop", "state": "Running", "httpsOnly": True,
         "defaultHostName": "shop.azurewebsites.net",
         "hostNames": ["shop.azurewebsites.net", "shop.example.com"]},
        {"id": APP + "oldapi", "name": "oldapi", "state": "Running", "httpsOnly": False,
         "defaultHostName": "oldapi.azurewebsites.net", "hostNames": ["oldapi.azurewebsites.net"]},
        {"id": APP + "paused", "name": "paused", "state": "Stopped", "httpsOnly": True,
         "defaultHostName": "paused.azurewebsites.net", "hostNames": ["paused.azurewebsites.net"]},
        {"id": APP + "secret", "name": "secret", "state": "Running"},
    ],
    ("webapp", "config", "show", "--ids", APP + "shop"): {"minTlsVersion": "1.3",
                                                          "scmMinTlsVersion": "1.2"},
    ("webapp", "config", "show", "--ids", APP + "oldapi"): {"minTlsVersion": "1.0"},
    ("webapp", "config", "show", "--ids", APP + "paused"): {"minTlsVersion": "1.2"},
    ("resource", "list", "--resource-type", "Microsoft.Cdn/profiles"): [
        {"id": GATE, "name": "frontgate", "sku": {"name": "Standard_AzureFrontDoor"}},
        {"id": "/x/plaincdn", "name": "plaincdn", "sku": {"name": "Standard_Microsoft"}},
    ],
    ("rest", "--method", "get", "--url", f"{GATE}/customDomains?{CDN_API}"): {"value": [
        {"name": "www", "properties": {"hostName": "www.example.com", "tlsSettings": {
            "certificateType": "ManagedCertificate", "minimumTlsVersion": "TLS12"}}},
    ]},
    ("rest", "--method", "get", "--url", f"{GATE}/afdEndpoints?{CDN_API}"): {"value": [
        {"properties": {"hostName": "frontgate-abc.z01.azurefd.net", "enabledState": "Enabled"}},
        {"properties": {"hostName": "old-xyz.z01.azurefd.net", "enabledState": "Disabled"}},
    ]},
}


def fake_az(args):
    if args == ["webapp", "config", "show", "--ids", APP + "secret"]:
        raise AzureError("AuthorizationFailed")
    return FAKE_ANSWERS[tuple(args)]


class TestReadingWebSettings(unittest.TestCase):
    """These should pass right now."""

    def setUp(self):
        self.locks, self.notes, self.hosts = scan_web_settings(run=fake_az)
        self.by_place = {lock.where: lock.kind for lock in self.locks}

    def test_reads_every_tls_setting(self):
        self.assertEqual(self.by_place, {
            "App Service 'shop': oldest TLS version allowed": "TLS1.3",
            "App Service 'shop' (deploy door): oldest TLS version allowed": "TLS1.2",
            "App Service 'oldapi': oldest TLS version allowed": "TLS1.0",
            "App Service 'paused': oldest TLS version allowed": "TLS1.2",
            "Front Door 'frontgate': www.example.com: oldest TLS version allowed": "TLS1.2",
        })
        self.assertTrue(all(lock.job == HANDSHAKE for lock in self.locks))

    def test_finds_the_public_doors(self):
        # Custom name instead of Azure's own; stopped apps and switched-off endpoints skipped.
        self.assertEqual(self.hosts, ["shop.example.com", "oldapi.azurewebsites.net",
                                      "www.example.com", "frontgate-abc.z01.azurefd.net"])

    def test_plain_http_and_locked_apps_become_notes(self):
        self.assertTrue(any("oldapi" in n and "http://" in n for n in self.notes))
        self.assertTrue(any("secret" in n for n in self.notes))

    def test_both_azure_spellings_mean_the_same(self):
        for raw, expected in (("1.2", "TLS1.2"), ("TLS12", "TLS1.2"), ("TLS13", "TLS1.3"),
                              ("1.0", "TLS1.0"), (None, "TLS-NOT-SET")):
            self.assertEqual(normalize_tls_version(raw), expected)

    def test_cbom_lists_tls_as_a_protocol(self):
        cbom = build_cbom("Test Co", [Lock("App Service 'x': oldest TLS version allowed",
                                           "TLS1.2", 0, HANDSHAKE)])
        crypto = cbom["components"][0]["cryptoProperties"]
        self.assertEqual(crypto, {"assetType": "protocol",
                                  "protocolProperties": {"type": "tls", "version": "1.2"}})


class TestYourTlsRules(unittest.TestCase):
    """These turn from FAIL to OK once you add the TLS rules to judge_lock() in qlock/locks.py."""

    def test_retired_versions_are_red(self):
        self.assertEqual(judge_lock("TLS1.0", 0), RED)
        self.assertEqual(judge_lock("TLS1.1", 0), RED)

    def test_tls_1_2_is_not_green(self):
        # TLS 1.2 can never carry the quantum-safe (ML-KEM) handshake.
        self.assertIn(judge_lock("TLS1.2", 0), (RED, AMBER))

    def test_tls_1_3_is_green(self):
        # The best setting there is; the door check separately judges the real handshake.
        self.assertEqual(judge_lock("TLS1.3", 0), GREEN)

    def test_missing_setting_needs_a_human(self):
        self.assertEqual(judge_lock("TLS-NOT-SET", 0), UNKNOWN)

    def test_tls_1_0_app_is_fixed_first(self):
        self.assertEqual(rank_urgency(HANDSHAKE, judge_lock("TLS1.0", 0)), "MOST URGENT")


if __name__ == "__main__":
    unittest.main()
