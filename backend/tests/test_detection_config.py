"""Strict config validation and explicitly scoped synthetic suppression tests."""

import copy
import unittest

from backend.app.detection.config import digest, validate
from backend.app.detection.engine import run
from backend.tests.detection_fixtures import BASE, linux


def scan(config):
    return run([linux()], config, correlate=False, now=BASE)


class DetectionConfigTests(unittest.TestCase):
    def test_defaults_are_independent_and_deterministically_hashed(self):
        a, b = validate(), validate()
        self.assertEqual(digest(a), digest(b))
        a["rules"]["WIN-PS-001"]["enabled"] = False
        self.assertTrue(b["rules"]["WIN-PS-001"]["enabled"])

    def test_unknown_fields_versions_and_rule_ids_refused(self):
        for config in ([], {"version": True}, {"version": 2}, {"unknown": 1}, {"rules": {"unknown": {}}}):
            with self.subTest(config=config), self.assertRaises(ValueError):
                validate(config)

    def test_invalid_threshold_window_score_and_enabled_refused(self):
        for values in ({"threshold": 1}, {"threshold": True}, {"threshold": 1001}, {"window_seconds": 0},
                       {"window_seconds": 1.5}, {"score": 101}, {"score": True}, {"enabled": "false"}, {"surprise": 1}):
            with self.subTest(values=values), self.assertRaises(ValueError):
                validate({"rules": {"LIN-AUTH-002": values}})

    def test_windows_do_not_accept_nonfinite_json_numbers(self):
        for value in (float("nan"), float("inf")):
            with self.assertRaises(ValueError):
                validate({"rules": {"LIN-AUTH-002": {"window_seconds": value}}})

    def test_bad_networks_and_aliases_refused(self):
        for config in ({"ssh_policy": {"trusted_networks": ["192.0.2.1/24"]}},
                       {"ssh_policy": {"trusted_networks": "192.0.2.0/24"}},
                       {"ssh_policy": {"unknown": []}}, {"account_aliases": {"synthetic-alice": "person:alice"}}):
            with self.assertRaises(ValueError):
                validate(config)

    def test_suppression_requires_reason_ids_and_scope(self):
        invalid = [{}, {"rule_ids": [], "reason": "test", "hostname": "*"},
                   {"rule_ids": ["LIN-AUTH-001"], "reason": "test"},
                   {"rule_ids": ["LIN-AUTH-001"], "reason": "", "hostname": "*"}]
        for value in invalid:
            with self.assertRaises(ValueError):
                validate({"suppressions": [value]})

    def test_scoped_suppression_is_reported_and_statistics_are_retained(self):
        result = scan({"suppressions": [{"rule_ids": ["LIN-AUTH-001"], "hostname": "SYNTHETIC-*",
                                        "account": "synthetic-alice", "reason": "Synthetic exercise only"}]})
        self.assertEqual(result["findings"], [])
        self.assertEqual(result["suppressed"][0]["reason"], "Synthetic exercise only")
        self.assertEqual(result["statistics"]["rules"]["LIN-AUTH-001"]["suppressed"], 1)

    def test_nonmatching_suppression_does_not_hide_event(self):
        result = scan({"suppressions": [{"rule_ids": ["LIN-AUTH-001"], "account": "other-account", "reason": "test"}]})
        self.assertEqual(len(result["findings"]), 1)

    def test_suppression_expiry_includes_exact_boundary(self):
        item = {"rule_ids": ["LIN-AUTH-001"], "hostname": "*", "reason": "test", "expires_at": BASE.isoformat()}
        self.assertEqual(len(scan({"suppressions": [item]})["findings"]), 1)
        item["expires_at"] = "2026-12-14T00:00:00Z"
        self.assertEqual(len(scan({"suppressions": [item]})["findings"]), 0)

    def test_naive_suppression_expiry_rejected(self):
        with self.assertRaises(ValueError):
            validate({"suppressions": [{"rule_ids": ["LIN-AUTH-001"], "hostname": "*", "reason": "test", "expires_at": "2026-12-13T00:00:00"}]})

    def test_validation_does_not_modify_caller_configuration(self):
        config = {"ssh_policy": {"trusted_networks": ["192.0.2.0/24"]}}
        before = copy.deepcopy(config)
        validate(config)
        self.assertEqual(config, before)

    def test_empty_and_wrong_case_alias_keys_rejected(self):
        for key in ("linux_journal:", "windows_sysmon:LAB\\Alice"):
            with self.assertRaises(ValueError):
                validate({"account_aliases": {key: "synthetic-person"}})
