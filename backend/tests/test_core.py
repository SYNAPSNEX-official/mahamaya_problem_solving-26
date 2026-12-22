"""Unit tests for the core analysis engine (no Flask required).

Run from the repository root:
    python -m unittest backend.tests.test_core -v
"""

import unittest

from backend.core.analysis import (
    build_analysis,
    normalise_template,
    query_events,
)
from backend.core.datasets import synthetic_dataframe, validate_csv_bytes
from backend.core.errors import ValidationError
from backend.core.indicators import analyse_message
from backend.core.report import build_markdown

SYNTHETIC_INFO = {
    "id": "synthetic",
    "name": "Built-in synthetic demonstration dataset",
    "source": "builtin",
}


class SyntheticScenarioTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.df = synthetic_dataframe()
        cls.combined = build_analysis(cls.df, SYNTHETIC_INFO, "combined")
        cls.bullying = build_analysis(cls.df, SYNTHETIC_INFO, "cyberbullying")
        cls.scam = build_analysis(cls.df, SYNTHETIC_INFO, "scam")

    def test_dataset_covers_all_scenarios(self):
        self.assertGreaterEqual(len(self.df), 24)
        for column in ["event_id", "account_id", "target_id", "timestamp", "message"]:
            self.assertIn(column, self.df.columns)
        accounts = set(self.df["account_id"])
        for expected in ["acct_alpha", "acct_scam_a", "acct_scam_b", "acct_benign_1"]:
            self.assertIn(expected, accounts)
        self.assertEqual(self.df["event_id"].nunique(), len(self.df))

    def test_repeated_cyberbullying_detected_but_isolated_toxicity_is_not(self):
        findings = self.combined["evidence"]["findings"]
        repeated = [f for f in findings if f["pattern_type"] == "repeated_targeting"]
        self.assertEqual(len(repeated), 1)
        finding = repeated[0]
        self.assertEqual(finding["account_ids"], ["acct_alpha"])
        self.assertEqual(finding["target_ids"], ["target_01"])
        self.assertGreaterEqual(len(finding["event_ids"]), 3)
        self.assertEqual(finding["risk"]["level"], "high")

        isolated_accounts = {
            item["account_id"]
            for item in self.combined["evidence"]["isolated_observations"]
        }
        self.assertEqual(
            isolated_accounts,
            {"acct_bravo", "acct_charlie", "acct_delta", "acct_echo"},
        )
        for item in self.combined["evidence"]["isolated_observations"]:
            self.assertEqual(len(item["event_ids"]), 1)
            self.assertNotIn(item["account_id"], finding["account_ids"])

        # Isolated senders must have low review priority, not a repeated pattern.
        accounts = {a["account_id"]: a for a in self.combined["behaviour"]["accounts"]}
        for account_id in isolated_accounts:
            self.assertEqual(accounts[account_id]["risk"]["level"], "low")
            self.assertEqual(accounts[account_id]["flagged_events"], 1)

    def test_benign_messages_are_not_flagged(self):
        benign_ids = set(
            self.df.loc[
                self.df["account_id"].str.startswith("acct_benign"), "event_id"
            ]
        )
        flagged_benign = [
            event["event_id"]
            for event in self.combined["events"]
            if event["event_id"] in benign_ids and event["flagged"]
        ]
        self.assertEqual(flagged_benign, [])

    def test_scam_campaign_detected_with_shared_domain_and_template(self):
        campaigns = self.scam["campaigns"]
        self.assertTrue(campaigns["enabled"])
        self.assertEqual(len(campaigns["clusters"]), 1)
        cluster = campaigns["clusters"][0]
        self.assertEqual(set(cluster["account_ids"]), {"acct_scam_a", "acct_scam_b"})
        self.assertGreaterEqual(len(cluster["target_ids"]), 3)
        self.assertEqual(cluster["shared_domains"][0]["domain"], "example.com")
        self.assertTrue(cluster["shared_templates"])
        self.assertEqual(cluster["risk"]["level"], "high")
        self.assertIn("example.com", self.combined["campaigns"]["shared_domains"][0]["domain"])
        self.assertGreaterEqual(len(campaigns["repeated_templates"]), 1)
        self.assertEqual(
            {item["account_id"] for item in campaigns["multi_target_accounts"]},
            {"acct_scam_a", "acct_scam_b"},
        )

    def test_module_filtering(self):
        self.assertEqual(self.bullying["overview"]["scam_flagged_events"], 0)
        self.assertEqual(self.bullying["overview"]["campaign_clusters"], 0)
        self.assertEqual(self.scam["overview"]["bullying_flagged_events"], 0)
        self.assertEqual(self.scam["overview"]["repeated_cyberbullying_patterns"], 0)
        self.assertEqual(self.scam["overview"]["isolated_toxicity_observations"], 0)
        self.assertTrue(self.scam["campaigns"]["clusters"][0]["metrics"]["multi_account"])

    def test_findings_are_traceable_to_event_ids(self):
        event_ids = {event["event_id"] for event in self.combined["events"]}
        for finding in self.combined["evidence"]["findings"]:
            self.assertTrue(finding["event_ids"])
            for event_id in finding["event_ids"]:
                self.assertIn(event_id, event_ids)
            self.assertTrue(finding["risk"]["reasons"])
            self.assertTrue(finding["risk"]["components"])
            self.assertTrue(finding["uncertainty"])
            self.assertTrue(finding["alternative_explanations"])

    def test_event_risk_exposes_components_and_reasons(self):
        flagged = [event for event in self.combined["events"] if event["flagged"]]
        self.assertTrue(flagged)
        for event in flagged:
            self.assertGreater(event["risk"]["score"], 0)
            self.assertIn(event["risk"]["level"], ("low", "medium", "high"))
            self.assertTrue(event["risk"]["reasons"])
            self.assertTrue(event["risk"]["components"])
            self.assertIn("not calibrated probabilities", event["risk"]["disclaimer"])

    def test_timeline_and_network_shapes(self):
        timeline = self.combined["timeline"]
        self.assertTrue(timeline["series"])
        self.assertEqual(sum(row["total"] for row in timeline["series"]), len(self.df))
        network = self.combined["network"]
        self.assertTrue(network["directed"])
        self.assertTrue(network["disclaimer"])
        flagged_edges = [edge for edge in network["edges"] if edge["flagged_weight"] > 0]
        self.assertTrue(flagged_edges)
        alpha_edges = [
            edge for edge in network["edges"]
            if edge["source_label"] == "acct_alpha" and edge["target_label"] == "target_01"
        ]
        self.assertEqual(alpha_edges[0]["weight"], 6)
        self.assertEqual(alpha_edges[0]["bullying_count"], 6)

    def test_evidence_query_filtering_and_pagination(self):
        events = self.scam["events"]
        result = query_events(events, q="urgent", page=1, page_size=2)
        self.assertGreater(result["total"], 2)
        self.assertEqual(len(result["items"]), 2)
        self.assertGreater(result["total_pages"], 1)

        scam_only = query_events(events, flag="scam")
        self.assertTrue(all(item["flags"]["scam"] for item in scam_only["items"]))
        self.assertEqual(query_events(events, flag="cyberbullying")["total"], 0)

        none_risk = query_events(events, risk_level="none")
        self.assertTrue(all(item["risk"]["level"] == "none" for item in none_risk["items"]))

    def test_report_contains_findings_and_disclaimers(self):
        markdown = build_markdown(self.combined)
        self.assertIn("Evidence Summary", markdown)
        self.assertIn("F-BULLY-01", markdown)
        self.assertIn("F-SCAM-CLUSTER-01", markdown)
        self.assertIn("not calibrated", markdown)
        self.assertIn("Alternative explanations", markdown)
        for finding in self.combined["evidence"]["findings"]:
            for event_id in finding["event_ids"]:
                self.assertIn(event_id, markdown)


class IndicatorTests(unittest.TestCase):
    def test_password_question_is_not_a_credential_request(self):
        analysis = analyse_message(
            "I forgot my password for the library portal, do you know who to ask?", ""
        )
        self.assertEqual(analysis["scam_indicators"], [])

    def test_deadline_does_not_match_dead(self):
        analysis = analyse_message("The deadline for the project is tomorrow", "")
        self.assertEqual(analysis["bullying_indicators"], [])

    def test_scam_message_matches_multiple_rules(self):
        analysis = analyse_message(
            "URGENT: Verify your login credentials at https://example.com/verify-login "
            "within 24 hours or your account will be suspended.",
            "https://example.com/verify-login",
        )
        subcategories = {item["subcategory"] for item in analysis["scam_indicators"]}
        self.assertTrue({"urgency", "credentials"} <= subcategories)
        self.assertTrue(analysis["url_analysis"])
        signal_codes = {s["code"] for s in analysis["url_analysis"][0]["signals"]}
        self.assertIn("credential_path", signal_codes)

    def test_url_signals(self):
        analysis = analyse_message(
            "check http://192.168.1.5/login and https://example.com/x", ""
        )
        first, second = analysis["url_analysis"]
        self.assertIn("ip_literal", {s["code"] for s in first["signals"]})
        self.assertIn("insecure_http", {s["code"] for s in first["signals"]})
        self.assertFalse(second["suspicious"])

    def test_template_normalisation_removes_urls_and_numbers(self):
        one = normalise_template("Verify at https://example.com/a within 24 hours")
        two = normalise_template("Verify at https://example.com/b within 12 hours")
        self.assertEqual(one, two)
        self.assertIn("<url>", one)
        self.assertIn("<num>", one)


class CsvValidationTests(unittest.TestCase):
    def test_valid_csv_with_optional_columns(self):
        content = (
            "event_id,account_id,target_id,timestamp,message,platform,url\n"
            "E1,acct_1,t1,2026-12-01 10:00,hello there,synthetic,\n"
            "E2,acct_1,t1,2026-12-02T11:00:00Z,you are stupid,synthetic,\n"
        ).encode("utf-8")
        frame, validation = validate_csv_bytes(content, "ok.csv")
        self.assertEqual(len(frame), 2)
        self.assertEqual(validation["rows_accepted"], 2)
        self.assertEqual(validation["rows_rejected"], 0)
        self.assertTrue(frame["timestamp"].iloc[0].endswith("+00:00"))

    def test_optional_columns_defaulted(self):
        content = (
            "event_id,account_id,target_id,timestamp,message\n"
            "E1,acct_1,t1,2026-12-01 10:00,hello\n"
        ).encode("utf-8")
        frame, validation = validate_csv_bytes(content, "minimal.csv")
        self.assertEqual(frame["platform"].iloc[0], "unspecified")
        self.assertEqual(frame["url"].iloc[0], "")
        self.assertEqual(validation["missing_optional_columns"], ["platform", "url"])

    def test_missing_required_columns_raise_helpful_error(self):
        content = b"event_id,message\nE1,hello\n"
        with self.assertRaises(ValidationError) as context:
            validate_csv_bytes(content, "bad.csv")
        error = context.exception
        self.assertEqual(error.code, "MISSING_COLUMNS")
        self.assertEqual(error.status, 422)
        self.assertIn("account_id", error.message)
        self.assertIn("target_id", error.message)
        self.assertIn("timestamp", error.message)

    def test_bad_rows_are_rejected_not_inferred(self):
        content = (
            "event_id,account_id,target_id,timestamp,message\n"
            "E1,acct_1,t1,not-a-date,bad timestamp\n"
            "E2,acct_1,t1,2026-12-01,missing? no\n"
            "E2,acct_1,t1,2026-12-01,duplicate id\n"
            "E3,,t1,2026-12-01,no sender\n"
            "E4,acct_1,,2026-12-01,no target is not inferred\n"
            "E5,acct_1,t1,2026-12-02,valid message\n"
        ).encode("utf-8")
        frame, validation = validate_csv_bytes(content, "mixed.csv")
        self.assertEqual(len(frame), 2)
        self.assertEqual(validation["rows_accepted"], 2)
        self.assertEqual(validation["rows_rejected"], 4)
        reasons = " | ".join(item["reason"] for item in validation["rejected_rows"])
        self.assertIn("unparseable timestamp", reasons)
        self.assertIn("duplicate event_id", reasons)
        self.assertIn("missing account_id", reasons)
        self.assertIn("missing target_id", reasons)

    def test_empty_or_malformed_files_raise(self):
        for payload in (b"", b"\n\n"):
            with self.assertRaises(ValidationError) as context:
                validate_csv_bytes(payload, "empty.csv")
            self.assertEqual(context.exception.code, "EMPTY_FILE")
        with self.assertRaises(ValidationError) as context:
            validate_csv_bytes(b"event_id,account_id,target_id,timestamp,message\n", "header.csv")
        self.assertEqual(context.exception.code, "INVALID_CSV")

    def test_invalid_utf8_raises(self):
        with self.assertRaises(ValidationError) as context:
            validate_csv_bytes(b"\xff\xfe\x00bad", "bad.csv")
        self.assertEqual(context.exception.code, "INVALID_ENCODING")


if __name__ == "__main__":
    unittest.main()
