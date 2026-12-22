"""API contract tests using Flask's test client.

Requires the backend requirements (Flask installed). Run from repo root:
    python -m unittest backend.tests.test_api -v
"""

import io
import unittest

from backend import create_app


class ApiTestCase(unittest.TestCase):
    def setUp(self):
        self.app = create_app({"TESTING": True})
        self.client = self.app.test_client()

    def upload_csv(self, content, filename="events.csv"):
        data = {"file": (io.BytesIO(content), filename)}
        return self.client.post("/api/datasets", data=data, content_type="multipart/form-data")

    def test_health_and_index(self):
        response = self.client.get("/api/health")
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.get_json()["status"], "ok")
        index = self.client.get("/api/").get_json()
        self.assertIn("endpoints", index)

    def test_datasets_lists_synthetic(self):
        response = self.client.get("/api/datasets")
        self.assertEqual(response.status_code, 200)
        datasets = response.get_json()["datasets"]
        self.assertEqual(datasets[0]["id"], "synthetic")
        self.assertGreater(datasets[0]["row_count"], 20)

    def test_overview_and_modules(self):
        response = self.client.get("/api/analysis/overview?module=combined")
        self.assertEqual(response.status_code, 200)
        payload = response.get_json()
        overview = payload["overview"]
        self.assertEqual(overview["module"], "combined")
        self.assertGreater(overview["flagged_events"], 0)
        self.assertEqual(overview["repeated_cyberbullying_patterns"], 1)
        self.assertEqual(overview["campaign_clusters"], 1)
        self.assertGreater(overview["total_events"], 20)

        for module in ("cyberbullying", "scam"):
            response = self.client.get(f"/api/analysis/overview?module={module}")
            self.assertEqual(response.status_code, 200)

        bad = self.client.get("/api/analysis/overview?module=unknown")
        self.assertEqual(bad.status_code, 400)
        self.assertEqual(bad.get_json()["error"]["code"], "INVALID_MODULE")

    def test_events_filter_and_pagination(self):
        response = self.client.get("/api/analysis/events?q=urgent&page=1&page_size=3")
        self.assertEqual(response.status_code, 200)
        payload = response.get_json()
        self.assertEqual(len(payload["items"]), 3)
        self.assertGreaterEqual(payload["total"], 3)

        flagged = self.client.get("/api/analysis/events?flag=cyberbullying&risk_level=low").get_json()
        self.assertTrue(flagged["items"])
        for item in flagged["items"]:
            self.assertTrue(item["flags"]["cyberbullying"])
            self.assertEqual(item["risk"]["level"], "low")

        bad = self.client.get("/api/analysis/events?risk_level=extreme")
        self.assertEqual(bad.status_code, 400)
        bad_page = self.client.get("/api/analysis/events?page=0")
        self.assertEqual(bad_page.status_code, 400)

    def test_all_analysis_sections(self):
        for section in ("behaviour", "timeline", "network", "campaigns", "evidence"):
            response = self.client.get(f"/api/analysis/{section}")
            self.assertEqual(response.status_code, 200, section)
            payload = response.get_json()
            self.assertIn(section, payload)
            self.assertEqual(payload["module"], "combined")

        full = self.client.get("/api/analysis/full").get_json()
        for key in ("overview", "events", "behaviour", "timeline", "network",
                    "campaigns", "evidence", "report", "disclaimers"):
            self.assertIn(key, full)
        self.assertIn("Evidence Summary", full["report"]["markdown"])

        report = self.client.get("/api/analysis/report").get_json()
        self.assertIn("markdown", report)
        self.assertIn("not calibrated", report["markdown"])

    def test_unknown_dataset_returns_404(self):
        response = self.client.get("/api/analysis/overview?dataset_id=missing")
        self.assertEqual(response.status_code, 404)
        self.assertEqual(response.get_json()["error"]["code"], "DATASET_NOT_FOUND")

    def test_upload_valid_csv_and_analyze(self):
        content = (
            "event_id,account_id,target_id,timestamp,message,platform,url\n"
            "U1,acct_x,target_x,2026-12-01 09:00,you are stupid,synthetic,\n"
            "U2,acct_x,target_x,2026-12-02 10:00,you are an idiot,synthetic,\n"
            "U3,acct_x,target_x,2026-12-03 11:00,you are pathetic,synthetic,\n"
            "U4,acct_y,target_y,2026-12-03 12:00,hello friend,synthetic,\n"
        ).encode("utf-8")
        response = self.upload_csv(content)
        self.assertEqual(response.status_code, 201)
        payload = response.get_json()
        dataset_id = payload["dataset"]["id"]
        self.assertTrue(dataset_id.startswith("upload-"))
        self.assertEqual(payload["validation"]["rows_accepted"], 4)

        overview = self.client.get(
            f"/api/analysis/overview?dataset_id={dataset_id}&module=cyberbullying"
        ).get_json()["overview"]
        self.assertEqual(overview["total_events"], 4)
        self.assertEqual(overview["repeated_cyberbullying_patterns"], 1)

        deleted = self.client.delete(f"/api/datasets/{dataset_id}")
        self.assertEqual(deleted.status_code, 200)
        gone = self.client.get(f"/api/analysis/overview?dataset_id={dataset_id}")
        self.assertEqual(gone.status_code, 404)

    def test_upload_csv_with_rejected_rows_keeps_valid_rows(self):
        content = (
            "event_id,account_id,target_id,timestamp,message\n"
            "R1,a,t,not-a-date,bad\n"
            "R2,a,t,2026-12-01,hello\n"
        ).encode("utf-8")
        response = self.upload_csv(content, "mixed.csv")
        self.assertEqual(response.status_code, 201)
        payload = response.get_json()
        self.assertEqual(payload["validation"]["rows_accepted"], 1)
        self.assertEqual(payload["validation"]["rows_rejected"], 1)
        self.assertEqual(payload["validation"]["missing_optional_columns"], ["platform", "url"])

    def test_invalid_uploads_return_helpful_errors(self):
        missing = self.upload_csv(b"event_id,message\nE1,hi\n", "bad.csv")
        self.assertEqual(missing.status_code, 422)
        error = missing.get_json()["error"]
        self.assertEqual(error["code"], "MISSING_COLUMNS")
        self.assertIn("account_id", error["message"])

        wrong_type = self.upload_csv(b"data", "bad.txt")
        self.assertEqual(wrong_type.status_code, 422)
        self.assertEqual(wrong_type.get_json()["error"]["code"], "INVALID_FILE_TYPE")

        no_file = self.client.post("/api/datasets", data={}, content_type="multipart/form-data")
        self.assertEqual(no_file.status_code, 422)
        self.assertEqual(no_file.get_json()["error"]["code"], "MISSING_FILE")

        empty = self.upload_csv(b"", "empty.csv")
        self.assertEqual(empty.status_code, 422)

        no_valid = self.upload_csv(
            b"event_id,account_id,target_id,timestamp,message\n"
            b"E1,a,t,bad-date,hi\n",
            "badrows.csv",
        )
        self.assertEqual(no_valid.status_code, 422)
        self.assertEqual(no_valid.get_json()["error"]["code"], "NO_VALID_ROWS")

    def test_cannot_delete_synthetic_dataset(self):
        response = self.client.delete("/api/datasets/synthetic")
        self.assertEqual(response.status_code, 400)
        self.assertEqual(response.get_json()["error"]["code"], "CANNOT_DELETE_SYNTHETIC")

    def test_unknown_route_returns_json_404(self):
        response = self.client.get("/api/does-not-exist")
        self.assertEqual(response.status_code, 404)
        self.assertEqual(response.get_json()["error"]["code"], "NOT_FOUND")

    def test_serves_frontend_from_public_dir(self):
        index = self.client.get("/")
        self.assertEqual(index.status_code, 200)
        self.assertIn("text/html", index.content_type)
        self.assertIn(b"Mahamaya Shield", index.data)

        script = self.client.get("/app.js")
        self.assertEqual(script.status_code, 200)
        self.assertIn("javascript", script.content_type)

        styles = self.client.get("/dashboard.css")
        self.assertEqual(styles.status_code, 200)
        self.assertIn("text/css", styles.content_type)

        missing = self.client.get("/does-not-exist.txt")
        self.assertEqual(missing.status_code, 404)
        self.assertEqual(missing.get_json()["error"]["code"], "NOT_FOUND")


if __name__ == "__main__":
    unittest.main()
