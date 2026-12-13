"""Local HTTP security regressions, synthetic data and ephemeral loopback ports."""

import http.client
import json
import unittest

from backend.tests.test_dashboard_api import DashboardFixture


class DashboardSecurityTests(DashboardFixture, unittest.TestCase):
    def mutation(self):
        return "/api/alerts/18/transition", dict(target="acknowledged", **self.edits(1))

    def test_server_binds_only_ipv4_loopback(self):
        self.assertEqual(self.server.server_address[0], "127.0.0.1")

    def test_all_responses_disable_caching_sniffing_framing_and_external_scripts(self):
        for path in ("/", "/api/bootstrap", "/api/alerts/18", "/not-found"):
            _, _, headers = self.request("GET", path)
            self.assertIn("no-store", headers.get("cache-control", ""))
            self.assertEqual(headers.get("x-content-type-options"), "nosniff")
            policy = headers.get("content-security-policy", "")
            self.assertIn("default-src 'self'", policy)
            self.assertIn("frame-ancestors 'none'", policy)
            self.assertNotIn("unsafe-inline", policy)
            self.assertNotIn("unsafe-eval", policy)

    def test_host_rebinding_header_is_rejected(self):
        code, _, _ = self.request("GET", "/api/bootstrap", headers={"Host": "attacker.invalid"})
        self.assertEqual(code, 403)

    def test_cross_origin_get_and_post_are_rejected_without_cors(self):
        code, _, headers = self.request("GET", "/api/alerts", headers={"Origin": "https://attacker.invalid"})
        self.assertEqual(code, 403)
        self.assertNotIn("access-control-allow-origin", headers)
        path, data = self.mutation()
        self.assertEqual(self.request("POST", path, data, headers={"Origin": "https://attacker.invalid"})[0], 403)

    def test_cross_site_fetch_metadata_is_rejected(self):
        self.assertEqual(self.request("GET", "/api/bootstrap", headers={"Sec-Fetch-Site": "cross-site"})[0], 403)

    def test_post_without_session_is_rejected(self):
        path, data = self.mutation()
        self.assertEqual(self.request("POST", path, data, authorized=False, headers={"Origin": self.origin, "X-AEGIS-CSRF": self.csrf})[0], 403)

    def test_post_without_csrf_is_rejected(self):
        path, data = self.mutation()
        self.assertEqual(self.request("POST", path, data, authorized=False, headers={"Origin": self.origin, "Cookie": self.cookie})[0], 403)

    def test_post_without_origin_is_rejected(self):
        path, data = self.mutation()
        self.assertEqual(self.request("POST", path, data, authorized=False, headers={"Cookie": self.cookie, "X-AEGIS-CSRF": self.csrf})[0], 403)

    def test_forged_csrf_and_unrelated_session_cookie_are_rejected(self):
        path, data = self.mutation()
        self.assertEqual(self.request("POST", path, data, headers={"X-AEGIS-CSRF": "0" * 64})[0], 403)
        self.assertEqual(self.request("POST", path, data, headers={"Cookie": "aegis-session=forged"})[0], 403)

    def test_csrf_is_bound_to_its_issued_session(self):
        _, second, headers = self.request("GET", "/api/bootstrap", authorized=False)
        other_cookie = headers["set-cookie"].split(";", 1)[0]
        path, data = self.mutation()
        self.assertEqual(self.request("POST", path, data, headers={"Cookie": other_cookie, "X-AEGIS-CSRF": self.csrf})[0], 403)
        self.assertNotEqual(self.csrf, second["csrf_token"])

    def test_get_cannot_execute_mutation(self):
        path, _ = self.mutation()
        self.assertIn(self.request("GET", path)[0], (404, 405))
        self.assertEqual(self.request("GET", "/api/alerts/18")[1]["version"], 1)

    def test_malformed_json_and_array_input_are_rejected(self):
        path, _ = self.mutation()
        self.assertEqual(self.request("POST", path, raw=b"{")[0], 400)
        self.assertEqual(self.request("POST", path, data=[])[0], 400)

    def test_non_json_and_unknown_body_fields_are_rejected(self):
        path, data = self.mutation()
        self.assertIn(self.request("POST", path, data, headers={"Content-Type": "text/plain"})[0], (400, 415))
        self.assertEqual(self.request("POST", path, dict(data, path="C:/AEGIS-Runtime/aegis.db"))[0], 400)

    def test_oversized_payload_is_rejected_from_length_without_consuming_body(self):
        client = http.client.HTTPConnection("127.0.0.1", self.server.server_address[1], timeout=5)
        try:
            client.putrequest("POST", "/api/iocs/import")
            for key, value in {"Cookie": self.cookie, "Origin": self.origin, "X-AEGIS-CSRF": self.csrf,
                               "Content-Type": "application/json", "Content-Length": "1048577"}.items():
                client.putheader(key, value)
            client.endheaders()
            response = client.getresponse()
            self.assertEqual(response.status, 413)
            response.read()
        finally:
            client.close()

    def test_chunked_request_is_rejected(self):
        path, _ = self.mutation()
        self.assertEqual(self.request("POST", path, raw=b"0\r\n\r\n", headers={"Transfer-Encoding": "chunked"})[0], 400)

    def test_path_traversal_and_arbitrary_report_path_are_not_served(self):
        for path in ("/../.git/config", "/%2e%2e/.git/config", "/api/reports/../../README.md", "/api/reports/%2e%2e/markdown"):
            self.assertIn(self.request("GET", path)[0], (400, 403, 404))
        path = "/api/cases/" + self.identifier + "/report"
        self.assertEqual(self.request("POST", path, {"output_dir": "C:/AEGIS-Runtime"})[0], 400)

    def test_xss_log_and_analyst_strings_remain_json_data(self):
        payload = '<img src=x onerror="alert(1)"><script>window.bad=1</script>'
        path = "/api/cases/" + self.identifier + "/entry"
        code, case, headers = self.request("POST", path, dict(kind="note", body=payload, **self.edits(1)))
        self.assertEqual(code, 200)
        self.assertIn("application/json", headers["content-type"])
        self.assertEqual(case["entries"][0]["body"], payload)

    def test_source_path_parameters_and_shell_commands_are_not_accepted(self):
        for path in ("/api/hunt?events_db=C:/AEGIS-Runtime/aegis.db", "/api/alerts?db=C:/AEGIS-Runtime/aegis.db", "/api/health?command=whoami"):
            self.assertEqual(self.request("GET", path)[0], 400)
        self.assertEqual(self.request("POST", "/api/execute", {"command": "whoami"})[0], 404)

    def test_rejected_mutations_leave_source_and_case_unchanged(self):
        source = self.source.read_bytes()
        cases = self.cases.read_bytes()
        path, data = self.mutation()
        self.request("POST", path, data, authorized=False)
        self.request("POST", "/api/cases/" + self.identifier + "/update", dict(changes={"sql": "DROP TABLE cases"}, **self.edits(1)))
        self.assertEqual(source, self.source.read_bytes())
        self.assertEqual(cases, self.cases.read_bytes())
