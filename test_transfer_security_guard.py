import socket
import unittest
from http.client import HTTPConnection
from http.server import ThreadingHTTPServer
from threading import Thread
from unittest.mock import patch
from urllib.parse import urlencode

from transfer_security_guard import (
    INPUT_TOO_LONG_KO, MAX_FORM_BODY_BYTES, MAX_MESSAGE_CHARS,
    SecurityGuardHandler, _valid_content_length, analyze_message,
)


class TransferSecurityGuardTests(unittest.TestCase):
    def test_multiple_social_engineering_signals_are_high_risk(self):
        result = analyze_message("긴급! 10분 안에 보안 보증금을 아래 지갑 주소로 보내세요. 시드 문구와 OTP도 확인해야 합니다: https://bit.ly/example")
        codes = {flag["code"] for flag in result["flags"]}
        self.assertEqual(result["risk_level"], "high")
        self.assertTrue({"urgent_pressure", "payment_demand", "secret_request", "unknown_recipient_pressure", "shortened_url"} <= codes)

    def test_unrecognized_links_include_bare_domains_but_not_official_domains(self):
        suspicious = analyze_message("확인은 support-upbit.example/reset 에서 하세요")
        official = analyze_message("공식 안내 https://support.upbit.com 에서 직접 확인하세요")
        self.assertIn("unrecognized_url", {flag["code"] for flag in suspicious["flags"]})
        self.assertNotIn("unrecognized_url", {flag["code"] for flag in official["flags"]})

    def test_signal_words_do_not_match_inside_unrelated_english_words(self):
        result = analyze_message("Refined summary: insurgent, passwordless, and hotspot.")
        self.assertEqual(result["risk_level"], "unknown")

    def test_standalone_english_signals_still_match_in_mixed_language(self):
        result = analyze_message("OTP는 공유하지 마세요. Verification fees는 주의하세요.")
        self.assertEqual({flag["code"] for flag in result["flags"]}, {"secret_request", "payment_demand"})

    def test_repeated_links_from_one_domain_count_once(self):
        result = analyze_message("참고: https://example.net/a https://EXAMPLE.NET/b")
        self.assertEqual(result["risk_level"], "caution")
        self.assertEqual([flag["code"] for flag in result["flags"]], ["unrecognized_url"])

    def test_distinct_unrecognized_domains_are_counted_separately(self):
        result = analyze_message("참고: https://example.net/a https://example.org/b")
        self.assertEqual(result["risk_level"], "high")
        self.assertEqual(len(result["flags"]), 2)

    def test_only_small_positive_content_lengths_are_accepted(self):
        self.assertEqual(_valid_content_length(str(MAX_FORM_BODY_BYTES)), MAX_FORM_BODY_BYTES)
        for value in (None, "", "-1", "0", str(MAX_FORM_BODY_BYTES + 1), "not-a-number"):
            with self.subTest(value=value):
                self.assertIsNone(_valid_content_length(value))

    def test_analysis_does_not_open_network_connections(self):
        with patch.object(socket, "create_connection", side_effect=AssertionError("network used")):
            result = analyze_message("https://tinyurl.com/not-opened")
        self.assertIn("shortened_url", {flag["code"] for flag in result["flags"]})

    def test_no_match_does_not_claim_safety(self):
        result = analyze_message("안녕하세요, 거래 상태를 확인해 주세요.")
        self.assertEqual(result["risk_level"], "unknown")
        self.assertIn("안전이 보장되지는 않습니다", result["risk_label_ko"])


class LocalFormTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), SecurityGuardHandler)
        cls.thread = Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()
        cls.thread.join()

    def request(self, body=None):
        conn = HTTPConnection("127.0.0.1", self.server.server_port, timeout=3)
        self.addCleanup(conn.close)
        conn.request("GET" if body is None else "POST", "/", body,
                     {"Content-Type": "application/x-www-form-urlencoded"})
        response = conn.getresponse()
        return response.status, response.getheader("Cache-Control"), response.read().decode("utf-8")

    def submit(self, message):
        return self.request(urlencode({"message": message}))

    def test_form_displays_limit_without_truncating_the_paste(self):
        status, cache, page = self.request()
        self.assertEqual((status, cache), (200, "no-store"))
        self.assertIn("12,000자", page)
        self.assertNotIn("maxlength=", page)

    def test_result_keeps_guidance_without_returning_original_text(self):
        marker = "FICTIONAL_PRIVATE_MARKER"
        for message in (marker + " <img src=x> 긴급 OTP", marker + " urgent OTP"):
            with self.subTest(message=message):
                status, cache, page = self.submit(message)
                self.assertEqual((status, cache), (200, "no-store"))
                self.assertIn('class="result high"', page)
                self.assertIn("안전한 다음 단계", page)
                self.assertNotIn(marker, page)

    def test_accepts_ascii_korean_emoji_and_multiline_at_limit(self):
        for text in ("a" * MAX_MESSAGE_CHARS, "가" * MAX_MESSAGE_CHARS,
                     "🙂" * MAX_MESSAGE_CHARS, "가\r\n" * (MAX_MESSAGE_CHARS // 2)):
            with self.subTest(kind=text[:4]):
                status, cache, page = self.submit(text)
                self.assertEqual((status, cache), (200, "no-store"))
                self.assertIn('class="result unknown"', page)

    def test_analyzes_risk_signals_at_the_end_of_a_maximum_length_message(self):
        ending = " 긴급 OTP"
        message = "가" * (MAX_MESSAGE_CHARS - len(ending)) + ending
        status, _, page = self.submit(message)
        self.assertEqual(status, 200)
        self.assertIn('class="result high"', page)

    def test_oversized_inputs_get_korean_error_without_a_partial_result(self):
        marker = "FICTIONAL_PRIVATE_MARKER"
        for text in (marker + "가" * MAX_MESSAGE_CHARS, "🙂" * MAX_MESSAGE_CHARS + marker):
            with self.subTest(kind=text[:4]):
                status, cache, page = self.submit(text)
                self.assertEqual((status, cache), (413, "no-store"))
                self.assertIn(INPUT_TOO_LONG_KO, page)
                self.assertNotIn(marker, page)
                self.assertNotIn('class="result ', page)

    def test_malformed_form_does_not_return_payload(self):
        marker = "FICTIONAL_PRIVATE_MARKER"
        status, cache, page = self.request("unexpected=" + marker)
        self.assertEqual((status, cache), (400, "no-store"))
        self.assertNotIn(marker, page)


if __name__ == "__main__":
    unittest.main()
