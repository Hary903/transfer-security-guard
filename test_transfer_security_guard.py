import socket
import unittest
from unittest.mock import patch

from transfer_security_guard import _valid_content_length, analyze_message, render_page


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
        self.assertEqual(_valid_content_length("24000"), 24000)
        for value in (None, "", "-1", "0", "24001", "not-a-number"):
            with self.subTest(value=value):
                self.assertIsNone(_valid_content_length(value))

    def test_analysis_does_not_open_network_connections(self):
        with patch.object(socket, "create_connection", side_effect=AssertionError("network used")):
            result = analyze_message("https://tinyurl.com/not-opened")
        self.assertIn("shortened_url", {flag["code"] for flag in result["flags"]})

    def test_rendering_escapes_pasted_html(self):
        payload = "<img src=x onerror=alert(1)> 지금 보내세요"
        page = render_page(payload, analyze_message(payload))
        self.assertIn("&lt;img src=x onerror=alert(1)&gt;", page)
        self.assertNotIn("<img src=x onerror=alert(1)>", page)

    def test_no_match_does_not_claim_safety(self):
        result = analyze_message("안녕하세요, 거래 상태를 확인해 주세요.")
        self.assertEqual(result["risk_level"], "unknown")
        self.assertIn("안전이 보장되지는 않습니다", result["risk_label_ko"])


if __name__ == "__main__":
    unittest.main()
