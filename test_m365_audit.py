import unittest
from audit_m365 import (
    evaluate_autodiscover,
    evaluate_dkim,
    evaluate_dmarc,
    evaluate_mx,
    evaluate_spf,
)


class TestM365Audit(unittest.TestCase):
    def test_mx_pass(self):
        status, _ = evaluate_mx(["0 contoso-com.mail.protection.outlook.com."])
        self.assertEqual(status, "PASS")

    def test_spf_pass(self):
        status, _ = evaluate_spf(["v=spf1 include:spf.protection.outlook.com -all"])
        self.assertEqual(status, "PASS")

    def test_spf_multiple_records_fail(self):
        status, _ = evaluate_spf([
            "v=spf1 include:spf.protection.outlook.com -all",
            "v=spf1 include:_spf.other.com -all",
        ])
        self.assertEqual(status, "FAIL")

    def test_dmarc_enforced_vs_monitoring(self):
        self.assertEqual(evaluate_dmarc(["v=DMARC1; p=reject;"])[0], "PASS")
        self.assertEqual(evaluate_dmarc(["v=DMARC1; p=none;"])[0], "WARN")
        self.assertEqual(evaluate_dmarc([])[0], "FAIL")

    def test_dkim_selectors(self):
        self.assertEqual(evaluate_dkim(["s1.outlook.com."], ["s2.outlook.com."])[0], "PASS")
        self.assertEqual(evaluate_dkim(["s1.outlook.com."], [])[0], "WARN")
        self.assertEqual(evaluate_dkim([], [])[0], "FAIL")

    def test_autodiscover(self):
        self.assertEqual(evaluate_autodiscover(["autodiscover.outlook.com."])[0], "PASS")
        self.assertEqual(evaluate_autodiscover([])[0], "FAIL")


if __name__ == "__main__":
    unittest.main()
