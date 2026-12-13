import unittest

from backend.feature_extraction import extract_features


class TestFeatureExtraction(unittest.TestCase):

    def test_https_detection(self):
        features = extract_features("https://example.com")
        self.assertEqual(features["https"], 1)

    def test_http_detection(self):
        features = extract_features("http://example.com")
        self.assertEqual(features["https"], 0)

    def test_ip_address_detection(self):
        features = extract_features("http://192.168.1.1/login")
        self.assertEqual(features["ip_address"], 1)

    def test_subdomain_count(self):
        features = extract_features("https://mail.example.com")
        self.assertEqual(features["subdomain_count"], 1)

    def test_suspicious_keyword_detection(self):
        features = extract_features("https://example.com/login")
        self.assertEqual(
            features["suspicious_keyword_count"], 1
        )

    def test_empty_url(self):
        with self.assertRaises(ValueError):
            extract_features("")

    def test_feature_count(self):
        features = extract_features("https://example.com")
        self.assertEqual(len(features), 13)

    def test_url_without_scheme(self):
        features = extract_features("example.com/login")
        self.assertEqual(features["hostname_length"], 11)

    def test_multiple_subdomains(self):
        features = extract_features("https://mail.shop.example.com")
        self.assertEqual(features["subdomain_count"], 2)

    def test_https_with_ip_address(self):
        features = extract_features("https://192.168.1.1")
        self.assertEqual(features["ip_address"], 1)


if __name__ == "__main__":
    unittest.main()