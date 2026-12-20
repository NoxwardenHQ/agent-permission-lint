import unittest

from agent_permission_lint import secrets as s


class SecretTests(unittest.TestCase):
    def test_known_formats(self):
        samples = {
            "GitHub token": "ghp_" + "A1b2C3d4" * 4 + "E5f6",
            "GitHub fine-grained token": "github_pat_" + "A1b2C3d4E5" * 7,
            "AWS access key ID": "AKIAIOSFODNN7EXAMPLE",
            "Anthropic API key": "sk-ant-api03-" + "x1Y2z3" * 5,
            "OpenAI API key": "sk-proj-" + "Ab12Cd34" * 4,
            "Slack token": "xoxb-123456789012-abcdefghij",
            "Stripe secret key": "sk_live_" + "a1B2c3D4" * 3,
            "Google API key": "AIza" + "B" * 35,
            "GitLab token": "glpat-" + "a1B2c3D4e5" * 2,
            "private key block": "-----BEGIN OPENSSH PRIVATE KEY-----",
        }
        for label, value in samples.items():
            with self.subTest(label=label):
                match = s.find_known(f"prefix {value} suffix")
                self.assertIsNotNone(match)
                self.assertEqual(match.label, label)
                self.assertNotIn(value, match.masked)

    def test_mask_shows_only_prefix_and_length(self):
        token = "ghp_" + "Z" * 36
        masked = s.mask(token, 4)
        self.assertEqual(masked, "ghp_...[40 chars]")
        self.assertEqual(s.mask("short-secret", 4), "...[12 chars]")

    def test_references_and_placeholders(self):
        for value in ("${API_KEY}", "${env:TOKEN}", "${input:key}", "Bearer ${T}", "$TOKEN", "%TOKEN%", "op://vault/item/field"):
            self.assertTrue(s.is_reference(value), value)
        for value in ("<your-api-key>", "your_token_here", "xxxxxxxx", "changeme", "REDACTED"):
            self.assertTrue(s.is_placeholder(value), value)
        self.assertFalse(s.is_placeholder("k3J9xP2mQ8"))

    def test_secret_names(self):
        for name in ("API_KEY", "GITHUB_PERSONAL_ACCESS_TOKEN", "password", "Authorization", "client_secret", "X-API-Key"):
            self.assertTrue(s.secret_name(name), name)
        for name in ("TOKEN_PATH", "API_KEY_ID", "SECRET_FILE", "KEYBOARD", "MONKEY", "LOG_LEVEL"):
            self.assertFalse(s.secret_name(name), name)

    def test_entropy_heuristic(self):
        self.assertTrue(s.looks_high_entropy("Zq8vT3mK9xW2pL7nR4sY6bD1fH5jC0gAe"))
        self.assertTrue(s.looks_high_entropy("9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"))
        for value in ("hello-world-this-is-text", "/usr/local/lib/node_modules/x", "123e4567-e89b-12d3-a456-426614174000",
                      "api.eu-west-1.example.com", "short"):
            self.assertFalse(s.looks_high_entropy(value), value)

    def test_url_secrets(self):
        found = s.url_secrets("postgresql://app:S3cretPassw0rd@db:5432/x")
        self.assertEqual(found[0][0], "password in URL")
        self.assertNotIn("S3cretPassw0rd", found[0][1])
        found = s.url_secrets("https://api.example.com/v1?api_key=abcd1234efgh5678")
        self.assertIn("api_key", found[0][0])
        self.assertEqual(s.url_secrets("postgresql://app:${DB_PASSWORD}@db/x"), [])

    def test_redact(self):
        text = s.redact("git+https://user:pa55word@github.com/x ghp_" + "Q" * 36)
        self.assertNotIn("pa55word", text)
        self.assertNotIn("Q" * 36, text)
        self.assertIn("\\u200b", s.redact("a\u200bb"))
        self.assertTrue(s.redact("x" * 500, limit=50).endswith("..."))


if __name__ == "__main__":
    unittest.main()
