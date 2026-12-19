import os, tempfile, unittest
from app import scanner, pitfalls as P

def scan_text(name, text):
    with tempfile.TemporaryDirectory() as d:
        with open(os.path.join(d, name), "w") as f: f.write(text)
        return scanner.scan_folder(d)[0]

class T(unittest.TestCase):
    def test_hardcoded_password(self):
        f = scan_text("a.py", 'db_password = "Admin@123"\n')
        self.assertTrue(any(x["category"] == "Hard-coded secret" for x in f))
    def test_env_var_use_is_safe(self):
        f = scan_text("a.py", 'db_password = os.environ["DB_PASSWORD"]\n')
        self.assertEqual(f, [])
    def test_card_is_not_flagged_as_aadhaar(self):
        f = scan_text("a.csv", "card\n4111 1111 1111 1111\n")
        titles = " ".join(x["title"] for x in f)
        self.assertIn("Credit card", titles); self.assertNotIn("Aadhaar", titles)
    def test_insecure_config(self):
        f = scan_text("c.json", '{"mfa_enabled": false, "debug": true}')
        self.assertEqual(len(f), 2)
    def test_outdated_software(self):
        f = scan_text("s.json", '{"software":[{"name":"X","version":"1.0","min_safe":"2.0"}]}')
        self.assertEqual(f[0]["category"], "Outdated software")
    def test_luhn(self):
        self.assertTrue(P.luhn_ok("4111 1111 1111 1111")); self.assertFalse(P.luhn_ok("1234 5678 9012 3456"))

if __name__ == "__main__":
    unittest.main()
