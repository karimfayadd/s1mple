import os
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from scope import Scope, host_of, load_patterns


class ScopeTests(unittest.TestCase):
    def test_host_of(self):
        self.assertEqual(host_of("https://APP.Example.com:8443/x"), "app.example.com")
        self.assertEqual(host_of("example.com"), "example.com")

    def test_bare_domain_includes_subs(self):
        scope = Scope(allow="example.com")
        self.assertTrue(scope.allowed("example.com"))
        self.assertTrue(scope.allowed("https://a.example.com"))
        self.assertFalse(scope.allowed("evil.com"))

    def test_wildcard_and_deny(self):
        scope = Scope(allow="*.example.com", deny="dev.example.com")
        self.assertTrue(scope.allowed("www.example.com"))
        self.assertFalse(scope.allowed("dev.example.com"))
        self.assertFalse(scope.allowed("other.com"))

    def test_cidr_and_private(self):
        scope = Scope(allow="10.0.0.0/8", deny_private=True)
        self.assertFalse(scope.allowed("10.1.2.3"))
        open_scope = Scope(allow="10.0.0.0/8")
        self.assertTrue(open_scope.allowed("10.1.2.3"))
        self.assertFalse(open_scope.allowed("8.8.8.8"))

    def test_regex_and_file(self):
        with tempfile.NamedTemporaryFile("w", delete=False, encoding="utf-8") as handle:
            handle.write("*.corp.test\n# comment\nre:staging\\.\n")
            path = handle.name
        try:
            scope = Scope(allow=path)
            self.assertTrue(scope.allowed("app.corp.test"))
            self.assertTrue(scope.allowed("staging.other.io"))
            self.assertFalse(scope.allowed("prod.other.io"))
        finally:
            os.remove(path)

    def test_empty_allow_is_open(self):
        self.assertTrue(Scope().allowed("anything.example"))
        self.assertEqual(load_patterns(""), [])


if __name__ == "__main__":
    unittest.main()
