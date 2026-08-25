import os
import sys
import unittest
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from probes import apply_ports, extract_title, schemes_for_target
from s1mple import apply_io_policy, build_parser
from version import VERSION


class CliTests(unittest.TestCase):
    def test_version_and_scope_flags(self):
        parser = build_parser()
        args = parser.parse_args(["-u", "example.com", "-scope", "*.example.com", "-resume", "-full"])
        self.assertEqual(args.scope, "*.example.com")
        self.assertTrue(args.resume)
        self.assertTrue(args.full)
        self.assertFalse(args.screenshot)
        self.assertFalse(args.crawl)
        help_text = parser.format_help()
        self.assertIn("-scope", help_text)
        self.assertIn("-resume", help_text)
        self.assertIn("--version", help_text)
        self.assertNotIn("auto plus screenshots", help_text)

    def test_apply_io_policy_piped(self):
        parser = build_parser()
        args = parser.parse_args(["-u", "example.com"])
        with mock.patch("sys.stdout") as stdout:
            stdout.isatty.return_value = False
            apply_io_policy(args)
        self.assertTrue(args.silent)
        self.assertTrue(args.no_color)

    def test_schemes_and_title(self):
        self.assertEqual(schemes_for_target("example.com"), ["https", "http"])
        self.assertEqual(schemes_for_target("https://example.com", no_fallback_scheme=True), [""])
        self.assertEqual(extract_title("<html><title> Hi </title></html>"), "Hi")
        expanded = apply_ports(["example.com"], "80,443")
        self.assertTrue(any("example.com" in item for item in expanded))

    def test_version_constant(self):
        self.assertRegex(VERSION, r"^\d+\.\d+\.\d+$")


if __name__ == "__main__":
    unittest.main()
