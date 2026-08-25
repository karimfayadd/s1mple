import os
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from resume import ResumeState


class ResumeTests(unittest.TestCase):
    def test_save_load_clear(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "resume.cfg")
            state = ResumeState(path)
            state.completed.add("https://a.example/")
            state.save(["https://b.example/"])
            loaded = ResumeState(path)
            self.assertTrue(loaded.load())
            self.assertIn("https://a.example/", loaded.completed)
            self.assertEqual(loaded.pending, ["https://b.example/"])
            loaded.clear()
            self.assertFalse(os.path.exists(path))
            self.assertFalse(ResumeState(path).load())


if __name__ == "__main__":
    unittest.main()
