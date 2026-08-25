"""Crash-safe scan resume."""
import json
import os


class ResumeState:
    def __init__(self, path="resume.cfg"):
        self.path = path or "resume.cfg"
        self.completed = set()
        self.pending = []

    def load(self):
        if not os.path.exists(self.path):
            return False
        try:
            with open(self.path, "r", encoding="utf-8") as handle:
                data = json.load(handle)
        except Exception:
            return False
        self.completed = set(data.get("completed") or [])
        self.pending = list(data.get("pending") or [])
        return True

    def save(self, pending):
        payload = {
            "completed": sorted(self.completed),
            "pending": list(pending),
        }
        tmp = self.path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as handle:
            json.dump(payload, handle)
        os.replace(tmp, self.path)

    def clear(self):
        for name in (self.path, self.path + ".tmp"):
            try:
                os.remove(name)
            except OSError:
                pass
