"""In-scope / out-of-scope matching for hosts, URLs, and CIDRs."""
import ipaddress
import os
import re
import urllib.parse


def load_patterns(value):
    if not value:
        return []
    items = []
    for chunk in str(value).split(","):
        chunk = chunk.strip()
        if not chunk:
            continue
        if os.path.isfile(chunk):
            with open(chunk, "r", encoding="utf-8", errors="ignore") as handle:
                items.extend(line.strip() for line in handle if line.strip() and not line.startswith("#"))
        else:
            items.append(chunk)
    return items


def host_of(target):
    raw = (target or "").strip()
    if "://" not in raw:
        raw = "https://" + raw
    parsed = urllib.parse.urlparse(raw)
    host = (parsed.hostname or parsed.netloc or "").split(":")[0].lower().strip(".")
    return host


def _ip(host):
    try:
        return ipaddress.ip_address(host)
    except Exception:
        return None


class Scope:
    def __init__(self, allow=None, deny=None, deny_private=False):
        self.allow_rules = [self._compile(p) for p in load_patterns(allow)]
        self.deny_rules = [self._compile(p) for p in load_patterns(deny)]
        self.deny_private = bool(deny_private)

    def _compile(self, pattern):
        text = pattern.strip()
        if text.lower().startswith("re:"):
            return ("re", re.compile(text[3:], re.I))
        try:
            return ("cidr", ipaddress.ip_network(text, strict=False))
        except Exception:
            pass
        host = host_of(text) if "://" in text or "/" not in text else text.lower().rstrip(".")
        if text.startswith("*."):
            return ("wild", text[2:].lower().rstrip("."))
        return ("host", (host or text.lower().rstrip(".")))

    def _hit(self, rule, host, ip):
        kind, value = rule
        if kind == "cidr":
            return bool(ip) and ip in value
        if kind == "re":
            return bool(value.search(host or ""))
        if kind == "wild":
            return host == value or host.endswith("." + value)
        return host == value or host.endswith("." + value)

    def allowed(self, target):
        host = host_of(target)
        ip = _ip(host)
        if self.deny_private and ip and (ip.is_private or ip.is_loopback or ip.is_link_local):
            return False
        if any(self._hit(rule, host, ip) for rule in self.deny_rules):
            return False
        if not self.allow_rules:
            return True
        return any(self._hit(rule, host, ip) for rule in self.allow_rules)
