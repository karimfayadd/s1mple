"""Fingerprinting, secret extraction, scoring, and post-scan analysis."""
import hashlib
import json
import math
import os
import re
from collections import Counter, defaultdict


CAT_MAP = {
    "Framework": "Frontend",
    "Library": "Frontend",
    "CSS": "Frontend",
    "CMS": "Backend",
    "Language": "Backend",
    "BaaS": "Backend",
    "Hosting": "Hosting",
    "CDN": "CDN",
    "WAF": "WAF",
    "Cloud": "Cloud",
    "Container": "Other Infrastructure",
    "Reverse Proxy": "Other Infrastructure",
    "Analytics": "Other Infrastructure",
    "Auth": "Other Infrastructure",
    "Security": "WAF",
}

CRITICAL_MARKERS = (
    ".env", ".git/", "id_rsa", "private_key", "aws_key", "github_pat",
    "stripe_key", "wp-config", "htpasswd", "credentials", "bash_history",
    "aws/credentials", "actuator/env",
)
HIGH_MARKERS = (
    "phpinfo", "actuator", "backup.sql", "db.sql", "bypass", "takeover",
    "public", "server-status", "docker/config", "npmrc",
)
MEDIUM_MARKERS = ("cors", "header-leak", "robots:", "graphql", "swagger")

TAKEOVER_HINTS = {
    "github.io": ("there isn't a github pages site here", "404"),
    "herokuapp.com": ("no such app",),
    "myshopify.com": ("sorry, this shop is currently unavailable",),
    "s3.amazonaws.com": ("nosuchbucket", "the specified bucket does not exist"),
    "ghost.io": ("domain does not exist",),
    "readme.io": ("project doesnt exist", "project doesn't exist"),
    "netlify.app": ("not found",),
    "vercel.app": ("the deployment could not be found", "404"),
    "cloudfront.net": ("the request could not be satisfied", "badrequest"),
    "bitbucket.io": ("repository not found",),
    "pantheonsite.io": ("unknown site",),
    "azurewebsites.net": ("404 web site not found",),
    "surge.sh": ("project not found",),
    "readthedocs.io": ("unknown to us",),
    "zendesk.com": ("help center closed",),
    "freshdesk.com": ("there is no helpdesk here",),
    "cargo.site": ("404 not found",),
    "feedpress.me": ("the feed has not been found",),
    "fastly.net": ("fastly error: unknown domain",),
}

WAF_CHALLENGE_MARKERS = (
    "just a moment",
    "cf-browser-verification",
    "checking your browser",
    "attention required! | cloudflare",
    "enable javascript and cookies to continue",
    "_incapsula_resource",
    "request unsuccessful. incapsula",
    "pardon our interruption",
)


def shannon_entropy(data):
    if not data:
        return 0.0
    length = len(data)
    return -sum((count / length) * math.log2(count / length) for count in Counter(data).values())


def classify_finding(item):
    blob = str(item).lower()
    if any(marker in blob for marker in CRITICAL_MARKERS):
        return "critical"
    if any(marker in blob for marker in HIGH_MARKERS):
        return "high"
    if any(marker in blob for marker in MEDIUM_MARKERS):
        return "medium"
    if "misconfig" in blob or "missing" in blob:
        return "low"
    return "info"


def max_severity(findings):
    rank = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0, None: 0}
    best = "info"
    for item in findings or []:
        level = classify_finding(item)
        if rank[level] > rank[best]:
            best = level
    return best


def looks_like_waf_challenge(status_code, body_lower, stack):
    if status_code in (403, 429, 503) and any(
        marker in body_lower for marker in WAF_CHALLENGE_MARKERS
    ):
        return True
    waf = stack.get("WAF") or []
    cdn = stack.get("CDN") or []
    if status_code in (403, 503) and (waf or any(t["name"] == "Cloudflare" for t in cdn)):
        if any(marker in body_lower for marker in WAF_CHALLENGE_MARKERS[:6]):
            return True
    return False


def body_fingerprint(body):
    compact = re.sub(r"<script[\s\S]*?</script>", "", body, flags=re.I)
    compact = re.sub(r"<style[\s\S]*?</style>", "", compact, flags=re.I)
    compact = re.sub(r"\s+", " ", compact).strip()[:8000]
    return hashlib.md5(compact.encode("utf-8", errors="ignore")).hexdigest()[:12]


def normalize_tech(data):
    if not isinstance(data, dict):
        return {"headers": [], "cookies": [], "body": [], "cat": "Other"}
    if "sigs" in data:
        sigs = [s.lower() for s in data.get("sigs", [])]
        return {
            "headers": sigs,
            "cookies": data.get("cookies", []),
            "body": sigs,
            "cat": data.get("cat", "Other"),
        }
    return {
        "headers": [s.lower() for s in data.get("headers", [])],
        "cookies": [s.lower() for s in data.get("cookies", [])],
        "body": [s.lower() for s in data.get("body", [])],
        "cat": data.get("cat", "Other"),
    }


class FingerprintEngine:
    def __init__(self, defaults, extra_files=("fingerprints.json", "technology_db.json")):
        self.fingerprints = {}
        self._load(defaults)
        here = os.path.dirname(os.path.abspath(__file__))
        for db_file in extra_files:
            candidates = (db_file, os.path.join(here, db_file))
            for path in candidates:
                if not os.path.exists(path):
                    continue
                try:
                    with open(path, "r", encoding="utf-8") as handle:
                        self._load(json.load(handle))
                except Exception:
                    continue
                break

    def _load(self, blob):
        for category, techs in (blob or {}).items():
            if not isinstance(techs, dict):
                continue
            bucket = self.fingerprints.setdefault(category, {})
            for name, data in techs.items():
                bucket[name] = normalize_tech(data)

    def analyze(self, headers, body):
        stack = {
            "Frontend": [],
            "Backend": [],
            "Hosting": [],
            "CDN": [],
            "WAF": [],
            "Cloud": [],
            "Other Infrastructure": [],
        }
        header_items = [(str(k).lower(), str(v).lower()) for k, v in (headers or {}).items()]
        header_blob = "\n".join(f"{k}: {v}" for k, v in header_items)
        cookie_blob = " ".join(v for k, v in header_items if k == "set-cookie")
        body_l = (body or "").lower()

        seen = set()
        stack_keys = set(stack)
        for category, techs in self.fingerprints.items():
            for name, data in techs.items():
                if name in seen:
                    continue
                score = 0.0
                hits = 0
                strong_body = False
                total = max(1, len(data["headers"]) + len(data["cookies"]) + len(data["body"]))

                for sig in data["headers"]:
                    if sig and sig in header_blob:
                        score += 0.45
                        hits += 1
                for sig in data["cookies"]:
                    if sig and sig in cookie_blob:
                        score += 0.5
                        hits += 1
                for sig in data["body"]:
                    if sig and sig in body_l:
                        score += 0.22
                        hits += 1
                        if "/" in sig or "_" in sig or len(sig) >= 10:
                            strong_body = True
                            score += 0.15

                if hits == 0:
                    continue

                # Body-only single weak hit is often a false positive
                header_or_cookie = score >= 0.45
                if not header_or_cookie and not strong_body and hits == 1:
                    continue

                confidence = min(1.0, 0.35 + score + (hits / total) * 0.2)
                if category in stack_keys:
                    mapped = category
                else:
                    mapped = CAT_MAP.get(data.get("cat"), CAT_MAP.get(category, "Other Infrastructure"))
                if mapped not in stack:
                    mapped = "Other Infrastructure"
                stack[mapped].append({
                    "name": name,
                    "type": mapped,
                    "confidence": round(confidence, 2),
                    "hits": hits,
                })
                seen.add(name)

        for items in stack.values():
            items.sort(key=lambda t: t["confidence"], reverse=True)
        return stack


class SecretHarvester:
    def __init__(self):
        raw = {
            "AWS_Key": r"AKIA[0-9A-Z]{16}",
            "AWS_Secret": r"(?i)aws[_-]?secret[_-]?access[_-]?key.{0,20}['\"]([0-9a-zA-Z/+]{40})['\"]",
            "Slack_Token": r"xox[baprs]-[0-9A-Za-z-]{10,48}",
            "GitHub_PAT": r"ghp_[0-9A-Za-z]{36}",
            "GitHub_FineGrained": r"github_pat_[0-9A-Za-z_]{22,}",
            "GitHub_OAuth": r"gho_[0-9A-Za-z]{36}",
            "Google_API": r"AIza[0-9A-Za-z\-_]{35}",
            "Stripe_Live": r"sk_live_[0-9a-zA-Z]{24}",
            "Stripe_Restricted": r"rk_live_[0-9a-zA-Z]{24}",
            "SendGrid": r"SG\.[0-9A-Za-z\-_]{22}\.[0-9A-Za-z\-_]{43}",
            "Twilio": r"SK[0-9a-fA-F]{32}",
            "Slack_Webhook": r"https://hooks\.slack\.com/services/T[0-9A-Z]{8,}/B[0-9A-Z]{8,}/[0-9A-Za-z]{24}",
            "Discord_Webhook": r"https://discord(?:app)?\.com/api/webhooks/\d+/[A-Za-z0-9_\-]+",
            "JWT": r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}",
            "Private_Key": r"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----",
            "Generic_Secret": r"(?i)(?:api[_-]?key|secret[_-]?key|access[_-]?token|auth[_-]?token|password)\s*[:=]\s*['\"]([A-Za-z0-9_\-/+=]{24,})['\"]",
        }
        self.patterns = {name: re.compile(pattern) for name, pattern in raw.items()}

    def extract(self, body):
        found = {}
        if not body:
            return found
        sample = body if len(body) <= 500_000 else body[:500_000]
        for name, pattern in self.patterns.items():
            matches = []
            for match in pattern.finditer(sample):
                val = match.group(1) if match.lastindex else match.group(0)
                if name == "Generic_Secret" and shannon_entropy(val) < 4.0:
                    continue
                if name == "JWT" and val.count(".") != 2:
                    continue
                matches.append(val)
            if matches:
                # Preserve order while de-duplicating
                found[name] = list(dict.fromkeys(matches))[:20]
        return found


def security_score(headers):
    score = 100
    h = {str(k).lower(): str(v) for k, v in (headers or {}).items()}
    if "content-security-policy" not in h:
        score -= 20
    else:
        csp = h["content-security-policy"].lower()
        if "unsafe-inline" in csp:
            score -= 8
        if "unsafe-eval" in csp:
            score -= 6
        if "*" in csp:
            score -= 4
    hsts = h.get("strict-transport-security", "")
    if not hsts:
        score -= 18
    else:
        max_age = re.search(r"max-age=(\d+)", hsts, re.I)
        if not max_age or int(max_age.group(1)) < 15552000:
            score -= 8
        if "includesubdomains" not in hsts.lower():
            score -= 4
    if "x-frame-options" not in h and "frame-ancestors" not in h.get("content-security-policy", "").lower():
        score -= 12
    if h.get("x-content-type-options", "").lower() != "nosniff":
        score -= 8
    if "referrer-policy" not in h:
        score -= 6
    if "permissions-policy" not in h:
        score -= 6
    cookies = h.get("set-cookie", "")
    if cookies:
        if "httponly" not in cookies.lower():
            score -= 6
        if "secure" not in cookies.lower():
            score -= 6
        if "samesite" not in cookies.lower():
            score -= 3
    return max(0, min(100, score))


def header_findings(headers):
    findings = []
    h = {str(k).lower(): str(v) for k, v in (headers or {}).items()}
    if h.get("server"):
        findings.append("Header-Leak:Server")
    if h.get("x-powered-by"):
        findings.append("Header-Leak:X-Powered-By")
    if h.get("access-control-allow-origin") == "*":
        findings.append("Misconfig:CORS-Wildcard")
    if h.get("access-control-allow-credentials", "").lower() == "true" and h.get("access-control-allow-origin") == "*":
        findings.append("Misconfig:CORS-Credentials-Wildcard")
    if "strict-transport-security" not in h:
        findings.append("Misconfig:Missing-HSTS")
    if "x-frame-options" not in h:
        findings.append("Misconfig:Missing-X-Frame-Options")
    if "content-security-policy" not in h:
        findings.append("Misconfig:Missing-CSP")
    if h.get("x-content-type-options", "").lower() != "nosniff":
        findings.append("Misconfig:Missing-X-Content-Type-Options")
    return findings


def takeover_hint(cname, body_lower):
    if not cname:
        return None
    cname_l = cname.lower().rstrip(".")
    for needle, markers in TAKEOVER_HINTS.items():
        if needle in cname_l:
            if any(marker in (body_lower or "") for marker in markers):
                return f"Takeover-Hint:{needle}"
            return f"CNAME:{needle}"
    return None


def generate_dna(stack, tls, favicon, body_hash=None):
    def first(category):
        items = stack.get(category) or []
        return items[0]["name"] if items else "Unknown"

    dna = {
        "frontend": first("Frontend"),
        "backend": first("Backend"),
        "hosting": first("Hosting"),
        "cdn": first("CDN"),
        "waf": first("WAF"),
        "cloud": first("Cloud"),
        "infra_misc": first("Other Infrastructure"),
        "tls": (tls or {}).get("version", "Unknown") if tls else "Unknown",
        "favicon": str(favicon) if favicon else "Unknown",
        "body": body_hash or "Unknown",
    }
    dna_hash = hashlib.md5(json.dumps(dna, sort_keys=True).encode()).hexdigest()[:8]
    return dna, dna_hash


def interesting_hostname(host):
    host = (host or "").lower()
    keywords = (
        "staging", "stage", "dev", "devel", "test", "qa", "uat", "sandbox",
        "internal", "intranet", "vpn", "admin", "dashboard", "jenkins",
        "grafana", "kibana", "phpmyadmin", "git", "gitlab", "backup", "old",
        "beta", "preprod", "pre-prod", "monitor", "status", "api",
    )
    return [k for k in keywords if k in host]


def analyze_observations(rows, limit=80):
    reports = []
    by_ip = defaultdict(list)
    by_dna = defaultdict(list)
    by_body = defaultdict(list)

    for row in rows:
        url = row["url"]
        try:
            dna = json.loads(row["dna_json"] or "{}")
        except Exception:
            dna = {}
        ip = row["ip"] or ""
        if ip:
            by_ip[ip].append(url)
        if row["dna_hash"]:
            by_dna[row["dna_hash"]].append(url)
        if row["body_hash"]:
            by_body[row["body_hash"]].append(url)

        notes = []
        exposure = [x for x in (row["exposure"] or "").split(",") if x]
        severity = row["severity"] or max_severity(exposure)
        if exposure:
            hot = [e for e in exposure if classify_finding(e) in ("critical", "high")]
            if hot:
                notes.append(f"{severity.upper()} findings: {', '.join(hot[:8])}")
        if dna.get("waf") and dna.get("waf") != "Unknown":
            notes.append(f"WAF/CDN in front: {dna.get('waf')} / {dna.get('cdn')}")
        if dna.get("hosting") in ("Vercel", "Netlify", "GitHub Pages", "Firebase"):
            notes.append(f"Serverless/static hosting ({dna['hosting']}) — check preview deploys and env leaks.")
        if dna.get("backend") == "WordPress":
            notes.append("WordPress stack — check wp-json, xmlrpc, and plugin paths.")
        if (row["security_score"] or 0) <= 40 and not (dna.get("waf") not in (None, "Unknown")):
            notes.append(f"Weak security headers ({row['security_score']}/100) and no WAF detected.")
        host_flags = interesting_hostname(url)
        if host_flags:
            notes.append(f"Hostname looks non-prod: {', '.join(host_flags)}")
        if row["cname"] and "Takeover" in (row["exposure"] or ""):
            notes.append(f"Possible dangling CNAME: {row['cname']}")
        if notes:
            reports.append({"url": url, "severity": severity, "notes": notes})

    extras = []
    for ip, urls in by_ip.items():
        if ip and len(urls) > 2:
            extras.append(f"{len(urls)} hosts share IP {ip}: " + ", ".join(urls[:6]))
    for dna, urls in by_dna.items():
        if dna and dna not in ("Unknown", "Unknown-DNA") and len(urls) > 2:
            extras.append(f"{len(urls)} hosts share DNA {dna}")
    for body_hash, urls in by_body.items():
        if body_hash and len(urls) > 2:
            extras.append(f"{len(urls)} hosts share near-identical HTML ({body_hash})")

    reports.sort(key=lambda r: {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}.get(r["severity"], 5))
    return reports[:limit], extras[:20]
