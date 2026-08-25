"""CLI result formatting."""
import csv
import hashlib
import json
import os
import re
import sys


EMAIL_RE = re.compile(r"[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}")
IPV4_RE = re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.){3}(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\b")
URL_RE = re.compile(r"https?://[^\s\"'<>]+", re.I)
FQDN_RE = re.compile(r"\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,}\b", re.I)

EXTRACT_PRESETS = {
    "url": URL_RE,
    "ipv4": IPV4_RE,
    "mail": EMAIL_RE,
}


def split_csv(value):
    if not value:
        return []
    if isinstance(value, (list, tuple)):
        parts = []
        for item in value:
            parts.extend(str(item).split(","))
        return [p.strip() for p in parts if p.strip()]
    return [p.strip() for p in str(value).split(",") if p.strip()]


def status_color(code, enabled):
    if not enabled:
        return "", ""
    if 200 <= code < 300:
        return "\033[32m", "\033[0m"
    if 300 <= code < 400:
        return "\033[36m", "\033[0m"
    if 400 <= code < 500:
        return "\033[33m", "\033[0m"
    if 500 <= code < 600:
        return "\033[31m", "\033[0m"
    return "", ""


def bracket(text):
    text = str(text).strip()
    if not text:
        return ""
    return f"[{text}]"


def tech_names(stack, limit=4):
    names = []
    for items in (stack or {}).values():
        for tech in items:
            name = tech.get("name")
            if name and name not in names:
                names.append(name)
            if len(names) >= limit:
                return names
    return names


def cdn_names(stack):
    names = []
    for key in ("CDN", "WAF"):
        for tech in (stack or {}).get(key) or []:
            if tech.get("name") not in names:
                names.append(tech["name"])
    return names


def hash_body(raw, algo):
    algo = (algo or "sha256").lower()
    if algo == "md5":
        return hashlib.md5(raw).hexdigest()
    if algo == "sha1":
        return hashlib.sha1(raw).hexdigest()
    if algo == "sha256":
        return hashlib.sha256(raw).hexdigest()
    if algo == "sha512":
        return hashlib.sha512(raw).hexdigest()
    if algo == "mmh3":
        import mmh3
        return str(mmh3.hash(raw))
    return hashlib.sha256(raw).hexdigest()


def hash_headers(headers):
    blob = "\n".join(f"{k.lower()}: {v}" for k, v in sorted((headers or {}).items(), key=lambda kv: kv[0].lower()))
    return hashlib.md5(blob.encode("utf-8", errors="ignore")).hexdigest()[:16]


def extract_presets(body, presets):
    found = {}
    for name in presets or []:
        pattern = EXTRACT_PRESETS.get(name.lower())
        if not pattern:
            continue
        hits = list(dict.fromkeys(pattern.findall(body or "")))[:30]
        if hits:
            found[name] = hits
    return found


def extract_regexes(body, patterns):
    found = []
    for pattern in patterns or []:
        try:
            found.extend(re.findall(pattern, body or "", re.I))
        except re.error:
            continue
    return list(dict.fromkeys(str(x) if not isinstance(x, tuple) else x[0] for x in found))[:40]


def extract_fqdns(body, headers, root_hint=""):
    blob = (body or "") + "\n" + " ".join(str(v) for v in (headers or {}).values())
    hosts = []
    for host in FQDN_RE.findall(blob.lower()):
        if host not in hosts:
            hosts.append(host)
    return hosts[:40]


def page_type(title, body):
    blob = f"{title or ''} {body or ''}".lower()
    if any(x in blob for x in ("captcha", "hcaptcha", "recaptcha", "cf-turnstile")):
        return "captcha"
    if any(x in blob for x in ("login", "sign in", "signin", "log in", "password", "username")):
        return "login"
    if any(x in blob for x in ("parked", "domain is for sale", "buy this domain", "this domain")):
        return "parked"
    if any(x in blob for x in ("coming soon", "under construction")):
        return "parked"
    return "other"


def format_oneline(res, args, color=True):
    """Build a single result line from enabled probe flags."""
    url = res.get("url", "")
    parts = [url]
    show = _display_flags(args)

    if show["probe"] and res.get("failed"):
        parts.append("[FAILED]")
        return " ".join(parts)

    if show["status_code"]:
        on, off = status_color(int(res.get("status_code") or 0), color)
        parts.append(f"{on}[{res.get('status_code')}]{off}")
    if show["method"]:
        parts.append(bracket(res.get("method")))
    if show["title"] and res.get("title"):
        parts.append(bracket(res.get("title")))
    if show["content_type"] and res.get("content_type"):
        ctype = res["content_type"].split(";")[0]
        parts.append(bracket(ctype))
    if show["content_length"]:
        parts.append(bracket(res.get("content_length")))
    if show["line_count"]:
        parts.append(bracket(f"lines:{res.get('line_count')}"))
    if show["word_count"]:
        parts.append(bracket(f"words:{res.get('word_count')}"))
    if show["server"] and res.get("server"):
        parts.append(bracket(res.get("server")))
    if show["tech_detect"]:
        names = tech_names(res.get("stack"))
        if names:
            parts.append(bracket(",".join(names)))
    if show["cdn"]:
        names = cdn_names(res.get("stack"))
        if names:
            parts.append(bracket("cdn:" + ",".join(names)))
    if show["ip"] and res.get("ip"):
        parts.append(bracket(res.get("ip")))
    if show["cname"] and res.get("cname"):
        parts.append(bracket("cname:" + res["cname"]))
    if show["asn"] and res.get("asn"):
        parts.append(bracket(res.get("asn")))
    if show["response_time"] and res.get("response_time"):
        parts.append(bracket(res.get("response_time")))
    if show["location"] and res.get("location"):
        parts.append(bracket("loc:" + res["location"]))
    if show["favicon"] and res.get("favicon") not in (None, "", "None"):
        parts.append(bracket(f"fav:{res.get('favicon')}"))
    if show["hash"] and res.get("hash"):
        parts.append(bracket(res.get("hash")))
    if show["websocket"] and res.get("websocket"):
        parts.append("[websocket]")
    if show["body_preview"] and res.get("body_preview"):
        parts.append(bracket(res["body_preview"]))
    extracted = res.get("extracted") or []
    if extracted:
        parts.append(bracket("ext:" + ",".join(extracted[:5])))
    findings = []
    findings.extend(res.get("exposure") or [])
    findings.extend(res.get("vulnerabilities") or [])
    findings.extend((res.get("secrets") or {}).keys())
    if findings:
        on, off = ("\033[31m", "\033[0m") if color else ("", "")
        parts.append(f"{on}{bracket('!' + ','.join(findings[:4]))}{off}")
    return " ".join(p for p in parts if p)


def _display_flags(args):
    def flag(*names, default=False):
        for name in names:
            if getattr(args, name, False):
                return True
        return default

    auto = flag("auto", "noob", "full")
    return {
        "status_code": flag("status_code", default=auto),
        "method": flag("show_method", default=auto),
        "title": flag("title", default=auto),
        "content_type": flag("content_type", default=auto),
        "content_length": flag("content_length", default=auto),
        "line_count": flag("line_count", default=auto),
        "word_count": flag("word_count", default=auto),
        "server": flag("server", default=auto),
        "tech_detect": flag("tech_detect", default=auto),
        "cdn": flag("cdn", default=auto),
        "ip": flag("ip", default=auto),
        "cname": flag("cname", default=auto),
        "asn": flag("asn", default=auto),
        "response_time": flag("response_time", default=auto),
        "location": flag("location", default=auto),
        "favicon": flag("favicon", default=auto),
        "hash": bool(getattr(args, "hash_algo", None)) or auto,
        "websocket": flag("websocket", default=False),
        "body_preview": flag("body_preview", default=False),
        "probe": flag("probe", default=False),
    }


def format_csv_row(res):
    return {
        "url": res.get("url", ""),
        "status_code": res.get("status_code", ""),
        "title": res.get("title", ""),
        "content_length": res.get("content_length", ""),
        "content_type": res.get("content_type", ""),
        "server": res.get("server", ""),
        "response_time": res.get("response_time", ""),
        "ip": res.get("ip", ""),
        "cname": res.get("cname", ""),
        "asn": res.get("asn", ""),
        "tech": ",".join(tech_names(res.get("stack"), limit=8)),
        "cdn": ",".join(cdn_names(res.get("stack"))),
        "words": res.get("word_count", ""),
        "lines": res.get("line_count", ""),
        "favicon": res.get("favicon", ""),
        "hash": res.get("hash", ""),
        "location": res.get("location", ""),
        "severity": res.get("severity", ""),
        "findings": ",".join((res.get("exposure") or []) + (res.get("vulnerabilities") or [])),
    }


CSV_FIELDS = [
    "url", "status_code", "title", "content_length", "content_type", "server",
    "response_time", "ip", "cname", "asn", "tech", "cdn", "words", "lines",
    "favicon", "hash", "location", "severity", "findings",
]


class ResultWriter:
    def __init__(self, path=None, json_mode=False, csv_mode=False, output_all=None):
        self.json_mode = json_mode
        self.csv_mode = csv_mode
        self.handle = open(path, "a", encoding="utf-8", newline="") if path else None
        self.csv_writer = None
        if self.handle and csv_mode:
            self.csv_writer = csv.DictWriter(self.handle, fieldnames=CSV_FIELDS)
            if self.handle.tell() == 0:
                self.csv_writer.writeheader()
        self.stdout_csv = None
        if csv_mode and not json_mode:
            self.stdout_csv = csv.DictWriter(sys.stdout, fieldnames=CSV_FIELDS, lineterminator="\n")
            self.stdout_csv.writeheader()
        self.all_txt = None
        self.all_jsonl = None
        self.all_csv_handle = None
        self.all_csv = None
        if output_all:
            directory = os.path.dirname(output_all)
            if directory:
                os.makedirs(directory, exist_ok=True)
            self.all_txt = open(output_all + ".txt", "a", encoding="utf-8")
            self.all_jsonl = open(output_all + ".jsonl", "a", encoding="utf-8")
            self.all_csv_handle = open(output_all + ".csv", "a", encoding="utf-8", newline="")
            self.all_csv = csv.DictWriter(self.all_csv_handle, fieldnames=CSV_FIELDS)
            if self.all_csv_handle.tell() == 0:
                self.all_csv.writeheader()

    def write_line(self, line):
        print(line)
        if self.handle and not self.json_mode and not self.csv_mode:
            self.handle.write(line + "\n")
            self.handle.flush()

    def write_json(self, payload):
        blob = json.dumps(payload, default=str)
        print(blob)
        if self.handle:
            self.handle.write(blob + "\n")
            self.handle.flush()

    def write_csv(self, res):
        row = format_csv_row(res)
        if self.stdout_csv:
            self.stdout_csv.writerow(row)
            sys.stdout.flush()
        if self.csv_writer:
            self.csv_writer.writerow(row)
            self.handle.flush()

    def write_sidecars(self, res, payload, line):
        if self.all_txt:
            self.all_txt.write(line + "\n")
            self.all_txt.flush()
        if self.all_jsonl:
            self.all_jsonl.write(json.dumps(payload, default=str) + "\n")
            self.all_jsonl.flush()
        if self.all_csv:
            self.all_csv.writerow(format_csv_row(res))
            self.all_csv_handle.flush()

    def close(self):
        for handle in (self.handle, self.all_txt, self.all_jsonl, self.all_csv_handle):
            if handle:
                handle.close()
