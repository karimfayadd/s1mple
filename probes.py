"""Target expansion, title extraction, and protocol selection."""
import os
import re
import xml.etree.ElementTree as ET

from output import split_csv

TITLE_RE = re.compile(r"<title[^>]*>(.*?)</title>", re.I | re.S)
OG_TITLE_RE = re.compile(
    r'<meta[^>]+(?:property|name)=["\']og:title["\'][^>]+content=["\']([^"\']+)',
    re.I,
)
OG_TITLE_RE_ALT = re.compile(
    r'<meta[^>]+content=["\']([^"\']+)["\'][^>]+(?:property|name)=["\']og:title["\']',
    re.I,
)
CSP_URL_RE = re.compile(r"https?://([^/\s;,'\"<>]+)", re.I)
STRIP_TAGS_RE = re.compile(r"<[^>]+>")

WELL_KNOWN_PATHS = [
    "/.well-known/security.txt",
    "/security.txt",
    "/robots.txt",
    "/sitemap.xml",
    "/humans.txt",
    "/.well-known/openid-configuration",
    "/.well-known/apple-app-site-association",
    "/.well-known/assetlinks.json",
    "/crossdomain.xml",
]


def extract_title(body):
    if not body:
        return ""
    match = TITLE_RE.search(body)
    if match:
        title = STRIP_TAGS_RE.sub("", match.group(1))
        return re.sub(r"\s+", " ", title).strip()[:200]
    match = OG_TITLE_RE.search(body) or OG_TITLE_RE_ALT.search(body)
    if match:
        return re.sub(r"\s+", " ", match.group(1)).strip()[:200]
    return ""


def csp_domains(header_value):
    hosts = []
    for token in CSP_URL_RE.findall(header_value or ""):
        host = token.split("@")[-1].split(":")[0].strip(".").lower()
        if host and "." in host and not host.startswith("*"):
            hosts.append(host)
    return list(dict.fromkeys(hosts))


def detect_websocket(headers):
    h = {str(k).lower(): str(v).lower() for k, v in (headers or {}).items()}
    return "websocket" in h.get("upgrade", "") or "websocket" in h.get("connection", "")


def body_preview(body, size=100):
    if not body:
        return ""
    text = STRIP_TAGS_RE.sub(" ", body)
    text = re.sub(r"\s+", " ", text).strip()
    return text[: max(1, int(size or 100))]


def parse_header_list(values):
    headers = {}
    for raw in values or []:
        if ":" not in raw:
            continue
        key, value = raw.split(":", 1)
        headers[key.strip()] = value.strip()
    return headers


def parse_burp(path):
    urls = []
    try:
        tree = ET.parse(path)
    except Exception:
        return urls
    for elem in tree.iter():
        tag = elem.tag.lower()
        if tag.endswith("url") and (elem.text or "").strip():
            urls.append(elem.text.strip())
    return list(dict.fromkeys(urls))


def parse_ports(spec):
    """Parse -p values such as 80,443 or https:8443."""
    if not spec:
        return []
    pairs = []
    for chunk in split_csv(spec):
        scheme = None
        token = chunk
        if ":" in chunk and not chunk[0].isdigit():
            maybe_scheme, rest = chunk.split(":", 1)
            if maybe_scheme.lower() in ("http", "https"):
                scheme = maybe_scheme.lower()
                token = rest
        ports = []
        for part in token.split(","):
            part = part.strip()
            if not part:
                continue
            if "-" in part:
                start, end = part.split("-", 1)
                try:
                    lo, hi = int(start), int(end)
                except ValueError:
                    continue
                if lo > hi or hi - lo > 200:
                    continue
                ports.extend(range(lo, hi + 1))
            else:
                try:
                    ports.append(int(part))
                except ValueError:
                    continue
        for port in ports:
            if scheme:
                pairs.append((scheme, port))
            elif port in (443, 8443, 4443, 9443):
                pairs.append(("https", port))
            else:
                pairs.append(("http", port))
    # unique, stable order
    seen = set()
    out = []
    for item in pairs:
        if item not in seen:
            seen.add(item)
            out.append(item)
    return out


def apply_ports(targets, spec, leave_default_ports=False):
    pairs = parse_ports(spec)
    if not pairs:
        return targets
    expanded = []
    for target in targets:
        if target.lower().startswith(("http://", "https://")):
            expanded.append(target)
            continue
        host = target
        extra_path = ""
        if "/" in target:
            host, rest = target.split("/", 1)
            extra_path = "/" + rest
        for scheme, port in pairs:
            default = (scheme == "https" and port == 443) or (scheme == "http" and port == 80)
            if default and not leave_default_ports:
                expanded.append(f"{scheme}://{host}{extra_path}")
            else:
                expanded.append(f"{scheme}://{host}:{port}{extra_path}")
    return list(dict.fromkeys(expanded))


def parse_path_arg(path_arg):
    if not path_arg:
        return [""]
    if os.path.isfile(path_arg):
        with open(path_arg, "r", encoding="utf-8", errors="ignore") as handle:
            return [line.strip() for line in handle if line.strip()]
    return [p.strip() for p in path_arg.split(",") if p.strip()] or [""]


def schemes_for_target(target, no_fallback=False, no_fallback_scheme=False):
    """Choose HTTPS/HTTP order for a target."""
    lowered = target.lower()
    has_scheme = lowered.startswith(("http://", "https://"))
    if has_scheme and no_fallback_scheme:
        return [""]
    if has_scheme and not no_fallback:
        return [""]
    if no_fallback:
        return ["https", "http"]
    if has_scheme:
        return [""]
    return ["https", "http"]


def keep_both_protocols(no_fallback):
    return bool(no_fallback)


def in_list(value, allowed):
    if not allowed:
        return True
    return str(value) in allowed


def parse_time_cmp(expr, seconds):
    if not expr:
        return True
    expr = str(expr).strip().replace(" ", "")
    try:
        if expr.startswith("<="):
            return seconds <= float(expr[2:])
        if expr.startswith(">="):
            return seconds >= float(expr[2:])
        if expr.startswith("<"):
            return seconds < float(expr[1:])
        if expr.startswith(">"):
            return seconds > float(expr[1:])
        return abs(seconds - float(expr)) < 0.05
    except ValueError:
        return True
