"""S1MPLE HTTP reconnaissance engine.
Copyright (c) 2026 Karim Fayad. All rights reserved.
See LICENSE for terms of use.
"""
import argparse
import asyncio
import base64
import hashlib
import ipaddress
import json
import os
import random
import re
import socket
import ssl
import sys
import threading
import time
import urllib.parse
import xml.etree.ElementTree as ET
from datetime import datetime

import httpx
import mmh3

from database import IntelligenceDB
from intel import (
    FingerprintEngine,
    SecretHarvester,
    analyze_observations,
    body_fingerprint,
    generate_dna,
    header_findings,
    looks_like_waf_challenge,
    max_severity,
    security_score,
    takeover_hint,
)
from output import (
    ResultWriter,
    extract_fqdns,
    extract_presets,
    extract_regexes,
    format_oneline,
    hash_body,
    hash_headers,
    page_type,
    split_csv,
)
from probes import (
    WELL_KNOWN_PATHS,
    apply_ports,
    body_preview,
    csp_domains,
    detect_websocket,
    extract_title,
    keep_both_protocols,
    parse_burp,
    parse_header_list,
    parse_path_arg,
    parse_time_cmp,
    schemes_for_target,
)
from resume import ResumeState
from scope import Scope, host_of
from version import VERSION

if sys.platform == "win32":
    try:
        asyncio.set_event_loop_policy(asyncio.WindowsProactorEventLoopPolicy())
        os.system("color")
    except Exception:
        pass
    for _stream in (sys.stdout, sys.stderr):
        try:
            _stream.reconfigure(encoding="utf-8", errors="replace")
        except Exception:
            pass
else:
    try:
        import uvloop
        asyncio.set_event_loop_policy(uvloop.EventLoopPolicy())
    except ImportError:
        pass

TITLE_RE = re.compile(r"<title[^>]*>(.*?)</title>", re.I | re.S)
HREF_RE = re.compile(r"""href\s*=\s*["'](https?://[^\s"'<>]+|/[^\s"'<>]*)["']""", re.I)
SCRIPT_SRC_RE = re.compile(r"""<script[^>]+src=["']([^"']+)["']""", re.I)
ROBOTS_DISALLOW_RE = re.compile(r"(?i)^disallow:\s*(\S+)", re.M)
HOSTNAME_RE = re.compile(r"^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,}$")
MAX_CIDR_SIZE = 256
MAX_CRAWL = 400
MAX_JS_FILES = 5
DEFAULT_UA = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/122.0.0.0 Safari/537.36"
)
USER_AGENTS = [
    DEFAULT_UA,
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:123.0) Gecko/20100101 Firefox/123.0",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_3) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.3 Safari/605.1.15",
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/122.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/122.0.0.0 Safari/537.36 Edg/122.0.0.0",
]


def _cert_dns_names(der):
    try:
        from cryptography import x509
        cert = x509.load_der_x509_certificate(der)
        ext = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName)
        return [name.lower() for name in ext.value.get_values_for_type(x509.DNSName)]
    except Exception:
        return []

DEFAULT_FINGERPRINTS = {
    "CDN": {
        "Cloudflare": {"headers": ["cf-ray", "cf-cache-status"], "cookies": ["__cf_bm"], "body": ["cloudflare"], "cat": "CDN"},
        "Akamai": {"headers": ["x-akamai-transformed", "akamai-grn"], "body": ["edgesuite"], "cat": "CDN"},
        "Fastly": {"headers": ["x-fastly-request-id", "fastly-restored"], "body": [], "cat": "CDN"},
        "Cloudfront": {"headers": ["x-amz-cf-id", "x-amz-cf-pop"], "body": [], "cat": "CDN"},
        "BunnyCDN": {"headers": ["cdn-pullzone", "server: bunnycdn"], "body": [], "cat": "CDN"},
    },
    "WAF": {
        "Imperva": {"headers": ["x-iinfo"], "cookies": ["visid_incap", "incap_ses"], "body": ["incapsula"], "cat": "WAF"},
        "F5 BIG-IP": {"headers": [], "cookies": ["bigipserver", "mrghandshake"], "body": [], "cat": "WAF"},
        "Sucuri": {"headers": ["x-sucuri-id", "x-sucuri-cache"], "body": ["sucuri"], "cat": "WAF"},
        "ModSecurity": {"headers": ["mod_security"], "body": ["mod_security"], "cat": "WAF"},
        "AWS WAF": {"headers": ["x-amzn-waf"], "body": ["aws waf"], "cat": "WAF"},
    },
    "Hosting": {
        "Vercel": {"headers": ["x-vercel-id", "x-vercel-cache"], "body": [], "cat": "Hosting"},
        "Netlify": {"headers": ["x-nf-request-id"], "body": ["netlify"], "cat": "Hosting"},
        "GitHub Pages": {"headers": ["x-github-request-id"], "body": ["github.io"], "cat": "Hosting"},
        "Heroku": {"headers": ["via: 1.1 vegur", "x-heroku"], "body": [], "cat": "Hosting"},
        "Firebase": {"headers": [], "body": ["firebaseio.com"], "cat": "Hosting"},
        "WP Engine": {"headers": ["x-powered-by: wp engine"], "body": [], "cat": "Hosting"},
        "Shopify": {"headers": ["x-shopid", "x-shopify"], "body": ["cdn.shopify.com"], "cat": "Hosting"},
    },
    "Frontend": {
        "Next.js": {"headers": ["x-nextjs-cache", "x-powered-by: next.js"], "body": ["_next/static"], "cat": "Framework"},
        "Nuxt.js": {"headers": ["x-nuxt"], "body": ["__nuxt"], "cat": "Framework"},
        "React": {"headers": [], "body": ["react-dom", "data-reactroot"], "cat": "Library"},
        "Vue.js": {"headers": [], "body": ["data-v-", "__vue__"], "cat": "Library"},
        "Angular": {"headers": [], "body": ["ng-version", "_ngcontent"], "cat": "Framework"},
        "Svelte": {"headers": [], "body": ["__svelte"], "cat": "Framework"},
        "Tailwind": {"headers": [], "body": ["tailwindcss"], "cat": "CSS"},
        "Bootstrap": {"headers": [], "body": ["bootstrap.min.css"], "cat": "CSS"},
    },
    "Backend": {
        "WordPress": {"headers": [], "body": ["wp-content", "wp-includes", "wp-json"], "cat": "CMS"},
        "Drupal": {"headers": ["x-generator: drupal", "x-drupal-cache"], "body": ["drupal.js"], "cat": "CMS"},
        "Laravel": {"headers": [], "cookies": ["laravel_session"], "body": ["laravel"], "cat": "Framework"},
        "Django": {"headers": [], "cookies": ["csrftoken"], "body": ["csrfmiddlewaretoken"], "cat": "Framework"},
        "Express": {"headers": ["x-powered-by: express"], "body": [], "cat": "Framework"},
        "PHP": {"headers": ["x-powered-by: php"], "cookies": ["phpsessid"], "body": [], "cat": "Language"},
        "ASP.NET": {"headers": ["x-aspnet-version", "x-powered-by: asp.net"], "cookies": ["asp.net_sessionid"], "body": [], "cat": "Language"},
        "Spring": {"headers": ["x-application-context"], "body": ["whitelabel error page"], "cat": "Framework"},
        "Flask": {"headers": ["server: werkzeug"], "cookies": [], "body": [], "cat": "Framework"},
        "Ruby on Rails": {"headers": ["x-powered-by: phusion passenger"], "cookies": ["_session_id"], "body": [], "cat": "Framework"},
        "GraphQL": {"headers": [], "body": ["graphql", "__schema"], "cat": "BaaS"},
    },
    "Infrastructure": {
        "AWS": {"headers": ["x-amz-apigw", "x-amz-cf-id", "awselb"], "body": [], "cat": "Cloud"},
        "GCP": {"headers": ["x-goog-generation", "x-guploader"], "body": [], "cat": "Cloud"},
        "Azure": {"headers": ["x-ms-request-id", "x-azure-ref"], "body": [], "cat": "Cloud"},
        "Nginx": {"headers": ["server: nginx"], "body": [], "cat": "Reverse Proxy"},
        "Apache": {"headers": ["server: apache"], "body": [], "cat": "Reverse Proxy"},
        "IIS": {"headers": ["server: microsoft-iis"], "body": [], "cat": "Reverse Proxy"},
        "OpenResty": {"headers": ["server: openresty"], "body": [], "cat": "Reverse Proxy"},
        "Kubernetes": {"headers": ["x-kubernetes"], "body": ["kubernetes"], "cat": "Container"},
    },
}

EXPOSURE_CHECKS = {
    "/.env": [r"DB_PASSWORD", r"APP_KEY", r"AWS_SECRET", r"SECRET_KEY"],
    "/.env.bak": [r"DB_PASSWORD", r"APP_KEY", r"SECRET"],
    "/.env.production": [r"SECRET", r"DATABASE", r"APP_KEY"],
    "/.git/config": [r"\[core\]", r"repositoryformatversion", r"\[remote"],
    "/.git/HEAD": [r"ref:"],
    "/.htpasswd": [r"\$apr1\$", r"\$2[ayb]\$"],
    "/.npmrc": [r"_authToken", r"registry="],
    "/.aws/credentials": [r"aws_access_key_id", r"aws_secret_access_key"],
    "/.docker/config.json": [r"auths", r"docker\.io"],
    "/.ssh/id_rsa": [r"BEGIN .*PRIVATE KEY"],
    "/backup.sql": [r"CREATE TABLE", r"INSERT INTO"],
    "/wp-config.php.bak": [r"DB_NAME", r"DB_PASSWORD"],
    "/phpinfo.php": [r"PHP Version", r"phpinfo\(\)"],
    "/server-status": [r"Apache Server Status"],
    "/actuator/env": [r"systemEnvironment", r"SPRING_APPLICATION_NAME"],
    "/actuator/health": [r'"status"\s*:\s*"UP"'],
    "/swagger.json": [r'"swagger"|openapi'],
    "/swagger/v1/swagger.json": [r'"swagger"|openapi'],
    "/graphql": [r"__schema", r"Must provide query string", r"GraphQL"],
    "/robots.txt": [r"User-agent:"],
}


def get_banner():
    art = r"""
  __________.__              .__
 /   _____/|__| _____ ______ |  |   ____
 \_____  \ |  |/     \____ \|  | _/ __ \
 /        \|  |  Y Y  \  |_> >  |_\  ___/
/_______  /|__|__|_|  /   __/|____/\___  >
        \/          \/|__|             \/ """
    banner = "\033[96m" + art + "\033[0m\n"
    banner += "          \033[93m[ Developed by Karim fayad ]\033[0m\n"
    banner += f"   \033[90mHTTP reconnaissance engine {VERSION}\033[0m"
    return banner


def eprint(*args, **kwargs):
    kwargs.setdefault("file", sys.stderr)
    print(*args, **kwargs)


def runtime_dir():
    if getattr(sys, "frozen", False):
        return os.path.dirname(sys.executable)
    return os.getcwd()


def runtime_path(name):
    if os.path.isabs(name):
        return name
    return os.path.join(runtime_dir(), name)


def apply_io_policy(args):
    piped = not sys.stdout.isatty()
    if piped:
        args.silent = True
        args.no_color = True
        try:
            sys.stdout.reconfigure(line_buffering=True)
        except Exception:
            pass
    if os.environ.get("NO_COLOR"):
        args.no_color = True
    try:
        import logging
        logging.getLogger("httpx").setLevel(logging.WARNING)
        logging.getLogger("httpcore").setLevel(logging.ERROR)
    except Exception:
        pass
    return args


def rootish_host(host):
    host = (host or "").split(":")[0].lower()
    if host.startswith("www."):
        host = host[4:]
    return host


def valid_hostname(name, root):
    name = name.strip(".").lower()
    if not name or "*" in name or not HOSTNAME_RE.match(name):
        return False
    return name == root or name.endswith("." + root)


def bucket_candidates(host):
    host = rootish_host(host)
    parts = [p for p in host.split(".") if p]
    candidates = {host}
    if len(parts) >= 2:
        candidates.add(".".join(parts[-2:]))
        candidates.add(parts[-2])
        candidates.add(f"{parts[-2]}-{parts[-1]}")
        candidates.add("".join(parts[-2:]))
    return [c for c in candidates if c][:5]


class RateLimiter:
    def __init__(self, rate):
        self.rate = max(0.0, float(rate or 0))
        self._lock = asyncio.Lock()
        self._next = 0.0

    async def wait(self):
        if self.rate <= 0:
            return
        async with self._lock:
            now = time.monotonic()
            delay = self._next - now
            if delay > 0:
                await asyncio.sleep(delay)
            self._next = max(self._next, time.monotonic()) + (1.0 / self.rate)


class S1mple:
    def __init__(self, args):
        self.args = args
        self.auto = bool(getattr(args, "auto", False) or getattr(args, "noob", False) or getattr(args, "full", False))
        if self.auto:
            self.say("[*] auto mode")
            for name in (
                "title", "tech_detect", "cdn", "ip", "cname", "asn", "favicon",
                "tls_grab", "extract_secrets", "follow_redirects", "exposure",
                "cloud", "subdomains", "status_code", "content_length",
                "content_type", "server", "response_time", "line_count",
                "word_count", "location", "show_method",
            ):
                setattr(self.args, name, True)

        self.semaphore = asyncio.Semaphore(max(1, args.threads))
        self.shot_semaphore = asyncio.Semaphore(3)
        self.exposure_semaphore = asyncio.Semaphore(min(12, max(4, args.threads)))
        self.rate = RateLimiter(getattr(args, "rate", 0) or 0)
        self.db = IntelligenceDB(runtime_path("s1mple.db"), verbose=self.args.verbose)
        self.visited = set()
        self.visited_lock = asyncio.Lock()
        self.print_lock = threading.Lock()
        self.seen_hashes = set()
        self.host_errors = {}
        self.ua = DEFAULT_UA
        self.custom_headers = parse_header_list(getattr(args, "headers", None))
        self.fp = FingerprintEngine(DEFAULT_FINGERPRINTS)
        self.secrets = SecretHarvester()
        self.max_body = getattr(args, "max_body", 400_000) or 400_000
        self.color = not getattr(args, "no_color", False)
        self.writer = ResultWriter(
            getattr(args, "output", None),
            json_mode=bool(getattr(args, "json", False)),
            csv_mode=bool(getattr(args, "csv", False)),
            output_all=getattr(args, "output_all", None),
        )
        max_time = float(getattr(args, "max_time", 0) or 0)
        self.deadline = (time.monotonic() + max_time) if max_time > 0 else None
        self.started = time.monotonic()
        self.dns_cache = {}
        self.asn_cache = {}
        self.tls_cache = {}
        self.favicon_cache = {}
        self.cloud_cache = {}
        self.js_cache = {}
        self.asn_lock = asyncio.Lock()
        self.crawl_added = 0
        self.scope = Scope(
            allow=getattr(args, "scope", None),
            deny=getattr(args, "exclude", None),
            deny_private=getattr(args, "exclude_private", False),
        )
        self.resume = ResumeState(runtime_path(getattr(args, "resume_file", None) or "resume.cfg"))
        self.resume_lock = threading.Lock()
        self.outstanding = set()
        self.stats = {
            "queued": 0,
            "probed": 0,
            "alive": 0,
            "findings": 0,
            "secrets": 0,
            "errors": 0,
        }

        self.cloud_storage_checks = {
            "AWS S3": "https://{domain}.s3.amazonaws.com",
            "Azure Blob": "https://{domain}.blob.core.windows.net",
            "Google Storage": "https://storage.googleapis.com/{domain}",
            "DigitalOcean Spaces": "https://{domain}.sfo2.digitaloceanspaces.com",
        }

        if self.args.screenshot:
            self.args.screenshot_dir = runtime_path(self.args.screenshot_dir)
            os.makedirs(self.args.screenshot_dir, exist_ok=True)

        self.load_plugins()

    def say(self, msg):
        if not getattr(self.args, "silent", False):
            eprint(msg)

    def persist_resume(self):
        if not self.outstanding and not self.resume.completed:
            return
        with self.resume_lock:
            self.resume.save(sorted(self.outstanding))

    def finish_resume(self):
        if self.outstanding:
            self.persist_resume()
        else:
            self.resume.clear()

    def timed_out(self):
        return bool(self.deadline and time.monotonic() >= self.deadline)

    def tick_progress(self):
        if not getattr(self.args, "progress", False) or not sys.stderr.isatty():
            return
        elapsed = max(0.01, time.monotonic() - self.started)
        rate = self.stats["probed"] / elapsed
        eprint(
            f"\r[+] probed={self.stats['probed']} alive={self.stats['alive']} "
            f"left={len(self.outstanding)} {rate:.0f}/s",
            end="",
        )

    def _explicit_probe_flags(self):
        return any([
            self.args.status_code, self.args.content_length, self.args.title,
            self.args.server, self.args.tech_detect, self.args.cdn, self.args.ip,
            self.args.favicon, self.args.tls_grab,
        ])

    def load_plugins(self):
        self.plugins = []
        if not os.path.exists("plugins"):
            return
        import importlib.util
        for filename in os.listdir("plugins"):
            if not filename.endswith(".py") or filename.startswith("_"):
                continue
            try:
                path = os.path.join("plugins", filename)
                spec = importlib.util.spec_from_file_location(filename[:-3], path)
                mod = importlib.util.module_from_spec(spec)
                spec.loader.exec_module(mod)
                if hasattr(mod, "plugin"):
                    self.plugins.append(mod.plugin)
            except Exception as exc:
                if self.args.verbose:
                    self.say(f"[-] plugin {filename} failed: {exc}")

    async def resolve_host(self, host):
        host = (host or "").split(":")[0]
        if host in self.dns_cache:
            return self.dns_cache[host]
        info = {"ip": "", "cname": ""}
        try:
            infos = await asyncio.get_event_loop().getaddrinfo(host, 443, family=socket.AF_INET)
            if infos:
                info["ip"] = infos[0][4][0]
        except Exception:
            pass
        self.dns_cache[host] = info
        return info

    async def resolve_cname(self, host, client):
        host = (host or "").split(":")[0]
        cached = self.dns_cache.get(host) or {}
        if cached.get("cname") is not None and "cname" in cached and cached.get("_cname_done"):
            return cached
        try:
            res = await client.get(
                "https://dns.google/resolve",
                params={"name": host, "type": "CNAME"},
                timeout=4,
            )
            if res.status_code == 200:
                answers = res.json().get("Answer") or []
                for ans in answers:
                    if ans.get("type") == 5 and ans.get("data"):
                        cached["cname"] = str(ans["data"]).rstrip(".")
                        break
        except Exception:
            pass
        cached["_cname_done"] = True
        cached.setdefault("cname", "")
        cached.setdefault("ip", cached.get("ip", ""))
        self.dns_cache[host] = cached
        return cached

    async def get_asn_info(self, ip, client):
        if not ip:
            return "Unknown ASN"
        try:
            if ipaddress.ip_address(ip).is_private:
                return "Private/Internal"
        except Exception:
            pass
        if ip in self.asn_cache:
            return self.asn_cache[ip]
        async with self.asn_lock:
            if ip in self.asn_cache:
                return self.asn_cache[ip]
            try:
                res = await client.get(
                    f"http://ip-api.com/json/{ip}",
                    params={"fields": "status,as,org"},
                    timeout=4,
                )
                if res.status_code == 200:
                    data = res.json()
                    if data.get("status") == "success":
                        label = f"{data.get('as', 'Unknown')} ({data.get('org', 'Unknown')})"
                        self.asn_cache[ip] = label
                        return label
            except Exception:
                pass
            self.asn_cache[ip] = "Unknown ASN"
            return "Unknown ASN"

    async def check_cloud_infra(self, domain, client):
        if not self.args.cloud and not self.auto:
            return []
        if domain in self.cloud_cache:
            return self.cloud_cache[domain]

        found = []

        async def probe(provider, url):
            try:
                res = await client.head(url, timeout=3)
                if res.status_code in (200, 403):
                    state = "Public" if res.status_code == 200 else "Protected"
                    return f"{provider}: {state}"
            except Exception:
                return None
            return None

        tasks = []
        for candidate in bucket_candidates(domain):
            for provider, template in self.cloud_storage_checks.items():
                tasks.append(probe(provider, template.format(domain=candidate)))
        results = await asyncio.gather(*tasks, return_exceptions=True)
        for item in results:
            if isinstance(item, str):
                found.append(item)
        found = list(dict.fromkeys(found))
        self.cloud_cache[domain] = found
        return found

    async def check_exposure(self, base_url, client, headers=None):
        findings = header_findings(headers or {})
        if not self.args.exposure and not self.auto:
            return list(dict.fromkeys(findings))

        async def probe_path(path, markers):
            async with self.exposure_semaphore:
                await self.rate.wait()
                try:
                    res = await client.get(f"{base_url.rstrip('/')}{path}", timeout=4)
                    if res.status_code != 200:
                        return None
                    text = res.text[:80_000]
                    if not any(re.search(marker, text, re.I) for marker in markers):
                        return None
                    if path == "/robots.txt":
                        interesting = []
                        for match in ROBOTS_DISALLOW_RE.findall(text):
                            if any(k in match.lower() for k in ("admin", "backup", "api", "internal", "secret", ".git", "debug")):
                                interesting.append(match)
                        if interesting:
                            return f"robots:{','.join(interesting[:5])}"
                        return None
                    if self.args.verbose:
                        self.say(f"[!] verified exposure: {path}")
                    return path
                except Exception:
                    return None

        results = await asyncio.gather(
            *[probe_path(path, markers) for path, markers in EXPOSURE_CHECKS.items()],
            return_exceptions=True,
        )
        for item in results:
            if isinstance(item, str):
                findings.append(item)
        return list(dict.fromkeys(findings))

    async def harvest_js_secrets(self, page_url, body, client):
        if not self.args.extract_secrets:
            return {}
        parsed = urllib.parse.urlparse(page_url)
        extras = {}
        srcs = []
        for src in SCRIPT_SRC_RE.findall(body or ""):
            full = urllib.parse.urljoin(page_url, src)
            host = urllib.parse.urlparse(full).netloc
            if host == parsed.netloc and full.endswith((".js", ".mjs")):
                srcs.append(full)
        for src in srcs[:MAX_JS_FILES]:
            if src in self.js_cache:
                blob = self.js_cache[src]
            else:
                try:
                    await self.rate.wait()
                    res = await client.get(src, timeout=5)
                    blob = res.text[:200_000] if res.status_code == 200 else ""
                except Exception:
                    blob = ""
                self.js_cache[src] = blob
            found = self.secrets.extract(blob)
            for key, values in found.items():
                extras.setdefault(key, [])
                extras[key].extend(values)
        for key in extras:
            extras[key] = list(dict.fromkeys(extras[key]))
        return extras

    async def try_bypasses(self, url, http_client):
        bypasses = []
        headers_to_try = [
            {"X-Forwarded-For": "127.0.0.1"},
            {"X-Original-URL": url.split("/")[-1] or "/"},
            {"X-Rewrite-URL": url.split("/")[-1] or "/"},
        ]
        paths_to_try = [f"{url.rstrip('/')}/", f"{url}/%2e/", f"{url}/.json"]

        async def probe(req_url, headers=None):
            try:
                r = await http_client.get(req_url, headers=headers or {}, timeout=3)
                return r.status_code == 200
            except Exception:
                return False

        header_hits = await asyncio.gather(
            *[probe(url, headers=h) for h in headers_to_try],
            return_exceptions=True,
        )
        for header, hit in zip(headers_to_try, header_hits):
            if hit is True:
                bypasses.append(f"Header:{list(header.keys())[0]}")
        path_hits = await asyncio.gather(
            *[probe(path) for path in paths_to_try],
            return_exceptions=True,
        )
        for path, hit in zip(paths_to_try, path_hits):
            if hit is True:
                bypasses.append(f"Path:{path.split('/')[-2] or path}")
        return bypasses

    async def get_favicon_hash(self, base_url, client):
        if base_url in self.favicon_cache:
            return self.favicon_cache[base_url]
        try:
            resp = await client.get(f"{base_url}/favicon.ico", timeout=5)
            if resp.status_code == 200 and resp.content:
                favicon = base64.encodebytes(resp.content)
                value = mmh3.hash(favicon)
                self.favicon_cache[base_url] = value
                return value
        except Exception:
            pass
        self.favicon_cache[base_url] = None
        return None

    def _tls_sync(self, host):
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        with socket.create_connection((host, 443), timeout=5) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                cipher = ssock.cipher()
                info = {"cipher": cipher[0] if cipher else "", "version": ssock.version()}
                try:
                    der = ssock.getpeercert(binary_form=True)
                    if der:
                        info["cert_sha256"] = hashlib.sha256(der).hexdigest()[:16]
                        info["dns_names"] = _cert_dns_names(der)
                except Exception:
                    pass
                return info

    async def get_tls_info(self, host):
        if host in self.tls_cache:
            return self.tls_cache[host]
        try:
            info = await asyncio.to_thread(self._tls_sync, host)
        except Exception:
            info = None
        self.tls_cache[host] = info
        return info

    def expand_targets(self):
        raw_targets = []
        if self.args.target:
            raw_targets.extend(self.args.target)
        if self.args.list:
            if getattr(self.args, "input_mode", "") == "burp":
                raw_targets.extend(parse_burp(self.args.list))
            else:
                with open(self.args.list, "r", encoding="utf-8", errors="ignore") as handle:
                    raw_targets.extend([line.strip() for line in handle if line.strip()])
        if not getattr(self.args, "disable_stdin", False) and not sys.stdin.isatty():
            raw_targets.extend([line.strip() for line in sys.stdin if line.strip()])

        final = []
        for target in raw_targets:
            if "/" in target and not target.startswith("http"):
                try:
                    net = ipaddress.ip_network(target, strict=False)
                    if net.num_addresses > MAX_CIDR_SIZE:
                        self.say(f"[!] skip {target}: {net.num_addresses} hosts exceeds {MAX_CIDR_SIZE} CIDR cap")
                        continue
                    final.extend([str(ip) for ip in net])
                    continue
                except Exception:
                    final.append(target)
            else:
                final.append(target)
        final = list(dict.fromkeys(final))
        final = [t for t in final if self.scope.allowed(t)]
        if getattr(self.args, "ports", None):
            final = apply_ports(final, self.args.ports, getattr(self.args, "leave_default_ports", False))
            final = [t for t in final if self.scope.allowed(t)]
        if getattr(self.args, "resume", False) and self.resume.load():
            done = self.resume.completed
            self.visited.update(done)
            leftover = [t for t in self.resume.pending if t not in done and self.scope.allowed(t)]
            fresh = [t for t in final if t not in done]
            final = list(dict.fromkeys(leftover + fresh))
            self.say(f"[*] resume {len(done)} complete, {len(final)} queued")
        return final

    def _request_headers(self):
        headers = {"User-Agent": self.ua, "Accept": "*/*"}
        if getattr(self.args, "random_agent", False):
            headers["User-Agent"] = random.choice(USER_AGENTS)
        headers.update(self.custom_headers)
        return headers

    def _store_response(self, result, header_text, body):
        if not getattr(self.args, "store_response", False):
            return
        directory = getattr(self.args, "store_response_dir", None) or "response"
        os.makedirs(directory, exist_ok=True)
        safe = re.sub(r"[^\w.-]", "_", result.get("url", "resp"))[:180]
        path = os.path.join(directory, safe + ".txt")
        with open(path, "w", encoding="utf-8", errors="replace") as handle:
            handle.write(f"{result.get('method', 'GET')} {result.get('url')}\n")
            handle.write(f"HTTP {result.get('status_code')}\n")
            handle.write(header_text)
            handle.write("\n\n")
            handle.write(body[: self.max_body])
        result["stored_response"] = path

    async def enumerate_subdomains(self, domain, client):
        domain = rootish_host(urllib.parse.urlparse(domain if "://" in domain else f"https://{domain}").netloc or domain)
        if self.args.verbose:
            self.say(f"[*] passive recon for {domain}")
        subs = set()

        async def crtsh():
            try:
                res = await client.get("https://crt.sh/", params={"q": f"%.{domain}", "output": "json"}, timeout=15)
                if res.status_code != 200:
                    return []
                found = []
                for entry in res.json()[:2000]:
                    name = str(entry.get("name_value", "")).lower()
                    found.extend(part.strip() for part in name.split("\n"))
                return found
            except Exception:
                return []

        async def hackertarget():
            try:
                res = await client.get(f"https://api.hackertarget.com/hostsearch/?q={domain}", timeout=10)
                if res.status_code != 200 or "error" in res.text.lower():
                    return []
                found = []
                for line in res.text.splitlines():
                    if "," in line:
                        found.append(line.split(",", 1)[0].lower())
                return found
            except Exception:
                return []

        async def otx():
            try:
                res = await client.get(
                    f"https://otx.alienvault.com/api/v1/indicators/domain/{domain}/passive_dns",
                    timeout=12,
                )
                if res.status_code != 200:
                    return []
                return [e.get("hostname", "").lower() for e in res.json().get("passive_dns", [])]
            except Exception:
                return []

        async def wayback():
            try:
                res = await client.get(
                    "https://web.archive.org/cdx/search/cdx",
                    params={
                        "url": f"*.{domain}/*",
                        "output": "json",
                        "fl": "original",
                        "collapse": "urlkey",
                        "limit": 200,
                    },
                    timeout=12,
                )
                if res.status_code != 200:
                    return []
                rows = res.json()
                hosts = []
                for row in rows[1:]:
                    original = row[0] if isinstance(row, list) else str(row)
                    host = urllib.parse.urlparse(original).netloc.split(":")[0].lower()
                    hosts.append(host)
                return hosts
            except Exception:
                return []

        async def anubis():
            try:
                res = await client.get(f"https://jldc.me/anubis/subdomains/{domain}", timeout=12)
                if res.status_code != 200:
                    return []
                data = res.json()
                return [str(x).lower() for x in data] if isinstance(data, list) else []
            except Exception:
                return []

        chunks = await asyncio.gather(crtsh(), hackertarget(), otx(), wayback(), anubis(), return_exceptions=True)
        for chunk in chunks:
            if not isinstance(chunk, list):
                continue
            for name in chunk:
                if valid_hostname(name, domain):
                    subs.add(name.strip(".").lower())
        return sorted(subs)

    async def capture_screenshot(self, playwright_context, url, target):
        from PIL import Image
        import imagehash
        import io

        async with self.shot_semaphore:
            page = await playwright_context.new_page()
            try:
                await page.goto(url, wait_until="domcontentloaded", timeout=min(self.args.timeout * 1000, 15000))
                screenshot_filename = (
                    f"{target.replace('://', '_').replace('/', '_').replace(':', '_')}_{int(time.time())}.png"
                )
                screenshot_path = os.path.join(self.args.screenshot_dir, screenshot_filename)
                screenshot_bytes = await page.screenshot(path=screenshot_path, full_page=False)
                image = Image.open(io.BytesIO(screenshot_bytes))
                return screenshot_path, str(imagehash.phash(image))
            finally:
                await page.close()

    async def do_probe(self, target, http_client, playwright_context=None, queue=None, depth=0):
        if self.timed_out() or not self.scope.allowed(target):
            return
        async with self.semaphore:
            parsed_target = urllib.parse.urlparse(target if "://" in target else f"https://{target}")
            host_key = parsed_target.netloc or target
            if self.host_errors.get(host_key, 0) >= getattr(self.args, "max_host_error", 30):
                return

            self.stats["probed"] += 1
            schemes = schemes_for_target(
                target,
                no_fallback=self.args.no_fallback,
                no_fallback_scheme=getattr(self.args, "no_fallback_scheme", False),
            )
            methods = [m.strip().upper() for m in (self.args.methods or "GET").split(",") if m.strip()]
            if "all" in [m.lower() for m in methods]:
                methods = ["GET", "POST", "HEAD", "OPTIONS", "PUT", "PATCH", "DELETE"]
            paths = parse_path_arg(self.args.path or "")
            if getattr(self.args, "well_known", False) and not paths[0]:
                paths = WELL_KNOWN_PATHS
            elif getattr(self.args, "well_known", False):
                paths = list(dict.fromkeys(paths + WELL_KNOWN_PATHS))

            success = False
            for scheme in schemes:
                url = f"{scheme}://{target}" if scheme else target
                for path in paths:
                    for method in methods:
                        final_url = f"{url.rstrip('/')}/{path.lstrip('/')}" if path else url.rstrip("/") + "/"
                        if self.args.verbose:
                            self.say(f"[*] {method} {final_url}")
                        try:
                            headers = self._request_headers()
                            if getattr(self.args, "auto_referer", False):
                                headers["Referer"] = final_url
                            res = None
                            last_err = None
                            retries = max(0, int(getattr(self.args, "retries", 0) or 0))
                            for attempt in range(retries + 1):
                                try:
                                    await self.rate.wait()
                                    delay = float(getattr(self.args, "delay", 0) or 0)
                                    if delay > 0:
                                        await asyncio.sleep(delay)
                                    start = time.time()
                                    res = await http_client.request(
                                        method,
                                        final_url,
                                        headers=headers,
                                        content=getattr(self.args, "body", None),
                                    )
                                    duration = time.time() - start
                                    break
                                except Exception as exc:
                                    last_err = exc
                                    await asyncio.sleep(0.25 * (attempt + 1))
                            if res is None:
                                raise last_err or RuntimeError("probe failed")

                            raw = res.content[: self.max_body]
                            try:
                                body = raw.decode(res.encoding or "utf-8", errors="replace")
                            except Exception:
                                body = raw.decode("utf-8", errors="replace")

                            seconds = round(duration, 2)
                            result = {
                                "timestamp": datetime.now().isoformat(),
                                "method": method,
                                "url": str(res.url),
                                "input": target,
                                "scheme": res.url.scheme,
                                "status_code": res.status_code,
                                "content_length": len(res.content),
                                "word_count": len(body.split()),
                                "line_count": body.count("\n") + 1,
                                "content_type": res.headers.get("Content-Type", ""),
                                "server": res.headers.get("Server", ""),
                                "location": res.headers.get("Location", ""),
                                "response_time": f"{seconds}s",
                                "response_time_seconds": seconds,
                                "http2": getattr(res, "http_version", "") == "HTTP/2",
                                "websocket": detect_websocket(res.headers),
                                "redirect_chain": [str(h.url) for h in res.history] + [str(res.url)] if res.history else [],
                                "header_hash": hash_headers(res.headers),
                                "page_type": page_type("", body),
                                "vulnerabilities": [],
                                "exposure": [],
                                "_body": body,
                            }
                            self.stats["alive"] += 1
                            success = True

                            if getattr(self.args, "include_headers", False):
                                result["headers"] = dict(res.headers)
                            result["title"] = extract_title(body)
                            result["page_type"] = page_type(result["title"], body)
                            if getattr(self.args, "body_preview", None):
                                result["body_preview"] = body_preview(body, self.args.body_preview)

                            result["stack"] = self.fp.analyze(res.headers, body)
                            result["security_score"] = security_score(res.headers)
                            result["body_hash"] = body_fingerprint(body)
                            if getattr(self.args, "hash_algo", None):
                                algos = split_csv(self.args.hash_algo) or ["sha256"]
                                hashes = {algo: hash_body(raw, algo) for algo in algos}
                                result["hashes"] = hashes
                                result["hash"] = ",".join(f"{k}:{v[:12]}" for k, v in hashes.items()) if len(hashes) > 1 else next(iter(hashes.values()))

                            host = res.url.host
                            need_net = self.args.ip or getattr(self.args, "cname", False) or getattr(self.args, "asn", False)
                            if need_net:
                                dns = await self.resolve_host(host)
                                if self.args.ip or getattr(self.args, "asn", False):
                                    result["ip"] = dns.get("ip", "")
                                if getattr(self.args, "asn", False) and result.get("ip"):
                                    result["asn"] = await self.get_asn_info(result["ip"], http_client)
                                elif self.args.ip and result.get("ip"):
                                    result["asn"] = await self.get_asn_info(result["ip"], http_client)
                                if getattr(self.args, "cname", False) or self.args.ip:
                                    cname_info = await self.resolve_cname(host, http_client)
                                    result["cname"] = cname_info.get("cname") or ""

                            extracts = []
                            if getattr(self.args, "extract_regex", None):
                                extracts.extend(extract_regexes(body, split_csv(self.args.extract_regex)))
                            if getattr(self.args, "extract_preset", None):
                                for values in extract_presets(body, split_csv(self.args.extract_preset)).values():
                                    extracts.extend(values)
                            if getattr(self.args, "extract_fqdn", False):
                                extracts.extend(x for x in extract_fqdns(body, res.headers) if self.scope.allowed(x))
                            if extracts:
                                result["extracted"] = list(dict.fromkeys(extracts))[:40]

                            csp = res.headers.get("Content-Security-Policy", "")
                            if csp:
                                result["csp_domains"] = csp_domains(csp)
                                if getattr(self.args, "csp_probe", False) and queue is not None:
                                    for domain in result["csp_domains"][:15]:
                                        if not self.scope.allowed(domain):
                                            continue
                                        async with self.visited_lock:
                                            if domain not in self.visited:
                                                self.visited.add(domain)
                                                self.outstanding.add(domain)
                                                await queue.put((domain, depth))

                            if looks_like_waf_challenge(res.status_code, body.lower(), result["stack"]):
                                result["exposure"].append("WAF-Challenge")

                            if res.status_code in (401, 403) and "WAF-Challenge" not in result["exposure"]:
                                bypass_results = await self.try_bypasses(final_url, http_client)
                                if bypass_results:
                                    result["vulnerabilities"].extend([f"Bypass:{b}" for b in bypass_results])

                            if self.args.cloud or self.auto:
                                infra = await self.check_cloud_infra(host, http_client)
                                result["exposure"].extend([f"Infra:{item}" for item in infra])

                            if self.args.extract_secrets:
                                found = self.secrets.extract(body)
                                js_found = await self.harvest_js_secrets(str(res.url), body, http_client)
                                for key, values in js_found.items():
                                    found.setdefault(key, [])
                                    found[key].extend(values)
                                    found[key] = list(dict.fromkeys(found[key]))
                                result["secrets"] = found
                                if found:
                                    self.stats["secrets"] += sum(len(v) for v in found.values())

                            if (self.args.exposure or self.auto) and "WAF-Challenge" not in result["exposure"]:
                                parsed = urllib.parse.urlparse(str(res.url))
                                base = f"{parsed.scheme}://{parsed.netloc}"
                                result["exposure"].extend(await self.check_exposure(base, http_client, res.headers))

                            hint = takeover_hint(result.get("cname"), body.lower())
                            if hint:
                                result["exposure"].append(hint)

                            if self.args.favicon:
                                result["favicon"] = await self.get_favicon_hash(
                                    f"{res.url.scheme}://{res.url.host}", http_client
                                )

                            if (self.args.tls_grab or getattr(self.args, "tls_probe", False)) and res.url.scheme == "https":
                                result["tls"] = await self.get_tls_info(res.url.host)
                                if getattr(self.args, "tls_probe", False) and queue is not None:
                                    for name in (result.get("tls") or {}).get("dns_names") or []:
                                        if "*" in name or not self.scope.allowed(name):
                                            continue
                                        async with self.visited_lock:
                                            if name not in self.visited:
                                                self.visited.add(name)
                                                self.outstanding.add(name)
                                                await queue.put((name, depth))

                            result["dna_v2"], result["dna_id"] = generate_dna(
                                result["stack"], result.get("tls"), result.get("favicon"), result.get("body_hash")
                            )
                            result["severity"] = max_severity(
                                (result.get("exposure") or [])
                                + (result.get("vulnerabilities") or [])
                                + list((result.get("secrets") or {}).keys())
                            )
                            if result["severity"] in ("critical", "high", "medium"):
                                self.stats["findings"] += 1

                            if self.args.screenshot and playwright_context:
                                try:
                                    path, phash = await self.capture_screenshot(playwright_context, final_url, target)
                                    result["screenshot_path"] = path
                                    result["screenshot_phash"] = phash
                                except Exception:
                                    pass

                            if self.args.crawl and queue is not None and depth < self.args.depth and self.crawl_added < MAX_CRAWL:
                                for link in HREF_RE.findall(body):
                                    full_url = urllib.parse.urljoin(str(res.url), link)
                                    parsed = urllib.parse.urlparse(full_url)
                                    if parsed.scheme not in ("http", "https"):
                                        continue
                                    normalized = f"{parsed.scheme}://{parsed.netloc}{parsed.path}"
                                    if not self.scope.allowed(normalized):
                                        continue
                                    if parsed.netloc != res.url.host and not getattr(self.args, "crawl_external", False):
                                        continue
                                    async with self.visited_lock:
                                        if normalized in self.visited or self.crawl_added >= MAX_CRAWL:
                                            continue
                                        self.visited.add(normalized)
                                        self.outstanding.add(normalized)
                                        self.crawl_added += 1
                                    await queue.put((normalized, depth + 1))

                            header_text = "\n".join(f"{k}: {v}" for k, v in res.headers.items())
                            self._store_response(result, header_text, body)
                            self.db.store_observation(result)
                            for plugin in self.plugins:
                                try:
                                    plugin(result, res)
                                except Exception:
                                    pass
                            if self.apply_matchers(result):
                                self.print_result(result)
                            if not self.args.probe_all_paths and not getattr(self.args, "well_known", False):
                                if keep_both_protocols(self.args.no_fallback) and scheme:
                                    break
                                return
                        except Exception as exc:
                            self.stats["errors"] += 1
                            self.host_errors[host_key] = self.host_errors.get(host_key, 0) + 1
                            if getattr(self.args, "probe", False):
                                self.print_result({"url": final_url, "failed": True, "status_code": 0})
                            if self.args.verbose:
                                self.say(f"[-] {final_url}: {exc}")
                            if scheme == "https" and not self.args.no_fallback and not getattr(self.args, "no_fallback_scheme", False):
                                continue
                            if keep_both_protocols(self.args.no_fallback):
                                break
                            return
                    if not self.args.probe_all_paths and success and not getattr(self.args, "well_known", False):
                        if keep_both_protocols(self.args.no_fallback):
                            break
                        return
                if success and not keep_both_protocols(self.args.no_fallback):
                    return

    def find_relationships(self):
        print("\n[#] S1MPLE RELATIONSHIP ENGINE")
        try:
            import imagehash
        except ImportError:
            imagehash = None
        data = self.db.get_all_observations()
        by_dna = {}
        by_ip = {}
        by_fav = {}
        for row in data:
            by_dna.setdefault(row["dna_hash"], []).append(row["url"])
            if row["ip"]:
                by_ip.setdefault(row["ip"], []).append(row["url"])
            if row["favicon"] not in (None, "None", "Unknown", ""):
                by_fav.setdefault(str(row["favicon"]), []).append(row["url"])
        for label, groups in (("DNA", by_dna), ("IP", by_ip), ("Favicon", by_fav)):
            for key, urls in groups.items():
                if key in ("Unknown", "Unknown-DNA", None):
                    continue
                if len(urls) > 1:
                    print(f"  {label} {key}:")
                    for url in urls[:12]:
                        print(f"    -> {url}")
        if imagehash:
            hashed = [(row["url"], row["phash"]) for row in data if row["phash"]]
            for i, (u1, p1) in enumerate(hashed):
                for u2, p2 in hashed[i + 1:]:
                    try:
                        if imagehash.hex_to_hash(p1) - imagehash.hex_to_hash(p2) < 5:
                            print(f"  Visual clone:\n    -> {u1}\n    -> {u2}")
                    except Exception:
                        continue

    def run_cluster(self):
        print("\n[#] S1MPLE CLUSTER MODE")
        clusters = {}
        for obs in self.db.get_all_observations():
            clusters.setdefault(obs["dna_hash"], []).append(obs["url"])
        for dna, urls in clusters.items():
            print(f"\n## Cluster {dna}\n  - " + "\n  - ".join(urls))

    def show_history(self, target):
        print(f"\n[#] HISTORY: {target}")
        for ts, dna, tls in self.db.get_history(target):
            try:
                data = json.loads(dna)
            except Exception:
                data = {}
            print(f"[{ts}] DNA: {data.get('frontend')} | {data.get('hosting')} | {data.get('tls')}")

    def generate_graph(self):
        print("\n[#] S1MPLE INFRASTRUCTURE GRAPH")
        clusters = {}
        for obs in self.db.get_all_observations():
            clusters.setdefault(obs["dna_hash"], []).append(obs["url"])
        for dna, urls in clusters.items():
            if len(urls) > 1 and dna not in ("Unknown-DNA", "Unknown"):
                print(f"\n{urls[0]}")
                for linked in urls[1:]:
                    print(f"│\n├── {linked}")
                print(f"└── Reason: Same DNA ({dna})")

    def find_similar(self, target_url):
        target = self.db.get_target_by_url(target_url)
        if not target:
            return print(f"[-] No history for {target_url}")
        print(f"\n[+] Most Similar to {target['url']}")
        try:
            import imagehash
        except ImportError:
            imagehash = None
        results = []
        for obs in self.db.get_all_observations():
            if obs["url"] == target["url"]:
                continue
            score = 0
            if obs["dna_hash"] == target["dna_hash"] and target["dna_hash"] not in ("Unknown-DNA", "Unknown"):
                score += 50
            if obs["ip"] and obs["ip"] == target["ip"]:
                score += 20
            if obs["favicon"] == target["favicon"] and target["favicon"] not in (None, "None"):
                score += 15
            if target["body_hash"] and obs["body_hash"] == target["body_hash"]:
                score += 15
            if imagehash and target["phash"] and obs["phash"]:
                try:
                    dist = imagehash.hex_to_hash(target["phash"]) - imagehash.hex_to_hash(obs["phash"])
                    if dist < 5:
                        score += 20
                except Exception:
                    pass
            if score > 40:
                results.append((obs["url"], score))
        for i, (url, score) in enumerate(sorted(results, key=lambda x: x[1], reverse=True), 1):
            print(f"{i}. {url: <40} {score}%")

    def perform_analysis(self):
        reports, extras = analyze_observations(self.db.get_all_observations())
        if not reports and not extras:
            self.say("[*] no high-signal observations yet")
            return
        self.say("[#] analysis")
        for item in reports:
            self.say(f"  {item['url']}")
            for note in item["notes"]:
                self.say(f"    - {note}")
        for extra in extras:
            self.say(f"  - {extra}")

    def apply_matchers(self, res):
        if res.get("failed"):
            return True
        codes = split_csv(self.args.match_code)
        if codes and str(res.get("status_code")) not in codes:
            return False
        lengths = split_csv(getattr(self.args, "match_length", None))
        if lengths and str(res.get("content_length")) not in lengths:
            return False
        lines = getattr(self.args, "match_lines", None)
        if lines is not None and str(res.get("line_count")) not in split_csv(lines) and res.get("line_count") != lines:
            return False
        words = getattr(self.args, "match_words", None)
        if words is not None and str(res.get("word_count")) not in split_csv(words) and res.get("word_count") != words:
            return False
        strings = split_csv(getattr(self.args, "match_string", None))
        body = res.get("_body", "")
        if strings and not any(s.lower() in body.lower() for s in strings):
            return False
        regexes = split_csv(self.args.match_regex)
        if regexes and not any(re.search(rx, body, re.I) for rx in regexes):
            return False
        favs = split_csv(getattr(self.args, "match_favicon", None))
        if favs and str(res.get("favicon")) not in favs:
            return False
        cdns = split_csv(getattr(self.args, "match_cdn", None))
        if cdns:
            found = ",".join(t["name"] for t in (res.get("stack") or {}).get("CDN", [])).lower()
            if not any(c.lower() in found for c in cdns):
                return False
        if getattr(self.args, "match_response_time", None):
            if not parse_time_cmp(self.args.match_response_time, res.get("response_time_seconds") or 0):
                return False
        filters = split_csv(self.args.filter_code)
        if filters and str(res.get("status_code")) in filters:
            return False
        flen = split_csv(getattr(self.args, "filter_length", None))
        if flen and str(res.get("content_length")) in flen:
            return False
        fstr = split_csv(getattr(self.args, "filter_string", None))
        if fstr and any(s.lower() in body.lower() for s in fstr):
            return False
        freg = split_csv(getattr(self.args, "filter_regex", None))
        if freg and any(re.search(rx, body, re.I) for rx in freg):
            return False
        fcdn = split_csv(getattr(self.args, "filter_cdn", None))
        if fcdn:
            found = ",".join(t["name"] for t in (res.get("stack") or {}).get("CDN", [])).lower()
            if any(c.lower() in found for c in fcdn):
                return False
        if getattr(self.args, "filter_response_time", None):
            if parse_time_cmp(self.args.filter_response_time, res.get("response_time_seconds") or 0):
                return False
        page_types = split_csv(getattr(self.args, "filter_page_type", None))
        if page_types and res.get("page_type") in [p.lower() for p in page_types]:
            return False
        if getattr(self.args, "filter_duplicates", False):
            key = res.get("body_hash") or res.get("header_hash")
            if key:
                if key in self.seen_hashes:
                    return False
                self.seen_hashes.add(key)
        return True

    def print_result(self, res):
        payload = {k: v for k, v in res.items() if k != "_body"}
        if getattr(self.args, "omit_body", False):
            payload.pop("body_preview", None)
        if getattr(self.args, "include_response", False):
            payload["body"] = (res.get("_body") or "")[:8000]
        line = format_oneline(res, self.args, color=self.color)
        with self.print_lock:
            if self.args.json:
                self.writer.write_json(payload)
            elif getattr(self.args, "csv", False):
                self.writer.write_csv(res)
            elif self.auto and not self.args.silent:
                self._print_rich(res)
            else:
                self.writer.write_line(line)
            self.writer.write_sidecars(res, payload, line)
            self.writer.write_sidecars(res, payload, line)

    def _print_rich(self, res):
        colors = {200: "\033[92m", 301: "\033[94m", 302: "\033[94m", 403: "\033[93m", 404: "\033[90m", 500: "\033[91m"}
        status_col = colors.get(res.get("status_code"), "\033[0m") if self.color else ""
        reset = "\033[0m" if self.color else ""
        bullet, arrow, corner = "●", "↳", "└─"
        print(f"{status_col}{bullet}{reset} {res.get('url')}")
        print(
            f"  [{res.get('status_code')}] [{res.get('response_time')}] "
            f"DNA:{res.get('dna_id', '-')} Score:{res.get('security_score', 0)}/100 "
            f"{res.get('severity', 'info')}"
        )
        if res.get("ip"):
            extra = f" | CNAME {res['cname']}" if res.get("cname") else ""
            print(f"  {arrow} Net: {res['ip']} | {res.get('asn', 'N/A')}{extra}")
        for cat, techs in (res.get("stack") or {}).items():
            if techs:
                tech_list = ", ".join(f"{t['name']} ({t['confidence']*100:.0f}%)" for t in techs[:4])
                print(f"  {arrow} {cat: <7}: {tech_list}")
        findings = list(res.get("exposure") or []) + list(res.get("vulnerabilities") or []) + list((res.get("secrets") or {}).keys())
        if findings:
            print(f"  {arrow} [!] INTEL: {', '.join(findings[:12])}")
        dna = res.get("dna_v2") or {}
        if dna:
            print(f"  {corner} DNA: Hosting {dna.get('hosting')} | Frontend {dna.get('frontend')} | Backend {dna.get('backend')}")
        if res.get("title"):
            print(f"  {corner} Title: {res['title']}")
        line = format_oneline(res, self.args, color=False)
        if self.writer.handle:
            self.writer.handle.write(line + "\n")
            self.writer.handle.flush()

    def print_stats(self):
        if getattr(self.args, "progress", False) and sys.stderr.isatty():
            eprint()
        if getattr(self.args, "silent", False) and not getattr(self.args, "stats", False):
            return
        db_stats = self.db.get_stats()
        eprint(
            f"[+] probed={self.stats['probed']} alive={self.stats['alive']} "
            f"findings={self.stats['findings']} secrets={self.stats['secrets']} errors={self.stats['errors']} "
            f"db_urls={db_stats['urls']} db_subs={db_stats['subdomains']}"
        )

    async def start(self):
        try:
            if self.args.graph:
                return self.generate_graph()
            if self.args.find_similar:
                return self.find_similar(self.args.find_similar)
            if self.args.relationship:
                return self.find_relationships()
            if self.args.history:
                return self.show_history(self.args.history)
            if self.args.analyze:
                return self.perform_analysis()

            if getattr(self.args, "dry_run", False):
                for target in self.expand_targets():
                    print(target)
                return

            if self.args.target or self.args.list or (not getattr(self.args, "disable_stdin", False) and not sys.stdin.isatty()):
                await self.process_targets()
                self.db.flush()
                if self.args.cluster:
                    self.run_cluster()
                if self.args.analyze or (self.auto and not self.args.silent):
                    self.perform_analysis()
                if self.args.output_graph:
                    try:
                        from visualizer import Visualizer
                        Visualizer(self.db).export_html(self.args.output_graph)
                    except ImportError:
                        eprint("[-] visualizer missing")
                self.print_stats()
            elif self.args.output_graph:
                from visualizer import Visualizer
                Visualizer(self.db).export_html(self.args.output_graph)
            else:
                eprint("[-] no targets. use -u, -l, or pipe stdin")
        finally:
            self.db.flush()
            self.writer.close()

    async def process_targets(self):
        targets = self.expand_targets()
        timeout = httpx.Timeout(connect=5.0, read=float(self.args.timeout), write=5.0, pool=5.0)
        limits = httpx.Limits(
            max_keepalive_connections=self.args.threads,
            max_connections=self.args.threads,
        )
        client_kwargs = dict(
            verify=False,
            follow_redirects=self.args.follow_redirects,
            max_redirects=int(getattr(self.args, "max_redirects", 10) or 10),
            timeout=timeout,
            headers={"User-Agent": self.ua, "Accept": "*/*", **self.custom_headers},
            limits=limits,
            proxy=self.args.proxy if self.args.proxy else None,
        )
        use_http2 = not getattr(self.args, "http1", False)
        try:
            client = httpx.AsyncClient(http2=use_http2, **client_kwargs)
        except Exception:
            client = httpx.AsyncClient(http2=False, **client_kwargs)
        async with client:
            queue = asyncio.Queue()

            if self.args.subdomains:
                expanded = []
                unique_roots = []
                seen_roots = set()
                for target in targets:
                    domain = target
                    if "://" in target:
                        domain = urllib.parse.urlparse(target).netloc
                    domain = rootish_host(domain)
                    if domain and "." in domain and domain not in seen_roots:
                        seen_roots.add(domain)
                        unique_roots.append(domain)
                sub_lists = await asyncio.gather(
                    *[self.enumerate_subdomains(domain, client) for domain in unique_roots],
                    return_exceptions=True,
                )
                for domain, subs in zip(unique_roots, sub_lists):
                    if not isinstance(subs, list):
                        continue
                    if subs:
                        scoped = [s for s in subs if self.scope.allowed(s)]
                        self.say(f"[+] {len(scoped)} in-scope subdomains for {domain}")
                    else:
                        scoped = []
                    for sub in scoped:
                        self.db.store_subdomain(domain, sub)
                        expanded.append(sub)
                targets.extend(expanded)
                targets = list(dict.fromkeys(targets))

            self.outstanding = set(targets)
            for target in targets:
                async with self.visited_lock:
                    if target in self.visited:
                        continue
                    self.visited.add(target)
                await queue.put((target, 0))
            self.stats["queued"] = queue.qsize()

            worker_count = max(1, min(self.args.threads, max(queue.qsize(), 1)))
            context = None
            browser = None
            playwright_cm = None
            if self.args.screenshot:
                try:
                    from playwright.async_api import async_playwright
                    playwright_cm = async_playwright()
                    playwright = await playwright_cm.__aenter__()
                    browser = await playwright.chromium.launch(
                        headless=True,
                        args=["--disable-gpu", "--no-sandbox", "--disable-dev-shm-usage"],
                    )
                    context = await browser.new_context(viewport={"width": 1280, "height": 720})
                    worker_count = min(worker_count, 8)
                except Exception as exc:
                    self.say(f"[!] screenshots disabled: {exc}")
                    context = None

            workers = [
                asyncio.create_task(self.worker(queue, client, context))
                for _ in range(worker_count)
            ]
            await queue.join()
            for _ in workers:
                await queue.put((None, 0))
            await asyncio.gather(*workers, return_exceptions=True)
            if browser:
                await browser.close()
            if playwright_cm:
                await playwright_cm.__aexit__(None, None, None)
            self.finish_resume()

    async def worker(self, queue, http_client, playwright_context):
        while True:
            target, depth = await queue.get()
            try:
                if target is None:
                    return
                if self.timed_out():
                    return
                try:
                    await self.do_probe(target, http_client, playwright_context, queue, depth)
                    self.outstanding.discard(target)
                    self.resume.completed.add(target)
                    if len(self.resume.completed) % 8 == 0:
                        self.persist_resume()
                    self.tick_progress()
                except Exception:
                    self.outstanding.discard(target)
                    self.resume.completed.add(target)
                    raise
            finally:
                queue.task_done()


def build_parser():
    parser = argparse.ArgumentParser(
        prog='s1mple',
        description='S1MPLE — HTTP reconnaissance engine',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            'examples:\n'
            '  s1mple -u example.com -sc -title -td -silent\n'
            '  subfinder -d example.com -silent | s1mple -sc -title -silent\n'
            '  s1mple -l hosts.txt -scope scope.txt -exclude out.txt -resume\n'
            '  s1mple -u example.com -auto -og map.html\n'
            '  s1mple -u example.com -ss -crawl\n'
        ),
    )
    parser.add_argument('--version', action='version', version=f'%(prog)s {VERSION}')

    inp = parser.add_argument_group('INPUT')
    inp.add_argument('-u', '--target', nargs='+')
    inp.add_argument('-l', '--list')
    inp.add_argument('-im', '--input-mode', default='', help='burp XML input')
    inp.add_argument('-scope', help='allow list: file or comma patterns (*.example.com, CIDR, re:)')
    inp.add_argument('-exclude', help='deny list: file or comma patterns')
    inp.add_argument('-exclude-private', dest='exclude_private', action='store_true', help='skip RFC1918 / loopback / link-local')
    inp.add_argument('-resume', action='store_true', help='skip targets already completed in the resume file')
    inp.add_argument('--resume-file', dest='resume_file', default='resume.cfg')
    inp.add_argument('-dry-run', dest='dry_run', action='store_true', help='print expanded in-scope targets and exit')

    probes = parser.add_argument_group('PROBES')
    probes.add_argument('-sc', '--status-code', action='store_true')
    probes.add_argument('-cl', '--content-length', action='store_true')
    probes.add_argument('-ct', '--content-type', action='store_true')
    probes.add_argument('-location', action='store_true')
    probes.add_argument('-favicon', action='store_true')
    probes.add_argument('-hash', dest='hash_algo', help='md5,mmh3,sha1,sha256,sha512')
    probes.add_argument('-rt', '--response-time', action='store_true')
    probes.add_argument('-lc', '--line-count', action='store_true')
    probes.add_argument('-wc', '--word-count', action='store_true')
    probes.add_argument('-title', action='store_true')
    probes.add_argument('-bp', '--body-preview', nargs='?', const=100, type=int)
    probes.add_argument('-server', action='store_true')
    probes.add_argument('-td', '-tech', '--tech-detect', dest='tech_detect', action='store_true')
    probes.add_argument('-method', dest='show_method', action='store_true')
    probes.add_argument('-ws', '--websocket', action='store_true')
    probes.add_argument('-ip', action='store_true')
    probes.add_argument('-cname', action='store_true')
    probes.add_argument('-asn', action='store_true')
    probes.add_argument('-cdn', action='store_true')
    probes.add_argument('-probe', action='store_true', help='show failed probes')
    probes.add_argument('-efqdn', '--extract-fqdn', action='store_true')
    probes.add_argument('-tls-grab', action='store_true')
    probes.add_argument('-tls-probe', action='store_true')
    probes.add_argument('-csp-probe', action='store_true')

    match = parser.add_argument_group('MATCHERS')
    match.add_argument('-mc', '--match-code')
    match.add_argument('-ml', '--match-length')
    match.add_argument('-mlc', '--match-line-count', dest='match_lines')
    match.add_argument('-mwc', '--match-word-count', dest='match_words')
    match.add_argument('-mw', dest='match_words', help=argparse.SUPPRESS)
    match.add_argument('-ms', '--match-string')
    match.add_argument('-mr', '--match-regex')
    match.add_argument('-mfc', '--match-favicon')
    match.add_argument('-mcdn', '--match-cdn')
    match.add_argument('-mrt', '--match-response-time')

    filt = parser.add_argument_group('FILTERS')
    filt.add_argument('-fc', '--filter-code')
    filt.add_argument('-fl', '--filter-length')
    filt.add_argument('-fs', '--filter-string')
    filt.add_argument('-fe', '--filter-regex')
    filt.add_argument('-fcdn', '--filter-cdn')
    filt.add_argument('-frt', '--filter-response-time')
    filt.add_argument('-fpt', '--filter-page-type')
    filt.add_argument('-fd', '--filter-duplicates', action='store_true')

    ext = parser.add_argument_group('EXTRACTOR')
    ext.add_argument('-er', '--extract-regex')
    ext.add_argument('-ep', '--extract-preset', help='url,ipv4,mail')

    rate = parser.add_argument_group('RATE-LIMIT')
    rate.add_argument('-t', '--threads', type=int, default=50)
    rate.add_argument('-rl', '--rate', '--rate-limit', dest='rate', type=float, default=150)
    rate.add_argument('-retries', type=int, default=0)
    rate.add_argument('-delay', type=float, default=0)
    rate.add_argument('-timeout', type=int, default=10)
    rate.add_argument('-max-time', dest='max_time', type=float, default=0, help='stop probing after N seconds')
    rate.add_argument('-progress', action='store_true', help='live counters on stderr')

    out = parser.add_argument_group('OUTPUT')
    out.add_argument('-o', '--output')
    out.add_argument('-oa', '--output-all', dest='output_all', help='write prefix.txt, prefix.jsonl, prefix.csv')
    out.add_argument('-j', '-json', '--json', dest='json', action='store_true')
    out.add_argument('-csv', action='store_true')
    out.add_argument('-sr', '--store-response', action='store_true')
    out.add_argument('-srd', '--store-response-dir', default='response')
    out.add_argument('-ob', '--omit-body', action='store_true')
    out.add_argument('-irr', '--include-response', action='store_true')
    out.add_argument('-ih', '--include-headers', dest='include_headers', action='store_true')
    out.add_argument('-silent', action='store_true')
    out.add_argument('-nc', '--no-color', action='store_true')
    out.add_argument('-stats', action='store_true')
    out.add_argument('-v', '--verbose', action='store_true')

    cfg = parser.add_argument_group('CONFIGURATIONS')
    cfg.add_argument('-H', '--header', dest='headers', action='append', default=[])
    cfg.add_argument('-random-agent', action='store_true')
    cfg.add_argument('-auto-referer', action='store_true')
    cfg.add_argument('-fr', '--follow-redirects', action='store_true')
    cfg.add_argument('-maxr', '--max-redirects', type=int, default=10)
    cfg.add_argument('-nf', '--no-fallback', action='store_true', help='probe and display both HTTPS and HTTP')
    cfg.add_argument('-nfs', '--no-fallback-scheme', action='store_true', help='use scheme from input only')
    cfg.add_argument('-http1', action='store_true', help='force HTTP/1.1')
    cfg.add_argument('-p', '--ports')
    cfg.add_argument('-ldp', '--leave-default-ports', action='store_true')
    cfg.add_argument('-path', default='')
    cfg.add_argument('-wk', '--well-known', action='store_true', help='probe well-known files')
    cfg.add_argument('-probe-all-paths', action='store_true')
    cfg.add_argument('-x', '--methods', default='GET')
    cfg.add_argument('-body')
    cfg.add_argument('-proxy')
    cfg.add_argument('--max-host-error', type=int, default=30)
    cfg.add_argument('--max-body', type=int, default=400000)
    cfg.add_argument('-no-stdin', dest='disable_stdin', action='store_true')

    headless = parser.add_argument_group('HEADLESS')
    headless.add_argument('-ss', '--screenshot', action='store_true', help='Playwright screenshots (opt-in, slow)')
    headless.add_argument('-ssd', '--screenshot-dir', default='screenshots')

    intel = parser.add_argument_group('INTEL')
    intel.add_argument('-auto', action='store_true', help='enable recon probes (not screenshots or crawl)')
    intel.add_argument('-full', action='store_true', help='same as -auto')
    intel.add_argument('-noob', action='store_true', help=argparse.SUPPRESS)
    intel.add_argument('-fast', action='store_true', help='probe only')
    intel.add_argument('-es', '--extract-secrets', action='store_true')
    intel.add_argument('-ex', '--exposure', action='store_true')
    intel.add_argument('-cloud', action='store_true')
    intel.add_argument('-sub', '--subdomains', action='store_true')
    intel.add_argument('-crawl', action='store_true', help='follow in-scope links (opt-in, loud)')
    intel.add_argument('-crawl-external', dest='crawl_external', action='store_true')
    intel.add_argument('-depth', type=int, default=2)
    intel.add_argument('-relationship', action='store_true')
    intel.add_argument('-cluster', action='store_true')
    intel.add_argument('-analyze', action='store_true')
    intel.add_argument('-history')
    intel.add_argument('-graph', action='store_true')
    intel.add_argument('-og', '--output-graph')
    intel.add_argument('-find-similar')
    return parser


def main(argv=None):
    args = build_parser().parse_args(argv)
    apply_io_policy(args)
    if args.fast:
        args.auto = False
        args.noob = False
        args.full = False
        args.screenshot = False
        args.crawl = False
        args.extract_secrets = False
        args.exposure = False
        args.cloud = False
        args.favicon = False
        args.tls_grab = False
        args.subdomains = False
    scanner = S1mple(args)
    scanned = bool(args.target or args.list) or (
        not getattr(args, "disable_stdin", False) and not sys.stdin.isatty()
    )
    if not args.silent and sys.stderr.isatty():
        eprint(get_banner())
    try:
        asyncio.run(scanner.start())
    except KeyboardInterrupt:
        try:
            scanner.persist_resume()
        except Exception:
            pass
        eprint("\n[!] interrupted. resume with -resume")
        return 130
    if args.dry_run or not scanned:
        return 0
    return 0 if scanner.stats.get("alive") else 2


if __name__ == "__main__":
    sys.exit(main())
