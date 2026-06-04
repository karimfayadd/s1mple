import asyncio
import httpx
import argparse
import sys
import json
import ssl
import socket
import hashlib
import mmh3
import time
import re
import ipaddress
import base64
import os
import io
import math
import urllib.parse
from datetime import datetime
from playwright.async_api import async_playwright
from PIL import Image
import imagehash
from database import IntelligenceDB

if sys.platform == 'win32':
    try:
        # Windows specific: ProactorEventLoop is required for Playwright and subprocesses
        asyncio.set_event_loop_policy(asyncio.WindowsProactorEventLoopPolicy())
        os.system('color')  # Enable ANSI color support in Windows terminal
    except Exception:
        pass
else:
    try:
        import uvloop
        asyncio.set_event_loop_policy(uvloop.EventLoopPolicy())
    except ImportError:
        pass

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
    banner += "   \033[90mAdvanced Recon Intelligence Engine v2.0\033[0m"
    return banner

def print_banner():
    print(get_banner())

class S1mple:
    def __init__(self, args):
        self.args = args
        if self.args.noob:
            # Noob mode should be transparent and comprehensive
            if not self.args.verbose:
                self.args.verbose = True
            print(f"\033[94m[*]\033[0m Auto-pilot mode (noob) active. Full discovery engaged.")
            self.args.title = True
            self.args.tech_detect = True
            self.args.cdn = True
            self.args.ip = True
            self.args.favicon = True
            self.args.tls_grab = True
            self.args.extract_secrets = True
            self.args.follow_redirects = True
            self.args.screenshot = True
            if not self.args.screenshot_dir:
                self.args.screenshot_dir = "s1mple_screenshots"
            self.args.crawl = True
            self.args.subdomains = True
        self.semaphore = asyncio.Semaphore(args.threads)
        self.db = IntelligenceDB("s1mple.db", verbose=self.args.verbose)
        self.visited = set()
        self.ua = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36"
        self.exposure_checks = {
            "/.env": [r"DB_PASSWORD", r"APP_KEY", r"AWS_SECRET", r"SECRET_KEY"],
            "/.env.bak": [r"DB_PASSWORD", r"APP_KEY", r"SECRET"],
            "/.env.example": [r"DB_PASSWORD", r"APP_KEY"],
            "/.git/config": [r"\[core\]", r"repositoryformatversion", r"\[remote"],
            "/.git/HEAD": [r"ref:"],
            "/.git/index": [r"\bDIRC\b"],
            "/.htaccess": [r"RewriteEngine", r"AuthUserFile"],
            "/.htpasswd": [r"admin:", r"user:", r"\$apr1\$"],
            "/.npmrc": [r"_authToken", r"registry="],
            "/.vscode/sftp.json": [r"\"password\"", r"\"privateKeyPath\"", r"\"remotePath\""],
            "/backup.sql": [r"CREATE TABLE", r"INSERT INTO", r"DROP TABLE"],
            "/db.sql": [r"CREATE TABLE", r"INSERT INTO", r"DROP TABLE"],
            "/config.php.bak": [r"define\(", r"mysqli_connect", r"\$db_"],
            "/wp-config.php.bak": [r"DB_NAME", r"DB_USER", r"DB_PASSWORD"],
            "/wp-config.php": [r"DB_NAME", r"DB_USER", r"DB_PASSWORD", r"AUTH_KEY"],
            "/composer.json": [r"\"require\"", r"\"name\"", r"\"autoload\""],
            "/package.json": [r"\"dependencies\"", r"\"scripts\"", r"\"version\""],
            "/package-lock.json": [r"\"lockfileVersion\""],
            "/yarn.lock": [r"yarn lockfile v1"],
            "/Dockerfile": [r"^FROM\s", r"^RUN\s"],
            "/.aws/credentials": [r"aws_access_key_id", r"aws_secret_access_key"],
            "/credentials": [r"aws_access_key_id", r"aws_secret_access_key"],
            "/server-status": [r"Apache Server Status", r"Total Accesses"],
            "/actuator/env": [r"\"systemEnvironment\"", r"\"SPRING_APPLICATION_NAME\""],
            "/actuator/health": [r"\"status\":\"UP\""],
            "/.well-known/security.txt": [r"contact:", r"encryption:", r"policy:"],
            "/phpinfo.php": [r"PHP Version", r"System"],
            "/info.php": [r"PHP Version", r"System"],
            "/.ssh/id_rsa": [r"BEGIN RSA PRIVATE KEY"],
            "/.bash_history": [r"cd ", r"ls ", r"ssh ", r"sudo "],
            "/web.config": [r"<configuration>", r"<system.webServer>"],
            "/s3_config.json": [r"bucket", r"accessKey", r"s3\.amazonaws\.com"],
            "/amplifyconfiguration.json": [r"UserAgent", r"CloudFormation"],
            "/.env.production": [r"SECRET", r"DATABASE"],
            "/.docker/config.json": [r"auths", r"docker\.io"],
            "/.aws/config": [r"profile", r"region"]
        }
        self.default_fingerprints = { # Professional Default Signatures (No longer a placeholder)
            "CDN": {
                "Cloudflare": {"sigs": ["cf-ray", "__cf_bm", "cloudflare"], "cat": "CDN"},
                "Akamai": {"sigs": ["x-akamai-transformed", "akamai", "edgesuite"], "cat": "CDN"},
                "Fastly": {"sigs": ["x-fastly-request-id", "fastly"], "cat": "CDN"},
                "Cloudfront": {"sigs": ["cloudfront", "x-amz-cf-id", "x-amz-cf-pop"], "cat": "CDN"}
            },
            "WAF": {
                "Imperva": {"sigs": ["visid_incap", "incap_ses", "reese84"], "cat": "WAF"},
                "F5 BIG-IP": {"sigs": ["bigipserver", "mrghandshake"], "cat": "WAF"},
                "Sucuri": {"sigs": ["sucuri", "x-sucuri-id", "x-sucuri-cache"], "cat": "WAF"},
                "Barracuda": {"sigs": ["barra_counter_session"], "cat": "WAF"},
                "ModSecurity": {"sigs": ["mod_security", "NOYB"], "cat": "WAF"}
            },
            "Hosting": {
                "Vercel": {"sigs": ["x-vercel-id", "x-vercel-cache"], "cat": "Hosting"},
                "Netlify": {"sigs": ["x-nf-request-id", "netlify"], "cat": "Hosting"},
                "Heroku": {"sigs": ["heroku", "x-heroku-queue-wait-time"], "cat": "Hosting"},
                "GitHub Pages": {"sigs": ["github.io"], "cat": "Hosting"},
                "Firebase": {"sigs": ["firebaseio.com", "firebase-storage"], "cat": "Hosting"}
            },
            "Frontend": {
                "Next.js": {"sigs": ["_next/static", "x-nextjs-cache"], "cat": "Framework"},
                "Nuxt.js": {"sigs": ["__nuxt", "x-nuxt-cache"], "cat": "Framework"},
                "React": {"sigs": ["react.development.js", "react-dom", "react-root"], "cat": "Library"},
                "Vue.js": {"sigs": ["vue.js", "v-cloak", "__vue__"], "cat": "Library"},
                "Angular": {"sigs": ["ng-app", "angular.json", "_ngcontent"], "cat": "Framework"},
                "Svelte": {"sigs": ["svelte-"], "cat": "Framework"},
                "Tailwind": {"sigs": ["tailwind", "tw-text", "tw-bg"], "cat": "CSS"},
                "Bootstrap": {"sigs": ["bootstrap.min.css", "bootstrap.bundle"], "cat": "CSS"}
            },
            "Backend": {
                "WordPress": {"sigs": ["wp-content", "wp-includes", "wp-json"], "cat": "CMS"},
                "Drupal": {"sigs": ["Drupal.settings", "drupal.js"], "cat": "CMS"},
                "Laravel": {"sigs": ["laravel_session", "XSRF-TOKEN"], "cat": "Framework"},
                "Django": {"sigs": ["csrftoken", "django-cms"], "cat": "Framework"},
                "Supabase": {"sigs": ["supabase-key", "supabase-auth-token"], "cat": "BaaS"},
                "PHP": {"sigs": ["x-powered-by: php", "PHPSESSID"], "cat": "Language"},
                "Express": {"sigs": ["x-powered-by: express"], "cat": "Framework"},
                "Ruby on Rails": {"sigs": ["x-powered-by: rails"], "cat": "Framework"}
            },
            "Infrastructure": {
                "AWS": {"sigs": ["x-amz-", "awselb/", "amazon-alb"], "cat": "Cloud"},
                "GCP": {"sigs": ["x-goog-", "p3p: cp="], "cat": "Cloud"},
                "Azure": {"sigs": ["x-ms-", "azure-"], "cat": "Cloud"},
                "Nginx": {"sigs": ["server: nginx"], "cat": "Reverse Proxy"},
                "Apache": {"sigs": ["server: apache"], "cat": "Reverse Proxy"},
                "Kubernetes": {"sigs": ["k8s-app", "kubernetes.io"], "cat": "Container"},
                "Docker": {"sigs": ["docker-distribution-api-version"], "cat": "Container"}
            }
        }
        self.cloud_storage_checks = {
            "AWS S3": "https://{domain}.s3.amazonaws.com",
            "Azure Blob": "https://{domain}.blob.core.windows.net",
            "Google Storage": "https://storage.googleapis.com/{domain}",
            "DigitalOcean Spaces": "https://{domain}.sfo2.digitaloceanspaces.com"
        }
        self.secret_patterns = {
            "AWS_Key": r"AKIA[0-9A-Z]{16}",
            "AWS Secret Key": r"(?i)aws_(?:secret|token).{0,20}['\"]([0-9a-zA-Z\/+]{40})['\"]",
            "Slack_Token": r"xox[baprs]-[0-9a-zA-Z]{10,48}",
            "GitHub_PAT": r"ghp_[0-9a-zA-Z]{36}",
            "Google_API": r"AIza[0-9A-Za-z\-_]{35}",
            "Stripe_Key": r"sk_live_[0-9a-zA-Z]{24}",
            "Firebase_URL": r"https://[a-z0-9\-]+\.firebaseio\.com",
            "Supabase_Key": r"sbp_[a-zA-Z0-9]{40}",
            "Cloudflare_API": r"[a-zA-Z0-9\-_\.]{40}",
            "Generic Secret": r"(?i)(?:key|secret|token|password|auth).{0,5}['\"]([a-zA-Z0-9\-_]{24,})['\"]",
            "Private_Key": r"-----BEGIN [A-Z ]+ PRIVATE KEY-----"
        }

        if self.args.screenshot_dir:
            os.makedirs(self.args.screenshot_dir, exist_ok=True)

        self.init_intelligence()
        self.load_plugins()

    def init_intelligence(self):
        self.fingerprints = self.default_fingerprints.copy()
        for db_file in ["fingerprints.json", "technology_db.json"]:
            if os.path.exists(db_file):
                try:
                    with open(db_file, 'r') as f:
                        custom = json.load(f)
                        for cat, techs in custom.items():
                            if cat in self.fingerprints: self.fingerprints[cat].update(techs)
                            else: self.fingerprints[cat] = techs
                except: pass

    def load_plugins(self):
        self.plugins = []
        if not os.path.exists("plugins"): return
        import importlib.util
        for f in os.listdir("plugins"):
            if f.endswith(".py"):
                spec = importlib.util.spec_from_file_location(f[:-3], os.path.join("plugins", f))
                mod = importlib.util.module_from_spec(spec)
                spec.loader.exec_module(mod)
                if hasattr(mod, "plugin"): self.plugins.append(mod.plugin)

    def calculate_security_score(self, headers):
        score = 100
        checks = {
            "Content-Security-Policy": 25,
            "Strict-Transport-Security": 20,
            "X-Frame-Options": 15,
            "X-Content-Type-Options": 10,
            "Referrer-Policy": 10,
            "Permissions-Policy": 10,
            "X-XSS-Protection": 10
        }
        h_lower = {k.lower(): v for k, v in headers.items()}
        for header, weight in checks.items():
            if header.lower() not in h_lower:
                score -= weight
        return max(0, score)

    async def check_cloud_infra(self, domain, client):
        found = []
        # Clean domain for bucket naming
        clean_domain = domain.split(':')[0]
        for provider, template in self.cloud_storage_checks.items():
            try:
                url = template.format(domain=clean_domain)
                res = await client.head(url, timeout=2)
                if res.status_code in [200, 403]: # 403 implies bucket exists but private
                    found.append(f"{provider}: {'Public' if res.status_code == 200 else 'Protected'}")
            except: continue
        return found

    async def get_asn_info(self, ip, client):
        if not ip or ip.startswith(("127.", "192.168.", "10.")): return "Private/Internal"
        try:
            # Use a fast, free IP-API for enrichment
            res = await client.get(f"http://ip-api.com/json/{ip}?fields=status,as,org", timeout=2)
            if res.status_code == 200:
                data = res.json()
                return f"{data.get('as', 'Unknown')} ({data.get('org', 'Unknown')})"
        except: pass
        return "Unknown ASN"

    def analyze_stack(self, headers, body):
        # DNA V3: Added weights for higher infrastructure intelligence
        stack = {
            "Frontend": [], "Backend": [], "Hosting": [], "CDN": [],
            "WAF": [], "Cloud": [], "Other Infrastructure": []
        }
        h_str, b_str = str(headers).lower(), body.lower()
        for category, techs in self.fingerprints.items():
            for name, data in techs.items():
                matches = [s for s in data["sigs"] if s.lower() in h_str or s.lower() in b_str]
                if matches:
                    confidence = min(1.0, 0.5 + (len(matches) / len(data["sigs"]) * 0.5))
                    # Map internal category names to DNA V2 categories
                    cat_map = {
                        "Framework": "Frontend", "Library": "Frontend", "CSS": "Frontend",
                        "CMS": "Backend", "Language": "Backend", "BaaS": "Backend",
                        "Hosting": "Hosting", "CDN": "CDN", "WAF": "WAF", "Cloud": "Cloud",
                        "Container": "Other Infrastructure", "Reverse Proxy": "Other Infrastructure"
                    }
                    mapped_cat = cat_map.get(data.get("cat", category), "Other Infrastructure")
                    entry = {"name": name, "type": mapped_cat, "confidence": confidence}
                    stack[mapped_cat].append(entry)
        return stack

    def generate_dna_v2(self, stack, tls, favicon):
        # Helper to get the name of the first detected tech in a category
        def get_tech_name(category_list):
            return category_list[0]["name"] if category_list else "Unknown"

        dna = {
            "frontend": get_tech_name(stack["Frontend"]),
            "backend": get_tech_name(stack["Backend"]),
            "hosting": get_tech_name(stack["Hosting"]),
            "cdn": get_tech_name(stack["CDN"]),
            "waf": get_tech_name(stack["WAF"]),
            "cloud": get_tech_name(stack["Cloud"]),
            # Add other relevant infrastructure components if needed
            "infra_misc": get_tech_name(stack["Other Infrastructure"]),
            "tls": tls.get("version", "Unknown") if tls else "Unknown",
            "favicon": str(favicon) if favicon else "Unknown"
        }
        dna_str = json.dumps(dna, sort_keys=True)
        dna_hash = hashlib.md5(dna_str.encode()).hexdigest()[:8]
        return dna, dna_hash

    async def check_exposure(self, base_url, client):
        findings = []

        for path, markers in self.exposure_checks.items():
            try:
                res = await client.get(f"{base_url.rstrip('/')}{path}", timeout=3)
                if res.status_code != 200:
                    continue

                evidence = any(re.search(marker, res.text, re.IGNORECASE) for marker in markers)
                if not evidence:
                    continue

                if self.args.verbose:
                    print(f"  \033[91m[!] Verified Exposure: {path}\033[0m")

                findings.append(path)
            except Exception:
                continue

        if not base_url:
            return findings

        try:
            res_headers = await client.head(base_url, timeout=3)
            h = {k.lower(): v for k, v in res_headers.headers.items()}

            if h.get("server"):
                findings.append("Header-Leak:Server")
            if h.get("x-powered-by"):
                findings.append("Header-Leak:X-Powered-By")

            cors = h.get("access-control-allow-origin", "")
            if cors == "*":
                findings.append("Misconfig:CORS-Wildcard")

            if h.get("strict-transport-security") is None:
                findings.append("Misconfig:Missing-HSTS")

            xfo = h.get("x-frame-options", "")
            if not xfo:
                findings.append("Misconfig:Missing-X-Frame-Options")
            csp = h.get("content-security-policy", "")
            if not csp:
                findings.append("Misconfig:Missing-CSP")

            if h.get("x-content-type-options") not in ("nosniff", "1"):
                findings.append("Misconfig:Missing-X-Content-Type-Options")
        except Exception:
            pass

        return list(dict.fromkeys(findings))

    def expand_targets(self):
        raw_targets = []
        if self.args.target:
            raw_targets.extend(self.args.target)
        if self.args.list:
            with open(self.args.list, 'r') as f:
                raw_targets.extend([l.strip() for l in f if l.strip()])
        if not sys.stdin.isatty():
            raw_targets.extend([l.strip() for l in sys.stdin if l.strip()])

        final = []
        for t in raw_targets:
            if "/" in t and not t.startswith("http"):
                try:
                    net = ipaddress.ip_network(t, strict=False)
                    final.extend([str(ip) for ip in net])
                except:
                    final.append(t)
            else:
                final.append(t)
        return list(dict.fromkeys(final))

    async def enumerate_subdomains(self, domain, client):
        if self.args.verbose: print(f"\033[94m[*]\033[0m Multi-source passive recon for {domain}...")
        subs = set()
        
        sources = [
            f"https://crt.sh/?q=%.{domain}&output=json",
            f"https://api.hackertarget.com/hostsearch/?q={domain}",
            f"https://otx.alienvault.com/api/v1/indicators/domain/{domain}/passive_dns"
        ]
        
        for url in sources:
            try:
                res = await client.get(url, timeout=10)
                if res.status_code != 200: continue
                
                if "crt.sh" in url:
                    for entry in res.json():
                        name = entry['name_value'].lower()
                        subs.update([s.strip() for s in name.split("\n") if domain in s])
                elif "hackertarget" in url:
                    for line in res.text.split("\n"):
                        if "," in line: subs.add(line.split(",")[0].lower())
                elif "alienvault" in url:
                    for entry in res.json().get("passive_dns", []):
                        hostname = entry.get("hostname", "").lower()
                        if domain in hostname: subs.add(hostname)
            except: continue
            
        return [s for s in subs if "*" not in s]

    async def try_bypasses(self, url, http_client):
        bypasses = []
        headers_to_try = [
            {"X-Forwarded-For": "127.0.0.1"},
            {"X-Custom-IP-Authorization": "127.0.0.1"},
            {"X-Original-URL": url.split("/")[-1]},
            {"X-Rewrite-URL": url.split("/")[-1]}
        ]
        paths_to_try = [f"{url}/", f"{url}/%2e/", f"{url}/.json"]
        
        for h in headers_to_try:
            try:
                r = await http_client.get(url, headers=h, timeout=3)
                if r.status_code == 200: bypasses.append(f"Header:{list(h.keys())[0]}")
            except: continue
            
        for p in paths_to_try:
            try:
                r = await http_client.get(p, timeout=3)
                if r.status_code == 200: bypasses.append(f"Path:{p.split('/')[-2]}")
            except: continue
            
        return bypasses

    def calculate_entropy(self, data):
        if not data: return 0
        entropy = 0
        for x in range(256):
            p_x = float(data.count(chr(x)))/len(data)
            if p_x > 0:
                entropy += - p_x * math.log(p_x, 2)
        return entropy

    def extract_secrets(self, body):
        found = {}
        for name, pattern in self.secret_patterns.items():
            matches = re.findall(pattern, body)
            if matches:
                valid = []
                for m in matches:
                    val = m[1] if isinstance(m, tuple) else m
                    # Smart Entropy Filtering: secrets require high randomness to distinguish from JS variable noise
                    if name == "Generic Secret" and self.calculate_entropy(val) < 3.8:
                        continue
                    valid.append(val)
                if valid:
                    found[name] = list(set(valid))
        return found

    async def get_favicon_hash(self, base_url, client):
        try:
            resp = await client.get(f"{base_url}/favicon.ico", timeout=5)
            if resp.status_code == 200:
                favicon = base64.encodebytes(resp.content)
                return mmh3.hash(favicon)
        except:
            pass
        return None

    async def get_tls_info(self, host):
        try:
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            with socket.create_connection((host, 443), timeout=5) as sock:
                with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                    cipher = ssock.cipher()
                    return {"cipher": cipher[0], "version": ssock.version()}
        except:
            return None

    async def do_probe(self, target, http_client, playwright_context=None, queue=None, depth=0):
        async with self.semaphore:
            # Intelligent protocol handling to prevent malformed URLs like https://http://
            if target.lower().startswith(("http://", "https://")):
                schemes = [""]
            else:
                schemes = ["https", "http"] if not self.args.no_fallback else ["https"]

            methods = self.args.methods.split(",") if self.args.methods else ["GET"]

            for scheme in schemes:
                url = f"{scheme}://{target}" if scheme else target
                paths = self.args.path.split(",") if self.args.path else [""]
                
                for path in paths:
                    for method in methods:
                        final_url = f"{url.rstrip('/')}/{path.lstrip('/')}" if path else url.rstrip('/') + '/'
                        if self.args.verbose:
                            print(f"\033[94m[*]\033[0m Probing: {final_url} ({method})")
                            
                        try:
                            start = time.time()
                            res = await http_client.request(method, final_url)
                            duration = time.time() - start

                            result = {
                                "timestamp": datetime.now().isoformat(),
                                "method": method,
                                "url": str(res.url),
                                "status_code": res.status_code,
                                "content_length": len(res.content),
                                "content_type": res.headers.get("Content-Type", ""),
                                "server": res.headers.get("Server", ""),
                                "response_time": f"{round(duration, 2)}s",
                                "redirect_chain": [str(h.url) for h in res.history] if res.history else [],
                                "vulnerabilities": []
                            }

                            if self.args.noob and res.history:
                                try:
                                    result["exposure"] = (result.get("exposure", []) or [])
                                    result["exposure"].append("Redirect:Observed")
                                except Exception:
                                    pass

                            if self.args.title:
                                t_match = re.search(r'<title>(.*?)</title>', res.text, re.IGNORECASE)
                                result["title"] = t_match.group(1).strip() if t_match else ""
                            
                            if self.args.ip:
                                try:
                                    result["ip"] = socket.gethostbyname(res.url.host)
                                    result["asn"] = await self.get_asn_info(result["ip"], http_client)
                                except:
                                    result["ip"] = ""

                            result["stack"] = self.analyze_stack(res.headers, res.text)
                            result["security_score"] = self.calculate_security_score(res.headers)
                            
                            # Pro Bypass Logic
                            if res.status_code in [401, 403]:
                                bypass_results = await self.try_bypasses(final_url, http_client)
                                if bypass_results:
                                    result["vulnerabilities"].extend([f"Bypass:{b}" for b in bypass_results])

                            # Master Tool Improvement: Cloud Infra Auto-Mapping
                            infra = await self.check_cloud_infra(res.url.host, http_client)
                            if infra:
                                result["exposure"] = (result.get("exposure", []) or [])
                                result["exposure"].extend([f"Infra:{i}" for i in infra])
                            
                            if self.args.extract_secrets:
                                result["secrets"] = self.extract_secrets(res.text)

                            if self.args.noob:
                                # Smart Base URL detection for exposure checks (prevents check paths like domain.com/index.php/.env)
                                p = urllib.parse.urlparse(str(res.url))
                                base = f"{p.scheme}://{p.netloc}"
                                result["exposure"] = await self.check_exposure(base, http_client)

                            if self.args.favicon: # Favicon hash uses http_client
                                result["favicon"] = await self.get_favicon_hash(f"{res.url.scheme}://{res.url.host}", http_client)

                            if self.args.tls_grab and res.url.scheme == "https":
                                result["tls"] = await self.get_tls_info(res.url.host)
                            
                            result["dna_v2"], result["dna_id"] = self.generate_dna_v2(result["stack"], result.get("tls"), result.get("favicon"))
                            
                            if self.args.screenshot and playwright_context:
                                page = await playwright_context.new_page()
                                try:
                                    await page.goto(final_url, wait_until="load", timeout=self.args.timeout * 1000)
                                    screenshot_filename = f"{target.replace('://', '_').replace('/', '_').replace(':', '_')}_{int(time.time())}.png"
                                    screenshot_path = os.path.join(self.args.screenshot_dir, screenshot_filename)
                                    screenshot_bytes = await page.screenshot(path=screenshot_path, full_page=True)
                                    
                                    image = Image.open(io.BytesIO(screenshot_bytes))
                                    phash = str(imagehash.phash(image))
                                    
                                    result["screenshot_path"] = screenshot_path
                                    result["screenshot_phash"] = phash
                                except: pass
                                finally:
                                    await page.close()

                            # Link Extraction and Crawling
                            if self.args.crawl and queue and depth < self.args.depth:
                                links = re.findall(r'href=["\'](https?://[^\s"\'<>]+|/[^\s"\'<>]+)["\']', res.text)
                                for link in links:
                                    full_url = urllib.parse.urljoin(str(res.url), link)
                                    parsed = urllib.parse.urlparse(full_url)
                                    normalized = f"{parsed.scheme}://{parsed.netloc}{parsed.path}"
                                    
                                    if normalized not in self.visited:
                                        if not self.args.noob or parsed.netloc == res.url.host:
                                            self.visited.add(normalized)
                                            await queue.put((normalized, depth + 1))

                            self.db.store_observation(result)
                            for plugin in self.plugins:
                                try: plugin(result, res)
                                except: pass
                            if self.apply_matchers(result): self.print_result(result)
                            if not self.args.probe_all_paths: break
                        except Exception as e:
                            if self.args.verbose:
                                print(f"\033[91m[-] Error probing {final_url}: {str(e)}\033[0m")
                            try:
                                if scheme == "https" and not self.args.no_fallback:
                                    continue
                            except: pass
                            break
                if not self.args.no_fallback:
                    break

    def find_relationships(self):
        print("\n[#] S1MPLE RELATIONSHIP ENGINE")
        data = self.db.get_all_observations()
        for i in range(len(data)):
            for j in range(i + 1, len(data)):
                # Schema: 1:url, 3:dna_hash, 6:favicon, 7:phash
                u1, d1, f1, p1 = data[i]['url'], data[i]['dna_hash'], data[i]['favicon'], data[i]['phash']
                u2, d2, f2, p2 = data[j]['url'], data[j]['dna_hash'], data[j]['favicon'], data[j]['phash']
                score = 0
                if d1 == d2 and d1 != "Unknown": score += 40
                if f1 == f2 and f1 != "None": score += 30
                if p1 and p2:
                    dist = imagehash.hex_to_hash(p1) - imagehash.hex_to_hash(p2)
                    if dist < 5: score += 30
                if score > 50: print(f"  Similarity Detected ({score}%):\n  -> {u1}\n  -> {u2}\n")

    def run_cluster(self):
        print("\n[#] S1MPLE CLUSTER MODE")
        all_obs = self.db.get_all_observations()
        clusters = {}
        for obs in all_obs:
            dna = obs['dna_hash']
            if dna not in clusters: clusters[dna] = []
            clusters[dna].append(obs['url'])
        for dna, urls in clusters.items():
            print(f"\n## Cluster {dna}\n  - " + "\n  - ".join(urls))

    def show_history(self, target):
        print(f"\n[#] HISTORY: {target}")
        for ts, dna, tls in self.db.get_history(target):
            d = json.loads(dna)
            print(f"[{ts}] DNA: {d['frontend']} | {d['hosting']} | {d['tls']}")

    def generate_graph(self):
        print("\n[#] S1MPLE INFRASTRUCTURE GRAPH")
        all_obs = self.db.get_all_observations()
        clusters = {}
        for obs in all_obs:
            dna = obs['dna_hash']
            if dna not in clusters: clusters[dna] = []
            clusters[dna].append(obs['url'])
        for dna, urls in clusters.items():
            if len(urls) > 1 and dna != "Unknown-DNA":
                print(f"\n{urls[0]}")
                for linked in urls[1:]: print(f"│\n├── {linked}")
                print(f"└── Reason: Same DNA ({dna})")

    def find_similar(self, target_url):
        target = self.db.get_target_by_url(target_url)
        if not target: return print(f"[-] No history for {target_url}")
        t_url, t_dna, t_fav, t_phash = target['url'], target['dna_hash'], target['favicon'], target['phash']
        print(f"\n[+] Most Similar to {t_url}")
        results = []
        for obs in self.db.get_all_observations():
            o_url, o_dna, o_fav, o_phash = obs['url'], obs['dna_hash'], obs['favicon'], obs['phash']
            if o_url == t_url: continue
            score = 0
            if o_dna == t_dna and t_dna != "Unknown-DNA": score += 60
            if o_fav == t_fav and t_fav != "None": score += 20
            if t_phash and o_phash:
                dist = imagehash.hex_to_hash(t_phash) - imagehash.hex_to_hash(o_phash)
                if dist < 5: score += 20
            if score > 50: results.append((o_url, score))
        for i, (url, score) in enumerate(sorted(results, key=lambda x: x[1], reverse=True), 1):
            print(f"{i}. {url: <30} {score}%")

    def perform_analysis(self):
        print(f"\n\033[1m[#] AUTONOMOUS ANALYSIS\033[0m")
        rows = self.db.get_all_observations()[:50]
        for row in rows:
            url, dna_j, exp = row['url'], row['dna_json'], row['exposure']
            dna = json.loads(dna_j)
            obs = []
            if dna['hosting'] == "Vercel": obs.append("Target likely using modern serverless infra (Vercel).")
            if exp: obs.append(f"Critical exposure found: {exp}")
            if obs:
                print(f"\nTarget: {url}")
                for o in obs: print(f"  - {o}")

    def apply_matchers(self, res):
        if self.args.match_code:
            if str(res["status_code"]) not in self.args.match_code: return False
        if self.args.match_lines:
            if len(res.get("text", "").splitlines()) != self.args.match_lines: return False
        if self.args.match_words:
            if len(res.get("text", "").split()) != self.args.match_words: return False
        if self.args.match_regex:
            if not re.search(self.args.match_regex, res.get("text", ""), re.I): return False
        if self.args.filter_code:
            if str(res["status_code"]) in self.args.filter_code: return False
        return True

    def print_result(self, res):
        if self.args.json:
            print(json.dumps(res))
        else:
            c = {200: "\033[92m", 301: "\033[94m", 302: "\033[94m", 403: "\033[93m", 404: "\033[90m", 500: "\033[91m"}
            status_col = c.get(res["status_code"], "\033[0m")
            print(f"{status_col}●\033[0m \033[1m{res['url']}\033[0m")
            print(f"  \033[90m[{res['status_code']}] [{res['response_time']}] DNA:{res['dna_id']} Score:{res['security_score']}/100\033[0m")
            
            if res.get("ip"): 
                print(f"  \033[34m↳\033[0m Net: {res['ip']} | {res.get('asn', 'N/A')}")

            if self.args.noob or self.args.tech_detect:
                for cat, techs in res["stack"].items():
                    if techs:
                        tech_list = ", ".join([f"{t['name']} ({t['confidence']*100:.0f}%)" for t in techs])
                        print(f"  \033[36m↳\033[0m \033[1m{cat: <7}\033[0m: {tech_list}")
            
            findings = []
            if "exposure" in res and res["exposure"]: findings.extend(res["exposure"])
            if "secrets" in res and res["secrets"]: findings.extend(res["secrets"].keys())
            
            if findings:
                print(f"  \033[91m↳ [!] INTEL:\033[0m {', '.join(findings)}")

            if "dna_v2" in res and res["dna_v2"]:
                print(f"  └─ DNA V2: Hosting: {res['dna_v2']['hosting']} | Frontend: {res['dna_v2']['frontend']} | Backend: {res['dna_v2']['backend']}")
                if res['dna_v2']['cdn'] != "Unknown": print(f"  └─ CDN/WAF: {res['dna_v2']['cdn']}")
                if res['dna_v2']['cloud'] != "Unknown": print(f"  └─ Cloud: {res['dna_v2']['cloud']}")
            if "screenshot_path" in res:
                print(f"  └─ Screenshot: {res['screenshot_path']}")
            if "screenshot_phash" in res:
                print(f"  └─ pHash: {res['screenshot_phash']}")

            if "title" in res and res["title"]:
                print(f"  └─ Title: {res['title']}")

    async def start(self):
        # Database query modes (Return early)
        if self.args.graph: return self.generate_graph()
        if self.args.find_similar: return self.find_similar(self.args.find_similar)
        if self.args.relationship: return self.find_relationships()
        if self.args.history: return self.show_history(self.args.history)
        if self.args.analyze: return self.perform_analysis()

        # Scan Mode
        if self.args.target or self.args.list or not sys.stdin.isatty():
            await self.process_targets()
            
            if self.args.cluster:
                self.run_cluster()
            
            # Automatic Intelligence Report for Noob Mode
            if self.args.noob or self.args.output_graph:
                report_path = self.args.output_graph or "s1mple_report.html"
                try:
                    from visualizer import Visualizer
                    vis = Visualizer(self.db)
                    vis.export_html(report_path)
                except ImportError:
                    print("[-] Visualizer module not found. Skipping HTML report.")
        
        # Report generation only (no targets provided)
        elif self.args.output_graph:
            from visualizer import Visualizer
            vis = Visualizer(self.db)
            vis.export_html(self.args.output_graph)
        else:
            print("[-] No targets provided. Use -u, -l, or pipe input.")

    async def process_targets(self):
        targets = self.expand_targets()
        limits = httpx.Limits(max_keepalive_connections=self.args.threads, max_connections=self.args.threads)
        async with httpx.AsyncClient(
            verify=False,
            follow_redirects=self.args.follow_redirects,
            timeout=self.args.timeout,
            headers={"User-Agent": self.ua},
            http2=True,
            limits=limits,
            proxy=self.args.proxy if self.args.proxy else None
        ) as client:
            queue = asyncio.Queue()
            
            # Subdomain Expansion Step
            if self.args.subdomains:
                expanded = []
                for t in targets:
                    # Professional extraction: get root domain even from full URLs
                    domain = t
                    if "://" in t:
                        domain = urllib.parse.urlparse(t).netloc
                    
                    if domain and "." in domain:
                        subs = await self.enumerate_subdomains(domain, client)
                        if subs:
                            print(f"\033[92m[+]\033[0m Discovered {len(subs)} subdomains for {domain}")
                        for s in subs:
                            self.db.store_subdomain(domain, s)
                            expanded.append(s)
                targets.extend(expanded)
                targets = list(dict.fromkeys(targets))

            for t in targets:
                if t not in self.visited:
                    self.visited.add(t)
                    await queue.put((t, 0))

            if self.args.screenshot:
                async with async_playwright() as p:
                    browser = await p.chromium.launch()
                    context = await browser.new_context()
                    
                    workers = []
                    for _ in range(self.args.threads):
                        workers.append(asyncio.create_task(self.worker(queue, client, context)))
                    
                    await queue.join()
                    for w in workers: w.cancel()
                    await browser.close()
            else:
                workers = []
                for _ in range(self.args.threads):
                    workers.append(asyncio.create_task(self.worker(queue, client, None)))
                
                await queue.join()
                for w in workers: w.cancel()

    async def worker(self, queue, http_client, playwright_context):
        while True:
            target, depth = await queue.get()
            try:
                await self.do_probe(target, http_client, playwright_context, queue, depth)
            finally:
                queue.task_done()

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="s1mple: High-speed HTTP probe")
    parser.add_argument("-u", "--target", nargs="+")
    parser.add_argument("-l", "--list")
    parser.add_argument("-t", "--threads", type=int, default=50)
    parser.add_argument("-timeout", type=int, default=10, help="Timeout in seconds")
    parser.add_argument("-sc", "--status-code", action="store_true", help="Display response status-code")
    parser.add_argument("-cl", "--content-length", action="store_true", help="Display response content-length")
    parser.add_argument("-title", action="store_true", help="Display page title")
    parser.add_argument("-server", action="store_true", help="Display server name")
    parser.add_argument("-tech", "--tech-detect", action="store_true", help="Display technology in use")
    parser.add_argument("-cdn", action="store_true", help="Display CDN/WAF in use")
    parser.add_argument("-ip", action="store_true", help="Display host IP")
    parser.add_argument("-favicon", action="store_true", help="Display mmh3 hash for '/favicon.ico'")
    parser.add_argument("-json", action="store_true", help="Store output in JSONL(ines) format")
    parser.add_argument("-fr", "--follow-redirects", action="store_true", help="Follow http redirects")
    parser.add_argument("-nf", "--no-fallback", action="store_true", help="Display both probed protocol (HTTPS and HTTP)")
    parser.add_argument("-mc", "--match-code", nargs="+", help="Match response with specified status code")
    parser.add_argument("-ml", "--match-lines", type=int, help="Match response with specified line count")
    parser.add_argument("-mw", "--match-words", type=int, help="Match response with specified word count")
    parser.add_argument("-mr", "--match-regex", help="Match response with specified regex")
    parser.add_argument("-fc", "--filter-code", nargs="+", help="Filter response with specified status code")
    parser.add_argument("-path", default="", help="Comma separated paths to probe")
    parser.add_argument("-tls-grab", action="store_true", help="Perform TLS(SSL) data grabbing")
    parser.add_argument("-probe-all-paths", action="store_true", help="Probe all paths for a target")
    parser.add_argument("-x", "--methods", default="GET", help="Comma separated methods (GET,POST,OPTIONS)")
    parser.add_argument("-proxy", help="Proxy (http|socks) to use (eg http://127.0.0.1:8080)")
    parser.add_argument("-es", "--extract-secrets", action="store_true", help="Extract secrets from response body")
    parser.add_argument("-ss", "--screenshot", action="store_true", help="Enable saving screenshots")
    parser.add_argument("-ssd", "--screenshot-dir", default="screenshots", help="Directory to save screenshots")
    parser.add_argument("-noob", action="store_true", help="Auto-pilot mode: enables all discovery features")
    parser.add_argument("-crawl", action="store_true", help="Enable link extraction and recursive probing")
    parser.add_argument("-sub", "--subdomains", action="store_true", help="Enable passive subdomain enumeration")
    parser.add_argument("-depth", type=int, default=2, help="Maximum crawl depth for link extraction (default: 2)")
    parser.set_defaults(noob=True) # Set as default while allowing override
    parser.add_argument("-relationship", action="store_true", help="Compare assets and find relationships")
    parser.add_argument("-cluster", action="store_true", help="Group related assets by DNA")
    parser.add_argument("-analyze", action="store_true", help="Perform autonomous intelligence analysis")
    parser.add_argument("-history", help="Show scan history for a specific target")
    parser.add_argument("-graph", action="store_true", help="Generate infrastructure relationship graph")
    parser.add_argument("-og", "--output-graph", help="Output interactive infrastructure graph in HTML format")
    parser.add_argument("-find-similar", help="Search for assets similar to the specified target")
    parser.add_argument("-v", "--verbose", action="store_true", help="Enable verbose/debug output")
    
    args = parser.parse_args()
    scanner = S1mple(args)
    print_banner()
    print(f"\033[92m[+]\033[0m Initializing S1MPLE Recon Engine...")
    try:
        asyncio.run(scanner.start())
    except KeyboardInterrupt:
        pass
