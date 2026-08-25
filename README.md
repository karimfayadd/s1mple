![Demo](assets/IMG_5475.gif)

# S1MPLE

```text
  __________.__              .__
 /   _____/|__| _____ ______ |  |   ____
 \_____  \ |  |/     \____ \|  | _/ __ \
 /        \|  |  Y Y  \  |_> >  |_\  ___/
/_______  /|__|__|_|  /   __/|____/\___  >
        \/          \/|__|             \/
```

**Stop Probing. Start Uncovering.**

S1MPLE is a reconnaissance engine for authorized bug bounty and red-team work. It probes HTTP services, fingerprints infrastructure, extracts secrets, and maps how assets connect.

Results go to **stdout**. Logs, stats, and analysis go to **stderr**. Piped stdout is silent and colorless, so it drops into a chain without extra flags.

`-auto` turns on recon probes. Screenshots (`-ss`) and crawl (`-crawl`) stay off until you ask — they are slow and loud.

---

## Install

```bash
git clone https://github.com/karimfayadd/s1mple.git
cd s1mple
pip install .
```

Optional screenshots:

```bash
pip install '.[screenshots]'
playwright install chromium
```

Windows binary: download `s1mple.exe` from [Releases](https://github.com/karimfayadd/s1mple/releases). No Python install required. Screenshots still need Playwright if you use `-ss`.

---

## Usage

Probe a host:

```bash
s1mple -u example.com -sc -title -td -server -silent
```

```text
https://example.com/ [200] [Example Domain] [cloudflare] [Cloudflare]
```

Pipe from another tool (banner stays off stdout):

```bash
cat hosts.txt | s1mple -sc -title -silent
s1mple -l hosts.txt -sc -title -td -mc 200 -silent
```

Stay in scope, survive Ctrl+C:

```bash
s1mple -l hosts.txt -scope '*.example.com,example.com' -exclude out-of-scope.txt -exclude-private -resume
```

Preview the queue without sending traffic:

```bash
s1mple -l hosts.txt -scope scope.txt -p 80,443 -dry-run
```

Full recon (still no screenshots or crawl):

```bash
s1mple -u example.com -auto -og map.html
```

Opt-in heavy probes:

```bash
s1mple -u example.com -ss -crawl
```

JSONL for downstream parsers:

```bash
s1mple -l hosts.txt -sc -title -td -j -silent > alive.jsonl
s1mple -l hosts.txt -oa out/scan -sc -title -silent
```

---

## Scope

Patterns can be a file or a comma list:

| Pattern | Matches |
| :--- | :--- |
| `example.com` | The host and its subdomains |
| `*.example.com` | Same |
| `10.0.0.0/8` | CIDR |
| `re:staging\.` | Regex against the hostname |

`-exclude` always wins. `-exclude-private` drops RFC1918, loopback, and link-local.

Discovered subdomains, CSP hosts, TLS SANs, and crawl links are filtered through the same rules.

---

## Resume

Interrupt a scan and continue later:

```bash
s1mple -l hosts.txt -resume
s1mple -l hosts.txt -resume --resume-file /tmp/job.cfg
```

State is written to `resume.cfg` while the scan runs and deleted on a clean finish. Ctrl+C keeps the file.

---

## Exit codes

| Code | Meaning |
| :--- | :--- |
| `0` | At least one host answered, or a query/dry-run finished |
| `2` | No alive hosts |
| `130` | Interrupted |

---

## Flags

| Flag | Description |
| :--- | :--- |
| `-u` / `-l` | Target host(s) or file |
| `-scope` `-exclude` `-exclude-private` | Allow / deny |
| `-resume` `--resume-file` | Skip completed targets |
| `-dry-run` | Print expanded targets |
| `-sc` `-title` `-cl` `-ct` `-server` `-td` | Status, title, length, type, server, tech |
| `-ip` `-cname` `-asn` `-cdn` `-favicon` | Network and CDN probes |
| `-mc` `-ml` `-ms` `-mr` `-fc` | Match / filter responses |
| `-path` `-p` `-x` `-wk` | Paths, ports, methods, well-known files |
| `-rl` `-retries` `-timeout` `-max-time` | Rate, retries, timeout, deadline |
| `-silent` `-j` `-csv` `-o` `-oa` `-sr` `-ih` | Output |
| `-auto` / `-full` | Recon probes (not `-ss` / `-crawl`) |
| `-ss` `-crawl` | Screenshots and crawl (opt-in) |
| `-sub` `-es` `-ex` `-cloud` | Subdomains, secrets, exposure, cloud |
| `-analyze` `-og` `-progress` | Analysis, graph, live counters |

Only scan systems you are authorized to test.

## License

Copyright (c) 2026 **Karim Fayad**. All rights reserved.

You may use S1MPLE as published. You may not sell it, distribute modified
copies, remove the author notice, or claim it as your own. See `LICENSE`.

Developed by **Karim Fayad**
