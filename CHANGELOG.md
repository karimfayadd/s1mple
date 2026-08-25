# Changelog

## 3.1.0

- Screenshots and crawl are opt-in (`-ss`, `-crawl`). `-auto` / `-full` stay fast.
- Scope: `-scope`, `-exclude`, `-exclude-private` (wildcards, CIDR, `re:`, files).
- Resume: crash-safe `resume.cfg`, load with `-resume`, persist on interrupt.
- Pipe-safe CLI: results on stdout, logs on stderr. Piped stdout forces `-silent`/`-nc`.
- Exit codes: `0` alive, `2` none, `130` interrupt.
- `-dry-run`, `-max-time`, `-progress`, `-oa`, `-ih`, `-http1`, `--version`.
- `pip install .` console script `s1mple`. Playwright is an optional extra.
- Proprietary license: use allowed; no selling, no modified copies, authorship stays with Karim Fayad.
