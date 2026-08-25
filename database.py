import json
import sqlite3
import sys
import threading
from datetime import datetime


class IntelligenceDB:
    def __init__(self, db_path="s1mple.db", verbose=False):
        self.db_path = db_path
        self.verbose = verbose
        self.lock = threading.Lock()
        self._pending = 0
        self.conn = sqlite3.connect(db_path, check_same_thread=False, timeout=30)
        self.conn.row_factory = sqlite3.Row
        self.conn.execute("PRAGMA journal_mode=WAL")
        self.conn.execute("PRAGMA synchronous=NORMAL")
        self.conn.execute("PRAGMA busy_timeout=5000")
        self.conn.execute("PRAGMA temp_store=MEMORY")
        self.cursor = self.conn.cursor()
        self._init_db()

    def _init_db(self):
        self.cursor.execute('''
            CREATE TABLE IF NOT EXISTS observations (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                url TEXT,
                timestamp DATETIME,
                dna_hash TEXT,
                dna_json TEXT,
                tls_json TEXT,
                favicon TEXT,
                phash TEXT,
                title TEXT,
                exposure TEXT,
                ip TEXT,
                asn TEXT,
                security_score INTEGER,
                secrets TEXT,
                vulnerabilities TEXT,
                status_code INTEGER,
                body_hash TEXT,
                cname TEXT,
                severity TEXT,
                stack_json TEXT
            )
        ''')
        self.cursor.execute('''
            CREATE TABLE IF NOT EXISTS subdomains (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                domain TEXT,
                subdomain TEXT,
                timestamp DATETIME,
                UNIQUE(domain, subdomain)
            )
        ''')
        self.cursor.execute("PRAGMA table_info(observations)")
        columns = {column[1] for column in self.cursor.fetchall()}
        migrations = {
            "ip": "TEXT",
            "asn": "TEXT",
            "security_score": "INTEGER",
            "secrets": "TEXT",
            "vulnerabilities": "TEXT",
            "status_code": "INTEGER",
            "body_hash": "TEXT",
            "cname": "TEXT",
            "severity": "TEXT",
            "stack_json": "TEXT",
        }
        for name, col_type in migrations.items():
            if name not in columns:
                self.cursor.execute(f"ALTER TABLE observations ADD COLUMN {name} {col_type}")

        self.cursor.execute("CREATE INDEX IF NOT EXISTS idx_obs_url ON observations(url)")
        self.cursor.execute("CREATE INDEX IF NOT EXISTS idx_obs_dna ON observations(dna_hash)")
        self.cursor.execute("CREATE INDEX IF NOT EXISTS idx_obs_ip ON observations(ip)")
        self.cursor.execute("CREATE INDEX IF NOT EXISTS idx_obs_ts ON observations(timestamp)")
        self.cursor.execute("CREATE INDEX IF NOT EXISTS idx_sub_domain ON subdomains(domain)")
        self.conn.commit()

    def store_observation(self, res):
        try:
            with self.lock:
                self.cursor.execute('''
                    INSERT INTO observations (
                        url, timestamp, dna_hash, dna_json, tls_json, favicon, phash, title,
                        exposure, ip, asn, security_score, secrets, vulnerabilities,
                        status_code, body_hash, cname, severity, stack_json
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ''', (
                    res.get("url"),
                    res.get("timestamp"),
                    res.get("dna_id"),
                    json.dumps(res.get("dna_v2") or {}),
                    json.dumps(res.get("tls")),
                    str(res.get("favicon")),
                    res.get("screenshot_phash"),
                    res.get("title"),
                    ",".join(res.get("exposure", []) or []),
                    res.get("ip"),
                    res.get("asn"),
                    res.get("security_score", 0),
                    json.dumps(res.get("secrets", {}) or {}),
                    ",".join(res.get("vulnerabilities", []) or []),
                    res.get("status_code"),
                    res.get("body_hash"),
                    res.get("cname"),
                    res.get("severity"),
                    json.dumps(res.get("stack") or {}),
                ))
                self._pending += 1
                if self._pending >= 32:
                    self.conn.commit()
                    self._pending = 0
        except Exception as e:
            if self.verbose:
                print(f"\033[91m[!] Database Error: {str(e)}\033[0m", file=sys.stderr)

    def store_subdomain(self, domain, subdomain):
        try:
            with self.lock:
                self.cursor.execute('''
                    INSERT OR IGNORE INTO subdomains (domain, subdomain, timestamp)
                    VALUES (?, ?, ?)
                ''', (domain, subdomain, datetime.now().isoformat()))
                self._pending += 1
                if self._pending >= 32:
                    self.conn.commit()
                    self._pending = 0
        except Exception as e:
            if self.verbose:
                print(f"\033[91m[!] Database Error (subdomain): {str(e)}\033[0m", file=sys.stderr)

    def flush(self):
        with self.lock:
            self.conn.commit()
            self._pending = 0

    def get_all_observations(self):
        with self.lock:
            self.cursor.execute('''
                SELECT * FROM observations
                WHERE id IN (SELECT MAX(id) FROM observations GROUP BY url)
                ORDER BY timestamp DESC
            ''')
            return self.cursor.fetchall()

    def get_target_by_url(self, url):
        with self.lock:
            self.cursor.execute(
                "SELECT * FROM observations WHERE url LIKE ? ORDER BY timestamp DESC LIMIT 1",
                (f"%{url}%",),
            )
            return self.cursor.fetchone()

    def get_previous_observation(self, url):
        with self.lock:
            self.cursor.execute(
                "SELECT * FROM observations WHERE url = ? ORDER BY timestamp DESC LIMIT 1 OFFSET 1",
                (url,),
            )
            return self.cursor.fetchone()

    def get_history(self, target):
        with self.lock:
            self.cursor.execute(
                "SELECT timestamp, dna_json, tls_json FROM observations WHERE url LIKE ? ORDER BY timestamp ASC",
                (f"%{target}%",),
            )
            return self.cursor.fetchall()

    def get_subdomains(self, domain=None):
        with self.lock:
            if domain:
                self.cursor.execute("SELECT domain, subdomain FROM subdomains WHERE domain = ?", (domain,))
            else:
                self.cursor.execute("SELECT domain, subdomain FROM subdomains")
            return self.cursor.fetchall()

    def get_stats(self):
        with self.lock:
            self.cursor.execute("SELECT COUNT(DISTINCT url) FROM observations")
            urls = self.cursor.fetchone()[0]
            self.cursor.execute("SELECT COUNT(DISTINCT subdomain) FROM subdomains")
            subs = self.cursor.fetchone()[0]
            return {"urls": urls, "subdomains": subs}
