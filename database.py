import sqlite3
import json
from datetime import datetime

class IntelligenceDB:
    def __init__(self, db_path="s1mple.db", verbose=False):
        self.conn = sqlite3.connect(db_path, check_same_thread=False)
        self.conn.row_factory = sqlite3.Row
        self.cursor = self.conn.cursor()
        self.verbose = verbose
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
                vulnerabilities TEXT
            )
        ''')
        self.cursor.execute('''
            CREATE TABLE IF NOT EXISTS subdomains (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                domain TEXT,
                subdomain TEXT,
                timestamp DATETIME
            )
        ''')
        # Migration: Ensure columns added in v2.0 exist
        self.cursor.execute("PRAGMA table_info(observations)")
        columns = [column[1] for column in self.cursor.fetchall()]
        if "ip" not in columns:
            self.cursor.execute("ALTER TABLE observations ADD COLUMN ip TEXT")
        if "asn" not in columns:
            self.cursor.execute("ALTER TABLE observations ADD COLUMN asn TEXT")
        if "security_score" not in columns:
            self.cursor.execute("ALTER TABLE observations ADD COLUMN security_score INTEGER")
        if "secrets" not in columns:
            self.cursor.execute("ALTER TABLE observations ADD COLUMN secrets TEXT")
        if "vulnerabilities" not in columns:
            self.cursor.execute("ALTER TABLE observations ADD COLUMN vulnerabilities TEXT")
        self.conn.commit()

    def store_observation(self, res):
        try:
            self.cursor.execute('''
                INSERT INTO observations (url, timestamp, dna_hash, dna_json, tls_json, favicon, phash, title, exposure, ip, asn, security_score, secrets, vulnerabilities)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ''', (
                res["url"], res["timestamp"], res["dna_id"], 
                json.dumps(res["dna_v2"]), json.dumps(res.get("tls")),
                str(res.get("favicon")), res.get("screenshot_phash"),
                res.get("title"), ",".join(res.get("exposure", [])),
                res.get("ip"), res.get("asn"), res.get("security_score", 0),
                json.dumps(res.get("secrets", {})), ",".join(res.get("vulnerabilities", []))
            ))
            self.conn.commit()
        except Exception as e:
            if self.verbose:
                print(f"\033[91m[!] Database Error: {str(e)}\033[0m")

    def store_subdomain(self, domain, subdomain):
        try:
            self.cursor.execute('''
                INSERT INTO subdomains (domain, subdomain, timestamp)
                VALUES (?, ?, ?)
            ''', (domain, subdomain, datetime.now().isoformat()))
            self.conn.commit()
        except Exception as e:
            if self.verbose:
                print(f"\033[91m[!] Database Error (subdomain): {str(e)}\033[0m")

    def get_all_observations(self):
        self.cursor.execute("SELECT * FROM observations GROUP BY url ORDER BY timestamp DESC")
        return self.cursor.fetchall()

    def get_target_by_url(self, url):
        self.cursor.execute("SELECT * FROM observations WHERE url LIKE ? ORDER BY timestamp DESC LIMIT 1", (f"%{url}%",))
        return self.cursor.fetchone()

    def get_history(self, target):
        self.cursor.execute("SELECT timestamp, dna_json, tls_json FROM observations WHERE url LIKE ? ORDER BY timestamp ASC", (f"%{target}%",))
        return self.cursor.fetchall()

    def get_subdomains(self, domain=None):
        if domain:
            self.cursor.execute("SELECT subdomain FROM subdomains WHERE domain = ?", (domain,))
        else:
            self.cursor.execute("SELECT * FROM subdomains")
        return self.cursor.fetchall()