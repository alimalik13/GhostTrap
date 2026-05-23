import sqlite3
import os
import json
from contextlib import contextmanager
from config import Config
from utils.logger import logger

DB_PATH = Config.DB_PATH

# Callbacks to notify active listeners of new attacks (e.g. SSE broadcast)
attack_callbacks = []


@contextmanager
def get_db():
    """Context manager for SQLite connections with dict-like row access."""
    conn = sqlite3.connect(DB_PATH, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    try:
        yield conn
    finally:
        conn.close()

def init_db():
    """Initializes the database schema if it doesn't already exist."""
    logger.info(f"Initializing database at: {DB_PATH}")
    with get_db() as conn:
        cursor = conn.cursor()
        
        # 1. SSH Attacks Table
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS ssh_attacks (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT DEFAULT (datetime('now', 'localtime')),
                source_ip TEXT,
                username TEXT,
                password TEXT,
                client_version TEXT,
                port INTEGER
            )
        """)
        
        # 2. HTTP Attacks Table
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS http_attacks (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT DEFAULT (datetime('now', 'localtime')),
                source_ip TEXT,
                method TEXT,
                path TEXT,
                headers TEXT,
                query_params TEXT,
                payload TEXT,
                user_agent TEXT,
                is_probe INTEGER DEFAULT 0,
                port INTEGER
            )
        """)
        
        # 3. Attacker Profiles Table (Enrichment Cache)
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS attacker_profiles (
                ip TEXT PRIMARY KEY,
                country TEXT DEFAULT 'Unknown',
                country_code TEXT DEFAULT 'XX',
                city TEXT DEFAULT 'Unknown',
                asn TEXT DEFAULT 'Unknown',
                isp TEXT DEFAULT 'Unknown',
                latitude REAL DEFAULT 0.0,
                longitude REAL DEFAULT 0.0,
                reverse_dns TEXT DEFAULT 'Unknown',
                first_seen TEXT DEFAULT (datetime('now', 'localtime')),
                last_seen TEXT DEFAULT (datetime('now', 'localtime')),
                threat_score INTEGER DEFAULT 0
            )
        """)
        
        # 4. IP Blacklist Table
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS ip_blacklist (
                ip TEXT PRIMARY KEY,
                reason TEXT,
                timestamp TEXT DEFAULT (datetime('now', 'localtime'))
            )
        """)
        
        conn.commit()
    logger.info("Database initialized successfully.")

def log_ssh_attack(source_ip, username, password, client_version, port):
    """Logs an SSH attack and updates the attacker threat score."""
    with get_db() as conn:
        cursor = conn.cursor()
        cursor.execute("""
            INSERT INTO ssh_attacks (source_ip, username, password, client_version, port)
            VALUES (?, ?, ?, ?, ?)
        """, (source_ip, username, password, client_version, port))
        attack_id = cursor.lastrowid
        conn.commit()
    
    # Increment threat score by 5 for SSH attempt
    update_threat_score(source_ip, 5)

    # Trigger SSE callbacks
    event_data = {
        "protocol": "SSH",
        "id": attack_id,
        "source_ip": source_ip,
        "detail1": username,
        "detail2": password,
        "metadata": client_version,
        "port": port
    }
    for cb in attack_callbacks:
        try:
            cb(event_data)
        except Exception:
            pass

    return attack_id

def log_http_attack(source_ip, method, path, headers, query_params, payload, user_agent, is_probe, port):
    """Logs an HTTP attack and updates the attacker threat score."""
    headers_str = json.dumps(headers) if isinstance(headers, dict) else headers
    query_str = json.dumps(query_params) if isinstance(query_params, dict) else query_params
    
    with get_db() as conn:
        cursor = conn.cursor()
        cursor.execute("""
            INSERT INTO http_attacks (source_ip, method, path, headers, query_params, payload, user_agent, is_probe, port)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
        """, (source_ip, method, path, headers_str, query_str, payload, user_agent, is_probe, port))
        attack_id = cursor.lastrowid
        conn.commit()
        
    # Increment threat score (10 for scanner probe, 2 for basic page hits)
    increment = 10 if is_probe else 2
    update_threat_score(source_ip, increment)

    # Trigger SSE callbacks
    event_data = {
        "protocol": "HTTP",
        "id": attack_id,
        "source_ip": source_ip,
        "detail1": method,
        "detail2": path,
        "metadata": user_agent,
        "port": port,
        "is_probe": is_probe
    }
    for cb in attack_callbacks:
        try:
            cb(event_data)
        except Exception:
            pass

    return attack_id

def update_threat_score(ip, increment):
    """Increases threat score and updates last_seen date."""
    with get_db() as conn:
        cursor = conn.cursor()
        cursor.execute("""
            INSERT INTO attacker_profiles (ip, threat_score, first_seen, last_seen)
            VALUES (?, ?, datetime('now', 'localtime'), datetime('now', 'localtime'))
            ON CONFLICT(ip) DO UPDATE SET
                threat_score = threat_score + ?,
                last_seen = datetime('now', 'localtime')
        """, (ip, increment, increment))
        conn.commit()

def update_attacker_profile(ip, country, country_code, city, asn, isp, latitude, longitude, reverse_dns):
    """Updates attacker profile with enrichment details."""
    with get_db() as conn:
        cursor = conn.cursor()
        cursor.execute("""
            INSERT INTO attacker_profiles (ip, country, country_code, city, asn, isp, latitude, longitude, reverse_dns, first_seen, last_seen, threat_score)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, datetime('now', 'localtime'), datetime('now', 'localtime'), 0)
            ON CONFLICT(ip) DO UPDATE SET
                country = ?,
                country_code = ?,
                city = ?,
                asn = ?,
                isp = ?,
                latitude = ?,
                longitude = ?,
                reverse_dns = ?,
                last_seen = datetime('now', 'localtime')
        """, (ip, country, country_code, city, asn, isp, latitude, longitude, reverse_dns,
              country, country_code, city, asn, isp, latitude, longitude, reverse_dns))
        conn.commit()

def is_blacklisted(ip):
    """Checks if an IP is blacklisted."""
    with get_db() as conn:
        cursor = conn.cursor()
        cursor.execute("SELECT 1 FROM ip_blacklist WHERE ip = ?", (ip,))
        return cursor.fetchone() is not None

def add_to_blacklist(ip, reason):
    """Adds an IP to the blacklist."""
    with get_db() as conn:
        cursor = conn.cursor()
        cursor.execute("""
            INSERT OR REPLACE INTO ip_blacklist (ip, reason, timestamp)
            VALUES (?, ?, datetime('now', 'localtime'))
        """, (ip, reason))
        conn.commit()
    # Boost threat score to indicate blacklisted status
    update_threat_score(ip, 100)

def remove_from_blacklist(ip):
    """Removes an IP from the blacklist."""
    with get_db() as conn:
        cursor = conn.cursor()
        cursor.execute("DELETE FROM ip_blacklist WHERE ip = ?", (ip,))
        conn.commit()

def get_blacklist():
    """Gets all blacklisted IPs."""
    with get_db() as conn:
        cursor = conn.cursor()
        cursor.execute("SELECT ip, reason, timestamp FROM ip_blacklist ORDER BY timestamp DESC")
        return [dict(row) for row in cursor.fetchall()]
