import json
import csv
import io
import queue
import threading
from flask import Flask, render_template, jsonify, Response, request, make_response
from config import Config
from utils.logger import logger
import database.db as db
from database.db import get_db, init_db, is_blacklisted, add_to_blacklist, remove_from_blacklist, get_blacklist
from honeypots.ssh_honeypot import start_ssh_honeypot
from honeypots.http_honeypot import start_http_honeypot

app = Flask(__name__)

# Real-time event streaming queues for dashboard
sse_listeners = []

def broadcast_new_attack(event_data):
    """
    Callback triggered by database writes.
    Broadcasts attack details to all listening SSE dashboard clients.
    """
    # Fetch country codes immediately if cached to ensure fast frontend rendering
    ip = event_data.get("source_ip")
    country = "Unknown"
    country_code = "XX"
    try:
        with get_db() as conn:
            cursor = conn.cursor()
            cursor.execute("SELECT country, country_code FROM attacker_profiles WHERE ip = ?", (ip,))
            row = cursor.fetchone()
            if row:
                country = row["country"]
                country_code = row["country_code"]
    except Exception as e:
        logger.error(f"Error querying profile in SSE broadcast: {e}")

    event_data["country"] = country
    event_data["country_code"] = country_code

    for q in list(sse_listeners):
        try:
            q.put_nowait(event_data)
        except queue.Full:
            try:
                q.get_nowait()
                q.put_nowait(event_data)
            except Exception:
                pass
        except Exception:
            if q in sse_listeners:
                sse_listeners.remove(q)

# Register the SSE callback hook in the database layer
db.attack_callbacks.append(broadcast_new_attack)

# --- VIEWS ---

@app.route("/")
def index():
    """Renders the main dashboard template."""
    return render_template("dashboard.html", 
                           ssh_port=Config.SSH_PORT, 
                           http_port=Config.HTTP_PORT)

@app.route("/ip/<ip>")
def ip_detail(ip):
    """Renders details and full history timeline for a specific IP address."""
    # Query attacker profile
    profile = None
    with get_db() as conn:
        cursor = conn.cursor()
        cursor.execute("SELECT * FROM attacker_profiles WHERE ip = ?", (ip,))
        row = cursor.fetchone()
        if row:
            profile = dict(row)
        else:
            profile = {
                "ip": ip, "country": "Unknown", "country_code": "XX", "city": "Unknown",
                "asn": "Unknown", "isp": "Unknown", "latitude": 0.0, "longitude": 0.0,
                "reverse_dns": "Unknown", "first_seen": "N/A", "last_seen": "N/A", "threat_score": 0
            }
            
        # Unified timeline query for HTTP & SSH attempts
        cursor.execute("""
            SELECT 'SSH' as protocol, timestamp, username as detail1, password as detail2, client_version as metadata, port, NULL as is_probe
            FROM ssh_attacks
            WHERE source_ip = ?
            UNION ALL
            SELECT 'HTTP' as protocol, timestamp, method as detail1, path as detail2, user_agent as metadata, port, is_probe
            FROM http_attacks
            WHERE source_ip = ?
            ORDER BY timestamp DESC
        """, (ip, ip))
        timeline = [dict(r) for r in cursor.fetchall()]

    blacklisted = is_blacklisted(ip)
    return render_template("ip_detail.html", profile=profile, timeline=timeline, blacklisted=blacklisted)


# --- REST API ---

@app.route("/api/stats")
def get_stats():
    """Calculates statistics for dashboard display."""
    with get_db() as conn:
        cursor = conn.cursor()

        # 1. Total Attack counts
        cursor.execute("SELECT COUNT(*) FROM ssh_attacks")
        ssh_count = cursor.fetchone()[0]

        cursor.execute("SELECT COUNT(*) FROM http_attacks")
        http_count = cursor.fetchone()[0]

        # 2. Unique IP count
        cursor.execute("SELECT COUNT(DISTINCT ip) FROM attacker_profiles WHERE threat_score > 0")
        unique_ips = cursor.fetchone()[0]

        # 3. Top Countries Grouped by Attack Count
        cursor.execute("""
            SELECT p.country, p.country_code, COUNT(*) as count
            FROM (
                SELECT source_ip FROM ssh_attacks
                UNION ALL
                SELECT source_ip FROM http_attacks
            ) a
            JOIN attacker_profiles p ON a.source_ip = p.ip
            GROUP BY p.country, p.country_code
            ORDER BY count DESC
            LIMIT 10
        """)
        top_countries = [dict(row) for row in cursor.fetchall()]

        # 4. Top SSH Usernames
        cursor.execute("SELECT username, COUNT(*) as count FROM ssh_attacks GROUP BY username ORDER BY count DESC LIMIT 10")
        top_usernames = [dict(row) for row in cursor.fetchall()]

        # 5. Top SSH Passwords
        cursor.execute("SELECT password, COUNT(*) as count FROM ssh_attacks WHERE password NOT LIKE 'PubKey:%' GROUP BY password ORDER BY count DESC LIMIT 10")
        top_passwords = [dict(row) for row in cursor.fetchall()]

        # 6. Top HTTP Paths
        cursor.execute("SELECT path, COUNT(*) as count FROM http_attacks GROUP BY path ORDER BY count DESC LIMIT 10")
        top_paths = [dict(row) for row in cursor.fetchall()]

        # 7. Top Attacker IPs (Threat Scores)
        cursor.execute("""
            SELECT ip, country, country_code, isp, threat_score, last_seen
            FROM attacker_profiles
            WHERE threat_score > 0
            ORDER BY threat_score DESC
            LIMIT 10
        """)
        top_threats = [dict(row) for row in cursor.fetchall()]

        # 8. Timeline (Hourly Distribution - last 24 active hours)
        cursor.execute("""
            SELECT strftime('%Y-%m-%d %H:00', timestamp) as time_bucket, COUNT(*) as count
            FROM (
                SELECT timestamp FROM ssh_attacks
                UNION ALL
                SELECT timestamp FROM http_attacks
            )
            GROUP BY time_bucket
            ORDER BY time_bucket DESC
            LIMIT 24
        """)
        timeline_buckets = [dict(row) for row in cursor.fetchall()]
        timeline_buckets.reverse() # Chronological

    return jsonify({
        "ssh_count": ssh_count,
        "http_count": http_count,
        "total_attacks": ssh_count + http_count,
        "unique_ips": unique_ips,
        "top_countries": top_countries,
        "top_usernames": top_usernames,
        "top_passwords": top_passwords,
        "top_paths": top_paths,
        "top_threats": top_threats,
        "timeline": timeline_buckets
    })

@app.route("/api/attacks/recent")
def get_recent_attacks():
    """Retrieves unified list of recent honeypot logs."""
    limit = request.args.get("limit", 50, type=int)
    with get_db() as conn:
        cursor = conn.cursor()
        cursor.execute("""
            SELECT 'SSH' as protocol, s.id, s.timestamp, s.source_ip, s.username as detail1, s.password as detail2, s.client_version as metadata, s.port, p.country, p.country_code
            FROM ssh_attacks s
            LEFT JOIN attacker_profiles p ON s.source_ip = p.ip
            UNION ALL
            SELECT 'HTTP' as protocol, h.id, h.timestamp, h.source_ip, h.method as detail1, h.path as detail2, h.user_agent as metadata, h.port, p.country, p.country_code
            FROM http_attacks h
            LEFT JOIN attacker_profiles p ON h.source_ip = p.ip
            ORDER BY timestamp DESC
            LIMIT ?
        """, (limit,))
        attacks = [dict(row) for row in cursor.fetchall()]
    return jsonify(attacks)

@app.route("/api/blacklist", methods=["GET", "POST", "DELETE"])
def manage_blacklist_route():
    """Lists, adds, or removes blacklisted IP addresses."""
    if request.method == "GET":
        return jsonify(get_blacklist())
        
    elif request.method == "POST":
        data = request.json or {}
        ip = data.get("ip")
        reason = data.get("reason", "Manual block via dashboard")
        if not ip:
            return jsonify({"error": "IP is required"}), 400
        add_to_blacklist(ip, reason)
        logger.warning(f"[Dashboard] Manually blacklisted IP: {ip}")
        return jsonify({"success": True, "ip": ip})
        
    elif request.method == "DELETE":
        data = request.json or {}
        ip = data.get("ip")
        if not ip:
            return jsonify({"error": "IP is required"}), 400
        remove_from_blacklist(ip)
        logger.info(f"[Dashboard] Manually unblacklisted IP: {ip}")
        return jsonify({"success": True, "ip": ip})

@app.route("/api/attacks/export/<file_format>")
def export_attacks(file_format):
    """Exports all database logs to a CSV or JSON file."""
    with get_db() as conn:
        cursor = conn.cursor()
        cursor.execute("""
            SELECT 'SSH' as protocol, timestamp, source_ip, username as detail1, password as detail2, client_version as metadata, port
            FROM ssh_attacks
            UNION ALL
            SELECT 'HTTP' as protocol, timestamp, source_ip, method as detail1, path as detail2, user_agent as metadata, port
            FROM http_attacks
            ORDER BY timestamp DESC
        """)
        rows = [dict(r) for r in cursor.fetchall()]

    if file_format.lower() == "json":
        response = make_response(jsonify(rows))
        response.headers["Content-Disposition"] = "attachment; filename=ghosttrap_attacks.json"
        return response

    elif file_format.lower() == "csv":
        si = io.StringIO()
        cw = csv.DictWriter(si, fieldnames=["protocol", "timestamp", "source_ip", "detail1", "detail2", "metadata", "port"])
        cw.writeheader()
        cw.writerows(rows)
        
        response = make_response(si.getvalue())
        response.headers["Content-Disposition"] = "attachment; filename=ghosttrap_attacks.csv"
        response.headers["Content-type"] = "text/csv"
        return response

    return jsonify({"error": "Unsupported export format"}), 400


# --- ADVANCED SOC FORENSICS API ---

def get_severity(attack, protocol):
    """Calculates threat severity dynamically based on request indicators."""
    is_blacklisted = attack.get("is_blacklisted", 0)
    threat_score = attack.get("threat_score", 0)
    is_probe = attack.get("is_probe", 0)
    
    if is_blacklisted or (threat_score and threat_score >= 100):
        return "CRITICAL"
        
    if protocol.upper() == "SSH":
        username = attack.get("detail1", "")
        password = attack.get("detail2", "")
        if password and password.startswith("PubKey:"):
            return "LOW"
        if username in ["root", "admin", "support", "ubuntu", "user"]:
            return "HIGH" if (threat_score and threat_score > 30) else "MEDIUM"
        return "MEDIUM"
    else:
        path = attack.get("detail2", "")
        if path:
            path_lower = path.lower()
            if "env" in path_lower or "git" in path_lower or "config" in path_lower or "setup" in path_lower or "admin" in path_lower:
                return "CRITICAL"
        if is_probe:
            return "HIGH"
        return "LOW"

@app.route("/api/attacks/search")
def search_attacks():
    """Performs database-driven searching and filtering for Forensic Hunting."""
    q = request.args.get("q", "").strip()
    protocol_filter = request.args.get("protocol", "all").upper()
    severity_filter = request.args.get("severity", "all").upper()
    limit = request.args.get("limit", 100, type=int)
    offset = request.args.get("offset", 0, type=int)
    
    sql_parts = []
    params = []
    
    if protocol_filter in ["ALL", "SSH"]:
        sql_parts.append("""
            SELECT 'SSH' as protocol, s.id, s.timestamp, s.source_ip, s.username as detail1, s.password as detail2, s.client_version as metadata, s.port, 0 as is_probe,
                   p.country, p.country_code, p.isp, p.threat_score, (b.ip IS NOT NULL) as is_blacklisted
            FROM ssh_attacks s
            LEFT JOIN attacker_profiles p ON s.source_ip = p.ip
            LEFT JOIN ip_blacklist b ON s.source_ip = b.ip
        """)
        
    if protocol_filter in ["ALL", "HTTP"]:
        sql_parts.append("""
            SELECT 'HTTP' as protocol, h.id, h.timestamp, h.source_ip, h.method as detail1, h.path as detail2, h.user_agent as metadata, h.port, h.is_probe,
                   p.country, p.country_code, p.isp, p.threat_score, (b.ip IS NOT NULL) as is_blacklisted
            FROM http_attacks h
            LEFT JOIN attacker_profiles p ON h.source_ip = p.ip
            LEFT JOIN ip_blacklist b ON h.source_ip = b.ip
        """)
        
    union_query = " UNION ALL ".join(sql_parts)
    outer_sql = f"SELECT * FROM ({union_query}) "
    where_clauses = []
    
    if q:
        where_clauses.append("(source_ip LIKE ? OR detail1 LIKE ? OR detail2 LIKE ? OR country LIKE ? OR isp LIKE ?)")
        q_param = f"%{q}%"
        params.extend([q_param, q_param, q_param, q_param, q_param])
        
    if where_clauses:
        outer_sql += " WHERE " + " AND ".join(where_clauses)
        
    outer_sql += " ORDER BY timestamp DESC"
    
    with get_db() as conn:
        cursor = conn.cursor()
        cursor.execute(outer_sql, params)
        rows = [dict(row) for row in cursor.fetchall()]
        
    # Dynamically inject severity and filter
    filtered_rows = []
    for row in rows:
        sev = get_severity(row, row["protocol"])
        row["severity"] = sev
        if severity_filter == "ALL" or sev == severity_filter:
            filtered_rows.append(row)
            
    total_count = len(filtered_rows)
    paginated_rows = filtered_rows[offset:offset+limit]
    
    return jsonify({
        "total": total_count,
        "results": paginated_rows,
        "limit": limit,
        "offset": offset
    })

@app.route("/api/sessions")
def get_attacker_sessions():
    """Groups historical logs into individual threat actor sessions."""
    limit = request.args.get("limit", 50, type=int)
    with get_db() as conn:
        cursor = conn.cursor()
        cursor.execute("""
            SELECT p.ip, p.country, p.country_code, p.isp, p.threat_score, p.first_seen, p.last_seen,
                   (SELECT COUNT(*) FROM ssh_attacks WHERE source_ip = p.ip) as ssh_count,
                   (SELECT COUNT(*) FROM http_attacks WHERE source_ip = p.ip) as http_count,
                   (SELECT 1 FROM ip_blacklist WHERE ip = p.ip) as is_blacklisted
            FROM attacker_profiles p
            WHERE p.threat_score > 0
            ORDER BY p.last_seen DESC
            LIMIT ?
        """, (limit,))
        rows = [dict(row) for row in cursor.fetchall()]
        
    for r in rows:
        score = r["threat_score"]
        total_hits = r["ssh_count"] + r["http_count"]
        is_bl = r["is_blacklisted"]
        
        if is_bl or score >= 100:
            r["severity"] = "CRITICAL"
        elif score >= 50 or total_hits > 15:
            r["severity"] = "HIGH"
        elif score >= 20 or total_hits > 5:
            r["severity"] = "MEDIUM"
        else:
            r["severity"] = "LOW"
            
    return jsonify(rows)

@app.route("/api/attack/<protocol>/<int:attack_id>")
def get_attack_details(protocol, attack_id):
    """Retrieves full telemetry, headers, payload, and related logs for the SOC incident drawer."""
    protocol = protocol.upper()
    with get_db() as conn:
        cursor = conn.cursor()
        
        if protocol == "SSH":
            cursor.execute("""
                SELECT s.*, (b.ip IS NOT NULL) as is_blacklisted 
                FROM ssh_attacks s 
                LEFT JOIN ip_blacklist b ON s.source_ip = b.ip
                WHERE s.id = ?
            """, (attack_id,))
            row = cursor.fetchone()
            if not row:
                return jsonify({"error": "SSH attack not found"}), 404
            attack_data = dict(row)
            attack_data["detail1"] = attack_data["username"]
            attack_data["detail2"] = attack_data["password"]
            attack_data["metadata"] = attack_data["client_version"]
            
        elif protocol == "HTTP":
            cursor.execute("""
                SELECT h.*, (b.ip IS NOT NULL) as is_blacklisted 
                FROM http_attacks h 
                LEFT JOIN ip_blacklist b ON h.source_ip = b.ip
                WHERE h.id = ?
            """, (attack_id,))
            row = cursor.fetchone()
            if not row:
                return jsonify({"error": "HTTP attack not found"}), 404
            attack_data = dict(row)
            for field in ["headers", "query_params"]:
                if attack_data.get(field):
                    try:
                        attack_data[field] = json.loads(attack_data[field])
                    except Exception:
                        pass
            attack_data["detail1"] = attack_data["method"]
            attack_data["detail2"] = attack_data["path"]
            attack_data["metadata"] = attack_data["user_agent"]
        else:
            return jsonify({"error": "Invalid protocol"}), 400
            
        ip = attack_data["source_ip"]
        cursor.execute("SELECT * FROM attacker_profiles WHERE ip = ?", (ip,))
        prof_row = cursor.fetchone()
        profile_data = dict(prof_row) if prof_row else {
            "ip": ip, "country": "Unknown", "country_code": "XX", "city": "Unknown",
            "asn": "Unknown", "isp": "Unknown", "latitude": 0.0, "longitude": 0.0,
            "reverse_dns": "Unknown", "threat_score": 0
        }
        attack_data["profile"] = profile_data
        attack_data["threat_score"] = profile_data["threat_score"]
        attack_data["severity"] = get_severity(attack_data, protocol)
        
        cursor.execute("""
            SELECT 'SSH' as protocol, timestamp, username as detail1, password as detail2, port
            FROM ssh_attacks WHERE source_ip = ?
            UNION ALL
            SELECT 'HTTP' as protocol, timestamp, method as detail1, path as detail2, port
            FROM http_attacks WHERE source_ip = ?
            ORDER BY timestamp DESC
            LIMIT 5
        """, (ip, ip))
        attack_data["related_attacks"] = [dict(r) for r in cursor.fetchall()]
        
    return jsonify(attack_data)



# --- SERVER SENT EVENTS ---

@app.route("/api/stream")
def sse_stream():
    """SSE endpoint creating a streaming channel to push logs live."""
    def event_stream():
        # Yield connection confirmation
        yield "data: {\"status\": \"connected\"}\n\n"
        
        q = queue.Queue(maxsize=200)
        sse_listeners.append(q)
        try:
            while True:
                # Block until a database write triggers a publish
                event_data = q.get()
                yield f"data: {json.dumps(event_data)}\n\n"
        except GeneratorExit:
            pass
        finally:
            if q in sse_listeners:
                sse_listeners.remove(q)
                
    return Response(event_stream(), mimetype="text/event-stream")


# --- CENTRAL INITIALIZER ---

if __name__ == "__main__":
    # 1. Initialize DB tables
    init_db()

    # 2. Run SSH Honeypot
    ssh_thread = threading.Thread(target=start_ssh_honeypot, daemon=True)
    ssh_thread.start()

    # 3. Run HTTP Honeypot
    http_thread = threading.Thread(target=start_http_honeypot, daemon=True)
    http_thread.start()

    # 4. Start Flask Dashboard
    logger.info(f"Dashboard running at http://{Config.DASHBOARD_HOST}:{Config.DASHBOARD_PORT}")
    app.run(host=Config.DASHBOARD_HOST, port=Config.DASHBOARD_PORT, debug=False, threaded=True)
