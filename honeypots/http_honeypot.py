import urllib.parse
from http.server import HTTPServer, BaseHTTPRequestHandler
import socketserver
import threading
from config import Config
from utils.logger import logger
from database.db import log_http_attack, is_blacklisted
from enrichment.ip_enricher import enrich_ip_async

# Common probe patterns to flag suspicious attempts
PROBE_PATHS = [
    '/admin', '/login', '/wp-admin', '/.env', '/phpmyadmin', '/config', '/backup',
    '/shell', '/cgi-bin', '/actuator', '/robots.txt', '/wp-login.php', '/index.php',
    '/xmlrpc.php', '/hudson', '/jenkins', '/.git', '/.svn', '/.hg', '/config.json',
    '/api', '/console', '/manager/html', '/web-console', '/invoker', '/cpanel'
]

# --- HTML Templates for Decoy Pages ---

NGINX_404_TEMPLATE = """<html>
<head><title>404 Not Found</title></head>
<body>
<center><h1>404 Not Found</h1></center>
<hr><center>nginx/1.18.0 (Ubuntu)</center>
</body>
</html>"""

ROBOTS_TXT_TEMPLATE = """User-agent: *
Disallow: /wp-admin/
Disallow: /admin/
Disallow: /phpmyadmin/
Disallow: /config/
Disallow: /backup/
Disallow: /cpanel/
Disallow: /shell/
"""

CORPORATE_PORTAL_TEMPLATE = """<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Enterprise Security Portal - Login</title>
    <style>
        body {
            font-family: 'Segoe UI', Tahoma, Geneva, Verdana, sans-serif;
            background-color: #0f172a;
            color: #e2e8f0;
            display: flex;
            justify-content: center;
            align-items: center;
            height: 100vh;
            margin: 0;
        }
        .container {
            background-color: #1e293b;
            padding: 2.5rem;
            border-radius: 8px;
            box-shadow: 0 10px 25px -5px rgba(0, 0, 0, 0.3), 0 8px 10px -6px rgba(0, 0, 0, 0.3);
            width: 100%;
            max-width: 400px;
            border: 1px solid #334155;
        }
        .logo {
            text-align: center;
            margin-bottom: 2rem;
        }
        .logo h2 {
            margin: 0;
            color: #38bdf8;
            font-size: 1.8rem;
            letter-spacing: 1px;
        }
        .logo p {
            margin: 0.5rem 0 0 0;
            color: #94a3b8;
            font-size: 0.9rem;
        }
        .form-group {
            margin-bottom: 1.25rem;
        }
        label {
            display: block;
            margin-bottom: 0.5rem;
            color: #cbd5e1;
            font-size: 0.875rem;
        }
        input {
            width: 100%;
            padding: 0.75rem;
            background-color: #0f172a;
            border: 1px solid #475569;
            border-radius: 4px;
            color: #fff;
            box-sizing: border-box;
            font-size: 1rem;
        }
        input:focus {
            outline: none;
            border-color: #38bdf8;
        }
        button {
            width: 100%;
            padding: 0.75rem;
            background-color: #0284c7;
            border: none;
            color: white;
            font-size: 1rem;
            font-weight: 600;
            border-radius: 4px;
            cursor: pointer;
            transition: background-color 0.2s;
            margin-top: 1rem;
        }
        button:hover {
            background-color: #0369a1;
        }
        .footer {
            margin-top: 2rem;
            text-align: center;
            font-size: 0.75rem;
            color: #64748b;
        }
        .alert {
            background-color: rgba(239, 68, 68, 0.15);
            border: 1px solid #ef4444;
            color: #f87171;
            padding: 0.75rem;
            border-radius: 4px;
            font-size: 0.85rem;
            margin-bottom: 1.5rem;
            display: none;
        }
    </style>
</head>
<body>
    <div class="container">
        <div class="logo">
            <h2>GHOSTTRAP TECH</h2>
            <p>Authorized personnel access only</p>
        </div>
        <div class="alert" id="errorMsg">Invalid credentials. Attempt has been logged.</div>
        <form method="POST" action="/login-submit">
            <div class="form-group">
                <label for="username">Username or Employee ID</label>
                <input type="text" id="username" name="username" required autocomplete="off">
            </div>
            <div class="form-group">
                <label for="password">Security PIN / Password</label>
                <input type="password" id="password" name="password" required autocomplete="off">
            </div>
            <button type="submit">Secure Login</button>
        </form>
        <div class="footer">
            <p>WARNING: All actions on this system are recorded.<br>Unauthorized attempts will be prosecuted under local cybersecurity statutes.</p>
        </div>
    </div>
    <script>
        // Simulates a login failure
        const urlParams = new URLSearchParams(window.location.search);
        if (urlParams.has('failed')) {
            document.getElementById('errorMsg').style.display = 'block';
        }
    </script>
</body>
</html>"""

WORDPRESS_LOGIN_TEMPLATE = """<!DOCTYPE html>
<html lang="en-US">
<head>
    <meta charset="UTF-8">
    <title>Log In &lsaquo; WordPress</title>
    <style>
        body {
            background: #f1f1f1;
            color: #444;
            font-family: -apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,Oxygen-Sans,Ubuntu,Cantarell,"Helvetica Neue",sans-serif;
            display: flex;
            justify-content: center;
            align-items: center;
            height: 100vh;
            margin: 0;
        }
        .login-box {
            width: 320px;
            padding: 8% 0 0;
            margin: auto;
        }
        .wp-logo {
            text-align: center;
            margin-bottom: 25px;
        }
        .wp-logo a {
            color: #3c434a;
            font-size: 80px;
            font-weight: 800;
            text-decoration: none;
            line-height: 1em;
        }
        .form-container {
            background: #fff;
            border: 1px solid #ccd0d4;
            box-shadow: 0 1px 3px rgba(0,0,0,.04);
            padding: 26px 24px 34px;
        }
        .form-group {
            margin-bottom: 16px;
        }
        label {
            display: block;
            margin-bottom: 2px;
            font-size: 14px;
            color: #3c434a;
        }
        input[type="text"], input[type="password"] {
            font-size: 24px;
            line-height: 1.5;
            width: 100%;
            padding: 3px 10px;
            border: 1px solid #8c8f94;
            background: #fff;
            color: #2c3338;
            box-sizing: border-box;
        }
        .submit-btn {
            background: #2271b1;
            border-color: #2271b1;
            color: #fff;
            text-decoration: none;
            text-shadow: none;
            display: inline-block;
            font-size: 13px;
            line-height: 2.15384615;
            min-height: 30px;
            margin: 0;
            padding: 0 10px;
            cursor: pointer;
            border-width: 1px;
            border-style: solid;
            border-radius: 3px;
            box-sizing: border-box;
            float: right;
        }
        .submit-btn:hover {
            background: #135e96;
            border-color: #135e96;
        }
        .nav-links {
            margin: 24px 0 0;
            font-size: 13px;
        }
        .nav-links a {
            color: #2271b1;
            text-decoration: none;
        }
        .nav-links a:hover {
            color: #135e96;
        }
        .error-message {
            border-left: 4px solid #d63638;
            background: #fff;
            box-shadow: 0 1px 1px 0 rgba(0,0,0,.1);
            margin-bottom: 20px;
            padding: 12px;
            font-size: 14px;
            display: none;
        }
    </style>
</head>
<body>
    <div class="login-box">
        <div class="wp-logo">
            <a href="#">W</a>
        </div>
        <div class="error-message" id="errorDiv">
            <strong>Error</strong>: The password you entered for the username is incorrect.
        </div>
        <div class="form-container">
            <form method="POST" action="/wp-login.php">
                <div class="form-group">
                    <label for="user_login">Username or Email Address</label>
                    <input type="text" name="log" id="user_login" required>
                </div>
                <div class="form-group">
                    <label for="user_pass">Password</label>
                    <input type="password" name="pwd" id="user_pass" required>
                </div>
                <div>
                    <label style="display:inline-block; font-size: 12px;">
                        <input name="rememberme" type="checkbox" id="rememberme" value="forever"> Remember Me
                    </label>
                    <button type="submit" class="submit-btn">Log In</button>
                </div>
            </form>
        </div>
        <p class="nav-links">
            <a href="#">&larr; Go to Site</a> | <a href="#">Lost your password?</a>
        </p>
    </div>
    <script>
        if (window.location.search.includes('failed=1') || window.location.pathname.includes('wp-login.php')) {
            // If they tried logging in, show WP auth failure
            if (document.referrer) {
                document.getElementById('errorDiv').style.display = 'block';
            }
        }
    </script>
</body>
</html>"""

PHPMYADMIN_LOGIN_TEMPLATE = """<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <title>phpMyAdmin</title>
    <style>
        body {
            font-family: sans-serif;
            background-color: #f3f3f3;
            color: #333;
            font-size: 0.85em;
            margin: 0;
            padding: 20px;
        }
        .container {
            width: 450px;
            margin: 100px auto;
            border: 1px solid #ccc;
            background-color: #fff;
            padding: 20px;
            box-shadow: 0 0 10px rgba(0,0,0,0.1);
        }
        .header {
            border-bottom: 1px solid #ddd;
            padding-bottom: 10px;
            margin-bottom: 20px;
            text-align: center;
        }
        .header h1 {
            margin: 0;
            font-size: 1.5em;
            color: #ff9900;
        }
        .header p {
            margin: 5px 0 0;
            color: #666;
        }
        .form-group {
            margin-bottom: 15px;
        }
        label {
            display: block;
            margin-bottom: 5px;
            font-weight: bold;
        }
        input[type="text"], input[type="password"] {
            width: 100%;
            padding: 6px;
            box-sizing: border-box;
            border: 1px solid #ccc;
        }
        select {
            width: 100%;
            padding: 6px;
            box-sizing: border-box;
        }
        .submit-container {
            text-align: right;
            margin-top: 20px;
        }
        input[type="submit"] {
            background-color: #ff9900;
            border: 1px solid #d48000;
            color: #fff;
            padding: 6px 12px;
            font-weight: bold;
            cursor: pointer;
        }
        input[type="submit"]:hover {
            background-color: #e68a00;
        }
    </style>
</head>
<body>
    <div class="container">
        <div class="header">
            <h1>phpMyAdmin</h1>
            <p>Welcome to phpMyAdmin</p>
        </div>
        <form method="POST" action="/phpmyadmin/index.php">
            <div class="form-group">
                <label>Language</label>
                <select disabled>
                    <option>English</option>
                </select>
            </div>
            <div class="form-group">
                <label for="pma_username">Username</label>
                <input type="text" name="pma_username" id="pma_username" required autocomplete="off">
            </div>
            <div class="form-group">
                <label for="pma_password">Password</label>
                <input type="password" name="pma_password" id="pma_password" required autocomplete="off">
            </div>
            <div class="submit-container">
                <input type="submit" value="Log in">
            </div>
        </form>
    </div>
</body>
</html>"""

# --- HTTP Handler ---

class HoneypotHTTPRequestHandler(BaseHTTPRequestHandler):
    """
    HTTP Request Handler mimicking an Nginx server.
    Logs standard browser metrics and serves safe decoy pages.
    """
    server_version = "nginx/1.18.0 (Ubuntu)"
    sys_version = ""

    def log_message(self, format, *args):
        # Override default to silence noisy CLI logs from the server
        pass

    def do_GET(self):
        self.handle_all()

    def do_POST(self):
        self.handle_all()

    def do_PUT(self):
        self.handle_all()

    def handle_all(self):
        """Processes request, performs parsing, database logging, and sends the decoy response."""
        client_ip = self.client_address[0]
        
        # Block if IP is manually blacklisted
        if is_blacklisted(client_ip):
            logger.warning(f"[HTTP] Denied request from blacklisted IP: {client_ip}")
            self.send_error_response(403, "Forbidden")
            return

        # 1. Parse Path and Query Parameters
        parsed_url = urllib.parse.urlparse(self.path)
        path = parsed_url.path
        query_params = urllib.parse.parse_qs(parsed_url.query)
        
        # Simplify list query parameters into string/list representation
        query_dict = {k: v[0] if len(v) == 1 else v for k, v in query_params.items()}
        headers_dict = dict(self.headers)
        user_agent = headers_dict.get("User-Agent", "Unknown")

        # 2. Extract POST payload if it exists
        content_length = int(headers_dict.get("Content-Length", 0))
        payload = ""
        if content_length > 0:
            try:
                payload = self.rfile.read(content_length).decode("utf-8", errors="ignore")
            except Exception as e:
                logger.error(f"[HTTP] Failed to read payload from {client_ip}: {e}")

        # 3. Detect Probing behaviour
        is_probe = 0
        path_lower = path.lower()
        
        # Match if path contains or matches common probe targets
        for probe in PROBE_PATHS:
            if probe in path_lower:
                is_probe = 1
                break
                
        # Also log any POST requests as probes if they target sensitive login endpoints
        if self.command == "POST" and (path_lower == "/login-submit" or "wp-login" in path_lower or "phpmyadmin" in path_lower):
            is_probe = 1

        logger.warning(f"[HTTP] Request: {client_ip} -> {self.command} {path} (Probe: {bool(is_probe)})")

        # 4. Log request to database
        log_http_attack(
            source_ip=client_ip,
            method=self.command,
            path=path,
            headers=headers_dict,
            query_params=query_dict,
            payload=payload,
            user_agent=user_agent,
            is_probe=is_probe,
            port=Config.HTTP_PORT
        )

        # 5. Enrich IP in background
        enrich_ip_async(client_ip)

        # 6. Send the decoy response
        self.serve_decoy(path_lower)

    def serve_decoy(self, path_lower):
        """Serves safe static decoy responses depending on path."""
        # Standard Robots.txt
        if path_lower == "/robots.txt":
            self.send_html_response(200, ROBOTS_TXT_TEMPLATE, content_type="text/plain")
            return
            
        # WordPress Admin Portal Mock
        if "/wp-admin" in path_lower or "wp-login.php" in path_lower:
            # If they just submitted a credentials form, mock a failed redirect
            if self.command == "POST":
                self.send_redirect("/wp-login.php?failed=1")
            else:
                self.send_html_response(200, WORDPRESS_LOGIN_TEMPLATE)
            return

        # phpMyAdmin Mock
        if "phpmyadmin" in path_lower:
            self.send_html_response(200, PHPMYADMIN_LOGIN_TEMPLATE)
            return

        # Corporate Web Portal Login
        if path_lower in ["/login", "/admin", "/cpanel"]:
            self.send_html_response(200, CORPORATE_PORTAL_TEMPLATE)
            return

        if path_lower == "/login-submit" and self.command == "POST":
            # Redirect back with a failed flag to display alert
            self.send_redirect("/login?failed=1")
            return

        # General Root Portal Landing
        if path_lower in ["/", "/index.html", "/index.htm"]:
            self.send_html_response(200, CORPORATE_PORTAL_TEMPLATE)
            return

        # For anything else (like `.env`, `config.json`, `/shell`, `/cgi-bin`),
        # we serve a realistic Nginx 404 error rather than revealing credentials.
        self.send_html_response(404, NGINX_404_TEMPLATE)

    def send_html_response(self, status, html_content, content_type="text/html"):
        """Utility to write HTTP responses."""
        try:
            self.send_response(status)
            self.send_header("Content-Type", f"{content_type}; charset=utf-8")
            self.send_header("Content-Length", str(len(html_content.encode("utf-8"))))
            # Security Hardening Headers
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("X-Frame-Options", "DENY")
            self.send_header("X-XSS-Protection", "1; mode=block")
            self.end_headers()
            self.wfile.write(html_content.encode("utf-8"))
        except Exception as e:
            logger.debug(f"[HTTP] Socket write error to {self.client_address[0]}: {e}")

    def send_redirect(self, target_url):
        """Utility to write 302 redirects."""
        try:
            self.send_response(302)
            self.send_header("Location", target_url)
            self.send_header("Content-Length", "0")
            self.end_headers()
        except Exception as e:
            logger.debug(f"[HTTP] Redirect error to {self.client_address[0]}: {e}")

    def send_error_response(self, status, message):
        """Utility to send simple text errors."""
        try:
            self.send_response(status)
            self.send_header("Content-Type", "text/plain")
            self.end_headers()
            self.wfile.write(message.encode("utf-8"))
        except Exception:
            pass

class ThreadedHTTPServer(socketserver.ThreadingMixIn, HTTPServer):
    """Multi-threaded HTTP Server for concurrently handling incoming requests."""
    daemon_threads = True

def start_http_honeypot():
    """Starts the multi-threaded HTTP server."""
    port = Config.HTTP_PORT
    host = "0.0.0.0"
    
    server = ThreadedHTTPServer((host, port), HoneypotHTTPRequestHandler)
    try:
        logger.info(f"[HTTP] Real HTTP Honeypot listening on port {port} (decoy server active)...")
        server.serve_forever()
    except Exception as e:
        logger.error(f"[HTTP] Could not start HTTP honeypot on port {port}: {e}")
        logger.error("[HTTP] Check if port is in use or if administrative privileges are required.")
