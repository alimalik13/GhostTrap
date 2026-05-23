# GhostTrap

Real-time production-grade cybersecurity honeypot platform for capturing, enriching, and visualizing real SSH and HTTP intrusion attempts.

![Dashboard Preview](static/img/dashboard_preview.png)

> [!WARNING]
> **GhostTrap is a REAL working honeypot tool, NOT a mock simulation.** It deploys active TCP listening sockets that receive and log real network scan attempts, automated web probes, and credential brute-force attacks. Please practice safe security measures during deployment.

---

## Core Features

- **Real SSH Honeypot (Paramiko-Powered)**: Listens on port 2222 (configurable to 22), performs full SSH protocol handshakes with custom OpenSSH banners, captures credentials (usernames/passwords) and SSH client software versions, and safely terminates connections with authentication failures without granting terminal shell access.
- **Real HTTP Honeypot (Multi-Threaded)**: Listens on port 8080 (configurable to 80), parses raw HTTP headers, user-agents, query params, and POST payloads. Emulates realistic decoy interfaces (WordPress login console, Corporate Secure Administration login portal, phpMyAdmin screen) and safely answers configuration scans (like `/.env`) with static Nginx-styled 404 responses.
- **Attacker Intelligence Enrichment**: Resolves attacker IP coordinates, country, city, ASN organization, ISP, and reverse DNS records using online APIs in a non-blocking background thread.
- **Database Caching Layer**: SQLite stores all historical stats and attacker profiles locally, caching geoip data to prevent API request throttling.
- **Real-Time Live Dashboard**: Dark cyber-themed analytical interface displaying total attacks, unique IPs, country statistics, top attempted credentials, target endpoint rankings, and an interactive Leaflet.js world map.
- **Server-Sent Events (SSE)**: Streams telemetry alerts to the dashboard instantly as they hit the sockets.
- **IP Blacklist Controls**: Allows administrators to ban/unban IP addresses manually through the UI or APIs.
- **Docker Compose Orchestration**: Ready for containerized deployment with database and host-key persistence.

---

## Project Structure

Refer to [PROJECT_STRUCTURE.txt](PROJECT_STRUCTURE.txt) for a complete folder inventory.

```
GhostTrap/
├── database/            # SQLite interface and schemas
├── enrichment/          # GeoIP, ASN, ISP, and DNS resolvers
├── honeypots/           # Active SSH and HTTP listener services
├── static/              # Neon cyberpunk design CSS and SSE dashboard JS
├── templates/           # Visual UI dashboard and detail report HTML
├── utils/               # File and console logger logger
├── app.py               # Orchestrator and Flask server boot
├── Dockerfile           # Docker image setup
└── docker-compose.yml   # Multi-port container settings
```

---

## How to Run (Quick Start)

For complete detailed steps, see [HOW_TO_RUN.txt](HOW_TO_RUN.txt).

### Option 1: Native Python
1. Install requirements:
   ```bash
   pip install -r requirements.txt
   ```
2. Launch the orchestrator:
   ```bash
   python app.py
   ```
3. Open http://127.0.0.1:5000 in your browser.

### Option 2: Docker Compose
```bash
docker-compose up --build -d
```

---

## Production VPS Deployment Guidelines

To deploy GhostTrap on a public VPS (e.g. DigitalOcean, AWS EC2, Linode) to capture real internet attacks, follow these hardening steps carefully.

### 1. Relocate VPS SSH Port
By default, your VPS SSH daemon runs on port `22`. If you run the honeypot on port `22`, you will lock yourself out or clash with the default daemon.
1. Edit `/etc/ssh/sshd_config` and change `Port 22` to a custom management port, e.g., `Port 22222`:
   ```bash
   sudo nano /etc/ssh/sshd_config
   ```
2. Open port `22222` on your firewall:
   ```bash
   sudo ufw allow 22222/tcp
   ```
3. Restart SSH:
   ```bash
   sudo systemctl restart sshd
   ```
4. **Log in through a new terminal on port 22222 to confirm access before closing your existing window!**

### 2. Configure GhostTrap Ports
In production, you want GhostTrap to capture traffic on ports `22` and `80` directly.
Update your `.env` config file or `docker-compose.yml` to bind GhostTrap's internal honeypot services directly to host ports:
- **SSH Honeypot**: Bind host `22` to container `2222`.
- **HTTP Honeypot**: Bind host `80` to container `8080`.
- **Dashboard**: Bind port `5000` to a secure port (you can use reverse proxy or bind to localhost and tunnel).

Example port mapping in `docker-compose.yml`:
```yaml
ports:
  - "22:2222"   # Captures SSH attacks on standard port
  - "80:8080"   # Captures HTTP attacks on standard port
  - "5000:5000" # Web dashboard
```

### 3. Setting Up a systemd Service (For Native Deployments)
If running outside of Docker, configure GhostTrap to run as a persistent service on Ubuntu:
1. Create a service file:
   ```bash
   sudo nano /etc/systemd/system/ghosttrap.service
   ```
2. Paste the following configuration (replace paths and user as appropriate):
   ```ini
   [Unit]
   Description=GhostTrap Real-Time Honeypot Service
   After=network.target

   [Service]
   Type=simple
   User=root
   WorkingDirectory=/opt/GhostTrap
   ExecStart=/opt/GhostTrap/venv/bin/python app.py
   Restart=always
   RestartSec=5
   Environment=PYTHONUNBUFFERED=1

   [Install]
   WantedBy=multi-user.target
   ```
3. Reload systemd and start the service:
   ```bash
   sudo systemctl daemon-reload
   sudo systemctl enable ghosttrap
   sudo systemctl start ghosttrap
   ```
4. Monitor logs:
   ```bash
   sudo journalctl -u ghosttrap -f
   ```

### 4. Firewall Hardening
Use `ufw` to lock down access to your management ports:
- **Allow public honeypot ports**:
  ```bash
  sudo ufw allow 22/tcp
  sudo ufw allow 80/tcp
  ```
- **Restrict Dashboard Access** (only allow your local IP to access the web panel):
  ```bash
  sudo ufw allow from YOUR_ADMIN_IP to any port 5000 proto tcp
  ```
- Enable the firewall:
  ```bash
  sudo ufw enable
  ```

---

## Technical Specifications
Read [DETAIL_OF_PROJECT.txt](DETAIL_OF_PROJECT.txt) for insights on the concurrency model, database thread-safety context managers, and specific safety design frameworks.
