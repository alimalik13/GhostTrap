import os
import socket
import threading
import paramiko
from config import Config
from utils.logger import logger
from database.db import log_ssh_attack, is_blacklisted
from enrichment.ip_enricher import enrich_ip_async

HOST_KEY_FILE = os.path.join(os.path.dirname(Config.DB_PATH), ".ghosttrap_ssh.key")

def get_host_key():
    """Retrieves the local RSA host key, generating it if it does not exist."""
    if not os.path.exists(HOST_KEY_FILE):
        logger.info(f"[SSH] Generating a new RSA host key at {HOST_KEY_FILE}...")
        try:
            key = paramiko.RSAKey.generate(2048)
            key.write_private_key_file(HOST_KEY_FILE)
            return key
        except Exception as e:
            logger.error(f"[SSH] Error generating host key: {e}")
            raise
    else:
        logger.debug(f"[SSH] Loading existing RSA host key from {HOST_KEY_FILE}")
        return paramiko.RSAKey(filename=HOST_KEY_FILE)

class HoneypotSSHServer(paramiko.ServerInterface):
    """
    Paramiko ServerInterface implementation.
    Always returns authentication failures to intercept credentials safely.
    """
    def __init__(self, client_ip, port, transport=None):
        self.client_ip = client_ip
        self.port = port
        self.transport = transport
        self.client_version = "Unknown"

    def check_auth_password(self, username, password):
        """Interceptors password login attempts."""
        if self.transport:
            # Capture the client software version negotiated during handshake
            self.client_version = self.transport.remote_version
            
        logger.warning(f"[SSH] Auth attempt: {self.client_ip} tried '{username}':'{password}'")
        
        # Log to DB
        log_ssh_attack(
            source_ip=self.client_ip,
            username=username,
            password=password,
            client_version=self.client_version,
            port=self.port
        )
        
        # Enrich IP in background
        enrich_ip_async(self.client_ip)
        
        return paramiko.AUTH_FAILED

    def check_auth_publickey(self, username, key):
        """Intercepts public-key login attempts."""
        if self.transport:
            self.client_version = self.transport.remote_version
            
        key_type = key.get_name()
        # Summarize public key fingerprint safely
        key_fingerprint = key.get_base64()[:16] + "..."
        credential_str = f"PubKey:{key_type}:{key_fingerprint}"
        
        logger.warning(f"[SSH] Auth attempt: {self.client_ip} tried Key '{credential_str}' for user '{username}'")
        
        log_ssh_attack(
            source_ip=self.client_ip,
            username=username,
            password=credential_str,
            client_version=self.client_version,
            port=self.port
        )
        
        enrich_ip_async(self.client_ip)
        return paramiko.AUTH_FAILED

    def get_allowed_auths(self, username):
        """Specifies permitted authentication methods to clients."""
        return "password,publickey"

    def check_channel_request(self, kind, chanid):
        """Refuses all channel/shell creation attempts (Defense-in-depth)."""
        logger.warning(f"[SSH] Channel request '{kind}' from {self.client_ip} rejected.")
        return paramiko.OPEN_FAILED_ADMINISTRATIVELY_PROHIBITED

def handle_ssh_connection(client_sock, client_addr, host_key, port):
    """Handles an individual TCP connection for the SSH honeypot."""
    client_ip = client_addr[0]
    
    # Block immediately if blacklisted
    if is_blacklisted(client_ip):
        logger.warning(f"[SSH] Connection from blacklisted IP {client_ip} dropped.")
        try:
            client_sock.close()
        except Exception:
            pass
        return

    logger.info(f"[SSH] Accepted connection from {client_ip}:{client_addr[1]}")
    transport = None
    try:
        # Prevent indefinitely open sockets
        client_sock.settimeout(20.0)
        
        transport = paramiko.Transport(client_sock)
        # Mimic OpenSSH banner on Ubuntu
        transport.local_version = "SSH-2.0-OpenSSH_8.2p1 Ubuntu-4ubuntu0.5"
        transport.add_server_key(host_key)
        
        server_interface = HoneypotSSHServer(client_ip=client_ip, port=port, transport=transport)
        
        try:
            transport.start_server(server=server_interface)
        except paramiko.SSHException as se:
            logger.debug(f"[SSH] Negotiation failed for {client_ip}: {se}")
            return
            
        # Hold connection open for up to 45 seconds to receive authentication requests
        transport.join(timeout=45)
    except Exception as e:
        logger.debug(f"[SSH] Error in handler for {client_ip}: {e}")
    finally:
        logger.info(f"[SSH] Connection closed for {client_ip}")
        try:
            if transport:
                transport.close()
        except Exception:
            pass
        try:
            client_sock.close()
        except Exception:
            pass

def start_ssh_honeypot():
    """Main loop listening for SSH connections."""
    port = Config.SSH_PORT
    host = "0.0.0.0"

    try:
        host_key = get_host_key()
    except Exception as e:
        logger.error(f"[SSH] Cannot start SSH honeypot (missing host key): {e}")
        return

    server_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)

    try:
        server_sock.bind((host, port))
        server_sock.listen(128)
        logger.info(f"[SSH] Real SSH Honeypot listening on port {port} (decoy banner active)...")
    except Exception as e:
        logger.error(f"[SSH] Could not bind SSH honeypot to {host}:{port}. Error: {e}")
        logger.error("[SSH] Check if port is in use or if administrative privileges are required.")
        return

    while True:
        try:
            client_sock, client_addr = server_sock.accept()
            handler_thread = threading.Thread(
                target=handle_ssh_connection,
                args=(client_sock, client_addr, host_key, port),
                daemon=True
            )
            handler_thread.start()
        except Exception as e:
            logger.error(f"[SSH] Accept connection error: {e}")
            break
