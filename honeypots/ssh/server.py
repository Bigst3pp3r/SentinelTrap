# SentinelTrap SSH Honeypot Server (server.py)
# -------------------------------------------------------------------------
# This module implements an SSH honeypot listening on 127.0.0.1:2222 that
# passively captures and logs authentication attempts from potential attackers.
# All connections are accepted but immediately rejected; credentials are
# hashed with SHA-256 and recorded without granting access.
#
# Architecture:
#   - HONEYPOT LISTENS on HOST:PORT (configurable)
#   - SSHHoneypot (paramiko.ServerInterface) handles auth checks
#   - record_event() writes JSON lines to logs/ssh_events.jsonl
#   - start_honeypot() enters an infinite accept() loop
# -------------------------------------------------------------------------
#
# Key components:
#   • HOST = "127.0.0.1", PORT = 2222   # listening address
#   • SSHHoneypot class                   # paramiko auth handlers
#   • record_event(event)                 # persist JSONL events
#   • handle_connection(client_socket, ...) # per-connection logic
#   • start_honeypot()                    # main entry point
#



import socket
import json
import hashlib
import logging
import uuid
import time

from datetime import datetime, timezone
from pathlib import Path

import paramiko


# ==========================================
# CONFIGURATION
# ==========================================

HOST = "127.0.0.1"
PORT = 2222

BASE_DIR = Path(__file__).resolve().parents[2]
LOG_DIR = BASE_DIR / "logs"
LOG_FILE = LOG_DIR / "ssh_events.jsonl"
KEY_DIR = BASE_DIR / "keys"
HOST_KEY_FILE = KEY_DIR / "ssh_host_key"

LOG_DIR.mkdir(parents=True, exist_ok=True)

logging.basicConfig(level=logging.ERROR)


# ==========================================
# EVENT LOGGER
# ==========================================

def record_event(event):

    event["event_id"] = str(uuid.uuid4())

    event["timestamp"] = datetime.now(
        timezone.utc
    ).isoformat()

    with LOG_FILE.open("a", encoding="utf-8") as file:
        file.write(json.dumps(event) + "\n")

    print(
        f"[EVENT] {event['event_type']} | "
        f"ID: {event['event_id']}"
    )


# ==========================================
# SSH HONEYPOT
# ==========================================

class SSHHoneypot(paramiko.ServerInterface):

    def __init__(self, client_ip, session_id):

        self.client_ip = client_ip
        self.session_id = session_id
        self.attempt_count = 0

    def check_auth_password(self, username, password):

        self.attempt_count += 1

        password_hash = hashlib.sha256(
            password.encode("utf-8")
        ).hexdigest()

        record_event({
            "event_type": "authentication_attempt",
            "session_id": self.session_id,
            "source_ip": self.client_ip,
            "username": username,
            "password_sha256": password_hash,
            "password_length": len(password),
            "attempt_number": self.attempt_count,
            "result": "rejected"
        })

        return paramiko.AUTH_FAILED

    def check_auth_publickey(self, username, key):

        self.attempt_count += 1

        record_event({
            "event_type": "publickey_attempt",
            "session_id": self.session_id,
            "source_ip": self.client_ip,
            "username": username,
            "key_type": key.get_name(),
            "attempt_number": self.attempt_count,
            "result": "rejected"
        })

        return paramiko.AUTH_FAILED

    def get_allowed_auths(self, username):
        return "password"

    def check_channel_request(self, kind, chanid):
        return paramiko.OPEN_FAILED_ADMINISTRATIVELY_PROHIBITED


# ==========================================
# CONNECTION HANDLER
# ==========================================

def handle_connection(client_socket, address, host_key):

    transport = None

    session_id = str(uuid.uuid4())
    start_time = time.monotonic()

    client_ip = address[0]
    server = SSHHoneypot(client_ip, session_id)

    try:

        print(f"[+] Connection from {client_ip}")

        record_event({
            "event_type": "connection",
            "session_id": session_id,
            "source_ip": client_ip,
            "result": "connected"
        })

        transport = paramiko.Transport(client_socket)
        transport.add_server_key(host_key)

        transport.start_server(server=server)

        transport.join(timeout=30)

    except Exception as error:

        logging.exception("Connection error")

        record_event({
            "event_type": "connection_error",
            "session_id": session_id,
            "source_ip": client_ip,
            "error_type": type(error).__name__
        })

    finally:

        duration = round(
            time.monotonic() - start_time, 2
        )

        if transport:
            transport.close()

        client_socket.close()

        record_event({
            "event_type": "connection_closed",
            "session_id": session_id,
            "source_ip": client_ip,
            "total_attempts": server.attempt_count,
            "duration_seconds": duration,
            "result": "closed"
        })

        print(
            f"[-] Session {session_id} closed | "
            f"Attempts: {server.attempt_count} | "
            f"Duration: {duration}s"
        )


# ==========================================
# SERVER
# ==========================================

def load_or_create_host_key():
    """
    Load the persistent host key so the server fingerprint stays
    stable across restarts. Generate and save it on first run.
    """

    if HOST_KEY_FILE.exists():
        host_key = paramiko.RSAKey.from_private_key_file(str(HOST_KEY_FILE))
        print(f"[+] Loaded host key from {HOST_KEY_FILE}")
        return host_key

    KEY_DIR.mkdir(parents=True, exist_ok=True)

    host_key = paramiko.RSAKey.generate(2048)
    host_key.write_private_key_file(str(HOST_KEY_FILE))

    print(f"[+] Generated new host key: {HOST_KEY_FILE}")
    print(f"[+] Key fingerprint: {host_key.get_fingerprint().hex()}")

    return host_key


def start_honeypot():

    host_key = load_or_create_host_key()

    server_socket = socket.socket(
        socket.AF_INET,
        socket.SOCK_STREAM
    )

    server_socket.setsockopt(
        socket.SOL_SOCKET,
        socket.SO_REUSEADDR,
        1
    )

    server_socket.bind((HOST, PORT))
    server_socket.listen(10)

    print("=" * 50)
    print("          SENTINELTRAP SSH HONEYPOT")
    print("=" * 50)
    print(f"Listening on {HOST}:{PORT}")
    print("Authentication: All attempts rejected")
    print("Session tracking: Enabled")
    print("=" * 50)

    try:

        while True:

            client_socket, address = server_socket.accept()

            handle_connection(
                client_socket,
                address,
                host_key
            )

    except KeyboardInterrupt:

        print("\n[!] Honeypot shutting down.")

    finally:

        server_socket.close()


if __name__ == "__main__":
    start_honeypot()
