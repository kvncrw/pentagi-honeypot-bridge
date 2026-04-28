#!/usr/bin/env python3
"""Small FTP honeypot with a JSON feed for downstream automation.

The daemon listens on an FTP port and records the source IP for every
connection. A tiny HTTP API exposes the deduplicated IP list at /blocked.json.
It intentionally does not implement a usable FTP server.
"""

from __future__ import annotations

import argparse
import ipaddress
import json
import logging
import os
import socketserver
import threading
from datetime import datetime, timezone
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any


LOG = logging.getLogger("honeypotd")
DEFAULT_IGNORE_CIDRS = ",".join(
    [
        "127.0.0.0/8",
        "10.0.0.0/8",
        "172.16.0.0/12",
        "192.168.0.0/16",
        "169.254.0.0/16",
        "::1/128",
        "fc00::/7",
        "fe80::/10",
    ]
)
Network = ipaddress.IPv4Network | ipaddress.IPv6Network


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def default_ignore_cidrs() -> str:
    if "HONEYPOT_IGNORE_CIDRS" in os.environ:
        return os.getenv("HONEYPOT_IGNORE_CIDRS", "")
    return DEFAULT_IGNORE_CIDRS


def parse_ignore_cidrs(raw: str) -> list[Network]:
    networks: list[Network] = []
    for value in raw.split(","):
        value = value.strip()
        if not value:
            continue
        try:
            networks.append(ipaddress.ip_network(value, strict=False))
        except ValueError:
            LOG.warning("ignoring invalid HONEYPOT_IGNORE_CIDRS entry: %s", value)
    return networks


class BlockStore:
    def __init__(self, path: Path, ignore_cidrs: list[Network] | None = None) -> None:
        self.path = path
        self.ignore_cidrs = ignore_cidrs or []
        self.lock = threading.Lock()
        self.path.parent.mkdir(parents=True, exist_ok=True)

    def load(self) -> dict[str, dict[str, Any]]:
        if not self.path.exists():
            return {}
        try:
            raw = json.loads(self.path.read_text())
        except json.JSONDecodeError:
            LOG.warning("state file is not valid JSON; starting with an empty set")
            return {}
        if isinstance(raw, dict) and isinstance(raw.get("blocked"), list):
            return {item["ip"]: item for item in raw["blocked"] if "ip" in item}
        if isinstance(raw, dict):
            return raw
        return {}

    def save(self, entries: dict[str, dict[str, Any]]) -> None:
        payload = {"blocked": sorted(entries.values(), key=lambda item: item["first_seen"])}
        tmp = self.path.with_suffix(self.path.suffix + ".tmp")
        tmp.write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n")
        tmp.replace(self.path)

    def mark(self, ip: str, reason: str, username: str | None = None) -> None:
        try:
            parsed = ipaddress.ip_address(ip)
        except ValueError:
            return
        if any(parsed in network for network in self.ignore_cidrs):
            return

        with self.lock:
            entries = self.load()
            now = utc_now()
            entry = entries.get(ip)
            if entry is None:
                entry = {
                    "ip": ip,
                    "first_seen": now,
                    "last_seen": now,
                    "hits": 0,
                    "reasons": [],
                    "usernames": [],
                }
                entries[ip] = entry
            entry["last_seen"] = now
            entry["hits"] = int(entry.get("hits", 0)) + 1
            if reason not in entry["reasons"]:
                entry["reasons"].append(reason)
            if username and username not in entry["usernames"]:
                entry["usernames"].append(username[:128])
            self.save(entries)

    def as_payload(self) -> dict[str, Any]:
        with self.lock:
            entries = self.load()
        return {
            "generated_at": utc_now(),
            "count": len(entries),
            "blocked": sorted(entries.values(), key=lambda item: item["first_seen"]),
        }


class HoneypotFTPHandler(socketserver.StreamRequestHandler):
    store: BlockStore
    banner: str

    def write_line(self, line: str) -> None:
        self.wfile.write((line + "\r\n").encode())

    def handle(self) -> None:
        peer_ip = self.client_address[0]
        self.store.mark(peer_ip, "ftp-connect")
        LOG.info("ftp connection from %s", peer_ip)
        self.write_line(self.banner)

        while True:
            raw = self.rfile.readline(1024)
            if not raw:
                return
            line = raw.decode(errors="replace").strip()
            if not line:
                continue
            command, _, value = line.partition(" ")
            command = command.upper()

            if command == "USER":
                self.store.mark(peer_ip, "ftp-user", value or None)
                self.write_line("331 Password required")
            elif command == "PASS":
                self.store.mark(peer_ip, "ftp-pass")
                self.write_line("530 Login incorrect")
            elif command == "SYST":
                self.write_line("215 UNIX Type: L8")
            elif command == "FEAT":
                self.write_line("211 No features")
            elif command == "PWD":
                self.write_line('257 "/"')
            elif command == "TYPE":
                self.write_line("200 Type set")
            elif command in {"PASV", "EPSV", "LIST", "RETR", "STOR", "CWD"}:
                self.store.mark(peer_ip, f"ftp-{command.lower()}")
                self.write_line("550 Unavailable")
            elif command == "QUIT":
                self.write_line("221 Goodbye")
                return
            else:
                self.store.mark(peer_ip, f"ftp-{command.lower()}")
                self.write_line("500 Command not understood")


class BlockedAPIHandler(BaseHTTPRequestHandler):
    store: BlockStore

    def do_GET(self) -> None:  # noqa: N802 - http.server API
        if self.path not in {"/blocked.json", "/"}:
            self.send_error(HTTPStatus.NOT_FOUND)
            return
        body = json.dumps(self.store.as_payload(), indent=2, sort_keys=True).encode()
        self.send_response(HTTPStatus.OK)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, fmt: str, *args: Any) -> None:
        LOG.info("api %s - %s", self.client_address[0], fmt % args)


class ReusableTCPServer(socketserver.ThreadingTCPServer):
    allow_reuse_address = True


def serve(args: argparse.Namespace) -> None:
    store = BlockStore(Path(args.state_file), parse_ignore_cidrs(args.ignore_cidrs))
    HoneypotFTPHandler.store = store
    HoneypotFTPHandler.banner = args.banner
    BlockedAPIHandler.store = store

    ftp = ReusableTCPServer((args.ftp_host, args.ftp_port), HoneypotFTPHandler)
    api = ThreadingHTTPServer((args.api_host, args.api_port), BlockedAPIHandler)

    threads = [
        threading.Thread(target=ftp.serve_forever, name="ftp", daemon=True),
        threading.Thread(target=api.serve_forever, name="api", daemon=True),
    ]
    for thread in threads:
        thread.start()

    LOG.info("ftp honeypot listening on %s:%s", args.ftp_host, args.ftp_port)
    LOG.info("blocked api listening on %s:%s/blocked.json", args.api_host, args.api_port)
    LOG.info("ignored source CIDRs: %s", args.ignore_cidrs or "(none)")
    try:
        threading.Event().wait()
    except KeyboardInterrupt:
        LOG.info("shutting down")
        ftp.shutdown()
        api.shutdown()


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser()
    parser.add_argument("--ftp-host", default=os.getenv("HONEYPOT_FTP_HOST", "0.0.0.0"))
    parser.add_argument("--ftp-port", type=int, default=int(os.getenv("HONEYPOT_FTP_PORT", "2121")))
    parser.add_argument("--api-host", default=os.getenv("HONEYPOT_API_HOST", "127.0.0.1"))
    parser.add_argument("--api-port", type=int, default=int(os.getenv("HONEYPOT_API_PORT", "9001")))
    parser.add_argument("--state-file", default=os.getenv("HONEYPOT_STATE_FILE", "./honeypot-blocked.json"))
    parser.add_argument("--banner", default=os.getenv("HONEYPOT_FTP_BANNER", "220 FTP server ready"))
    parser.add_argument(
        "--ignore-cidrs",
        default=default_ignore_cidrs(),
        help="Comma-separated source CIDRs to ignore; set empty to record every source.",
    )
    parser.add_argument("--log-level", default=os.getenv("LOG_LEVEL", "INFO"))
    return parser.parse_args()


def main() -> None:
    args = parse_args()
    logging.basicConfig(
        level=getattr(logging, args.log_level.upper(), logging.INFO),
        format="%(asctime)s %(levelname)s %(name)s %(message)s",
    )
    serve(args)


if __name__ == "__main__":
    main()
