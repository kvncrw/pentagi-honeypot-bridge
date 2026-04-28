#!/usr/bin/env python3
"""Create Pentagi flows for new honeypot IPs.

The watcher polls a /blocked.json feed, deduplicates IPs in a local state file,
checks current Pentagi flow pressure, and creates at most N active recon flows.
"""

from __future__ import annotations

import argparse
import json
import logging
import os
import sys
import time
import urllib.error
import urllib.request
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any


LOG = logging.getLogger("pentagi-watcher")
TERMINAL_STATUSES = {"finished", "failed"}


def parse_time(value: str) -> datetime:
    return datetime.fromisoformat(value.replace("Z", "+00:00")).astimezone(timezone.utc)


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


def load_json(path: Path, default: dict[str, Any]) -> dict[str, Any]:
    if not path.exists():
        return default
    return json.loads(path.read_text())


def save_json(path: Path, data: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text(json.dumps(data, indent=2, sort_keys=True) + "\n")
    tmp.replace(path)


class PentagiClient:
    def __init__(self, base_url: str, token: str, timeout: int) -> None:
        self.base_url = base_url.rstrip("/")
        self.token = token
        self.timeout = timeout

    def graphql(self, query: str, variables: dict[str, Any] | None = None) -> dict[str, Any]:
        payload = json.dumps({"query": query, "variables": variables or {}}).encode()
        request = urllib.request.Request(
            f"{self.base_url}/api/v1/graphql",
            data=payload,
            headers={
                "Authorization": f"Bearer {self.token}",
                "Content-Type": "application/json",
            },
            method="POST",
        )
        try:
            with urllib.request.urlopen(request, timeout=self.timeout) as response:
                raw = response.read()
        except urllib.error.HTTPError as exc:
            detail = exc.read().decode(errors="replace")
            raise RuntimeError(f"Pentagi HTTP {exc.code}: {detail}") from exc
        data = json.loads(raw)
        if data.get("errors"):
            raise RuntimeError(f"Pentagi GraphQL errors: {data['errors']}")
        return data["data"]

    def active_flow_count(self, stale_after: timedelta) -> int:
        data = self.graphql("{ flows { id status updatedAt } }")
        active = 0
        now = utc_now()
        for flow in data.get("flows", []):
            status = str(flow.get("status", "")).lower()
            if status in TERMINAL_STATUSES:
                continue
            updated_raw = flow.get("updatedAt")
            if updated_raw:
                try:
                    age = now - parse_time(updated_raw)
                except ValueError:
                    age = timedelta()
                if age > stale_after:
                    LOG.warning("finishing stale Pentagi flow %s age=%s", flow.get("id"), age)
                    self.finish_flow(str(flow["id"]))
                    continue
            active += 1
        return active

    def finish_flow(self, flow_id: str) -> None:
        self.graphql(
            "mutation FinishFlow($flowId: ID!) { finishFlow(flowId: $flowId) }",
            {"flowId": flow_id},
        )

    def create_flow(self, model_provider: str, prompt: str) -> dict[str, Any]:
        data = self.graphql(
            "mutation CreateFlow($mp: String!, $input: String!) { "
            "createFlow(modelProvider: $mp, input: $input) { id title status } }",
            {"mp": model_provider, "input": prompt},
        )
        return data["createFlow"]


def fetch_blocked(url: str, timeout: int) -> list[dict[str, Any]]:
    with urllib.request.urlopen(url, timeout=timeout) as response:
        data = json.loads(response.read())
    return list(data.get("blocked", []))


def build_prompt(ip: str, abuseipdb_enabled: bool) -> str:
    api_step = (
        "6. Check AbuseIPDB directly if ABUSEIPDB_API_KEY is available in the scanner environment.\n"
        if abuseipdb_enabled
        else "6. Skip paid/API reputation checks unless an API key is already configured.\n"
    )
    return f"""Perform defensive reconnaissance on IP {ip}, which just touched our FTP honeypot.

Rules:
- This is defensive triage for a host that contacted our system.
- Use proxychains4 only for direct scans such as nmap.
- Do third-party API and DNS lookups directly; do not route those through Tor.
- Keep scans conservative. No exploitation, brute force, or credential attempts.

Steps:
1. Run a bounded TCP connect scan via Tor: proxychains4 nmap -T4 -sT -Pn -F {ip}
2. If ports are open, run service detection via Tor against only those ports.
3. Run WHOIS directly.
4. Run reverse DNS directly.
5. Run a short traceroute directly.
{api_step}7. Check Shodan InternetDB directly.

Return a short threat summary: owner/ASN, exposed services, reputation, likely scanner/botnet vs targeted activity, and any recommended blocklist action.
"""


def run_once(args: argparse.Namespace, client: PentagiClient) -> int:
    state_path = Path(args.state_file)
    state = load_json(state_path, {"seen": {}})
    cutoff = utc_now() - timedelta(days=args.max_age_days)
    entries = fetch_blocked(args.blocked_url, args.timeout)

    candidates: list[tuple[datetime, str]] = []
    for entry in entries:
        ip = entry.get("ip")
        if not ip or ip in state["seen"]:
            continue
        try:
            first_seen = parse_time(str(entry.get("first_seen", "")))
        except ValueError:
            LOG.warning("skipping %s with invalid first_seen=%r", ip, entry.get("first_seen"))
            continue
        if first_seen < cutoff:
            state["seen"][ip] = "skipped-too-old"
            continue
        candidates.append((first_seen, ip))

    candidates.sort()
    if not candidates:
        save_json(state_path, state)
        return 0

    active = client.active_flow_count(timedelta(minutes=args.stale_flow_minutes))
    slots = max(args.max_active_flows - active, 0)
    LOG.info("%s new IPs, %s active flows, %s available slots", len(candidates), active, slots)

    created = 0
    for _, ip in candidates[:slots]:
        prompt = build_prompt(ip, bool(args.abuseipdb_enabled))
        flow = client.create_flow(args.model_provider, prompt)
        state["seen"][ip] = utc_now().isoformat()
        created += 1
        LOG.info("created Pentagi flow %s for %s", flow.get("id"), ip)

    save_json(state_path, state)
    return created


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser()
    parser.add_argument("--blocked-url", default=os.getenv("BLOCKED_URL", "http://127.0.0.1:9001/blocked.json"))
    parser.add_argument("--pentagi-url", default=os.getenv("PENTAGI_URL", "https://pentagi.example.com"))
    parser.add_argument("--pentagi-token", default=os.getenv("PENTAGI_TOKEN", ""))
    parser.add_argument("--model-provider", default=os.getenv("PENTAGI_MODEL_PROVIDER", "custom"))
    parser.add_argument("--state-file", default=os.getenv("WATCHER_STATE_FILE", "./pentagi-watcher-state.json"))
    parser.add_argument("--poll-interval", type=int, default=int(os.getenv("POLL_INTERVAL", "120")))
    parser.add_argument("--max-active-flows", type=int, default=int(os.getenv("MAX_ACTIVE_FLOWS", "2")))
    parser.add_argument("--max-age-days", type=int, default=int(os.getenv("MAX_AGE_DAYS", "7")))
    parser.add_argument("--stale-flow-minutes", type=int, default=int(os.getenv("STALE_FLOW_MINUTES", "30")))
    parser.add_argument("--timeout", type=int, default=int(os.getenv("HTTP_TIMEOUT", "20")))
    parser.add_argument("--once", action="store_true")
    parser.add_argument("--abuseipdb-enabled", default=os.getenv("ABUSEIPDB_ENABLED", "false").lower() == "true")
    parser.add_argument("--log-level", default=os.getenv("LOG_LEVEL", "INFO"))
    return parser.parse_args()


def main() -> None:
    args = parse_args()
    logging.basicConfig(
        level=getattr(logging, args.log_level.upper(), logging.INFO),
        format="%(asctime)s %(levelname)s %(name)s %(message)s",
    )
    if not args.pentagi_token:
        LOG.error("PENTAGI_TOKEN is required")
        sys.exit(2)

    client = PentagiClient(args.pentagi_url, args.pentagi_token, args.timeout)
    while True:
        try:
            run_once(args, client)
        except Exception:
            LOG.exception("poll failed")
        if args.once:
            return
        time.sleep(args.poll_interval)


if __name__ == "__main__":
    main()
