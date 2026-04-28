# PentAGI Honeypot Bridge

Tiny FTP honeypot plus a [PentAGI](https://github.com/vxcontrol/pentagi) watcher.

This repo is the companion code for
[Turning Honeypot Noise into PentAGI Investigations](https://blog.crawley.systems/posts/honeypot-pentagi-bridge).
The blog post walks through the homelab setup, including the local vLLM model
path and the benchmarking work that led to running routine investigations on a
single RTX 5090.

## Why?

Most honeypots stop at "an IP touched the trap." That is useful, but it still
leaves the triage work on you: who owns the source, what services are exposed,
whether the address already has abuse reputation, and whether it looks like
commodity scanning or something worth blocking more aggressively.

This project turns that cheap edge signal into bounded agent work. The honeypot
emits a small JSON feed, the watcher handles dedupe and backpressure, and
PentAGI owns the defensive investigation. The goal is not to expose PentAGI to
the internet or run unbounded scans. The goal is to give PentAGI a controlled
queue of new honeypot hits and an obvious set of brakes.

Useful references:

- Blog walkthrough: https://blog.crawley.systems/posts/honeypot-pentagi-bridge
- PentAGI upstream: https://github.com/vxcontrol/pentagi
- PentAGI site: https://pentagi.com

The pattern is:

1. `honeypotd.py` listens on FTP and records public source IPs.
2. The same daemon exposes `GET /blocked.json` on a local HTTP port.
3. `pentagi_watcher.py` polls that JSON feed and creates bounded PentAGI flows for new IPs.

The code is Python standard library only.

## Quick Start

```bash
sudo useradd --system --home /var/lib/pentagi-honeypot --shell /usr/sbin/nologin honeypot
sudo mkdir -p /opt/pentagi-honeypot-bridge /var/lib/pentagi-honeypot /etc/pentagi-honeypot
sudo cp honeypotd.py pentagi_watcher.py /opt/pentagi-honeypot-bridge/
sudo chown -R honeypot:honeypot /var/lib/pentagi-honeypot
```

For a non-root smoke test, run FTP on `2121`. The daemon ignores loopback,
RFC1918, link-local, and unique-local IPv6 ranges by default, so clear the
ignore list for this local test:

```bash
HONEYPOT_FTP_PORT=2121 \
HONEYPOT_STATE_FILE=/tmp/honeypot-blocked.json \
HONEYPOT_IGNORE_CIDRS= \
python3 honeypotd.py
```

Then touch it:

```bash
printf 'USER admin\r\nPASS admin\r\nQUIT\r\n' | nc 127.0.0.1 2121
curl http://127.0.0.1:9001/blocked.json
```

## PentAGI Watcher Config

Create `/etc/pentagi-honeypot/watcher.env`:

```bash
BLOCKED_URL=http://127.0.0.1:9001/blocked.json
PENTAGI_URL=https://pentagi.example.com
PENTAGI_TOKEN=replace-me
PENTAGI_MODEL_PROVIDER=custom
WATCHER_STATE_FILE=/var/lib/pentagi-honeypot/watcher-state.json
MAX_ACTIVE_FLOWS=2
MAX_AGE_DAYS=7
STALE_FLOW_MINUTES=30
POLL_INTERVAL=120
```

`PENTAGI_MODEL_PROVIDER=custom` is the important bit when PentAGI's custom provider is routed to an in-cluster OpenAI-compatible endpoint such as vLLM.

## systemd

```bash
sudo cp systemd/*.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now honeypotd.service
sudo systemctl enable --now pentagi-watcher.service
```

Use `journalctl -u honeypotd -u pentagi-watcher -f` to watch it.

## Runit

The `runit/` directory contains `run` script templates for Void Linux hosts.

## Safety Defaults

- `HONEYPOT_IGNORE_CIDRS` defaults to loopback, RFC1918, link-local, and unique-local IPv6 ranges. Set it to an empty value only for local lab testing.
- Password values are never stored. Usernames are stored with a 128-character cap.
- The watcher deduplicates by IP and will not create flows for entries older than `MAX_AGE_DAYS`.
- `MAX_ACTIVE_FLOWS` is enforced before creating new PentAGI flows.
- Stale non-terminal PentAGI flows can be finished automatically after `STALE_FLOW_MINUTES`.

## Tests

```bash
python3 -m unittest discover -s tests -v
```
