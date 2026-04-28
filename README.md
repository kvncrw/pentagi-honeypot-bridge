# Pentagi Honeypot Bridge

Tiny FTP honeypot plus a Pentagi watcher.

The pattern is:

1. `honeypotd.py` listens on FTP and records public source IPs.
2. The same daemon exposes `GET /blocked.json` on a local HTTP port.
3. `pentagi_watcher.py` polls that JSON feed and creates bounded Pentagi flows for new IPs.

The code is Python standard library only.

## Quick Start

```bash
sudo useradd --system --home /var/lib/pentagi-honeypot --shell /usr/sbin/nologin honeypot
sudo mkdir -p /opt/pentagi-honeypot-bridge /var/lib/pentagi-honeypot /etc/pentagi-honeypot
sudo cp honeypotd.py pentagi_watcher.py /opt/pentagi-honeypot-bridge/
sudo chown -R honeypot:honeypot /var/lib/pentagi-honeypot
```

For a non-root smoke test, run FTP on `2121`:

```bash
HONEYPOT_FTP_PORT=2121 \
HONEYPOT_STATE_FILE=/tmp/honeypot-blocked.json \
python3 honeypotd.py
```

Then touch it:

```bash
printf 'USER admin\r\nPASS admin\r\nQUIT\r\n' | nc 127.0.0.1 2121
curl http://127.0.0.1:9001/blocked.json
```

## Pentagi Watcher Config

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

`PENTAGI_MODEL_PROVIDER=custom` is the important bit when Pentagi's custom provider is routed to an in-cluster OpenAI-compatible endpoint such as vLLM.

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

- Private, loopback, and link-local IPs are ignored by default. Set `HONEYPOT_RECORD_PRIVATE_IPS=true` for lab testing.
- Password values are never stored. Usernames are stored with a 128-character cap.
- The watcher deduplicates by IP and will not create flows for entries older than `MAX_AGE_DAYS`.
- `MAX_ACTIVE_FLOWS` is enforced before creating new Pentagi flows.
- Stale non-terminal Pentagi flows can be finished automatically after `STALE_FLOW_MINUTES`.

## Tests

```bash
python3 -m unittest discover -s tests -v
```
