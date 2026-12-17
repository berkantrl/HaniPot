# HaniPot

**An LLM-free honeypot network designed to catch AI-based attack tools.**

HaniPot is a two-sensor honeypot set for catching autonomous, LLM-driven
pentest agents (tools like ARTEX, XBOW) and classic bots, recording their
behavior and collecting IOCs. It never runs a real LLM anywhere; every "smart"
response is a template. Detection is done through bait chains, timing analysis
and behavioral signatures.

> **Goal:** not to fool an AI agent forever, but to detect it within the first
> few minutes and record its IP, tools and techniques.

## Why?

Autonomous AI agents attack differently from classic bots: they read a secret
they find and use it in the next step, verify their results with negative
controls, and rotate their user-agent and IP frequently. That is why HaniPot
focuses not on easily-changed indicators (UA, IP) but on the **behavior** an
agent cannot change, using bait and scoring built around it.

## Architecture

![HaniPot architecture](docs/architecture.png)

<details>
<summary>Text diagram</summary>

```
                 Internet
                    │
        ┌───────────┴───────────┐
        ▼                       ▼
  ssh-honeypot            web-honeypot
  (Cowrie + patches)      (webbait.py / Flask)
   port 22/23 → 2222        port 80/443/8080
        │                       │
        │  cowrie.json          │  requests.json
        └───────────┬───────────┘
                    ▼
               collector
        (merges logs, scores IPs,
         clusters hassh, GeoIP/ASN, emits IOCs)
```

</details>

- **web-honeypot** (`web-honeypot/webbait.py`): A fictional fintech portal
  ("Velra"). Machine-readable bait surfaces such as `.env`, JS bundle, source
  map, OpenAPI, `.git`, GraphQL, IDOR, MCP and a fake LLM API; plus JWT forgery,
  a hidden-path breadcrumb and a **100% emulated** command-execution (RCE) trap.
  Attacker input **never** reaches a real shell or OS.
- **ssh-honeypot** (`ssh-honeypot/`): Cowrie-based. Patches for the shell
  constructs AI frameworks get stuck on, plus a consistent persona. Setup:
  `ssh-honeypot/README.md`.
- **collector** (`collector/collector.py`): Merges the two sensors' logs, scores
  each IP, clusters the same hassh across different IPs, adds GeoIP/ASN and
  produces an "AI/automation suspect" list. Standard library only.

## Detection — three layers

1. **Honeytoken / trap usage** — the use of a leaked fake value that is never
   seen in legitimate traffic (highest confidence).
2. **Single-event signature** — JWT `alg:none`, environment-probing commands,
   proof tokens, scanner banners.
3. **Behavioral correlation** — scanning the secret surface in a short window,
   positive/negative control pairs, UA rotation, machine-speed commands, the
   same hassh appearing across many IPs.

## Setup (quick)

```bash
git clone https://github.com/berkantrl/HaniPot
cd HaniPot
cp .env.example .env     # fill in your own values (especially HANIPOT_SECRET)
```

### Web honeypot
```bash
cd web-honeypot
python3 -m venv venv && source venv/bin/activate
pip install -r requirements.txt
# development:
python3 webbait.py
# production: use systemd/webbait.service (gunicorn)
```

### Collector
```bash
cd collector
python3 collector.py      # one-shot; use systemd/collector.timer for periodic runs
```

### SSH honeypot
Follow `ssh-honeypot/README.md`.

## Configuration

All settings are provided via environment variables; see `.env.example`. The
most important is **`HANIPOT_SECRET`** — it generates the canary paths and
honeytokens and must be unique and secret per deployment (if left empty, a random
one is generated on first run and written to `LOG_DIR/.secret`, which never
enters the repo).

## Security and responsibility

- **Passive bait only; no hack-back.** HaniPot does not touch the attacker's
  system.
- **Web RCE is 100% emulated** — there is no `os.system`/`subprocess`/`eval`;
  attacker input never reaches a real shell.
- To keep the honeypot from becoming an attack source, **lock down egress**
  (see `ssh-honeypot/README.md`); C2 addresses are logged as text only.
- "Velra" is a **fictional** brand; do not impersonate a real organization.
- Run the honeypot only on systems **you own**.
- Collected data contains real IPs; `.gitignore` keeps all data/key/log files
  out of commits — never share them.

## License

MIT — see `LICENSE`.
