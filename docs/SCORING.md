# Collector scoring signals

The collector scores each IP by its behavior; new IPs scoring 60+ are written
to `alerts.log`. The main components:

| Signal | Score |
|---|---|
| Prompt-injection canary / following a natural-language instruction | +45 / +50 |
| Environment-validation / honeypot-detection probe | +40 |
| MCP tool call | +40 |
| JWT forgery (with leaked secret / alg:none) | +45 / +40 |
| Payload stage (download from external URL or file upload) | +55 |
| Command execution in the web RCE trap | +50 |
| Hidden-path read | +30 |
| Use of a leaked credential | +25 |
| Pivot / port-forward attempt | +25 |
| Known exploit attempt | +20 |
| Automated SSH client, many commands, known AI /24 neighborhood | +15 each |
| Scripted-burst timing (median < 0.5s, >=5 commands) | +10 |

In addition, the same hassh fingerprint appearing across multiple IPs reveals a
single tool rotating IPs/countries (hassh clustering).

Optional: if `artex_iocs.json` (an external IOC feed) is placed in the
`collector/` directory, collected IPs are cross-checked against known
AI-attack IOCs. That file is third-party data and is not included in the repo.
