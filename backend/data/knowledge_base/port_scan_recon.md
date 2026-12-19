# MITRE T1046: Network Service Scanning & Reconnaissance

## Indicators

- Sequential or staggered connection attempts across many ports or hosts from one source (SYN scans, `nmap`, masscan patterns).
- Service-discovery behavior: probes to 22/80/443/3389/445/8080 across a range, banner grabs, or version-detection payloads.
- Single-host application-layer probing of many endpoints/paths in a short window (directory busting, `/.git`, `/admin`).
- Alerts from NIDS/IPS signatures for scan tools or known scanner user agents.

## Triage Steps

1. Identify the scanning source, target set, port range, and time window.
2. Distinguish external internet-wide noise from targeted recon against your ranges.
3. Check whether any probe succeeded (open port, banner, auth prompt) and what was learned.
4. Correlate with later activity from the same source (follow-on exploitation attempts).
5. Record the source in the trust store only with analyst rationale; default is watch, not trusted.

## Containment Playbook (Dry-Run)

- Draft rate-limiting/edge blocking for a persistent scanner source (firewall dry-run payload).
- Draft a hardening review: close unnecessary ports, disable unused services, verify external exposure.
- Preserve firewall, IDS, and load-balancer logs for the scan window.
- If the scan was followed by exploitation attempts, keep the case open for correlation.

## False-Positive Checks

- Authorized vulnerability scanning and penetration tests within an agreed window and scope are expected.
- Cloud provider health probes, CDN checks, and internal monitoring sweeps are business traffic.
- A single host probing a handful of ports is not a scan — require breadth (many ports/hosts) before classifying.
