# MITRE T1071: Command & Control Beaconing

## Indicators

- Regular outbound connections with fixed or low-jitter intervals (e.g., every 60s/300s) to one external IP or domain.
- Long-lived TLS/HTTPS sessions to unusual ports, SNI/domain fronting, or beaconing over DNS (`dns` TXT/AAAA queries) and webhook channels.
- User-agent or header patterns that repeat byte-for-byte across connections; small, symmetric request/response sizes.
- Newly registered or dynamic-DNS domains, raw IP C2 hosts, and self-signed certificates on outbound flows.

## Triage Steps

1. Pull connection metadata: destination, port, interval, duration, byte counts from firewall/proxy/EDR telemetry.
2. Compute beacon regularity (inter-arrival jitter) and compare against normal business traffic.
3. Resolve and reputation-check the destination; check whether it appears in prior incidents or the trust store.
4. Identify the originating process/host and the account context.
5. Check for staging channels: second destinations, fallback ports, or DNS tunneling patterns.

## Containment Playbook (Dry-Run)

- Draft a perimeter block for the C2 destination (firewall dry-run payload).
- Draft endpoint isolation for the beaconing host via the EDR connector (dry-run only).
- Draft identity containment for the session/user if credential theft is suspected (dry-run).
- Preserve proxy, DNS, and firewall logs; capture the originating process image before removal.

## False-Positive Checks

- Scheduled updaters, telemetry agents, and monitoring beacons with known vendors and domains are expected.
- Backup jobs with fixed schedules to approved cloud storage are business traffic — verify the destination ownership.
- CI runners polling source control at intervals are normal; confirm the process and destination are allow-listed.
