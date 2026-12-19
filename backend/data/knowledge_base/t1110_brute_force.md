# MITRE T1110: SSH Brute Force

## Indicators

- Many failed SSH password or publickey attempts from one source IP in a short window.
- Repeated failures against the same account, especially `root` or a service account.
- A successful login from the same unfamiliar source after repeated failures.
- Threat intelligence showing a Tor exit node, credential-stuffing infrastructure, or a known scanner.
- Outbound connections from the target shortly after the successful login, which may indicate command-and-control or staging.

## Verification

Correlate authentication logs with source reputation, successful-login records, and outbound network activity. Treat a successful login after many failures as high risk until the account owner confirms it. Check whether the source IP is already in `checked_iocs` or `completed_checks` before repeating an ownership lookup.

## Containment Playbook

1. Isolate or tightly restrict the affected host pending forensic review.
2. Block the attacking source and any newly discovered outbound IOCs at the perimeter.
3. Disable or reset compromised credentials; rotate SSH keys, passwords, and related secrets.
4. Hunt for other successful logins from the same sources across the fleet.
5. Preserve authentication, host, and network logs; review persistence mechanisms and authorized keys.
6. Enforce MFA, fail2ban or equivalent rate limiting, and key-only SSH where feasible.
