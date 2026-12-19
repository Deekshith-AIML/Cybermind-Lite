# MITRE T1068 / T1548: Privilege Escalation

## Indicators

- Exploitation artifacts for known CVEs (sudo, kernel, driver, container escape) followed by `sudo -l`, SUID discovery, or capability enumeration.
- New SUID/SGID binaries, world-writable system paths, or modified `sudoers`/`/etc/passwd` entries.
- Tokens and credentials reused at higher privilege: `runas`, stolen service accounts, container host mounts, IAM role assumption.
- Security tool tampering: disabled auditd/EDR agents, cleared logs, or altered cron/systemd persistence owned by a privileged user.

## Triage Steps

1. Establish the pre-escalation and post-escalation identities (who/what gained privilege and when).
2. Identify the vector: known CVE exploitation, misconfiguration (Sudo Baron-Samedit style), credential reuse, or container escape.
3. Enumerate actions taken with the elevated rights (file changes, account creation, persistence).
4. Determine blast radius: which hosts and data the elevated identity can reach.
5. Capture artifacts (binary hashes, commands, logon events) for the correlation loop.

## Containment Playbook (Dry-Run)

- Draft endpoint isolation for the affected host via the EDR connector (dry-run payload only).
- Draft identity containment: revoke sessions and force MFA reset for the escalated account (dry-run).
- Draft hardening tickets: remove unnecessary SUID bits, patch the CVE, tighten sudoers, rotate the exposed credentials.
- Preserve auth, process, and privilege-use logs before remediation.

## False-Positive Checks

- Approved administrative changes by a known admin (documented change ticket, expected window) are not escalation.
- Package managers and installers creating SUID binaries during sanctioned maintenance are expected.
- Red-team/pentest activity with an agreed scope and schedule should be classified as authorized testing.
