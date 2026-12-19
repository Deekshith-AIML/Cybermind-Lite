# MITRE T1059: OS Command Injection / Remote Code Execution

## Indicators

- User input concatenated into shell commands: `;`, `&&`, `|`, `` ` ``, `$(...)`, newlines, or `%0a` in file-name, ping, convert, backup, or callback parameters.
- Command fragments in logs: `curl`, `wget`, `nc`, `bash -i`, `powershell -enc`, base64 blobs, or `/bin/sh` inside application command lines.
- Child processes spawned by the web service (e.g., `www-data` running `/bin/bash`, `sh -c`, unexpected `whoami`, `id`, `uname`).
- Webshell artifacts (`cmd.jsp`, `shell.php`), modified system binaries, or new scheduled tasks after the request.

## Triage Steps

1. Pinpoint the parameter and request that produced the command execution.
2. Confirm execution from process auditing, application logs, or EDR telemetry (parent/child process tree).
3. Scope persistence: scheduled tasks, startup items, new users, SSH keys, modified systemd units.
4. Identify the service account privilege level and reachable internal hosts.
5. Extract IOCs (payload hashes, outbound IPs, dropped files) for the correlation loop.

## Containment Playbook (Dry-Run)

- Draft endpoint isolation for the affected host via the EDR connector (dry-run payload only).
- Draft a block for the attacker source IP at the perimeter (firewall dry-run).
- Draft a patch ticket: parameterized/allow-listed argument handling, avoid shell invocation, least-privilege service accounts.
- Preserve process, host, and network logs; capture disk image before remediation.

## False-Positive Checks

- Administrative automation that runs fixed, signed commands with no user-controlled interpolation is expected.
- CI/CD build agents invoking shell by design should be allow-listed by parent process and identity.
- Payloads that never reached a shell (blocked input, safe templating) are attempted-only; close if no child process evidence exists.
