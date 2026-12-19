# MITRE T1083 / T1190: Path Traversal & Local File Inclusion (LFI)

## Indicators

- Requests containing `../`, `..%2f`, `....//`, `%2e%2e/`, null bytes (`%00`), or absolute paths (`/etc/passwd`, `C:\Windows\win.ini`) in file/download/template parameters.
- Responses exposing OS files, application source, configuration, or `/proc` entries.
- LFI-to-RCE chains: included uploaded files, log poisoning (`User-Agent:` lines written into included logs), or phar/wrapper abuse (`php://filter`, `file://`).
- Repeated traversal probes across many depth variants from one source.

## Triage Steps

1. Identify the parameter and decode the traversal sequence to its resolved path.
2. Determine what was read: config/secrets, source code, system files, or only harmless static files.
3. Check whether the include executed code (uploaded file, log, wrapper) rather than just reading bytes.
4. Rotate any secrets exposed (API keys, DB credentials, session signing keys).
5. Record the source IP and payload family for correlation and repetition checks.

## Containment Playbook (Dry-Run)

- Draft an edge/WAF rule blocking traversal sequences for the source (dry-run only).
- Draft a fix ticket: canonicalize paths, verify the resolved path stays inside the intended root, deny `..` and absolute paths.
- Draft credential rotation for any secrets that appeared in responses.
- Preserve web, WAF, and filesystem access logs for the probe window.

## False-Positive Checks

- Legitimate export/backup features using their own relative paths are expected behavior — verify the caller's role.
- Security scanners probing without obtaining file content are attempted-only; close if responses contained no file data.
- Normalized requests where `../` was resolved inside the allowed directory are not exploitable.
