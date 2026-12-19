# MITRE T1041 / T1048: Data Exfiltration Over C2 or Web

## Indicators

- Large or steadily growing outbound transfers to one external destination, especially outside business hours or from a server that never sends such volume.
- Uploads to file-sharing, paste, webhook, or cloud-storage domains from hosts that do not normally use them.
- Archive creation followed by transfer (`tar`, `zip`, `7z`, `rar` with predictable names), or chunked reads then outbound writes.
- DNS/ICMP/tunneling channels carrying unusual query lengths or record sizes; encoding patterns (base64 blobs in headers/URIs).

## Triage Steps

1. Quantify the transfer: volume, destination, protocol, process, and account involved.
2. Identify the data class (PII, source code, credentials, DB dumps) from file names, queries, or egress content where available.
3. Determine the entry point: how did the actor gain access (credential, exploit, malware)?
4. Check for staging artifacts (archives, temp directories) and repeat transfers to other destinations.
5. Assess persistence: does the channel continue, and is the account/endpoint still compromised?

## Containment Playbook (Dry-Run)

- Draft a perimeter block for the exfil destination (firewall dry-run payload).
- Draft endpoint isolation for the source host via the EDR connector (dry-run only).
- Draft identity containment: revoke sessions and rotate credentials for the involved account (dry-run).
- Draft egress controls: restrict bulk uploads to approved destinations, enable DLP rules.
- Preserve proxy, DNS, firewall, and host logs; capture disk artifacts before remediation.

## False-Positive Checks

- Approved backup jobs, DR replication, and CI artifact uploads to known destinations are expected.
- Video conferencing, software updates, and telemetry produce large flows — verify process and destination ownership.
- One-off user uploads to sanctioned collaboration tools during working hours are business activity; confirm with the data owner before closing.
