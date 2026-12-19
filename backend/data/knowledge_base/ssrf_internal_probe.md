# MITRE T1190 / T1552: Server-Side Request Forgery (SSRF) Internal Probe

## Indicators

- Application requests containing internal targets: `127.0.0.1`, `localhost`, `169.254.169.254` (cloud metadata), `10.0.0.0/8`, `[::1]`, or internal hostnames in URL/webhook/proxy parameters.
- Classic payloads: `curl http://169.254.169.254/latest/meta-data/`, `file:///etc/passwd`, `dict://`, `gopher://`, or redirect chains to internal addresses.
- Unexpected outbound connections from the application server to link-local or RFC1918 ranges.
- Response timing differences or verbose errors that reveal internal service banners.

## Triage Steps

1. Identify the input that drives the server-side fetch (URL, webhook, import, image proxy, PDF renderer).
2. Determine whether the server actually issued the request (egress logs, WAF, connection logs).
3. Check which internal ranges were reached and whether credentials/metadata were returned in the response.
4. Review the source IP reputation and repeat attempts across parameters.
5. Assess blast radius: which internal services are reachable from the application identity.

## Containment Playbook (Dry-Run)

- Draft an egress allow-list rule for the application identity (dry-run: no live firewall change).
- Draft a fix ticket: validate/normalize URLs, deny private and link-local ranges, disable redirects to internal targets.
- If metadata access was possible, draft credential rotation for the instance role/access keys.
- Preserve application, proxy, and DNS logs for the probe window.

## False-Positive Checks

- Requests to public partner endpoints or documented public APIs are not SSRF.
- Health checks and monitoring probes originating from the platform itself are expected traffic.
- A blocked attempt (WAF 4xx with no egress) is attempted-SSRF only — close after confirming no internal connection occurred.
