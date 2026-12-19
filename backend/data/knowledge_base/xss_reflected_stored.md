# MITRE T1059.007: Cross-Site Scripting (Reflected & Stored)

## Indicators

- Request parameters containing `<script>`, `javascript:`, `onerror=`, `onload=`, `<img src=x onerror=...>`, or HTML/JS breakout sequences in search, comment, profile, or URL fields.
- Reflected XSS: attacker-controlled input echoed back into the response body, headers, or a redirect URL without encoding.
- Stored XSS: malicious markup persisted in a comment, message, username, or ticket field and served to other users.
- WAF or application alerts for XSS signature matches, and repeated probes from one source across multiple parameters.

## Triage Steps

1. Locate the exact parameter and request that carried the payload; save the raw request/response pair.
2. Determine reflection vs. storage: is the payload echoed immediately, or persisted and served later?
3. Check scope: which users/roles can view the injected content, and did anyone else receive it?
4. Review source IP reputation and whether the same source probed other parameters or endpoints.
5. Confirm whether the payload executed in a browser context (session theft, cookie access, DOM change).

## Containment Playbook (Dry-Run)

- Draft an edge/WAF rule to block the payload pattern from the offending source (dry-run only).
- Draft a content-sanitization ticket: output-encode the vulnerable parameter (context-aware escaping, CSP headers).
- If stored, draft a purge job for the affected records and force session rotation for exposed users.
- Preserve web, proxy, and application logs for the injection window.

## False-Positive Checks

- Payloads reflected only inside a JSON/JS string that is properly escaped are not exploitable.
- Self-XSS requiring paste-by-victim with no persistence and no privileged viewer is low risk.
- Scanner noise (auto-probes that never reached a rendering template) can be closed after confirming no stored copy exists.
