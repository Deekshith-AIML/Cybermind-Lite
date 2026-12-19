# Evaluating Unfamiliar Logins from Corporate VPN Exits

## Why VPN Context Matters

A successful login from an unfamiliar IP is suspicious, but the same event can be legitimate when the source is a corporate VPN exit address. The important contradictory evidence is a matching VPN session for the same user, source IP, and timestamp. A corporate VPN exit reputation should weaken an account-compromise hypothesis, not automatically prove the login legitimate.

## Verification Steps

1. Confirm IP ownership/reputation once and record it as a completed check.
2. Verify a matching VPN session for the user, source IP, and login time.
3. Review MFA result, managed-device posture, and recent travel or remote-work context.
4. Confirm with the account owner when any session detail is missing or inconsistent.
5. Preserve authentication and VPN gateway logs before session records expire.

## Decision Guidance

If the IP is a corporate VPN exit and a matching VPN session exists, treat the login as likely legitimate but still verify MFA/device context. If no matching session exists, escalate as possible account compromise, restrict the account/session, and hunt for related logins.
