# False Positive Triage for Internal Admin Automation

## Benign Indicators

- Source is an internal or private IP owned by the organization.
- Activity comes from a known scheduled admin script, backup job, or jump host.
- Only a small number of auth failures occur, explained by key rotation or a pending credential update.
- A later successful login uses an approved public key or managed service account.
- No unexpected outbound connections, persistence, or privilege escalation evidence exists.

## Verification Guidelines

1. Confirm the source, account, and schedule with the service owner or change record.
2. Verify that the successful authentication method is approved for the automation.
3. Check that job output and destination activity match the expected function.
4. Record completed ownership and session checks so they are not repeated.

## Safe Resolution

Close as a false positive only after owner verification. Document the approved automation, tune detection rules for the known internal source and schedule, and monitor for pattern changes such as new accounts, unusual hours, or outbound traffic.
