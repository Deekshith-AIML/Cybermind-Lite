# MITRE T1190: SQL Injection

## Indicators

- HTTP requests containing SQL metacharacters, `OR '1'='1`, `UNION SELECT`, comments, or stacked-query fragments.
- Scanner user agents such as sqlmap, repeated probing of search/detail parameters, and WAF 400 blocks.
- Suspicious scanner reputation for the source IP or repeated requests across several endpoints.
- Application errors exposing SQL syntax, database names, or authentication queries.

## Verification

Inspect WAF and application logs to identify the vulnerable parameter and whether requests were blocked or reached the database. Review database audit logs for successful UNION output, authentication bypass, or data exfiltration. Confirm whether the source is already checked before repeating reputation lookups.

## Containment Playbook

1. Block or rate-limit the scanner source at the edge or WAF.
2. Patch vulnerable request handling with parameterized queries or prepared statements.
3. Review WAF rules and logs for successful payloads and related paths.
4. Apply least-privilege database accounts and remove detailed SQL errors from responses.
5. Hunt for other requests from the source and monitor for data-access anomalies.
6. Preserve web, application, and database logs for follow-up analysis.
