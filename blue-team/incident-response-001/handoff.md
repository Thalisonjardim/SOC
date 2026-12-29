# SOC-2026-006 | Tier 1 → IAM / Incident Response / Tier 2

**Tabletop exercise — simulated handoff only**

- **Affected identity:** fictional finance employee, financeiro@empresa.example.
- **Classification:** simulated confirmed Account Takeover / suspected BEC.
- **Severity:** Critical, based on the exercise's account misuse and financial exposure; actual classification follows the organizational playbook.
- **Status:** Open — escalated; initial containment reported.
- **Summary:** The employee reported submitting credentials to a phishing page. Subsequent unauthorized authentication, external forwarding-rule creation, confirmed delivery of one forwarded email, and suspicious supplier communications were provided as scenario facts.
- **Actions confirmed in the scenario:** IAM reported disabling the account and revoking sessions at 09:30. The extent of application-specific session invalidation remains unverified.
- **Impact:** unauthorized account activity and one externally delivered message. Confidential financial disclosure, additional impacted identities, fraudulent payments and other data access remain unconfirmed.

## Outstanding work and owners

| Owner | Next action |
|---|---|
| IAM | Validate access restriction, token/session revocation and identity recovery; review unauthorized devices, MFA methods and permissions. |
| Incident Response / Tier 2 | Preserve mailbox rule and relevant audit records, establish scope, remove unauthorized persistence, verify delivery and examine the forwarded message under authorized procedures. |
| Security / mail operations | Scope affected recipients and messages; quarantine or restrict malicious artifacts under approved procedures. |
| Incident lead / authorized communications | Assess supplier exposure, coordinate communications and regulatory/privacy review as applicable. |

## Suggested closure gates

- Containment validated and unauthorized persistence removed.
- Recovery approved and legitimate access restored safely.
- Scope, impact and key uncertainties documented.
- Appropriate heightened monitoring completed or transferred to ongoing ownership.
- Findings, timeline and outstanding risks documented and approved by the incident owner.

No real evidence exports, administrative actions, notifications or ticket status changes were performed.
