# IR-001 | Incident Response — Compromised Finance Identity

**Date:** December 29, 2026 · **Type:** tabletop exercise (fictional scenario)

## Objective

Practice incident severity reassessment, evidence preservation, containment, eradication, recovery, post-incident monitoring and a Tier 1 to Tier 2 handoff. This exercise extends the hypothetical credential-exposure scenario in [PHI-001](../phishing-analysis-001/README.md).

All activity and response outcomes discussed here were provided as simulated scenario facts. No real Microsoft 365 tenant, endpoint, email account, customer or incident was investigated or modified. No actual incident telemetry was collected, and no containment action was executed.

## Scenario timeline

All times are exercise-local; no timezone conversion or clock synchronization is assumed.

| Time | Provided scenario observation |
|---|---|
| 09:00 | Finance employee receives a phishing email. |
| 09:05 | Employee submits corporate credentials. |
| 09:12 | Successful authentication on an unfamiliar device. |
| 09:14 | External mail-forwarding rule created. |
| 09:16 | One forwarded message successfully delivered to the external address. |
| 09:18 | Suspicious messages sent to suppliers. |
| 09:20 | Employee states that these activities were unauthorized. |
| 09:30 | IAM reports disabling the account and revoking sessions. |

## Triage and material findings

Initial classification in PHI-001 was High for reported credential exposure. The subsequent account misuse, unauthorized forwarding and supplier communication support escalation to **Critical** in this scenario, subject to the organization's actual severity matrix and business impact.

| Finding | Status within scenario |
|---|---|
| Credential exposure | Reported by employee |
| Unauthorized account activity | Confirmed by scenario evidence and employee statement |
| Unauthorized forwarding rule | Confirmed |
| One externally forwarded message delivered | Confirmed |
| Confidential financial content transferred | Not determined; content has not been inspected |
| Supplier fraud or payment loss | Not established |
| Initial account restriction/session revocation | Reported completed by IAM |
| Full persistence removal and safe recovery | Not established |
| Incident closure | Not justified yet |

Do not infer that a delivery record establishes which sensitive information was disclosed. Likewise, a successful authentication from an unfamiliar IP or device alone does not prove compromise; correlate identity, session, actions and authorization context.

## Response recommendations

| Activity | Actions |
|---|---|
| Identification and analysis | Correlate mail, authentication, audit and user report; preserve original evidence; re-evaluate severity and scope. |
| Containment | Restrict the affected account under authorized procedures; revoke sign-in sessions and applicable tokens; coordinate application-specific session invalidation; assess other recipients and urgent supplier exposure. |
| Eradication | Preserve then remove unauthorized forwarding rules, revoke unauthorized permissions/consents and MFA methods/devices, reset credentials as appropriate; investigate other persistence. Do not delay urgent containment for exhaustive collection. |
| Recovery | Validate identity and restore access safely, confirm unauthorized configuration removed, verify relevant controls, check for recurrence, retain necessary evidence. |
| Lessons learned | Review root cause and gaps, assess affected data and recipients, coordinate authorized communications, tune controls and monitor risk. |

A 30-day review or heightened monitoring window may be a reasonable investigation choice depending on risk, retention and the response plan; it is not a universal requirement for closure. Revocation in an identity provider does not necessarily invalidate every session independently issued by downstream applications.

## Evidence plan (not executed)

- **Identity:** sign-in and audit events including subject, source IP, device, authentication and session details, timestamps and administrative changes.
- **Mailbox:** audit event for rule creation/modification, original rule configuration, destination, conditions, owner/actor and timestamps; mailbox item-access records when available.
- **Mail flow:** message trace with sender, recipients, Message-ID, timestamps and delivery disposition. Preserve relevant original messages and review actual content under authorization and privacy procedures.
- **Incident records:** employee report, IAM containment confirmation, chronology, systems scoped, action owners, findings and unresolved questions.

Use approved sources and preserve original exports with integrity records, access controls and appropriate retention. The learner did not gather these records from a real tenant.

## Handoff and result

See [SOC-2026-006 — escalation handoff](handoff.md). The learner distinguished confirmed unauthorized transfer of a message from unconfirmed disclosure of confidential content, and recognized that initial containment is not enough to close an incident.

AI assisted the scenario design, terminology, feedback and documentation; the learner independently proposed severity, response actions, evidence priorities and final conclusions. This is an analytical tabletop case, not operational experience or a claim of real incident remediation.

## References

- [NIST SP 800-61 Rev. 3 — incident response recommendations](https://csrc.nist.gov/pubs/sp/800/61/r3/final)
- [Microsoft Entra — revoke user access in an emergency](https://learn.microsoft.com/en-us/entra/identity/users/users-revoke-access)
- [Microsoft Purview — identify who modified mailbox rules](https://learn.microsoft.com/en-us/purview/audit-log-identify-mailbox-rules)
