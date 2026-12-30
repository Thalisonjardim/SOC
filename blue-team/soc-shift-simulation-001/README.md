# SIM-001 | Integrated SOC Tier 1 Shift Simulation

**Dates:** December 29–30, 2026 · **Scope:** synthetic tabletop exercise

## Objective

Prioritize a queue of four alerts, request relevant evidence independently, correlate identity and process telemetry, distinguish authorized activity from confirmed misuse, document decisions and escalate within Tier 1 responsibilities.

All assets, addresses, logs, ticket IDs, timestamps, users and operational outcomes in this case are fictional exercise inputs. No real production investigation, ticket change, containment or external reputation check was performed. Earlier hands-on laboratories informed the learner's analysis.

## Queue and disposition

Initial learner priority: ALT-002 → ALT-003 → ALT-001 → ALT-004. Severity was initially Critical, Critical, Medium and Low respectively and reassessed as evidence arrived. Rule levels do not determine business severity by themselves.

| Alert | Asset / criticality | Rule / level | Final disposition | Severity | Status |
|---|---|---|---|---|---|
| ALT-002 | WIN-PROD-01 / High | Windows Event ID 1102 / 12 (simulated) | True Positive — log clearing, suspicious; intent unconfirmed | High | Escalated, open |
| ALT-003 | FIN-DIR-01 / High | 92004 / 4 | True Positive — Benign | Low | Closed |
| ALT-001 | LIN-PROD-02 / High | SSH failures / 10 (simulated) | True Positive — Malicious, unauthorized account access | High | Escalated, open |
| ALT-004 | HR-WS-07 / Medium | 92039 / 3 | True Positive — Benign | Low | Closed |

See [case-by-case decisions and handoffs](decisions.md). Escalation and closure are simulated analyst dispositions, not live actions.

## Investigation method

- Establish asset, user, source, time window, alerting rule and business criticality.
- Request source records and compare authentication/session identifiers, PID/ProcessGuid/ParentProcessGuid and relevant timestamps.
- Validate context with authorized owner or support records; investigate scope through approved telemetry.
- Differentiate confirmed actions from inferred intent, compromise, privilege escalation and data exposure.
- Communicate clear findings, uncertainty, recommended next action and ownership. Escalate urgent cases promptly and preserve evidence without inappropriate unilateral changes.

## Learning outcomes

The learner independently prioritized the queue, requested authentication and process-tree evidence, distinguished observed behaviors from malicious intent, reduced the severity of a corroborated support activity, identified unauthorized SSH access, and proposed proportionate escalation. The final Wazuh SCA case reinforced that a directory or a known tool is not sufficient to close an alert; verify process ancestry, scan timing, policy and authorization.

Areas for further practice: session correlation fields, independent PowerShell queries, ATT&CK lookup, precise technical terminology, evidence-driven severity and concise ticket writing. AI played the role of the simulated SIEM and internal teams, provided feedback, and assisted documentation. The learner supplied the investigation questions and decisions.

Related practical cases: [SIEM-001](../siem-001/README.md), [TRIAGE-001](../soc-triage-001/README.md), [DET-001](../detection-engineering-001/README.md), [IR-001](../incident-response-001/README.md).
