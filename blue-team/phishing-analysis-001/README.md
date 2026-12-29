# PHI-001 | Phishing Email Triage and Credential Exposure Response

**Lab date:** December 29, 2026 · **Scope:** synthetic, authorized offline exercise

## Objective

Practice preservation of an email artifact, inspection of header fields, identification of candidate indicators, authentication alignment analysis, incident severity selection and escalation. The exercise combines real local evidence handling with a hypothetical credential-exposure scenario.

No email was sent, no website was visited, no credentials were submitted, and no real incident, externally verified malicious indicator or containment action occurred.

## Evidence preservation

The learner created a synthetic EML file on macOS, calculated SHA-256 and inspected its headers. The [reconstructed sample](evidence/phishing-sample.eml) has the same SHA-256 as the learner's recorded output:

`ba60f35db65d2ee39476460ab5978470315625a870fcd668177aed480ec3a2e2`

- [Sanitized terminal capture](evidence/01-header-and-sha256.webp) — local command output; workstation and username masked/cropped.
- [SHA-256 manifest](evidence/SHA256SUMS.txt) — integrity of published copies.

The sample is deliberately inert; its reserved domains, documentation IP address and defanged URL are not real threat intelligence. Its authentication headers are synthetic statements, not cryptographically or independently verified results.

## Investigation findings

| Field | Observed value |
|---|---|
| Display name | Microsoft Support (simulated impersonation) |
| From | support@empresa.example |
| Recipient | financeiro@empresa.example |
| Reply-To | help@account-validation.invalid |
| Return-Path | notification@account-validation.invalid |
| Received hostname | mail.account-validation.invalid |
| Received IP | 203.0.113.45 (documentation address) |
| Message-ID | phi001-20261229@account-validation.invalid |
| Timestamp | 2026-12-29 10:00:00 UTC−03:00 / 13:00:00 UTC |
| Candidate domain | account-validation.invalid |
| Candidate URL | hxxps://account-validation[.]invalid/login |

The reported sending IP is a mail-hop indicator, not proof of the attacker's endpoint or identity. The Message-ID and artifact hash are correlation identifiers, not proofs of maliciousness. The message uses urgency, apparent trusted-brand impersonation, a separate reply address, and a credential-validation request.

### Authentication assessment

- SPF pass for the SMTP envelope sender domain.
- DKIM pass asserted for the signing domain.
- DMARC fail asserted for the visible From domain: neither reported authenticated domain aligns with it.
- A different Reply-To/Return-Path can occur legitimately. Defanging is a safe display convention, not typosquatting.
- Passing authentication does not establish benign intent. A compromised mailbox or an independently controlled domain can still be associated with phishing.
- No real SPF/DKIM/DMARC validation was possible against these synthetic headers. Do not treat arbitrary untrusted Authentication-Results as independently authoritative.

### Enrichment plan

In a real case, use approved reputation and passive intelligence tools, mail gateway telemetry, identity logs and EDR. Do not open suspicious URLs directly or upload confidential email content to public services without authorization. A zero-detection reputation result is inconclusive. No public reputation lookups were performed in this exercise because all indicators are fictional.

## SOC ticket and decision

See [SOC-2026-006](SOC-2026-006.md). The role-play introduces a finance user reporting credential submission; this detail is not derived from the EML itself. High severity (P2 as an illustrative playbook classification) and immediate escalation to IAM and Incident Response were selected; account compromise, financial fraud, data access and session theft are not established by the evidence.

## Reproduction and learning

See [commands and investigation notes](queries.md). The learner generated and inspected the lab artifact locally, extracted candidate indicators, interpreted authentication results, evaluated the hypothetical risk and drafted a ticket. AI supported the exercise design, explanation, correction and documentation.

Related: [TRIAGE-001](../soc-triage-001/README.md) · [DET-001](../detection-engineering-001/README.md)
