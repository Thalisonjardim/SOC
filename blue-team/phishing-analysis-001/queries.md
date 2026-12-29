# PHI-001 — Local evidence handling

Performed on macOS:

```bash
shasum -a 256 phishing-sample.eml
sed -n '1,/^$/p' phishing-sample.eml
```

The first command computes a fingerprint; the second prints headers until the first blank line. The learner supplied the recorded output and screenshot. The reconstructed EML matches the recorded hash.

Suggested extraction command (not independently captured in the screenshot):

```bash
grep -Ei '^(From|Reply-To|Return-Path|Received|Message-ID):|^hxxps://' phishing-sample.eml
```

This extracts selected fields and the defanged URL for this specific sample. More complex mail requires a MIME-aware parser and folded-header handling.

For the hypothetical enterprise incident: identify the affected identity, obtain the original message from an authorized source, preserve its digest, search mail-delivery and interaction logs, review identity sign-in and audit logs, scope other recipients, and document escalation. Real reputation enrichment is not part of this synthetic exercise.
