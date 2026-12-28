# EPS-002 | Linux SSH Authentication Log Analysis and SOC Triage

**Scope:** authorized, isolated Blue Team laboratory | **Date:** December 28, 2026.

## Executive summary

Following [EPS-001 — Windows Endpoint Telemetry](../endpoint-security-001/README.md), I investigated SSH authentication events on a Debian server. I validated the log sources, reconstructed a short authentication timeline, correlated the journal with the authentication log and aggregated failures and successes by source IP.

The observed sequence resembled a possible brute-force alert: three failed password attempts for a nonexistent account, followed by a successful authentication for a different valid account from the same private IP. I confirmed that these were my own legitimate attempts while connecting to the lab. The evidence supports benign activity, not a confirmed brute-force attack or compromise.

## Environment

| Component | Role |
|---|---|
| Debian VM (192.168.56.101) | SSH server and monitored endpoint |
| Ubuntu host (192.168.56.1) | Observed authentication source |
| VirtualBox host-only network | Authorized isolated lab subnet |
| OpenSSH, PAM, systemd journal | Authentication and session telemetry |
| systemctl, journalctl, grep, awk, sort, uniq | Validation, filtering and aggregation |

Both systems are under my control. Private lab IPs are retained for reproducibility; host and account names are masked in public evidence.

## 1. Verify telemetry availability

I verified that the SSH service was active with `systemctl is-active ssh` and that `/var/log/auth.log` existed with restricted permissions. My initial unprivileged journal query showed a visibility warning and no entries. With authorized root access, the same service query returned authentication records. This demonstrates why missing events should not be interpreted as absence of activity before checking permissions, collection and retention.

I used a five-minute window (09:55:00–10:00:00 local time, UTC−03:00) to capture the complete sequence observed during the connection attempts.

![SSH journal filtered to the investigation window](evidence/01-journal-window.webp)

## 2. Correlate authentication events

I filtered the authentication log for SSH daemon PIDs 637 and 649, then compared the timestamps, source IP, source ports and event messages against the journal. The 13 matching records in each source describe the same observed events; counting both independently would inflate the result.

![Matching SSH records from auth.log](evidence/02-auth-log.webp)

| Local time (UTC−03:00) | Event | sshd PID | Source port |
|---|---|---:|---:|
| 09:57:14.849768 | Invalid username | 637 | 52060 |
| 09:57:23.021864 | Failed password | 637 | 52060 |
| 09:57:31.712360 | Failed password | 637 | 52060 |
| 09:58:01.953346 | Failed password | 637 | 52060 |
| 09:58:03.334810 | Connection closed before authentication | 637 | 52060 |
| 09:58:17.542617 | Accepted password for a valid, different account | 649 | 37442 |
| 09:58:17.543540 | Session opened | 649 | 37442 |

All observed authentication attempts used source IP 192.168.56.1. Different PIDs and ephemeral source ports distinguish the two SSH connections in this time window. They do not establish the original client behind a jump host or the identity of a person. The interval between the last failure and successful authentication was approximately **15.59 seconds**.

PAM diagnostics, including the failure summary, do not represent additional independent password attempts in the aggregation. A privileged session-opening process (uid=0) does not mean the authenticated account was root.

## 3. Aggregate authentication outcomes

I used `journalctl -o cat` to select the event messages, extracted the outcome and source IP with `awk`, and grouped identical records using `sort | uniq -c | sort -nr`.

![Aggregated SSH authentication outcomes](evidence/03-auth-aggregation.webp)

| Source IP | Authentication failures | Successful authentications |
|---|---:|---:|
| 192.168.56.1 | 3 | 1 |

These counts refer specifically to explicit Failed password and Accepted password messages in the selected window. They do not represent unique users or necessarily distinct TCP connections.

Reproducible commands and their interpretation are available in [queries.md](queries.md).

## 4. SOC Tier 1 triage

| Field | Finding |
|---|---|
| Case reference | SOC-2026-003 (simulated ticket, not a SIEM-generated alert) |
| Initial hypothesis | Possible SSH brute force / suspicious authentication sequence |
| Provisional severity | Medium, pending contextual validation |
| Affected service | SSH, TCP/22 on the Debian lab endpoint |
| Evidence | Three failed password attempts, one successful authentication for a different account, one session opened |
| Enrichment | Confirmed operator ownership and authorized lab context |
| Final disposition | Benign activity — documented closure |

In a production SOC, I would verify asset ownership, account privileges, source reputation and inventory, approved work, baseline, activity after login and other authentication records. A confirmed unauthorized administrative login with suspicious follow-on activity would require prompt escalation under the applicable playbook. Severity depends on impact, asset criticality, evidence and urgency, not only the number of attempts.

The successful login occurred in a separate connection and used a different account. Repeated failures followed by success from the same address warrant context, but do not by themselves prove successful password guessing. Legitimate activity can be automated, and malicious attempts can also be slow or distributed.

## Limitations and AI-assisted workflow

I executed the queries on the authorized lab systems and supplied the resulting terminal output and screenshots. AI supported query explanation, interpretation and documentation. The findings were checked against the original evidence supplied by me. No automated password-guessing tool was used or demonstrated. This case does not measure detection accuracy, establish a production threshold or prove absence of other activity outside the selected window.

The public images are sanitized derivatives of the original screenshots: host and account identifiers (including the session user UID where displayed) are obscured with opaque masks, metadata is removed, and timestamps, private IPs, outcomes, PIDs and ports remain visible. The [SHA-256 manifest](evidence/SHA256SUMS.txt) identifies the published derivatives, not the unredacted originals.
