# EPS-002 | Reproduction notes

Use only on systems you own or are authorized to investigate. The date, interface, service, account, paths, and identifiers are specific to this lab; adjust them for your environment. Read restricted logs using approved access.

## Validate the service and log availability

```bash
ip -br addr
date -Iseconds
systemctl is-active ssh
ls -lh /var/log/auth.log
journalctl -u ssh -n 10 --no-pager
```

- `systemctl` manages and queries service state.
- `journalctl` queries journal records; `-u ssh` limits the query to the SSH unit.
- `-n 10` selects the latest ten entries. `--no-pager` prints directly.
- A permission warning or missing log file is a visibility limitation, not proof of no activity.

## Constrain the investigation window

```bash
journalctl -u ssh \
  --since "2026-12-28 09:55:00" \
  --until "2026-12-28 10:00:00" \
  -o short-iso --no-pager
```

The two date arguments constrain the query in local time; `-o short-iso` includes the date, time and UTC offset. The observed offset was UTC−03:00.

## Correlate with auth.log

```bash
grep -E 'sshd\[(637|649)\]' /var/log/auth.log
```

The extended regex matches either PID inside literal square brackets. PIDs can be reused; verify the date, host, messages, source IP and port in the matching records. Logs can be rotated or stored differently on other distributions. The two logs can include the same underlying event; do not double count matches. In this lab the auth.log timestamps retain fractional seconds.

## Aggregate authentication outcomes

```bash
journalctl -u ssh \
  --since "2026-12-28 09:55:00" \
  --until "2026-12-28 10:00:00" \
  -o cat --no-pager |
awk '/^Failed password / || /^Accepted password / {
    for(i=1;i<NF;i++)
        if($i=="from") print $1, $(i+1)
}' | sort | uniq -c | sort -nr
```

- `-o cat` outputs the message text without the journal timestamp/prefix.
- `awk` matches two case-sensitive message prefixes; its loop finds the IP field following the token `from`. The first column indicates the outcome.
- `sort` puts identical outcome/IP lines together.
- `uniq -c` counts adjacent identical lines.
- `sort -nr` orders counts numerically, descending.

Observed output:

```text
3 Failed 192.168.56.1
1 Accepted 192.168.56.1
```

This parser applies to the observed OpenSSH message format. For other formats, validate the field extraction before relying on counts. Use structured fields and tested parsers where available.
