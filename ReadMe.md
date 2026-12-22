# SSH Brute-Force Detector

A small project that finds repeated failed SSH logins in a Linux authentication
log, using a Python script and a YARA rule.

## Files

| File | Purpose |
|---|---|
| `detector.py` | Counts failed logins per source IP and flags IPs with 5 or more |
| `ssh-bruteforce-detector.yar` | YARA rule that matches a log with 5 or more failed logins |
| `sample_auth.log` | Made-up log data using documentation IP ranges |

## Python detector

Needs Python 3.6+ and no extra packages.

    python detector.py

It prints a summary and creates `flagged_ips.csv` and `summary.txt`.

Result on the sample log: 8 failed logins from 2 IPs. Only `203.0.113.5`
(6 failures) is flagged.

## YARA rule

Needs the YARA command-line tool. On Windows:

    .\yara64.exe -m -s ssh-bruteforce-detector.yar sample_auth.log

The rule matches the sample log and lists all 8 failed logins. It counts
failures across the whole file, not per IP.

## Limitations

- No time window: failures are counted across the whole file.
- Only "Failed password" lines are counted.
- The script does not detect password spraying spread across many IPs.
- The YARA pattern matches IPv4 addresses only.
