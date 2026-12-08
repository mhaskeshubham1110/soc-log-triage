# SOC Log Triage

[![Triage smoke test](https://github.com/mhaskeshubham1110/soc-log-triage/actions/workflows/test.yml/badge.svg)](https://github.com/mhaskeshubham1110/soc-log-triage/actions/workflows/test.yml)

A small Python script that triages SSH authentication logs the way an analyst would on first look: count failed logins per source IP, show which usernames were tried, and flag likely brute force.

Standard library only. Python 3.8+.

## Usage

```bash
python3 triage.py sample_auth.log --threshold 5
```

`--threshold` is the number of failed logins from one IP before it is flagged (default 5).

## Example output

Run against the included synthetic log (documentation IP ranges, not real traffic):

```
Total failed logins: 8 from 2 IP(s)

IP               FAILS  USERS TRIED                 FLAG
203.0.113.45         6  admin,root,test             ESCALATE: success after failures
198.51.100.7         2  alice
```

## How it flags

- **BRUTE-FORCE?** when an IP reaches the failure threshold.
- **ESCALATE** when an IP at or above the threshold also has a successful login, the pattern that suggests a guessed credential worked.
- An IP with a couple of failures followed by a success (a typo) is not flagged, to keep false positives down.

## Tests

A GitHub Action runs the script on the sample log on every push and checks that the brute-force IP is escalated and the typo-only IP is not.

## Limitations

- Parses the standard OpenSSH Failed password and Accepted lines only.
- Counts are not time-windowed, so a slow attack spread over weeks looks the same as a burst.
- IPv4 only.

Ideas for next steps: time-window the counts, add IPv6, output JSON for a SIEM, and enrich IPs with threat intelligence.

## License

MIT
