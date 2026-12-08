#!/usr/bin/env python3
"""SSH auth-log triage: rank failing source IPs and flag likely brute force.

Usage:
    python3 triage.py sample_auth.log --threshold 5
"""
import argparse
import re
from collections import Counter, defaultdict

IP = r"(?P<ip>\d{1,3}(?:\.\d{1,3}){3})"
FAILED_RE = re.compile(r"Failed password for (?:invalid user )?(?P<user>\S+) from " + IP)
ACCEPTED_RE = re.compile(r"Accepted (?:password|publickey) for (?P<user>\S+) from " + IP)


def parse(path):
    failed = Counter()
    users = defaultdict(set)
    accepted = []
    with open(path, errors="replace") as fh:
        for line in fh:
            m = FAILED_RE.search(line)
            if m:
                failed[m["ip"]] += 1
                users[m["ip"]].add(m["user"])
                continue
            m = ACCEPTED_RE.search(line)
            if m:
                accepted.append((m["user"], m["ip"]))
    return failed, users, accepted


def main():
    ap = argparse.ArgumentParser(description="SSH auth-log triage")
    ap.add_argument("logfile")
    ap.add_argument("--threshold", type=int, default=5,
                    help="failed logins from one IP before it is flagged (default 5)")
    args = ap.parse_args()

    failed, users, accepted = parse(args.logfile)
    accepted_ips = {ip for _, ip in accepted}

    print(f"Total failed logins: {sum(failed.values())} from {len(failed)} IP(s)\n")
    print(f"{'IP':<16}{'FAILS':>6}  {'USERS TRIED':<28}FLAG")
    for ip, count in failed.most_common():
        flag = ""
        if count >= args.threshold:
            flag = "BRUTE-FORCE?"
        if count >= args.threshold and ip in accepted_ips:
            flag = "ESCALATE: success after failures"
        tried = ",".join(sorted(users[ip]))[:26]
        print(f"{ip:<16}{count:>6}  {tried:<28}{flag}")


if __name__ == "__main__":
    main()
