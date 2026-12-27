#!/usr/bin/env python3
"""Detect SSH brute-force, user spraying and post-attack logins in auth logs."""
import argparse, json, re, sys
from collections import defaultdict, deque
from datetime import datetime, timedelta

PREFIX = r"^(?P<ts>\w{3}\s+\d+\s[\d:]{8})\s+\S+\s+sshd\[\d+\]:\s+"
FAIL = re.compile(PREFIX + r"Failed (?:password|publickey) for (?:invalid user )?(?P<user>\S+) from (?P<ip>[\d.]+)")
OK = re.compile(PREFIX + r"Accepted (?:password|publickey) for (?P<user>\S+) from (?P<ip>[\d.]+)")


def parse_ts(s, year):
    return datetime.strptime(f"{year} {' '.join(s.split())}", "%Y %b %d %H:%M:%S")


def detect(lines, year=2026, threshold=5, window_s=60, spray_users=3):
    win = timedelta(seconds=window_s)
    fails, users, alerts = defaultdict(deque), defaultdict(set), {}
    for line in lines:
        m = FAIL.match(line)
        if m:
            ts, ip = parse_ts(m["ts"], year), m["ip"]
            q = fails[ip]
            q.append(ts)
            while q and ts - q[0] > win:
                q.popleft()
            users[ip].add(m["user"])
            if len(q) >= threshold and ip not in alerts:
                alerts[ip] = {"ip": ip, "type": "brute_force", "first_seen": ts.isoformat(),
                              "failures_in_window": len(q), "login_after_attack": False}
            continue
        m = OK.match(line)
        if m and m["ip"] in alerts:
            alerts[m["ip"]]["login_after_attack"] = True
            alerts[m["ip"]]["account"] = m["user"]
    for ip, u in users.items():
        if len(u) < spray_users:
            continue
        if ip in alerts:
            alerts[ip]["type"] = "brute_force+user_spraying"
        else:
            alerts[ip] = {"ip": ip, "type": "user_spraying", "login_after_attack": False}
        alerts[ip]["distinct_users"] = sorted(u)
    return list(alerts.values())


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("logfile")
    p.add_argument("--year", type=int, default=datetime.now().year)
    p.add_argument("--threshold", type=int, default=5)
    p.add_argument("--window", type=int, default=60, help="seconds")
    a = p.parse_args()
    with open(a.logfile, errors="replace") as f:
        alerts = detect(f, a.year, a.threshold, a.window)
    print(json.dumps(alerts, indent=2))
    sys.exit(1 if alerts else 0)


if __name__ == "__main__":
    main()
