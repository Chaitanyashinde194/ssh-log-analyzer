"""Detect SSH brute-force attempts in a Linux auth.log.

Usage:
    python analyzer.py samples/auth.log
    python analyzer.py /var/log/auth.log --threshold 10 --window 5 --json report.json
"""
import argparse
import json
import re
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timedelta

FAILED = re.compile(
    r"^(?P<ts>\w{3}\s+\d+\s[\d:]{8}).*sshd\[\d+\]: Failed password for "
    r"(?:invalid user )?(?P<user>\S+) from (?P<ip>[\d.a-fA-F:]+)"
)
ACCEPTED = re.compile(
    r"^(?P<ts>\w{3}\s+\d+\s[\d:]{8}).*sshd\[\d+\]: Accepted \S+ for "
    r"(?P<user>\S+) from (?P<ip>[\d.a-fA-F:]+)"
)
INVALID = re.compile(r"sshd\[\d+\]: Invalid user (?P<user>\S+) from (?P<ip>[\d.a-fA-F:]+)")


@dataclass
class IpStats:
    failures: list = field(default_factory=list)  # datetimes
    users: Counter = field(default_factory=Counter)
    successes: list = field(default_factory=list)  # (datetime, user)


def parse_ts(ts: str, year: int) -> datetime:
    return datetime.strptime(f"{year} {' '.join(ts.split())}", "%Y %b %d %H:%M:%S")


def parse(lines, year: int | None = None) -> dict[str, IpStats]:
    year = year or datetime.now().year
    stats: dict[str, IpStats] = defaultdict(IpStats)
    for line in lines:
        if m := FAILED.search(line):
            s = stats[m["ip"]]
            s.failures.append(parse_ts(m["ts"], year))
            s.users[m["user"]] += 1
        elif m := ACCEPTED.search(line):
            stats[m["ip"]].successes.append((parse_ts(m["ts"], year), m["user"]))
    return stats


def max_burst(times: list[datetime], window: timedelta) -> int:
    """Largest number of failures inside any sliding time window."""
    times = sorted(times)
    best, lo = 0, 0
    for hi, t in enumerate(times):
        while t - times[lo] > window:
            lo += 1
        best = max(best, hi - lo + 1)
    return best


def analyze(stats: dict[str, IpStats], threshold: int, window_min: int) -> list[dict]:
    window = timedelta(minutes=window_min)
    findings = []
    for ip, s in stats.items():
        burst = max_burst(s.failures, window)
        if burst < threshold:
            continue
        last_fail = max(s.failures)
        compromised = [u for t, u in s.successes if t >= min(s.failures)]
        findings.append({
            "ip": ip,
            "failed_attempts": len(s.failures),
            "max_burst": burst,
            "usernames_tried": len(s.users),
            "top_users": [u for u, _ in s.users.most_common(5)],
            "last_seen": last_fail.strftime("%b %d %H:%M:%S"),
            "severity": "CRITICAL" if compromised else ("HIGH" if burst >= threshold * 3 else "MEDIUM"),
            "successful_login_after_attack": compromised,
        })
    order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2}
    return sorted(findings, key=lambda f: (order[f["severity"]], -f["failed_attempts"]))


def main() -> None:
    ap = argparse.ArgumentParser(description="SSH brute-force detector for auth.log")
    ap.add_argument("logfile")
    ap.add_argument("--threshold", type=int, default=5, help="failures within window to flag (default 5)")
    ap.add_argument("--window", type=int, default=10, help="window size in minutes (default 10)")
    ap.add_argument("--json", metavar="FILE", help="also write findings as JSON")
    args = ap.parse_args()

    with open(args.logfile, encoding="utf-8", errors="replace") as fh:
        stats = parse(fh)
    findings = analyze(stats, args.threshold, args.window)

    total_fail = sum(len(s.failures) for s in stats.values())
    print(f"[*] {len(stats)} source IPs, {total_fail} failed logins")
    print(f"[*] rule: >= {args.threshold} failures within {args.window} min\n")
    if not findings:
        print("[+] no brute-force activity detected")
    for f in findings:
        print(f"[{f['severity']:<8}] {f['ip']:<16} {f['failed_attempts']:>4} fails "
              f"(burst {f['max_burst']}), {f['usernames_tried']} users: {', '.join(f['top_users'])}")
        for u in f["successful_login_after_attack"]:
            print(f"           !!! successful login as '{u}' after failures - investigate")

    if args.json:
        with open(args.json, "w", encoding="utf-8") as out:
            json.dump(findings, out, indent=2)
        print(f"\n[*] JSON report written to {args.json}")


if __name__ == "__main__":
    main()
