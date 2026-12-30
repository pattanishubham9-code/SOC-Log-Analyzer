#!/usr/bin/env python3
"""Offline authentication-log analyzer for SOC learning."""
import argparse
import re
from collections import Counter, defaultdict
from pathlib import Path

IP_RE = re.compile(r"\bfrom\s+((?:\d{1,3}\.){3}\d{1,3})\b")
FAIL_RE = re.compile(r"Failed password", re.IGNORECASE)
SUCCESS_RE = re.compile(r"Accepted password", re.IGNORECASE)

def analyze(path: Path, threshold: int):
    failed, successful = Counter(), Counter()
    total = 0
    for line in path.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        total += 1
        match = IP_RE.search(line)
        if not match:
            continue
        ip = match.group(1)
        if FAIL_RE.search(line):
            failed[ip] += 1
        elif SUCCESS_RE.search(line):
            successful[ip] += 1
    alerts = []
    for ip, count in failed.items():
        if count >= threshold:
            alerts.append(f"[ALERT] {ip} had {count} failed login attempts")
        if successful[ip] and count:
            alerts.append(f"[ALERT] Successful login from {ip} after failed attempts")
    return total, failed, successful, alerts

def main():
    parser = argparse.ArgumentParser(description="Analyze SSH authentication logs offline.")
    parser.add_argument("--log", default="sample_auth.log", help="Path to log file")
    parser.add_argument("--threshold", type=int, default=3, help="Failed-login alert threshold")
    args = parser.parse_args()
    if args.threshold < 1:
        parser.error("--threshold must be at least 1")
    path = Path(args.log)
    if not path.is_file():
        parser.error(f"Log file not found: {path}")
    total, failed, successful, alerts = analyze(path, args.threshold)
    lines = [
        "SOC LOG ANALYZER",
        f"Events analyzed: {total}",
        f"Failed logins: {sum(failed.values())}",
        f"Successful logins: {sum(successful.values())}",
        "",
    ]
    lines.extend(alerts or ["No alerts triggered."])
    report = "\n".join(lines) + "\n"
    print(report, end="")
    Path("soc_report.txt").write_text(report, encoding="utf-8")
    print("Report saved to: soc_report.txt")

if __name__ == "__main__":
    main()
