# SOC Log Analyzer

A beginner-friendly, offline Python project that parses authentication logs and flags repeated failed logins, successful logins after failures, and unknown users.

## Features
- Parses a simple Linux-style authentication log format.
- Counts failed and successful logins by IP address.
- Flags IPs with repeated failures.
- Highlights successful logins from IPs that previously generated failures.
- Writes a concise text report.

## Requirements
- Python 3.9+
- No third-party packages

## Run
```bash
python soc_log_analyzer.py --log sample_auth.log --threshold 3
```

## Sample output
```text
SOC LOG ANALYZER
Events analyzed: 11
Failed logins: 7
Successful logins: 4

[ALERT] 203.0.113.10 had 4 failed login attempts
[ALERT] Successful login from 203.0.113.10 after failed attempts
[ALERT] Successful login from 198.51.100.30 after failed attempts

Report saved to: soc_report.txt
```

## Notes
The sample log is synthetic and uses documentation-only IP addresses. This tool is an educational triage aid, not a replacement for a SIEM or incident-response process.
