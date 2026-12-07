# CodeNova Task 4 - Authentication Log Analyzer

## Overview
A Python-based security log analyzer that examines authentication logs and identifies suspicious failed login activity.

## Features
- Parses SSH authentication log entries.
- Counts failed login attempts by IP address.
- Counts failed login attempts by username.
- Detects rapid failed login attempts from the same IP.
- Detects failed login attempts during off-hours.
- Generates a security incident report.
- Saves the report to `incident_report.txt`.

## Technologies Used
- Python 3
- Regular expressions
- `collections.defaultdict`
- `datetime`

## Project Files
- `main.py` - Main log analysis program.
- `auth.log` - Synthetic authentication log sample.
- `incident_report.txt` - Generated security report.

## Detection Rules
- **Rapid attempts:** 3 or more failed logins from the same IP within 5 minutes.
- **Off-hours:** Failed logins before 06:00 or at/after 22:00.

## How to Run
1. Install Python 3.
2. Open the project folder in VS Code.
3. Open the terminal in the project folder.
4. Run:

```bash
python main.py
```

The program displays the report and saves it as `incident_report.txt`.

## Sample Findings
The included synthetic log sample identifies:
- 4 failed attempts from `192.168.1.15`, flagged for rapid attempts.
- 3 failed attempts for username `admin`.
- An off-hours failed login from `10.0.0.8` at `02:10:05`.

## Ethical Use
This project uses synthetic sample logs for educational purposes. Analyze only logs you are authorized to access. Avoid sharing real usernames, IP addresses, credentials, or other sensitive log data.
