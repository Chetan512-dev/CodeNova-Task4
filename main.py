
import re
from collections import defaultdict
from datetime import datetime, timedelta

LOG_FILE = "auth.log"
FAILED_LOGIN_THRESHOLD = 3
RAPID_ATTEMPT_WINDOW = timedelta(minutes=5)
OFF_HOURS_START = 6
OFF_HOURS_END = 22


def analyze_log(filename):
    failed_by_ip = defaultdict(int)
    failed_by_user = defaultdict(int)
    failed_events = []

    pattern = re.compile(
        r"([A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}).*?"
        r"Failed password for (?:invalid user )?(\w+) from "
        r"(\d{1,3}(?:\.\d{1,3}){3})"
    )

    with open(filename, "r", encoding="utf-8") as file:
        for line in file:
            match = pattern.search(line)

            if match:
                timestamp_text = match.group(1)
                username = match.group(2)
                ip_address = match.group(3)

                timestamp = datetime.strptime(
                    timestamp_text, "%b %d %H:%M:%S"
                )

                failed_by_ip[ip_address] += 1
                failed_by_user[username] += 1

                failed_events.append({
                    "timestamp": timestamp,
                    "username": username,
                    "ip": ip_address
                })

    return failed_by_ip, failed_by_user, failed_events


def detect_rapid_attempts(failed_events):
    events_by_ip = defaultdict(list)

    for event in failed_events:
        events_by_ip[event["ip"]].append(event)

    rapid_ips = set()

    for ip_address, events in events_by_ip.items():
        events.sort(key=lambda event: event["timestamp"])

        for index in range(len(events)):
            start_time = events[index]["timestamp"]
            count = 1

            for later_event in events[index + 1:]:
                if later_event["timestamp"] - start_time <= RAPID_ATTEMPT_WINDOW:
                    count += 1
                else:
                    break

            if count >= FAILED_LOGIN_THRESHOLD:
                rapid_ips.add(ip_address)

    return rapid_ips


def detect_off_hours(failed_events):
    off_hours_events = []

    for event in failed_events:
        hour = event["timestamp"].hour

        if hour < OFF_HOURS_START or hour >= OFF_HOURS_END:
            off_hours_events.append(event)

    return off_hours_events


def generate_report(failed_by_ip, failed_by_user, failed_events):
    rapid_ips = detect_rapid_attempts(failed_events)
    off_hours_events = detect_off_hours(failed_events)

    lines = []

    lines.append("AUTHENTICATION LOG SECURITY REPORT")
    lines.append("=" * 45)

    lines.append("\nFailed login attempts by IP:")
    lines.append("-" * 45)

    for ip_address, count in sorted(
        failed_by_ip.items(),
        key=lambda item: item[1],
        reverse=True
    ):
        severity = "HIGH" if count >= FAILED_LOGIN_THRESHOLD else "LOW"

        if ip_address in rapid_ips:
            severity = "HIGH - RAPID"

        lines.append(f"{ip_address:<20} {count:<10} {severity}")

    lines.append("\nFailed login attempts by username:")
    lines.append("-" * 45)

    for username, count in sorted(
        failed_by_user.items(),
        key=lambda item: item[1],
        reverse=True
    ):
        lines.append(f"{username:<20} {count}")

    lines.append("\nRapid sequential attempts:")
    lines.append("-" * 45)

    if rapid_ips:
        for ip_address in sorted(rapid_ips):
            lines.append(
                f"ALERT: {ip_address} made rapid failed login attempts!"
            )
    else:
        lines.append("No rapid attempts detected.")

    lines.append("\nOff-hours failed attempts:")
    lines.append("-" * 45)

    if off_hours_events:
        for event in off_hours_events:
            lines.append(
                f"ALERT: {event['ip']} - user {event['username']} "
                f"at {event['timestamp'].strftime('%H:%M:%S')}"
            )
    else:
        lines.append("No off-hours attempts detected.")

    report_text = "\n".join(lines)

    print("\n" + report_text)

    with open("incident_report.txt", "w", encoding="utf-8") as report_file:
        report_file.write(report_text)

    print("\nReport saved to incident_report.txt")


def main():
    failed_by_ip, failed_by_user, failed_events = analyze_log(LOG_FILE)
    generate_report(failed_by_ip, failed_by_user, failed_events)


if __name__ == "__main__":
    main()
