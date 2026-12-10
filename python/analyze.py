
import csv
import os
from collections import Counter, defaultdict
from datetime import datetime

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CSV_FILE = os.path.join(BASE_DIR, "dataset", "deauth_evidence.csv")
RESULTS_DIR = os.path.join(BASE_DIR, "results")
REPORT_FILE = os.path.join(RESULTS_DIR, "incident_report.txt")

WINDOW_SECONDS = 10
ALERT_THRESHOLD = 5

os.makedirs(RESULTS_DIR, exist_ok=True)

events = []

with open(CSV_FILE, "r", newline="", encoding="utf-8") as file:
    reader = csv.DictReader(file)

    for row in reader:
        try:
            timestamp = datetime.fromisoformat(
                row["captured_at_utc"]
            )
            events.append({
                "timestamp": timestamp,
                "source": row["source_mac"],
                "destination": row["destination_mac"],
                "bssid": row["bssid"],
                "reason": row["reason_code"],
                "rssi": row["rssi_dbm"]
            })
        except (ValueError, KeyError):
            continue

lines = []
lines.append("WI-FI DEAUTHENTICATION MONITORING REPORT")
lines.append("=" * 45)
lines.append("Monitoring method: Passive ESP32-S3 monitoring")
lines.append(f"Total recorded deauthentication frames: {len(events)}")
lines.append("")

if not events:
    lines.append("RESULT: No matching deauthentication frames were")
    lines.append("recorded during this capture.")
    lines.append("")
    lines.append("This does not prove that no attack occurred.")
    lines.append("The device monitors one channel at a time, and")
    lines.append("some frames may not be visible to the receiver.")
else:
    source_counts = Counter(e["source"] for e in events)

    lines.append("FRAMES BY SOURCE MAC ADDRESS")
    lines.append("-" * 35)

    for source, count in source_counts.most_common():
        lines.append(f"{source}: {count} frame(s)")

    start_time = min(e["timestamp"] for e in events)
    window_counts = defaultdict(int)

    for event in events:
        elapsed = (
            event["timestamp"] - start_time
        ).total_seconds()

        window_number = int(elapsed // WINDOW_SECONDS)
        window_counts[window_number] += 1

    lines.append("")
    lines.append(f"ACTIVITY IN {WINDOW_SECONDS}-SECOND WINDOWS")
    lines.append("-" * 35)

    for window, count in sorted(window_counts.items()):
        lines.append(
            f"Window {window + 1}: {count} frame(s)"
        )

        if count >= ALERT_THRESHOLD:
            lines.append(
                "  ALERT: Elevated deauthentication-frame activity"
            )

    lines.append("")
    lines.append("INTERPRETATION")
    lines.append("-" * 35)
    lines.append(
        "A high frame count can indicate suspicious activity, "
        "but is not proof of an attack."
    )
    lines.append(
        "Source MAC addresses can be spoofed. Correlate with "
        "other network evidence before drawing conclusions."
    )

with open(REPORT_FILE, "w", encoding="utf-8") as file:
    file.write("\n".join(lines))

print("\n".join(lines))
print()
print("Report saved to:", REPORT_FILE)