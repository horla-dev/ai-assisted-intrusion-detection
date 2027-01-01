
import json
from pathlib import Path

# Locate the security event dataset
data_path = Path("data/auth_events.json")

# Read the dataset
with open(data_path, "r") as file:
    events = json.load(file)

# Define our detection rule
THRESHOLD = 20
MAX_WINDOW_SECONDS = 120

# Store suspicious findings
findings = []

# Examine every event
for event in events:

    print(f"Checking event: {event['event_id']}")

    if (
        event["event_type"] == "login_failed"
        and event["count"] > THRESHOLD
        and event["window_seconds"] <= MAX_WINDOW_SECONDS
    ):

        finding = {
            "event_id": event["event_id"],
            "timestamp": event["timestamp"],
            "source_ip": event["source_ip"],
            "detection": "Possible brute-force activity",
            "failed_attempts": event["count"],
            "severity": "high",
            "rule_id": "AUTH-001"
        }

        findings.append(finding)

        print("ALERT: Suspicious activity detected!")

    else:
        print("No detection rule triggered.")

# Save detection results
report_path = Path("reports/detection_results.json")

with open(report_path, "w") as file:
    json.dump(findings, file, indent=4)

print("\nInvestigation completed.")
print(f"Total alerts: {len(findings)}")
print(f"Results saved to: {report_path}")

