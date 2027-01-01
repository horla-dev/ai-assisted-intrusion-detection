
import json
from pathlib import Path
from datetime import datetime, timezone

# Locate our project folders
BASE_DIR = Path(__file__).resolve().parent
ZEEK_DIR = BASE_DIR / "data" / "zeek"
REPORT_FILE = BASE_DIR / "reports" / "zeek_correlation.json"

# Detection settings for our synthetic test
PORT_THRESHOLD = 5
TIME_WINDOW = 60

# Read Zeek JSON logs (one JSON object per line)
def load_zeek_log(filename):
    path = ZEEK_DIR / filename

    if not path.exists():
        print(f"Missing log: {filename}")
        return []

    with open(path, "r") as file:
        return [
            json.loads(line)
            for line in file
            if line.strip()
        ]

# Load the three Zeek logs
connections = load_zeek_log("conn.log")
dns_events = load_zeek_log("dns.log")
http_events = load_zeek_log("http.log")

# Index protocol events by connection UID
dns_by_uid = {event["uid"]: event for event in dns_events}
http_by_uid = {event["uid"]: event for event in http_events}

correlated_events = []

# Connect protocol events to their network connections
for conn in connections:
    uid = conn["uid"]

    record = {
        "uid": uid,
        "timestamp": datetime.fromtimestamp(
            conn["ts"], timezone.utc
        ).isoformat(),
        "source_ip": conn.get("id.orig_h"),
        "destination_ip": conn.get("id.resp_h"),
        "destination_port": conn.get("id.resp_p"),
        "protocol": conn.get("proto"),
        "connection_state": conn.get("conn_state"),
        "dns_query": None,
        "http_request": None
    }

    if uid in dns_by_uid:
        record["dns_query"] = dns_by_uid[uid].get("query")

    if uid in http_by_uid:
        http = http_by_uid[uid]
        record["http_request"] = {
            "method": http.get("method"),
            "host": http.get("host"),
            "uri": http.get("uri")
        }

    correlated_events.append(record)

# Group TCP connections by source and destination
groups = {}

for conn in connections:
    if conn.get("proto") != "tcp":
        continue

    key = (
        conn.get("id.orig_h"),
        conn.get("id.resp_h")
    )

    groups.setdefault(key, []).append(conn)

# Identify multiple destination ports in a short window
findings = []

for (source, destination), records in groups.items():
    records.sort(key=lambda event: event["ts"])

    for start in range(len(records)):
        first_ts = records[start]["ts"]

        window = [
            event for event in records[start:]
            if event["ts"] - first_ts <= TIME_WINDOW
        ]

        ports = sorted({
            event["id.resp_p"]
            for event in window
            if "id.resp_p" in event
        })

        if len(ports) >= PORT_THRESHOLD:
            finding = {
                "detection": "Possible port scan",
                "source_ip": source,
                "destination_ip": destination,
                "unique_ports": ports,
                "port_count": len(ports),
                "connection_count": len(window),
                "start_timestamp": datetime.fromtimestamp(
                    first_ts, timezone.utc
                ).isoformat(),
                "evidence_uids": [
                    event["uid"] for event in window
                ],
                "severity": "medium",
                "explanation": (
                    "Multiple destination ports contacted "
                    "within a short observation window."
                ),
                "uncertainty": (
                    "This pattern may also represent "
                    "authorized network scanning."
                )
            }

            findings.append(finding)
            break

# Prepare the structured report
report = {
    "data_source": "Synthetic PCAP analyzed by Zeek",
    "connection_records": len(connections),
    "dns_records": len(dns_events),
    "http_records": len(http_events),
    "correlated_events": correlated_events,
    "findings": findings
}

# Save the report
REPORT_FILE.parent.mkdir(parents=True, exist_ok=True)

with open(REPORT_FILE, "w") as file:
    json.dump(report, file, indent=4)

print("\n=== ZEEK CORRELATION RESULTS ===")
print(f"Connections: {len(connections)}")
print(f"DNS events: {len(dns_events)}")
print(f"HTTP events: {len(http_events)}")
print(f"Security findings: {len(findings)}")

for finding in findings:
    print("\nPossible port scan detected!")
    print("Source:", finding["source_ip"])
    print("Destination:", finding["destination_ip"])
    print("Ports:", finding["unique_ports"])

print("\nReport saved to:", REPORT_FILE)

