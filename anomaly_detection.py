
import json
from pathlib import Path

import pandas as pd
from sklearn.ensemble import IsolationForest

# Files containing our training and testing data
TRAINING_FILE = Path("data/normal_training.csv")
TEST_FILE = Path("data/network_activity.csv")
OUTPUT_FILE = Path("reports/anomaly_results.json")

# Numerical features the model will examine
FEATURES = [
    "connections",
    "unique_ports",
    "failed_connections",
    "bytes_sent"
]

# Load our datasets
training_data = pd.read_csv(TRAINING_FILE)
test_data = pd.read_csv(TEST_FILE)

# Train only on numerical features from normal data
X_train = training_data[FEATURES]

model = IsolationForest(
    n_estimators=100,
    contamination=0.05,
    random_state=42
)

model.fit(X_train)

# Apply the trained model to test observations
X_test = test_data[FEATURES]

predictions = model.predict(X_test)
scores = model.decision_function(X_test)

# Convert predictions into readable findings
results = []

for index, event in test_data.iterrows():

    prediction = int(predictions[index])
    score = float(scores[index])

    finding = {
        "event_id": event["event_id"],
        "source_ip": event["source_ip"],
        "connections": int(event["connections"]),
        "unique_ports": int(event["unique_ports"]),
        "failed_connections": int(event["failed_connections"]),
        "bytes_sent": int(event["bytes_sent"]),
        "anomaly_score": round(score, 4),
        "prediction": (
            "anomaly" if prediction == -1 else "normal"
        ),
        "expected_label": event["expected_label"]
    }

    results.append(finding)

    print(
        f"{finding['event_id']}: "
        f"{finding['prediction']} "
        f"(score: {finding['anomaly_score']})"
    )

# Save results
OUTPUT_FILE.parent.mkdir(exist_ok=True)

with open(OUTPUT_FILE, "w") as file:
    json.dump(results, file, indent=4)

print("\nAnomaly detection completed.")
print(f"Total observations: {len(results)}")
print(f"Anomalies detected: {sum(p == -1 for p in predictions)}")
print(f"Results saved to: {OUTPUT_FILE}")

