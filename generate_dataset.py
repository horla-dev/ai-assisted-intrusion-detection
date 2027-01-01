
import numpy as np
import pandas as pd
from pathlib import Path

# Create the data folder if necessary
Path("data").mkdir(exist_ok=True)

# Make our synthetic data reproducible
rng = np.random.default_rng(42)

# Generate 200 normal network observations
normal_data = pd.DataFrame({
    "connections": rng.integers(10, 41, 200),
    "unique_ports": rng.integers(1, 6, 200),
    "failed_connections": rng.integers(0, 5, 200),
    "bytes_sent": rng.integers(1000, 10001, 200)
})

normal_data.insert(
    0, "event_id",
    [f"train-{i:03d}" for i in range(1, 201)]
)

# Save normal training data
normal_data.to_csv(
    "data/normal_training.csv",
    index=False
)

# Create six test observations
test_data = pd.DataFrame([
    ["test-001", "192.0.2.10", 18, 2, 1, 3500, "benign"],
    ["test-002", "192.0.2.20", 25, 3, 2, 5200, "benign"],
    ["test-003", "192.0.2.30", 30, 4, 1, 7100, "benign"],
    ["test-004", "192.0.2.40", 450, 85, 390, 25000, "suspicious"],
    ["test-005", "192.0.2.50", 300, 70, 250, 18000, "suspicious"],
    ["test-006", "192.0.2.60", 500, 95, 420, 30000, "suspicious"]
], columns=[
    "event_id",
    "source_ip",
    "connections",
    "unique_ports",
    "failed_connections",
    "bytes_sent",
    "expected_label"
])

test_data.to_csv(
    "data/network_activity.csv",
    index=False
)

print("Dataset generation completed!")
print("Normal training records:", len(normal_data))
print("Test records:", len(test_data))
print("\nTest dataset:")
print(test_data.to_string(index=False))

