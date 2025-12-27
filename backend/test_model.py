"""
Debug script to test the ML model directly
"""
import pandas as pd
import pickle
import numpy as np
from sklearn.preprocessing import StandardScaler

# Load CSV
csv_path = 'NF-CSE-CIC-IDS2018_cleaned_undersampled_man.csv'
df = pd.read_csv(csv_path)

FEATURE_COLUMNS = [
    'L4_SRC_PORT', 'L4_DST_PORT', 'PROTOCOL', 'L7_PROTO', 
    'IN_BYTES', 'OUT_BYTES', 'IN_PKTS', 'OUT_PKTS', 
    'TCP_FLAGS', 'FLOW_DURATION_MILLISECONDS'
]

# Load model and scaler
with open('rf_ids_model.pkl', 'rb') as f:
    model = pickle.load(f)

with open('scaler.pkl', 'rb') as f:
    scaler = pickle.load(f)

print("Model type:", type(model))
print("Scaler type:", type(scaler))
print()

# Test on first 100 samples
X_test = df[FEATURE_COLUMNS].head(100).values
y_test = df['Label'].head(100).values

# Scale
X_test_scaled = scaler.transform(X_test)

# Predict
predictions = model.predict(X_test_scaled)

# Count
unique, counts = np.unique(predictions, return_counts=True)
print(f"Test predictions on first 100 samples:")
print(f"  Class 0 (Normal): {counts[0] if 0 in unique else 0}")
print(f"  Class 1 (Attack): {counts[1] if 1 in unique else 0}")
print()

# Compare with actual
print(f"Actual labels in first 100 samples:")
actual_unique, actual_counts = np.unique(y_test, return_counts=True)
print(f"  Class 0 (Normal): {actual_counts[0] if 0 in actual_unique else 0}")
print(f"  Class 1 (Attack): {actual_counts[1] if 1 in actual_unique else 0}")
print()

# Calculate accuracy
accuracy = (predictions == y_test).mean()
print(f"Accuracy on first 100: {accuracy:.2%}")
print()

# Test on full dataset
print("Testing on full dataset...")
X_full = df[FEATURE_COLUMNS].values
y_full = df['Label'].values
X_full_scaled = scaler.transform(X_full)
predictions_full = model.predict(X_full_scaled)

unique_full, counts_full = np.unique(predictions_full, return_counts=True)
print(f"Full dataset predictions:")
print(f"  Class 0 (Normal): {counts_full[0] if 0 in unique_full else 0}")
print(f"  Class 1 (Attack): {counts_full[1] if 1 in unique_full else 0}")
print()

accuracy_full = (predictions_full == y_full).mean()
print(f"Accuracy on full dataset: {accuracy_full:.2%}")
