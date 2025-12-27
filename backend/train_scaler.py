import pandas as pd
import pickle
from sklearn.preprocessing import StandardScaler
import os

# Load the CSV
csv_path = 'NF-CSE-CIC-IDS2018_cleaned_undersampled_man.csv'
df = pd.read_csv(csv_path)

# Feature columns used for training
FEATURE_COLUMNS = [
    'L4_SRC_PORT', 'L4_DST_PORT', 'PROTOCOL', 'L7_PROTO', 
    'IN_BYTES', 'OUT_BYTES', 'IN_PKTS', 'OUT_PKTS', 
    'TCP_FLAGS', 'FLOW_DURATION_MILLISECONDS'
]

# Extract features
X = df[FEATURE_COLUMNS].values

# Create and fit scaler
scaler = StandardScaler()
scaler.fit(X)

# Save scaler
scaler_path = 'scaler.pkl'
with open(scaler_path, 'wb') as f:
    pickle.dump(scaler, f)

print(f"Scaler saved to {scaler_path}")
print(f"Scaler mean shape: {scaler.mean_.shape}")
print(f"Scaler scale shape: {scaler.scale_.shape}")
print("Scaler statistics:")
for i, col in enumerate(FEATURE_COLUMNS):
    print(f"  {col}: mean={scaler.mean_[i]:.2f}, std={scaler.scale_[i]:.2f}")
