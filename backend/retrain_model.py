import pandas as pd
import pickle
from sklearn.ensemble import RandomForestClassifier
from sklearn.preprocessing import StandardScaler
import numpy as np

print("Loading CSV data...")
csv_path = 'NF-CSE-CIC-IDS2018_cleaned_undersampled_man.csv'
df = pd.read_csv(csv_path)

FEATURE_COLUMNS = [
    'L4_SRC_PORT', 'L4_DST_PORT', 'PROTOCOL', 'L7_PROTO', 
    'IN_BYTES', 'OUT_BYTES', 'IN_PKTS', 'OUT_PKTS', 
    'TCP_FLAGS', 'FLOW_DURATION_MILLISECONDS'
]

X = df[FEATURE_COLUMNS].values
y = df['Label'].values

print(f"Data shape: {X.shape}")
print(f"Label distribution: {np.bincount(y)}")
print(f"Classes: {np.unique(y)}")

# Use a sample for faster training
sample_size = 50000
print(f"\nUsing {sample_size} samples for training...")
indices = np.random.choice(len(X), sample_size, replace=False)
X_train = X[indices]
y_train = y[indices]

# Scale features
print("Scaling features...")
scaler = StandardScaler()
X_train_scaled = scaler.fit_transform(X_train)

# Train RandomForestClassifier from sklearn
print("Training Random Forest model...")
model = RandomForestClassifier(
    n_estimators=50,
    max_depth=15,
    n_jobs=-1,
    random_state=42,
    verbose=1
)
model.fit(X_train_scaled, y_train)

# Save model and scaler
print("\nSaving model and scaler...")
model_path = 'rf_ids_model.pkl'
with open(model_path, 'wb') as f:
    pickle.dump(model, f)

scaler_path = 'scaler.pkl'
with open(scaler_path, 'wb') as f:
    pickle.dump(scaler, f)

print(f"Model saved to {model_path}")
print(f"Scaler saved to {scaler_path}")

# Test prediction
print("\nTesting model...")
test_idx = indices[-100:]
X_test = X[test_idx]
X_test_scaled = scaler.transform(X_test)
y_test = y[test_idx]

predictions = model.predict(X_test_scaled)
accuracy = (predictions == y_test).mean()
print(f"Test accuracy: {accuracy:.2%}")
print(f"Predictions: {np.bincount(predictions)}")
