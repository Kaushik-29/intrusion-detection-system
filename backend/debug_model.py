import pandas as pd
import pickle
import os

# Check CSV
csv_path = 'NF-CSE-CIC-IDS2018_cleaned_undersampled_man.csv'
if os.path.exists(csv_path):
    df = pd.read_csv(csv_path)
    print("CSV Columns:", list(df.columns))
    print("Shape:", df.shape)
    if 'Label' in df.columns:
        print("Label values:", df['Label'].value_counts())
    print("\n" + "="*50 + "\n")

# Check model
model_path = 'rf_ids_model.pkl'
if os.path.exists(model_path):
    try:
        with open(model_path, 'rb') as f:
            model = pickle.load(f)
        print("Model loaded successfully")
        print("Model type:", type(model))
        if hasattr(model, 'n_estimators'):
            print("Number of estimators:", model.n_estimators)
        if hasattr(model, 'classes_'):
            print("Classes:", model.classes_)
        print("\n" + "="*50 + "\n")
    except Exception as e:
        print(f"Error loading model: {e}")

# Check scaler
scaler_path = 'scaler.pkl'
if os.path.exists(scaler_path):
    try:
        with open(scaler_path, 'rb') as f:
            scaler = pickle.load(f)
        print("Scaler loaded successfully")
        print("Scaler type:", type(scaler))
        if hasattr(scaler, 'mean_'):
            print("Scaler mean shape:", scaler.mean_.shape)
    except Exception as e:
        print(f"Error loading scaler: {e}")
else:
    print("No scaler file found")
