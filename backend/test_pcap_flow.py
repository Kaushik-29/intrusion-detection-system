"""
Test the complete flow: extract features from pcap, scale, predict

This script now uses the reusable NF feature extractor (nf_feature_extractor.py).
"""
import os
import pickle
import numpy as np
import pandas as pd
from sklearn.preprocessing import StandardScaler

# Import the reusable feature extractor
from nf_feature_extractor import extract_flow_features_from_pcap, FEATURE_COLUMNS

# Test with a pcap file
pcap_file = 'test1.pcapng'
if os.path.exists(pcap_file):
    print(f"\n{'='*60}")
    print(f"Testing with {pcap_file}")
    print('='*60)
    
    # Use the reusable feature extractor
    df = extract_flow_features_from_pcap(pcap_file)
    
    if not df.empty:
        print(f"\nDataFrame shape: {df.shape}")
        print(f"Columns: {list(df.columns)}")
        print(f"\nFirst few flows:")
        print(df.head())
        
        # Load model and scaler
        with open('rf_ids_model.pkl', 'rb') as f:
            model = pickle.load(f)
        
        with open('scaler.pkl', 'rb') as f:
            scaler = pickle.load(f)
        
        # Prepare features
        for col in FEATURE_COLUMNS:
            if col not in df.columns:
                df[col] = 0
        
        X = df[FEATURE_COLUMNS].values
        
        print(f"\nFeature statistics:")
        print(f"Shape: {X.shape}")
        print(f"Min: {X.min()}, Max: {X.max()}")
        
        # Scale
        X_scaled = scaler.transform(X)
        print(f"\nScaled feature statistics:")
        print(f"Min: {X_scaled.min()}, Max: {X_scaled.max()}")
        
        # Predict
        predictions = model.predict(X_scaled)
        
        unique, counts = np.unique(predictions, return_counts=True)
        print(f"\nPredictions:")
        print(f"  Class 0 (Normal): {counts[0] if 0 in unique else 0}")
        print(f"  Class 1 (Attack): {counts[1] if 1 in unique else 0}")
        
        # Show attack flows
        attack_indices = np.where(predictions == 1)[0]
        if len(attack_indices) > 0:
            print(f"\nAttack flows (showing first 5):")
            for idx in attack_indices[:5]:
                print(f"  Flow {idx}: {df.iloc[idx].to_dict()}")
else:
    print(f"{pcap_file} not found")
