"""
Live prediction engine.

Takes NF flows from the live packet capture pipeline, applies ML models,
and returns real-time threat detection results.
"""

import pickle
import numpy as np
import pandas as pd
from sklearn.preprocessing import StandardScaler
from typing import Tuple, Dict, List
import os
from datetime import datetime

from nf_feature_extractor import FEATURE_COLUMNS


class LivePredictionEngine:
    """
    Real-time ML-based threat detection for network flows.
    
    Loads pre-trained models and scalers, and applies them to live NF flows.
    """
    
    def __init__(
        self,
        model_path: str,
        scaler_path: str = None,
        feature_columns: List[str] = None
    ):
        """
        Initialize the prediction engine.
        
        Args:
            model_path: Path to the pre-trained ML model (.pkl file)
            scaler_path: Path to the pre-fitted StandardScaler (.pkl file).
                        If None, a new scaler will be created.
            feature_columns: List of feature column names in the model's expected order.
                            If None, uses the default FEATURE_COLUMNS.
        """
        self.model_path = model_path
        self.scaler_path = scaler_path
        self.feature_columns = feature_columns or FEATURE_COLUMNS
        
        # Load model
        self.model = self._load_model(model_path)
        if self.model is None:
            raise ValueError(f"Failed to load model from {model_path}")
        
        # Load or initialize scaler
        self.scaler = self._load_scaler(scaler_path)
        if self.scaler is None:
            self.scaler = StandardScaler()
        
        # Statistics
        self._total_predictions = 0
        self._total_attacks = 0
    
    def _load_model(self, model_path: str):
        """Load ML model from pickle file."""
        try:
            with open(model_path, 'rb') as f:
                model = pickle.load(f)
            print(f"[PredictionEngine] Loaded model from {model_path}")
            return model
        except Exception as e:
            print(f"[PredictionEngine] Error loading model: {e}")
            return None
    
    def _load_scaler(self, scaler_path: str):
        """Load or initialize StandardScaler."""
        if scaler_path is None:
            return StandardScaler()
        
        try:
            with open(scaler_path, 'rb') as f:
                scaler = pickle.load(f)
            print(f"[PredictionEngine] Loaded scaler from {scaler_path}")
            return scaler
        except Exception as e:
            print(f"[PredictionEngine] Error loading scaler, using new one: {e}")
            return StandardScaler()
    
    def predict(self, df_flows: pd.DataFrame) -> Tuple[np.ndarray, pd.DataFrame]:
        """
        Make predictions on a batch of flows.
        
        Args:
            df_flows: DataFrame with NF features (one row per flow)
        
        Returns:
            Tuple of (predictions_array, enriched_dataframe)
            - predictions_array: NumPy array of predictions (0=Benign, 1=Attack)
            - enriched_dataframe: Original DataFrame with added 'prediction' and 'label' columns
        """
        if df_flows.empty:
            return np.array([]), df_flows
        
        try:
            # Ensure required features are present
            for col in self.feature_columns:
                if col not in df_flows.columns:
                    print(f"[PredictionEngine] Warning: Missing feature '{col}', adding zero column")
                    df_flows[col] = 0
            
            # Extract feature matrix in correct order
            X = df_flows[self.feature_columns].values
            
            # Handle missing values
            X = np.nan_to_num(X, nan=0.0, posinf=0.0, neginf=0.0)
            
            # Scale features
            X_scaled = self.scaler.transform(X)
            
            # Predict
            predictions = self.model.predict(X_scaled)
            
            # Update statistics
            self._total_predictions += len(predictions)
            self._total_attacks += np.sum(predictions)
            
            # Enrich DataFrame with predictions
            df_enriched = df_flows.copy()
            df_enriched['prediction'] = predictions
            df_enriched['label'] = df_enriched['prediction'].map({0: 'Benign', 1: 'Attack'})
            df_enriched['timestamp'] = datetime.now().isoformat()
            
            return predictions, df_enriched
        
        except Exception as e:
            print(f"[PredictionEngine] Error during prediction: {e}")
            return np.array([]), df_flows
    
    def format_flows_for_api(self, df_flows: pd.DataFrame) -> List[Dict]:
        """
        Format predicted flows as JSON-serializable dictionaries for API response.
        
        Args:
            df_flows: DataFrame with predicted flows (including 'prediction', 'label', 'timestamp')
        
        Returns:
            List of flow dictionaries
        """
        flows = []
        
        for _, row in df_flows.iterrows():
            flow = {
                'src_ip': str(row.get('SRC_IP', 'N/A')),
                'dst_ip': str(row.get('DST_IP', 'N/A')),
                'src_port': int(row.get('L4_SRC_PORT', 0)),
                'dst_port': int(row.get('L4_DST_PORT', 0)),
                'protocol': int(row.get('PROTOCOL', 0)),
                'in_bytes': int(row.get('IN_BYTES', 0)),
                'out_bytes': int(row.get('OUT_BYTES', 0)),
                'in_pkts': int(row.get('IN_PKTS', 0)),
                'out_pkts': int(row.get('OUT_PKTS', 0)),
                'duration_ms': float(row.get('FLOW_DURATION_MILLISECONDS', 0)),
                'tcp_flags': int(row.get('TCP_FLAGS', 0)),
                'l7_proto': int(row.get('L7_PROTO', 0)),
                'prediction': int(row.get('prediction', 0)),
                'label': str(row.get('label', 'Unknown')),
                'timestamp': str(row.get('timestamp', ''))
            }
            flows.append(flow)
        
        return flows
    
    def get_stats(self) -> dict:
        """Get prediction engine statistics."""
        return {
            'total_predictions': self._total_predictions,
            'total_attacks_detected': self._total_attacks,
            'model_path': self.model_path,
            'scaler_path': self.scaler_path
        }


class LiveDetectionPipeline:
    """
    End-to-end live detection pipeline combining packet capture,
    flow aggregation, and threat detection.
    
    This is a convenience wrapper that coordinates all components.
    """
    
    def __init__(
        self,
        sniffer,
        flow_builder,
        prediction_engine,
        flow_cache
    ):
        """
        Initialize the detection pipeline.
        
        Args:
            sniffer: LivePacketSniffer instance
            flow_builder: TimeWindowedFlowBuilder instance
            prediction_engine: LivePredictionEngine instance
            flow_cache: FlowCache instance
        """
        self.sniffer = sniffer
        self.flow_builder = flow_builder
        self.prediction_engine = prediction_engine
        self.flow_cache = flow_cache
    
    def process_cycle(self) -> Dict:
        """
        Execute one detection cycle:
        1. Get captured packets from sniffer
        2. Add to flow builder
        3. Check if time window complete
        4. If yes, extract flows and make predictions
        5. Cache results
        
        Returns:
            Dictionary with detection results for the cycle
        """
        # Get captured packets from sniffer
        packets = self.sniffer.get_packets()
        
        # Add to flow builder
        if packets:
            self.flow_builder.add_packets(packets)
        
        # Check if time window is complete
        df_flows = self.flow_builder.check_and_export_flows()
        
        result = {
            'packets_processed': len(packets),
            'flows_detected': len(df_flows) if not df_flows.empty else 0,
            'attacks_detected': 0,
            'flows': [],
            'timestamp': datetime.now().isoformat()
        }
        
        # If flows were detected, make predictions
        if not df_flows.empty:
            predictions, df_enriched = self.prediction_engine.predict(df_flows)
            attacks = np.sum(predictions)
            
            result['attacks_detected'] = int(attacks)
            result['flows'] = self.prediction_engine.format_flows_for_api(df_enriched)
            
            # Cache flows
            flows_to_cache = [
                {
                    'src_ip': flow['src_ip'],
                    'dst_ip': flow['dst_ip'],
                    'src_port': flow['src_port'],
                    'dst_port': flow['dst_port'],
                    'protocol': flow['protocol'],
                    'in_bytes': flow['in_bytes'],
                    'out_bytes': flow['out_bytes'],
                    'in_pkts': flow['in_pkts'],
                    'out_pkts': flow['out_pkts'],
                    'duration_ms': flow['duration_ms'],
                    'prediction': flow['prediction'],
                    'timestamp': flow['timestamp']
                }
                for flow in result['flows']
            ]
            self.flow_cache.add_flows(flows_to_cache)
        
        return result
    
    def get_summary(self) -> Dict:
        """Get pipeline summary statistics."""
        cache_stats = self.flow_cache.get_stats()
        
        return {
            'sniffer': self.sniffer.get_stats(),
            'flow_builder': self.flow_builder.get_stats(),
            'prediction_engine': self.prediction_engine.get_stats(),
            'flow_cache': cache_stats,
            'timestamp': datetime.now().isoformat()
        }
