"""
Flow builder for time-windowed NetFlow aggregation.

Aggregates live captured packets into NetFlow-based flows using short time windows.
This enables near real-time detection of attacks.
"""

import threading
import time
from collections import defaultdict
from typing import Dict, List, Tuple
from datetime import datetime, timedelta
import pandas as pd

from nf_feature_extractor import build_nf_features_from_packets, FEATURE_COLUMNS


class TimeWindowedFlowBuilder:
    """
    Aggregates packets into NetFlow flows using time windows.
    
    Every N seconds, completed flows are extracted and made available for prediction.
    """
    
    def __init__(
        self,
        time_window_seconds: float = 5.0,
        flow_timeout_seconds: float = 30.0
    ):
        """
        Initialize the flow builder.
        
        Args:
            time_window_seconds: Duration of each time window (e.g., 5 seconds).
                               Flows are aggregated and extracted every window.
            flow_timeout_seconds: Maximum age of a flow. Flows older than this
                                are considered completed and removed.
        """
        self.time_window_seconds = time_window_seconds
        self.flow_timeout_seconds = flow_timeout_seconds
        
        # Packet buffer for current window
        self._current_window_packets: List = []
        self._window_start_time = time.time()
        
        # Lock for thread safety
        self._lock = threading.Lock()
        
        # Statistics
        self._total_flows_created = 0
        self._total_flows_exported = 0
    
    def add_packets(self, packets: List):
        """
        Add captured packets to the current time window.
        
        Args:
            packets: List of Scapy packet objects
        """
        if not packets:
            return
        
        with self._lock:
            self._current_window_packets.extend(packets)
    
    def check_and_export_flows(self) -> pd.DataFrame:
        """
        Check if the current time window has completed.
        If yes, extract and export flows, then reset the window.
        
        Returns:
            pd.DataFrame with NF features for flows in the completed window.
            Returns empty DataFrame if window not yet complete.
        """
        current_time = time.time()
        elapsed = current_time - self._window_start_time
        
        with self._lock:
            # Check if window is complete
            if elapsed < self.time_window_seconds:
                return pd.DataFrame(columns=FEATURE_COLUMNS + ['SRC_IP', 'DST_IP'])
            
            # Window is complete - extract flows
            if not self._current_window_packets:
                # No packets in this window, reset and return empty
                self._window_start_time = current_time
                return pd.DataFrame(columns=FEATURE_COLUMNS + ['SRC_IP', 'DST_IP'])
            
            # Build NF features from accumulated packets
            packets_to_process = self._current_window_packets.copy()
            self._current_window_packets = []
            self._window_start_time = current_time
        
        # Extract features (outside lock to avoid blocking)
        try:
            df_flows = build_nf_features_from_packets(packets_to_process)
            
            with self._lock:
                if not df_flows.empty:
                    self._total_flows_exported += len(df_flows)
            
            return df_flows
        
        except Exception as e:
            print(f"[FlowBuilder] Error extracting flows: {e}")
            return pd.DataFrame(columns=FEATURE_COLUMNS + ['SRC_IP', 'DST_IP'])
    
    def get_stats(self) -> dict:
        """Get flow builder statistics."""
        current_time = time.time()
        elapsed = current_time - self._window_start_time
        
        with self._lock:
            return {
                'time_window_seconds': self.time_window_seconds,
                'window_elapsed_seconds': elapsed,
                'current_window_packets': len(self._current_window_packets),
                'total_flows_created': self._total_flows_created,
                'total_flows_exported': self._total_flows_exported
            }
    
    def reset(self):
        """Reset the flow builder state."""
        with self._lock:
            self._current_window_packets = []
            self._window_start_time = time.time()


class FlowCache:
    """
    Caches recent flow predictions for querying.
    
    Maintains a buffer of recently predicted flows with metadata.
    """
    
    def __init__(self, max_flows: int = 1000):
        """
        Initialize the flow cache.
        
        Args:
            max_flows: Maximum number of flows to keep in cache
        """
        self.max_flows = max_flows
        self._flows: List[Dict] = []
        self._lock = threading.Lock()
    
    def add_flows(self, flows: List[Dict]):
        """
        Add predicted flows to the cache.
        
        Args:
            flows: List of flow dictionaries with format:
                  {
                      'src_ip': str,
                      'dst_ip': str,
                      'src_port': int,
                      'dst_port': int,
                      'protocol': int,
                      'in_bytes': int,
                      'out_bytes': int,
                      'in_pkts': int,
                      'out_pkts': int,
                      'duration_ms': float,
                      'prediction': int (0=Benign, 1=Attack),
                      'timestamp': datetime,
                      'confidence': float (optional)
                  }
        """
        if not flows:
            return
        
        with self._lock:
            self._flows.extend(flows)
            
            # Keep only the most recent flows
            if len(self._flows) > self.max_flows:
                self._flows = self._flows[-self.max_flows:]
    
    def get_flows(
        self,
        prediction_filter: int = None,
        limit: int = None
    ) -> List[Dict]:
        """
        Retrieve flows from the cache.
        
        Args:
            prediction_filter: Filter by prediction (0=Benign, 1=Attack).
                              If None, returns all flows.
            limit: Maximum number of flows to return.
                   If None, returns all matching flows.
        
        Returns:
            List of flow dictionaries
        """
        with self._lock:
            flows = self._flows.copy()
        
        # Apply filters
        if prediction_filter is not None:
            flows = [f for f in flows if f.get('prediction') == prediction_filter]
        
        # Apply limit
        if limit:
            flows = flows[-limit:]
        
        return flows
    
    def get_attack_flows(self, limit: int = None) -> List[Dict]:
        """Get only detected attack flows."""
        return self.get_flows(prediction_filter=1, limit=limit)
    
    def get_benign_flows(self, limit: int = None) -> List[Dict]:
        """Get only benign flows."""
        return self.get_flows(prediction_filter=0, limit=limit)
    
    def get_stats(self) -> dict:
        """Get cache statistics."""
        with self._lock:
            total_flows = len(self._flows)
            attack_flows = sum(1 for f in self._flows if f.get('prediction') == 1)
            benign_flows = total_flows - attack_flows
        
        return {
            'total_flows': total_flows,
            'attack_flows': attack_flows,
            'benign_flows': benign_flows,
            'max_capacity': self.max_flows
        }
    
    def clear(self):
        """Clear all flows from the cache."""
        with self._lock:
            self._flows.clear()
