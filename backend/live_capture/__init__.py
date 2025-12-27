"""
Live packet capture module for real-time network intrusion detection.

This module captures live network traffic, aggregates packets into NetFlow-based flows,
and performs real-time threat detection using pre-trained ML models.

Components:
- sniffer.py: Live packet capture using Scapy
- flow_builder.py: Time-windowed flow aggregation
- live_predict.py: NF feature extraction and ML prediction
"""
