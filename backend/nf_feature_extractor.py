"""
Reusable NF (NetFlow) feature extraction module for both offline PCAP and live packet capture.
This module extracts the feature-building logic into a flexible, stateless function that
can be used by both offline processing and live capture systems.
"""

import pandas as pd
from collections import defaultdict
from scapy.all import rdpcap, IP, TCP, UDP
from typing import Dict, List, Tuple, Optional
import time

# NetFlow feature schema (must match training data exactly)
FEATURE_COLUMNS = [
    'L4_SRC_PORT',                    # Source port
    'L4_DST_PORT',                    # Destination port
    'PROTOCOL',                        # IP protocol number (6=TCP, 17=UDP)
    'L7_PROTO',                        # Application layer protocol (6=TCP, 17=UDP, 0=OTHER)
    'IN_BYTES',                        # Ingress bytes
    'OUT_BYTES',                       # Egress bytes
    'IN_PKTS',                         # Ingress packets
    'OUT_PKTS',                        # Egress packets
    'TCP_FLAGS',                       # TCP flags (bitwise OR of all flags in flow)
    'FLOW_DURATION_MILLISECONDS'       # Flow duration in milliseconds
]


def build_nf_features_from_packets(
    packets: List,
    time_window_seconds: Optional[float] = None,
    direction_key: Tuple = None
) -> pd.DataFrame:
    """
    Build NetFlow (NF) features from a list of Scapy packets.
    
    This is the core reusable function used by BOTH offline and live capture.
    
    Args:
        packets: List of Scapy packet objects
        time_window_seconds: Optional time window (in seconds) to filter packets.
                            If provided, only packets within the window are processed.
        direction_key: Tuple of (src_ip, dst_ip, src_port, dst_port, protocol) to
                      identify a specific flow. If provided, only this flow is extracted.
    
    Returns:
        pd.DataFrame with rows containing NF features, one row per flow
    
    Example:
        # Offline PCAP processing
        packets = rdpcap('capture.pcap')
        df = build_nf_features_from_packets(packets)
        
        # Live capture (with time windowing)
        recent_packets = [p for p in packet_list if p.time >= current_time - 5]
        df = build_nf_features_from_packets(recent_packets, time_window_seconds=5)
    """
    
    # Flow dictionary: key = (src_ip, dst_ip, src_port, dst_port, protocol)
    # Stores aggregated flow statistics
    flows: Dict = defaultdict(lambda: {
        'L4_SRC_PORT': 0,
        'L4_DST_PORT': 0,
        'PROTOCOL': 0,
        'L7_PROTO': 0,  # 6=TCP, 17=UDP, 0=OTHER
        'IN_BYTES': 0,
        'OUT_BYTES': 0,
        'IN_PKTS': 0,
        'OUT_PKTS': 0,
        'TCP_FLAGS': set(),
        'START_TIME': None,
        'END_TIME': None,
        'SRC_IP': None,
        'DST_IP': None
    })
    
    # Process packets
    for pkt in packets:
        try:
            # Skip non-IP packets
            if IP not in pkt:
                continue
            
            src_ip = pkt[IP].src
            dst_ip = pkt[IP].dst
            proto_num = pkt[IP].proto
            timestamp = pkt.time
            
            # Optional: filter by time window
            if time_window_seconds is not None:
                # Assume current time is the timestamp of the last packet
                latest_time = packets[-1].time if packets else timestamp
                if timestamp < latest_time - time_window_seconds:
                    continue
            
            # Extract transport layer info
            l4_src_port = 0
            l4_dst_port = 0
            l7_proto = 0  # 0 = OTHER
            
            if TCP in pkt:
                l4_src_port = pkt[TCP].sport
                l4_dst_port = pkt[TCP].dport
                l7_proto = 6  # TCP
            elif UDP in pkt:
                l4_src_port = pkt[UDP].sport
                l4_dst_port = pkt[UDP].dport
                l7_proto = 17  # UDP
            else:
                # Skip if not TCP or UDP
                continue
            
            # Create bidirectional flow key (always src < dst for consistency)
            if (src_ip, l4_src_port) < (dst_ip, l4_dst_port):
                flow_key = (src_ip, dst_ip, l4_src_port, l4_dst_port, proto_num)
                is_forward = True
            else:
                flow_key = (dst_ip, src_ip, l4_dst_port, l4_src_port, proto_num)
                is_forward = False
            
            # Optional: filter by specific flow
            if direction_key is not None and flow_key != direction_key:
                continue
            
            # Initialize flow on first packet
            if flows[flow_key]['START_TIME'] is None:
                flows[flow_key]['L4_SRC_PORT'] = l4_src_port if is_forward else l4_dst_port
                flows[flow_key]['L4_DST_PORT'] = l4_dst_port if is_forward else l4_src_port
                flows[flow_key]['PROTOCOL'] = proto_num
                flows[flow_key]['L7_PROTO'] = l7_proto
                flows[flow_key]['SRC_IP'] = src_ip if is_forward else dst_ip
                flows[flow_key]['DST_IP'] = dst_ip if is_forward else src_ip
                flows[flow_key]['START_TIME'] = timestamp
                flows[flow_key]['END_TIME'] = timestamp
            
            # Aggregate packet statistics
            pkt_length = len(pkt)
            if is_forward:
                flows[flow_key]['IN_BYTES'] += pkt_length
                flows[flow_key]['IN_PKTS'] += 1
            else:
                flows[flow_key]['OUT_BYTES'] += pkt_length
                flows[flow_key]['OUT_PKTS'] += 1
            
            flows[flow_key]['END_TIME'] = max(flows[flow_key]['END_TIME'], timestamp)
            
            # Aggregate TCP flags (bitwise OR)
            if TCP in pkt:
                try:
                    flows[flow_key]['TCP_FLAGS'].add(int(pkt[TCP].flags))
                except:
                    flows[flow_key]['TCP_FLAGS'].add(0)
        
        except Exception as e:
            # Silently skip malformed packets
            continue
    
    # Convert flows dict to DataFrame
    flow_records = []
    for flow_key, flow_data in flows.items():
        # Calculate duration in milliseconds
        if flow_data['START_TIME'] is not None and flow_data['END_TIME'] is not None:
            duration_ms = (flow_data['END_TIME'] - flow_data['START_TIME']) * 1000
        else:
            duration_ms = 0
        
        # Combine TCP flags with bitwise OR
        tcp_flags_combined = 0
        for flag in flow_data['TCP_FLAGS']:
            try:
                tcp_flags_combined |= int(flag)
            except:
                pass
        
        # Create feature row
        flow_record = {
            'L4_SRC_PORT': flow_data['L4_SRC_PORT'],
            'L4_DST_PORT': flow_data['L4_DST_PORT'],
            'PROTOCOL': flow_data['PROTOCOL'],
            'L7_PROTO': flow_data['L7_PROTO'],
            'IN_BYTES': flow_data['IN_BYTES'],
            'OUT_BYTES': flow_data['OUT_BYTES'],
            'IN_PKTS': flow_data['IN_PKTS'],
            'OUT_PKTS': flow_data['OUT_PKTS'],
            'TCP_FLAGS': tcp_flags_combined,
            'FLOW_DURATION_MILLISECONDS': duration_ms,
            'SRC_IP': flow_data['SRC_IP'],
            'DST_IP': flow_data['DST_IP']
        }
        flow_records.append(flow_record)
    
    # Create DataFrame
    if not flow_records:
        df = pd.DataFrame(columns=FEATURE_COLUMNS + ['SRC_IP', 'DST_IP'])
    else:
        df = pd.DataFrame(flow_records)
    
    return df


def extract_flow_features_from_pcap(pcap_path: str) -> pd.DataFrame:
    """
    Extract NF features from an offline PCAP file.
    
    This is a convenience wrapper around build_nf_features_from_packets()
    for offline PCAP processing.
    
    Args:
        pcap_path: Path to the PCAP file
    
    Returns:
        pd.DataFrame with NF features (one row per flow)
    """
    print(f"Loading PCAP file: {pcap_path}")
    
    try:
        packets = rdpcap(pcap_path)
    except Exception as e:
        print(f"Error reading PCAP file: {e}")
        return pd.DataFrame(columns=FEATURE_COLUMNS + ['SRC_IP', 'DST_IP'])
    
    print(f"Total packets in file: {len(packets)}")
    
    # Extract features
    df = build_nf_features_from_packets(packets)
    
    if not df.empty:
        print(f"Extracted {len(df)} flows from PCAP file")
    else:
        print("No flows extracted from PCAP file")
    
    return df
