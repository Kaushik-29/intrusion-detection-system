"""
Compare feature statistics between CSV and PCAP
"""
import os
import pickle
import numpy as np
import pandas as pd
from collections import defaultdict
from scapy.all import rdpcap, IP, TCP, UDP

FEATURE_COLUMNS = [
    'L4_SRC_PORT', 'L4_DST_PORT', 'PROTOCOL', 'L7_PROTO', 
    'IN_BYTES', 'OUT_BYTES', 'IN_PKTS', 'OUT_PKTS', 
    'TCP_FLAGS', 'FLOW_DURATION_MILLISECONDS'
]

# CSV statistics
csv_path = 'NF-CSE-CIC-IDS2018_cleaned_undersampled_man.csv'
df_csv = pd.read_csv(csv_path)
print("CSV Statistics:")
print("="*60)
for col in FEATURE_COLUMNS:
    print(f"{col:30} min: {df_csv[col].min():15.2f}  max: {df_csv[col].max():15.2f}  mean: {df_csv[col].mean():15.2f}")

print("\n\nPCAP Statistics:")
print("="*60)

# Extract from PCAP
def extract_flow_features(pcap_path):
    try:
        packets = rdpcap(pcap_path)
    except Exception as e:
        print(f"Error reading pcap file: {e}")
        return pd.DataFrame()
    
    flows = defaultdict(lambda: {
        'L4_SRC_PORT': 0, 'L4_DST_PORT': 0, 'PROTOCOL': 0, 'L7_PROTO': '',
        'IN_BYTES': 0, 'OUT_BYTES': 0, 'IN_PKTS': 0, 'OUT_PKTS': 0,
        'TCP_FLAGS': set(), 'START_TIME': None, 'END_TIME': None
    })
    
    for pkt in packets:
        try:
            if IP not in pkt:
                continue
            src_ip = pkt[IP].src
            dst_ip = pkt[IP].dst
            proto_num = pkt[IP].proto
            
            l4_src_port = 0
            l4_dst_port = 0
            l7_proto = 'OTHER'
            
            if TCP in pkt:
                l4_src_port = pkt[TCP].sport
                l4_dst_port = pkt[TCP].dport
                l7_proto = 'TCP'
            elif UDP in pkt:
                l4_src_port = pkt[UDP].sport
                l4_dst_port = pkt[UDP].dport
                l7_proto = 'UDP'
            else:
                continue
            
            flow_key = tuple(sorted([(src_ip, l4_src_port), (dst_ip, l4_dst_port)])) + (proto_num,)
            
            if flows[flow_key]['START_TIME'] is None:
                flows[flow_key]['L4_SRC_PORT'] = l4_src_port
                flows[flow_key]['L4_DST_PORT'] = l4_dst_port
                flows[flow_key]['PROTOCOL'] = proto_num
                flows[flow_key]['L7_PROTO'] = l7_proto
                flows[flow_key]['START_TIME'] = pkt.time
                flows[flow_key]['END_TIME'] = pkt.time
            
            pkt_length = len(pkt)
            timestamp = pkt.time
            
            if (src_ip, l4_src_port) < (dst_ip, l4_dst_port):
                flows[flow_key]['IN_BYTES'] += pkt_length
                flows[flow_key]['IN_PKTS'] += 1
            else:
                flows[flow_key]['OUT_BYTES'] += pkt_length
                flows[flow_key]['OUT_PKTS'] += 1
            
            flows[flow_key]['END_TIME'] = max(flows[flow_key]['END_TIME'], timestamp)
            
            if TCP in pkt:
                try:
                    flows[flow_key]['TCP_FLAGS'].add(int(pkt[TCP].flags))
                except:
                    flows[flow_key]['TCP_FLAGS'].add(0)
        except:
            continue
    
    flow_records = []
    for key, val in flows.items():
        duration = (val['END_TIME'] - val['START_TIME']) * 1000 if val['START_TIME'] and val['END_TIME'] else 0
        tcp_flags = 0
        for f in val['TCP_FLAGS']:
            try:
                tcp_flags |= int(f)
            except:
                continue
        
        flow_records.append({
            'L4_SRC_PORT': val['L4_SRC_PORT'],
            'L4_DST_PORT': val['L4_DST_PORT'],
            'PROTOCOL': val['PROTOCOL'],
            'L7_PROTO': val['L7_PROTO'],
            'IN_BYTES': val['IN_BYTES'],
            'OUT_BYTES': val['OUT_BYTES'],
            'IN_PKTS': val['IN_PKTS'],
            'OUT_PKTS': val['OUT_PKTS'],
            'TCP_FLAGS': tcp_flags,
            'FLOW_DURATION_MILLISECONDS': duration
        })
    
    df = pd.DataFrame(flow_records)
    if not df.empty:
        df['L7_PROTO'] = df['L7_PROTO'].map({'TCP': 6, 'UDP': 17, 'OTHER': 0}).fillna(0).astype(int)
    return df

pcap_file = 'test1.pcapng'
if os.path.exists(pcap_file):
    print(f"Processing {pcap_file}...")
    df_pcap = extract_flow_features(pcap_file)
    print(f"Extracted {len(df_pcap)} flows")
    if not df_pcap.empty:
        for col in FEATURE_COLUMNS:
            print(f"{col:30} min: {df_pcap[col].min():15.2f}  max: {df_pcap[col].max():15.2f}  mean: {df_pcap[col].mean():15.2f}")
    else:
        print("No flows extracted!")
else:
    print(f"{pcap_file} not found!")
