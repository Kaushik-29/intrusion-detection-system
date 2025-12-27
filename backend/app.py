import os
import pickle
import numpy as np
import pandas as pd
from flask import Flask, request, jsonify
from flask_cors import CORS
from werkzeug.utils import secure_filename
from collections import defaultdict, Counter
from scapy.all import rdpcap, IP, TCP, UDP
from sklearn.preprocessing import StandardScaler
from sklearn.ensemble import RandomForestClassifier
from joblib import Parallel, delayed
import tempfile
import traceback
import threading
import time

# Import live capture components
from live_capture.sniffer import LivePacketSniffer, create_sniffer
from live_capture.flow_builder import TimeWindowedFlowBuilder, FlowCache
from live_capture.live_predict import LivePredictionEngine, LiveDetectionPipeline

app = Flask(__name__)
CORS(app)  # Enable CORS for frontend

# Configuration
UPLOAD_FOLDER = tempfile.gettempdir()
ALLOWED_EXTENSIONS = {'pcap', 'pcapng'}
MODEL_PATH = os.path.join(os.path.dirname(__file__), 'rf_ids_model.pkl')
SCALER_PATH = os.path.join(os.path.dirname(__file__), 'scaler.pkl')

app.config['UPLOAD_FOLDER'] = UPLOAD_FOLDER
app.config['MAX_CONTENT_LENGTH'] = 100 * 1024 * 1024  # 100MB max file size

# Required features for the model
FEATURE_COLUMNS = [
    'L4_SRC_PORT', 'L4_DST_PORT', 'PROTOCOL', 'L7_PROTO', 
    'IN_BYTES', 'OUT_BYTES', 'IN_PKTS', 'OUT_PKTS', 
    'TCP_FLAGS', 'FLOW_DURATION_MILLISECONDS'
]

# Global variables for model and scaler
model = None
scaler = None

# Global variables for live detection
live_pipeline = None
live_thread = None
live_running = False



def allowed_file(filename):
    return '.' in filename and filename.rsplit('.', 1)[1].lower() in ALLOWED_EXTENSIONS

def load_model():
    """Load the ML model and scaler"""
    global model, scaler
    
    try:
        # Try to load pre-trained model if exists
        if os.path.exists(MODEL_PATH):
            try:
                # First try normal pickle load
                with open(MODEL_PATH, 'rb') as f:
                    loaded_data = pickle.load(f)
                
                # Handle different model formats
                if isinstance(loaded_data, dict) and 'model' in loaded_data:
                    model = loaded_data['model']
                    if 'scaler' in loaded_data:
                        scaler = loaded_data['scaler']
                    print("Loaded pre-trained model with scaler from dict")
                else:
                    model = loaded_data
                    print("Loaded pre-trained Random Forest model")
                    
            except (AttributeError, pickle.UnpicklingError, ModuleNotFoundError, ImportError) as e:
                # Try custom unpickler for RandomForest class
                print(f"Standard unpickle failed ({e}), trying custom unpickler...")
                try:
                    class CustomUnpickler(pickle.Unpickler):
                        def find_class(self, module, name):
                            if module == "__main__" and name == "RandomForest":
                                return RandomForest
                            if module == "__main__" and name == "Node":
                                return Node
                            # Handle numpy version differences
                            if module == "numpy.core" and name == "multiarray":
                                from numpy.core import multiarray
                                return multiarray
                            if module == "numpy.core" and name == "umath":
                                from numpy.core import umath
                                return umath
                            if module == "numpy._core" and name == "multiarray":
                                from numpy._core import multiarray
                                return multiarray
                            if module == "numpy._core" and name == "umath":
                                from numpy._core import umath
                                return umath
                            return super().find_class(module, name)
                    
                    with open(MODEL_PATH, 'rb') as f:
                        unpickler = CustomUnpickler(f)
                        loaded_data = unpickler.load()
                    
                    if isinstance(loaded_data, dict) and 'model' in loaded_data:
                        model = loaded_data['model']
                        if 'scaler' in loaded_data:
                            scaler = loaded_data['scaler']
                    else:
                        model = loaded_data
                    print("Loaded Random Forest model using custom unpickler")
                    
                except Exception as e2:
                    print(f"Custom unpickler also failed: {e2}")
                    print("Will use fallback model instead")
                    raise
        else:
            # Create a simple fallback model using the training data
            print(f"Model file not found at {MODEL_PATH}. Creating fallback model...")
            model = create_fallback_model()
        
        # Try to load scaler separately if not already loaded
        if scaler is None:
            if os.path.exists(SCALER_PATH):
                with open(SCALER_PATH, 'rb') as f:
                    scaler = pickle.load(f)
                print("Loaded pre-trained scaler")
            else:
                print("No pre-trained scaler found. Will fit on uploaded data.")
                scaler = StandardScaler()
            
    except (ModuleNotFoundError, ImportError, Exception) as e:
        print(f"Error loading model: {e}")
        if isinstance(e, (ModuleNotFoundError, ImportError)):
            print("This is likely due to a numpy version mismatch.")
            print("The model was saved with a different numpy version.")
            print("Installing numpy>=2.0.0 should fix this.")
        traceback.print_exc()
        # Fallback to creating a new model
        print("Using fallback model...")
        model = create_fallback_model()
        scaler = StandardScaler()

def create_fallback_model():
    """Create a fallback model using the training data"""
    csv_path = os.path.join(os.path.dirname(__file__), 'NF-CSE-CIC-IDS2018_cleaned_undersampled_man.csv')
    
    if os.path.exists(csv_path):
        try:
            print("Training fallback Random Forest model from CSV...")
            df = pd.read_csv(csv_path)
            X = df.drop(columns=['Label'], errors='ignore').values
            y = df['Label'].values
            
            # Convert labels to numeric if needed
            if y.dtype == object:
                y = pd.Series(y).map({'Benign': 0, 'Attack': 1}).fillna(0).astype(int).values
            
            # Use a subset for faster training
            if len(X) > 10000:
                sample_size = 10000
                indices = np.random.choice(len(X), sample_size, replace=False)
                X = X[indices]
                y = y[indices]
            
            # Use sklearn's RandomForestClassifier as fallback
            model = RandomForestClassifier(n_estimators=50, max_depth=15, n_jobs=-1, random_state=42)
            model.fit(X, y)
            print("Fallback Random Forest model trained successfully")
            return model
        except Exception as e:
            print(f"Error creating fallback model: {e}")
            traceback.print_exc()
    
    # Return a dummy model that always predicts "Normal"
    print("Creating dummy model")
    return DummyModel()

class DummyModel:
    """Dummy model that always predicts Normal (0)"""
    def predict(self, X):
        return np.zeros(X.shape[0], dtype=int)

# Define RandomForest class for unpickling custom models
class Node:
    def __init__(self, feature=None, threshold=None, left=None, right=None, value=None, samples=0):
        self.feature = feature
        self.threshold = threshold
        self.left = left
        self.right = right
        self.value = value
        self.samples = samples

class RandomForest:
    """Custom Random Forest class for loading models"""
    def __init__(self, n_trees=50, max_depth=15, min_samples_split=2, feature_subsample=None, n_jobs=-1):
        self.n_trees = n_trees
        self.max_depth = max_depth
        self.min_samples_split = min_samples_split
        self.feature_subsample = feature_subsample
        self.n_jobs = n_jobs
        self.trees = []
        self.feature_importances_ = None
    
    def predict(self, X):
        """Predict using all trees and majority voting"""
        tree_preds = np.zeros((X.shape[0], len(self.trees)), dtype=int)
        for i, tree in enumerate(self.trees):
            tree_preds[:, i] = [predict_tree(tree, x) for x in X]
        y_pred = [Counter(row).most_common(1)[0][0] for row in tree_preds]
        return np.array(y_pred)

def predict_tree(node, x):
    """Predict using a single tree"""
    while node.value is None:
        node = node.left if x[node.feature] <= node.threshold else node.right
    return node.value

def extract_flow_features(pcap_path):
    """Extract flow features from pcap file using scapy"""
    print(f"Processing pcap file: {pcap_path}")
    
    try:
        packets = rdpcap(pcap_path)
    except Exception as e:
        print(f"Error reading pcap file: {e}")
        return pd.DataFrame()
    
    flows = defaultdict(lambda: {
        'L4_SRC_PORT': 0,
        'L4_DST_PORT': 0,
        'PROTOCOL': 0,
        'L7_PROTO': '',
        'IN_BYTES': 0,
        'OUT_BYTES': 0,
        'IN_PKTS': 0,
        'OUT_PKTS': 0,
        'TCP_FLAGS': set(),
        'START_TIME': None,
        'END_TIME': None
    })
    
    for pkt in packets:
        try:
            if IP not in pkt:
                continue
                
            src_ip = pkt[IP].src
            dst_ip = pkt[IP].dst
            proto_num = pkt[IP].proto
            
            # Get ports and protocol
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
                continue  # Skip non-TCP/UDP packets
            
            # Create bidirectional flow key
            flow_key = tuple(sorted([(src_ip, l4_src_port), (dst_ip, l4_dst_port)])) + (proto_num,)
            
            # Initialize flow if first packet
            if flows[flow_key]['START_TIME'] is None:
                flows[flow_key]['L4_SRC_PORT'] = l4_src_port
                flows[flow_key]['L4_DST_PORT'] = l4_dst_port
                flows[flow_key]['PROTOCOL'] = proto_num
                flows[flow_key]['L7_PROTO'] = l7_proto
                flows[flow_key]['START_TIME'] = pkt.time
                flows[flow_key]['END_TIME'] = pkt.time
            
            # Update flow statistics
            pkt_length = len(pkt)
            timestamp = pkt.time
            
            if (src_ip, l4_src_port) < (dst_ip, l4_dst_port):
                flows[flow_key]['IN_BYTES'] += pkt_length
                flows[flow_key]['IN_PKTS'] += 1
            else:
                flows[flow_key]['OUT_BYTES'] += pkt_length
                flows[flow_key]['OUT_PKTS'] += 1
            
            flows[flow_key]['END_TIME'] = max(flows[flow_key]['END_TIME'], timestamp)
            
            # Collect TCP flags as integer values
            if TCP in pkt:
                try:
                    flows[flow_key]['TCP_FLAGS'].add(int(pkt[TCP].flags))
                except Exception:
                    # Fallback: treat as 0 if conversion fails
                    flows[flow_key]['TCP_FLAGS'].add(0)
                
        except Exception as e:
            continue  # Skip malformed packets
    
    # Convert to DataFrame
    flow_records = []
    for key, val in flows.items():
        duration = (val['END_TIME'] - val['START_TIME']) * 1000 if val['START_TIME'] and val['END_TIME'] else 0
        # Combine TCP flags via bitwise OR to form a bitmask
        tcp_flags = 0
        for f in val['TCP_FLAGS']:
            try:
                tcp_flags |= int(f)
            except Exception:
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
    
    # Encode categorical values
    if not df.empty:
        df['L7_PROTO'] = df['L7_PROTO'].map({'TCP': 6, 'UDP': 17, 'OTHER': 0}).fillna(0).astype(int)
    
    print(f"Extracted {len(df)} flows from pcap file")
    return df

@app.route('/api/health', methods=['GET'])
def health_check():
    """Health check endpoint"""
    return jsonify({'status': 'ok', 'message': 'Backend is running'})

@app.route('/api/live/start', methods=['POST'])
def start_live_capture():
    """Start live packet capture and detection"""
    global live_pipeline, live_thread, live_running
    
    if live_running:
        return jsonify({'error': 'Live capture already running'}), 400
    
    try:
        # Create pipeline components
        sniffer = create_sniffer(
            interface=None,  # Auto-select interface
            packet_filter='tcp or udp'  # Only TCP/UDP
        )
        
        flow_builder = TimeWindowedFlowBuilder(
            time_window_seconds=5.0,
            flow_timeout_seconds=30.0
        )
        
        prediction_engine = LivePredictionEngine(
            model_path=MODEL_PATH,
            scaler_path=SCALER_PATH,
            feature_columns=FEATURE_COLUMNS
        )
        
        flow_cache = FlowCache(max_flows=1000)
        
        # Create the pipeline
        live_pipeline = LiveDetectionPipeline(
            sniffer=sniffer,
            flow_builder=flow_builder,
            prediction_engine=prediction_engine,
            flow_cache=flow_cache
        )
        
        # Start background processing thread
        live_running = True
        live_thread = threading.Thread(target=_live_detection_loop, daemon=True)
        live_thread.start()
        
        return jsonify({
            'status': 'started',
            'message': 'Live capture started successfully'
        })
    
    except Exception as e:
        print(f"[API] Error starting live capture: {e}")
        traceback.print_exc()
        return jsonify({'error': str(e)}), 500

@app.route('/api/live/stop', methods=['POST'])
def stop_live_capture():
    """Stop live packet capture and detection"""
    global live_pipeline, live_running
    
    if not live_running or not live_pipeline:
        return jsonify({'error': 'Live capture not running'}), 400
    
    try:
        live_running = False
        live_pipeline.sniffer.stop()
        
        # Give thread time to finish
        time.sleep(1)
        
        return jsonify({
            'status': 'stopped',
            'message': 'Live capture stopped successfully'
        })
    
    except Exception as e:
        print(f"[API] Error stopping live capture: {e}")
        return jsonify({'error': str(e)}), 500

@app.route('/api/live', methods=['GET'])
def get_live_predictions():
    """Get latest predictions from live capture"""
    if not live_running or not live_pipeline:
        return jsonify({
            'error': 'Live capture not running',
            'status': 'stopped'
        }), 400
    
    try:
        # Get cached flows (most recent)
        cache_stats = live_pipeline.flow_cache.get_stats()
        all_flows = live_pipeline.flow_cache.get_flows(limit=100)
        attack_flows = live_pipeline.flow_cache.get_attack_flows(limit=100)
        
        # Calculate statistics
        total_flows = cache_stats['total_flows']
        attack_count = cache_stats['attack_flows']
        normal_count = cache_stats['benign_flows']
        
        # Get summary
        pipeline_summary = live_pipeline.get_summary()
        
        response = {
            'status': 'running',
            'timestamp': pipeline_summary['timestamp'],
            'statistics': {
                'totalFlows': total_flows,
                'attackCount': attack_count,
                'normalCount': normal_count,
                'bufferedPackets': pipeline_summary['sniffer'].get('buffered_packets', 0)
            },
            'flows': all_flows[:100],  # Return top 100 most recent
            'attackFlows': attack_flows[:50],  # Return top 50 attacks
            'pipeline': pipeline_summary
        }
        
        return jsonify(response)
    
    except Exception as e:
        print(f"[API] Error getting live predictions: {e}")
        traceback.print_exc()
        return jsonify({'error': str(e)}), 500

@app.route('/api/live/status', methods=['GET'])
def get_live_status():
    """Get live capture status and statistics"""
    if not live_pipeline:
        return jsonify({'status': 'stopped'})
    
    try:
        summary = live_pipeline.get_summary()
        return jsonify({
            'status': 'running' if live_running else 'stopped',
            'summary': summary
        })
    
    except Exception as e:
        print(f"[API] Error getting live status: {e}")
        return jsonify({'error': str(e)}), 500

def _live_detection_loop():
    """Background thread that continuously processes packets"""
    global live_pipeline, live_running
    
    print("[LiveLoop] Detection loop started")
    
    while live_running:
        try:
            if live_pipeline:
                # Execute one detection cycle
                result = live_pipeline.process_cycle()
                
                if result['attacks_detected'] > 0:
                    print(f"[LiveLoop] ⚠️  {result['attacks_detected']} attacks detected in {result['flows_detected']} flows")
            
            # Sleep briefly to avoid 100% CPU
            time.sleep(0.5)
        
        except Exception as e:
            print(f"[LiveLoop] Error in detection loop: {e}")
            traceback.print_exc()
            time.sleep(1)
    
    print("[LiveLoop] Detection loop stopped")

@app.route('/api/analyze', methods=['POST'])
def analyze_pcap():
    """Analyze uploaded pcap file"""
    try:
        if 'file' not in request.files:
            return jsonify({'error': 'No file provided'}), 400
        
        file = request.files['file']
        
        if file.filename == '':
            return jsonify({'error': 'No file selected'}), 400
        
        if not allowed_file(file.filename):
            return jsonify({'error': 'Invalid file type. Only .pcap and .pcapng files are allowed.'}), 400
        
        # Save uploaded file
        filename = secure_filename(file.filename)
        filepath = os.path.join(app.config['UPLOAD_FOLDER'], filename)
        file.save(filepath)
        
        try:
            # Extract flow features
            df = extract_flow_features(filepath)
            
            if df.empty:
                return jsonify({'error': 'No valid flows extracted from pcap file'}), 400
            
            # Prepare features for model
            # Ensure all required columns exist
            for col in FEATURE_COLUMNS:
                if col not in df.columns:
                    df[col] = 0
            
            X = df[FEATURE_COLUMNS].values
            
            # Scale features
            if scaler is None:
                raise Exception("Scaler not initialized. Please check model loading.")
            
            if not hasattr(scaler, 'mean_') or scaler.mean_ is None:
                print("WARNING: Scaler not fitted properly. Fitting on current data...")
                scaler.fit(X)
            
            X_scaled = scaler.transform(X)
            
            # Make predictions
            predictions = model.predict(X_scaled)
            
            # Convert predictions to labels
            # Assuming 0 = Benign/Normal, 1 = Attack
            labels = ['Normal' if p == 0 else 'Attack' for p in predictions]
            
            # Calculate statistics
            total_flows = len(df)
            attack_count = sum(1 for l in labels if l == 'Attack')
            normal_count = total_flows - attack_count
            
            # Format flows for frontend
            flows = []
            for i, (idx, row) in enumerate(df.iterrows()):
                l7_proto_num = int(row['L7_PROTO']) if isinstance(row['L7_PROTO'], (int, float, np.integer)) else 0
                proto_str = 'TCP' if l7_proto_num == 6 else 'UDP' if l7_proto_num == 17 else 'OTHER'
                
                flows.append({
                    'id': i + 1,
                    'srcPort': int(row['L4_SRC_PORT']),
                    'dstPort': int(row['L4_DST_PORT']),
                    'protocol': int(row['PROTOCOL']),
                    'l7Proto': l7_proto_num,
                    'inBytes': int(row['IN_BYTES']),
                    'outBytes': int(row['OUT_BYTES']),
                    'inPackets': int(row['IN_PKTS']),
                    'outPackets': int(row['OUT_PKTS']),
                    'tcpFlags': int(row['TCP_FLAGS']),
                    'flowDurationMs': float(row['FLOW_DURATION_MILLISECONDS']),
                    'prediction': labels[i]
                })
            
            # Limit flows returned to frontend (first 100 for performance)
            flows_display = flows[:100]
            
            result = {
                'totalFlows': total_flows,
                'attackCount': attack_count,
                'normalCount': normal_count,
                'flows': flows_display
            }
            
            return jsonify(result)
            
        finally:
            # Clean up uploaded file
            if os.path.exists(filepath):
                os.remove(filepath)
                
    except Exception as e:
        print(f"Error analyzing pcap: {e}")
        traceback.print_exc()
        return jsonify({'error': f'Error processing file: {str(e)}'}), 500

if __name__ == '__main__':
    print("Loading ML model...")
    load_model()
    print("Starting Flask server on http://localhost:5000")
    app.run(host='0.0.0.0', port=5000, debug=True)
