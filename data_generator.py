import numpy as np
import pandas as pd
from datetime import datetime, timedelta
import random

class SyntheticNetworkDataGenerator:
    def __init__(self, normal_percentage=0.85):
        self.normal_percentage = normal_percentage
        self.feature_names = [
            'src_ip', 'dst_ip', 'src_port', 'dst_port', 
            'protocol', 'packet_size', 'duration', 'flow_rate',
            'entropy', 'byte_count'
        ]
    
    def generate_normal_traffic(self, n_samples):
        data = []
        for _ in range(n_samples):
            data.append({
                'src_ip': f"{random.randint(192,192)}.{random.randint(168,168)}.{random.randint(1,255)}.{random.randint(1,254)}",
                'dst_ip': f"{random.randint(8,8)}.{random.randint(8,8)}.{random.randint(8,8)}.{random.randint(8,8)}",
                'src_port': random.randint(49152, 65535),
                'dst_port': random.choice([80, 443, 22, 23, 53, 123]),
                'protocol': random.choice(['TCP', 'UDP']),
                'packet_size': np.random.normal(512, 100),
                'duration': np.random.exponential(1.5),
                'flow_rate': np.random.normal(100, 20),
                'entropy': np.random.uniform(3.5, 7.9),
                'byte_count': np.random.normal(5000, 1000),
                'label': 0,
                'timestamp': datetime.now() - timedelta(seconds=random.randint(0, 3600))
            })
        return data
    
    def generate_anomalous_traffic(self, n_samples):
        data = []
        attack_types = ['Port Scan', 'DDoS', 'Data Exfiltration', 'Brute Force']
        
        for _ in range(n_samples):
            attack_type = random.choice(attack_types)
            
            if attack_type == 'Port Scan':
                row = {
                    'src_ip': f"{random.randint(10,10)}.{random.randint(0,255)}.{random.randint(0,255)}.{random.randint(1,254)}",
                    'dst_ip': f"{random.randint(192,192)}.{random.randint(168,168)}.{random.randint(1,255)}.{random.randint(1,254)}",
                    'src_port': random.randint(1024, 65535),
                    'dst_port': random.randint(1, 1023),
                    'protocol': 'TCP',
                    'packet_size': np.random.normal(64, 10),
                    'duration': np.random.exponential(0.3),
                    'flow_rate': np.random.normal(500, 100),
                    'entropy': np.random.uniform(1.5, 3.0),
                    'byte_count': np.random.normal(1000, 200),
                }
            elif attack_type == 'DDoS':
                row = {
                    'src_ip': f"{random.randint(172,172)}.{random.randint(16,31)}.{random.randint(0,255)}.{random.randint(1,254)}",
                    'dst_ip': f"{random.randint(192,192)}.{random.randint(168,168)}.{random.randint(1,255)}.{random.randint(1,254)}",
                    'src_port': random.randint(49152, 65535),
                    'dst_port': random.choice([80, 443, 53]),
                    'protocol': random.choice(['TCP', 'UDP']),
                    'packet_size': np.random.normal(100, 50),
                    'duration': np.random.exponential(0.5),
                    'flow_rate': np.random.normal(1000, 200),
                    'entropy': np.random.uniform(7.0, 7.9),
                    'byte_count': np.random.normal(10000, 2000),
                }
            elif attack_type == 'Data Exfiltration':
                row = {
                    'src_ip': f"{random.randint(192,192)}.{random.randint(168,168)}.{random.randint(1,255)}.{random.randint(1,254)}",
                    'dst_ip': f"{random.randint(8,8)}.{random.randint(8,8)}.{random.randint(8,8)}.{random.randint(8,8)}",
                    'src_port': random.randint(49152, 65535),
                    'dst_port': 443,
                    'protocol': 'TCP',
                    'packet_size': np.random.normal(1024, 200),
                    'duration': np.random.exponential(10),
                    'flow_rate': np.random.normal(50, 10),
                    'entropy': np.random.uniform(7.5, 7.95),
                    'byte_count': np.random.normal(50000, 10000),
                }
            else:
                row = {
                    'src_ip': f"{random.randint(10,10)}.{random.randint(0,255)}.{random.randint(0,255)}.{random.randint(1,254)}",
                    'dst_ip': f"{random.randint(192,192)}.{random.randint(168,168)}.{random.randint(1,255)}.{random.randint(1,254)}",
                    'src_port': random.randint(22, 23),
                    'dst_port': random.choice([22, 23]),
                    'protocol': 'TCP',
                    'packet_size': np.random.normal(256, 50),
                    'duration': np.random.exponential(5),
                    'flow_rate': np.random.normal(200, 50),
                    'entropy': np.random.uniform(2.0, 4.0),
                    'byte_count': np.random.normal(3000, 500),
                }
            
            row['label'] = 1
            row['attack_type'] = attack_type
            row['timestamp'] = datetime.now() - timedelta(seconds=random.randint(0, 3600))
            data.append(row)
        
        return data
    
    def generate_dataset(self, n_samples=10000):
        n_normal = int(n_samples * self.normal_percentage)
        n_anomalous = n_samples - n_normal
        
        normal_data = self.generate_normal_traffic(n_normal)
        anomalous_data = self.generate_anomalous_traffic(n_anomalous)
        
        all_data = normal_data + anomalous_data
        df = pd.DataFrame(all_data)
        df = df.sample(frac=1).reset_index(drop=True)
        
        return df
