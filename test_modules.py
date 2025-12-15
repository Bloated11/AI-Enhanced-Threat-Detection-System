import unittest
import tempfile
from pathlib import Path
from datetime import datetime
from uuid import uuid4

from config import TestingConfig
from data_generator import SyntheticNetworkDataGenerator
from threat_detector import ThreatDetectionModel
from traffic_analyzer import RealTimeTrafficAnalyzer
from alert_system import AlertSystem, AlertType
from database import DatabaseManager

class TestDataGenerator(unittest.TestCase):
    def setUp(self):
        self.generator = SyntheticNetworkDataGenerator(normal_percentage=0.8)
    
    def test_generate_dataset(self):
        df = self.generator.generate_dataset(n_samples=100)
        self.assertEqual(len(df), 100)
        self.assertIn('src_ip', df.columns)
        self.assertIn('protocol', df.columns)
    
    def test_normal_traffic(self):
        df = self.generator.generate_dataset(n_samples=100)
        normal_count = len(df[df['label'] == 0])
        self.assertGreater(normal_count, 75)
    
    def test_anomalous_traffic(self):
        df = self.generator.generate_dataset(n_samples=100)
        anomaly_count = len(df[df['label'] == 1])
        self.assertGreater(anomaly_count, 10)

class TestThreatDetectionModel(unittest.TestCase):
    def setUp(self):
        self.generator = SyntheticNetworkDataGenerator()
        self.model = ThreatDetectionModel(model_type='isolation_forest')
        self.train_data = self.generator.generate_dataset(n_samples=500)
    
    def test_model_training(self):
        self.model.train(self.train_data)
        self.assertIsNotNone(self.model.model)
    
    def test_model_prediction(self):
        self.model.train(self.train_data)
        test_data = self.generator.generate_dataset(n_samples=10)
        predictions, scores = self.model.predict(test_data)
        
        self.assertEqual(len(predictions), 10)
        self.assertEqual(len(scores), 10)
        self.assertTrue(all(0 <= score <= 1 for score in scores))
    
    def test_single_prediction(self):
        self.model.train(self.train_data)
        test_row = self.train_data.iloc[0].to_dict()
        prediction, score = self.model.predict_single(test_row)
        
        self.assertIsInstance(prediction, (int, type(True)))
        self.assertIsInstance(score, float)
        self.assertTrue(0 <= score <= 1)
    
    def test_model_persistence(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            model_path = Path(tmpdir) / "test_model.pkl"
            
            self.model.train(self.train_data)
            self.model.save_model(str(model_path))
            
            self.assertTrue(model_path.exists())
            
            new_model = ThreatDetectionModel()
            self.assertTrue(new_model.load_model(str(model_path)))
            self.assertIsNotNone(new_model.model)

class TestTrafficAnalyzer(unittest.TestCase):
    def setUp(self):
        self.generator = SyntheticNetworkDataGenerator()
        self.model = ThreatDetectionModel()
        self.train_data = self.generator.generate_dataset(n_samples=500)
        self.model.train(self.train_data)
        self.analyzer = RealTimeTrafficAnalyzer(detection_model=self.model)
    
    def test_traffic_analysis(self):
        test_data = self.generator.generate_dataset(n_samples=10)
        
        for idx, row in test_data.iterrows():
            self.analyzer.add_traffic(row.to_dict())
        
        stats = self.analyzer.get_statistics()
        self.assertEqual(stats['total_flows'], 10)
    
    def test_statistics(self):
        test_data = self.generator.generate_dataset(n_samples=50)
        
        for idx, row in test_data.iterrows():
            self.analyzer.add_traffic(row.to_dict())
        
        stats = self.analyzer.get_statistics()
        self.assertIn('total_flows', stats)
        self.assertIn('anomalies_detected', stats)
        self.assertIn('threat_level', stats)
    
    def test_top_ips(self):
        test_data = self.generator.generate_dataset(n_samples=100)
        
        for idx, row in test_data.iterrows():
            self.analyzer.add_traffic(row.to_dict())
        
        top_ips = self.analyzer.get_top_malicious_ips(limit=5)
        self.assertLessEqual(len(top_ips), 5)

class TestAlertSystem(unittest.TestCase):
    def setUp(self):
        self.alert_system = AlertSystem()
    
    def test_create_alert(self):
        alert = self.alert_system.create_alert(
            alert_type=AlertType.PORT_SCAN,
            src_ip="192.168.1.1",
            dst_ip="10.0.0.1",
            description="Test alert",
            anomaly_score=0.85
        )
        
        self.assertIsNotNone(alert)
        self.assertEqual(alert.src_ip, "192.168.1.1")
        self.assertEqual(alert.severity.name, 'HIGH')
    
    def test_alert_severity(self):
        alert_critical = self.alert_system.create_alert(
            alert_type=AlertType.DDOS_ATTACK,
            src_ip="10.0.0.1",
            dst_ip="192.168.1.1",
            description="Critical alert",
            anomaly_score=0.9
        )
        
        alert_low = self.alert_system.create_alert(
            alert_type=AlertType.ANOMALOUS_TRAFFIC,
            src_ip="10.0.0.2",
            dst_ip="192.168.1.2",
            description="Low alert",
            anomaly_score=0.3
        )
        
        self.assertEqual(alert_critical.severity.name, 'CRITICAL')
        self.assertEqual(alert_low.severity.name, 'LOW')
    
    def test_alert_statistics(self):
        for i in range(10):
            self.alert_system.create_alert(
                alert_type=AlertType.PORT_SCAN,
                src_ip=f"192.168.1.{i}",
                dst_ip="10.0.0.1",
                description=f"Alert {i}",
                anomaly_score=0.5 + (i * 0.05)
            )
        
        stats = self.alert_system.get_alert_statistics()
        self.assertEqual(stats['total_alerts'], 10)

class TestDatabase(unittest.TestCase):
    def setUp(self):
        config = TestingConfig()
        self.db = DatabaseManager(config)
    
    def test_database_initialization(self):
        self.assertIsNotNone(self.db.engine)
    
    def test_add_alert(self):
        alert_data = {
            'id': str(uuid4()),
            'timestamp': datetime.now(),
            'alert_type': 'Port Scan',
            'severity': 'HIGH',
            'src_ip': '192.168.1.1',
            'dst_ip': '10.0.0.1',
            'src_port': 12345,
            'dst_port': 22,
            'protocol': 'TCP',
            'anomaly_score': 0.75,
            'description': 'Test alert'
        }
        
        success = self.db.add_alert(alert_data)
        self.assertTrue(success)
    
    def test_get_recent_alerts(self):
        for i in range(5):
            self.db.add_alert({
                'id': str(uuid4()),
                'timestamp': datetime.now(),
                'alert_type': 'DDoS Attack',
                'severity': 'CRITICAL',
                'src_ip': f'192.168.1.{i}',
                'dst_ip': '10.0.0.1',
                'anomaly_score': 0.9,
                'description': f'Test alert {i}'
            })
        
        alerts = self.db.get_recent_alerts(limit=10)
        self.assertEqual(len(alerts), 5)
    
    def test_alert_acknowledgment(self):
        alert_id = str(uuid4())
        self.db.add_alert({
            'id': alert_id,
            'timestamp': datetime.now(),
            'alert_type': 'Port Scan',
            'severity': 'HIGH',
            'src_ip': '192.168.1.1',
            'dst_ip': '10.0.0.1',
            'anomaly_score': 0.75,
            'description': 'Test'
        })
        
        success = self.db.acknowledge_alert(alert_id, "Investigated - benign")
        self.assertTrue(success)

if __name__ == '__main__':
    unittest.main()
