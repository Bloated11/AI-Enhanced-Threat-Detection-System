from data_generator import SyntheticNetworkDataGenerator
from threat_detector import ThreatDetectionModel
from traffic_analyzer import RealTimeTrafficAnalyzer

print("Testing imports...")
print("All imports successful!")

print("\nGenerating synthetic data...")
gen = SyntheticNetworkDataGenerator(normal_percentage=0.85)
df = gen.generate_dataset(n_samples=100)
print(f"Generated {len(df)} data points")

print("\nTraining model...")
model = ThreatDetectionModel(model_type='isolation_forest')
model.train(df)
print("Model trained successfully!")

print("\nTesting predictions...")
test_df = gen.generate_dataset(n_samples=10)
predictions, scores = model.predict(test_df)
print(f"Made predictions for {len(predictions)} samples")
print(f"Anomalies detected: {sum(predictions)}")

print("\nAll tests passed!")
