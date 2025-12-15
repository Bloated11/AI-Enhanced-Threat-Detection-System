import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest, RandomForestClassifier
from sklearn.preprocessing import StandardScaler, LabelEncoder
from sklearn.model_selection import train_test_split
from sklearn.metrics import confusion_matrix, classification_report, roc_auc_score
import joblib
from datetime import datetime
import logging
from pathlib import Path
from config import get_config

logger = logging.getLogger(__name__)
config = get_config()

class ThreatDetectionModel:
    def __init__(self, model_type='isolation_forest'):
        self.model_type = model_type
        self.scaler = StandardScaler()
        self.label_encoders = {}
        self.model = None
        self.feature_columns = None
        self.accuracy = 0
        self.false_positive_rate = 0
        
    def preprocess_data(self, df):
        df_processed = df.copy()
        categorical_features = ['src_ip', 'dst_ip', 'protocol']
        
        for feature in categorical_features:
            if feature in df_processed.columns:
                if feature not in self.label_encoders:
                    self.label_encoders[feature] = LabelEncoder()
                    df_processed[feature] = self.label_encoders[feature].fit_transform(df_processed[feature].astype(str))
                else:
                    df_processed[feature] = self.label_encoders[feature].transform(df_processed[feature].astype(str))
        
        numerical_features = ['src_port', 'dst_port', 'packet_size', 'duration', 'flow_rate', 'entropy', 'byte_count']
        feature_columns = categorical_features + numerical_features
        
        X = df_processed[feature_columns].fillna(0)
        
        return X, feature_columns
    
    def train(self, df):
        X, self.feature_columns = self.preprocess_data(df)
        X_scaled = self.scaler.fit_transform(X)
        
        if self.model_type == 'isolation_forest':
            self.model = IsolationForest(contamination=0.15, random_state=42, n_estimators=100)
            self.model.fit(X_scaled)
            y_pred = self.model.predict(X_scaled)
            y_pred = (y_pred == -1).astype(int)
        else:
            y = df['label'].values
            X_train, X_test, y_train, y_test = train_test_split(X_scaled, y, test_size=0.2, random_state=42, stratify=y)
            
            self.model = RandomForestClassifier(n_estimators=100, max_depth=10, random_state=42)
            self.model.fit(X_train, y_train)
            y_pred = self.model.predict(X_test)
            
            from sklearn.metrics import accuracy_score, confusion_matrix
            self.accuracy = accuracy_score(y_test, y_pred)
            tn, fp, fn, tp = confusion_matrix(y_test, y_pred).ravel()
            self.false_positive_rate = fp / (fp + tn) if (fp + tn) > 0 else 0
        
        return self
    
    def predict(self, df):
        X, _ = self.preprocess_data(df)
        X_scaled = self.scaler.transform(X)
        
        if self.model_type == 'isolation_forest':
            predictions = self.model.predict(X_scaled)
            predictions = (predictions == -1).astype(int)
        else:
            predictions = self.model.predict(X_scaled)
        
        scores = self.get_anomaly_scores(X_scaled)
        
        return predictions, scores
    
    def get_anomaly_scores(self, X_scaled):
        if self.model_type == 'isolation_forest':
            scores = -self.model.score_samples(X_scaled)
            scores = (scores - scores.min()) / (scores.max() - scores.min())
        else:
            try:
                scores = self.model.predict_proba(X_scaled)[:, 1]
            except:
                scores = self.model.predict(X_scaled).astype(float)
        
        return scores
    
    def predict_single(self, row_dict):
        df_single = pd.DataFrame([row_dict])
        predictions, scores = self.predict(df_single)
        return predictions[0], scores[0]
    
    def save_model(self, filepath=None):
        if filepath is None:
            filepath = config.MODEL_PATH
        
        try:
            Path(filepath).parent.mkdir(parents=True, exist_ok=True)
            
            model_data = {
                'model': self.model,
                'scaler': self.scaler,
                'label_encoders': self.label_encoders,
                'feature_columns': self.feature_columns,
                'model_type': self.model_type,
                'accuracy': self.accuracy,
                'fpr': self.false_positive_rate,
                'timestamp': datetime.now().isoformat()
            }
            
            joblib.dump(model_data, filepath)
            logger.info(f"Model saved successfully to {filepath}")
            return True
        except Exception as e:
            logger.error(f"Failed to save model: {e}")
            return False
    
    def load_model(self, filepath=None):
        if filepath is None:
            filepath = config.MODEL_PATH
        
        try:
            if not Path(filepath).exists():
                logger.warning(f"Model file not found: {filepath}")
                return False
            
            data = joblib.load(filepath)
            self.model = data['model']
            self.scaler = data['scaler']
            self.label_encoders = data['label_encoders']
            self.feature_columns = data['feature_columns']
            self.model_type = data['model_type']
            self.accuracy = data.get('accuracy', 0)
            self.false_positive_rate = data.get('fpr', 0)
            
            logger.info(f"Model loaded successfully from {filepath}")
            return True
        except Exception as e:
            logger.error(f"Failed to load model: {e}")
            return False
