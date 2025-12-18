import numpy as np
from sklearn.ensemble import RandomForestClassifier, GradientBoostingClassifier, VotingClassifier, AdaBoostClassifier
from sklearn.model_selection import GridSearchCV, RandomizedSearchCV, cross_val_score
from sklearn.preprocessing import StandardScaler
from sklearn.metrics import precision_score, recall_score, f1_score, roc_auc_score, confusion_matrix
from datetime import datetime
from typing import Dict, List, Any, Tuple
import json

class HyperparameterOptimizer:
    def __init__(self, model_type: str = 'random_forest'):
        self.model_type = model_type
        self.best_model = None
        self.best_params = None
        self.optimization_history = []
    
    def optimize_random_forest(self, X_train: np.ndarray, y_train: np.ndarray, 
                               X_val: np.ndarray, y_val: np.ndarray) -> Dict:
        param_grid = {
            'n_estimators': [50, 100, 200, 300],
            'max_depth': [5, 10, 15, 20, None],
            'min_samples_split': [2, 5, 10],
            'min_samples_leaf': [1, 2, 4],
            'max_features': ['sqrt', 'log2'],
            'criterion': ['gini', 'entropy']
        }
        
        rf = RandomForestClassifier(random_state=42)
        
        print("Running GridSearchCV for Random Forest...")
        grid_search = GridSearchCV(rf, param_grid, cv=5, n_jobs=-1, scoring='f1_weighted')
        grid_search.fit(X_train, y_train)
        
        self.best_model = grid_search.best_estimator_
        self.best_params = grid_search.best_params_
        
        y_pred = self.best_model.predict(X_val)
        
        result = {
            'model_type': 'random_forest',
            'optimization_method': 'grid_search',
            'best_params': self.best_params,
            'best_score': grid_search.best_score_,
            'val_accuracy': self.best_model.score(X_val, y_val),
            'val_f1': f1_score(y_val, y_pred, average='weighted'),
            'val_precision': precision_score(y_val, y_pred, average='weighted'),
            'val_recall': recall_score(y_val, y_pred, average='weighted')
        }
        
        self.optimization_history.append(result)
        return result
    
    def optimize_gradient_boosting(self, X_train: np.ndarray, y_train: np.ndarray,
                                   X_val: np.ndarray, y_val: np.ndarray) -> Dict:
        param_grid = {
            'n_estimators': [100, 200, 300],
            'learning_rate': [0.01, 0.05, 0.1, 0.2],
            'max_depth': [3, 5, 7, 9],
            'min_samples_split': [2, 5, 10],
            'subsample': [0.8, 0.9, 1.0],
            'loss': ['deviance', 'exponential']
        }
        
        gb = GradientBoostingClassifier(random_state=42)
        
        print("Running RandomizedSearchCV for Gradient Boosting...")
        random_search = RandomizedSearchCV(gb, param_grid, n_iter=20, cv=5, 
                                          n_jobs=-1, scoring='f1_weighted', random_state=42)
        random_search.fit(X_train, y_train)
        
        self.best_model = random_search.best_estimator_
        self.best_params = random_search.best_params_
        
        y_pred = self.best_model.predict(X_val)
        
        result = {
            'model_type': 'gradient_boosting',
            'optimization_method': 'random_search',
            'best_params': self.best_params,
            'best_score': random_search.best_score_,
            'val_accuracy': self.best_model.score(X_val, y_val),
            'val_f1': f1_score(y_val, y_pred, average='weighted'),
            'val_precision': precision_score(y_val, y_pred, average='weighted'),
            'val_recall': recall_score(y_val, y_pred, average='weighted')
        }
        
        self.optimization_history.append(result)
        return result
    
    def optimize_adaboost(self, X_train: np.ndarray, y_train: np.ndarray,
                         X_val: np.ndarray, y_val: np.ndarray) -> Dict:
        param_grid = {
            'n_estimators': [50, 100, 150, 200],
            'learning_rate': [0.5, 0.8, 1.0, 1.2],
            'algorithm': ['SAMME', 'SAMME.R']
        }
        
        ada = AdaBoostClassifier(random_state=42)
        
        print("Running GridSearchCV for AdaBoost...")
        grid_search = GridSearchCV(ada, param_grid, cv=5, n_jobs=-1, scoring='f1_weighted')
        grid_search.fit(X_train, y_train)
        
        self.best_model = grid_search.best_estimator_
        self.best_params = grid_search.best_params_
        
        y_pred = self.best_model.predict(X_val)
        
        result = {
            'model_type': 'adaboost',
            'optimization_method': 'grid_search',
            'best_params': self.best_params,
            'best_score': grid_search.best_score_,
            'val_accuracy': self.best_model.score(X_val, y_val),
            'val_f1': f1_score(y_val, y_pred, average='weighted'),
            'val_precision': precision_score(y_val, y_pred, average='weighted'),
            'val_recall': recall_score(y_val, y_pred, average='weighted')
        }
        
        self.optimization_history.append(result)
        return result

class EnsembleModelBuilder:
    def __init__(self):
        self.ensemble_models: Dict[str, Any] = {}
        self.ensemble_performance: Dict[str, Dict] = {}
    
    def build_voting_ensemble(self, models: List[Tuple[str, Any]], 
                             voting: str = 'soft', weights: List[float] = None) -> Any:
        estimators = [(name, model) for name, model in models]
        
        ensemble = VotingClassifier(estimators=estimators, voting=voting, weights=weights)
        
        return ensemble
    
    def build_stacking_ensemble(self, X_train: np.ndarray, y_train: np.ndarray,
                               X_val: np.ndarray, y_val: np.ndarray) -> Dict:
        base_learners = [
            ('rf', RandomForestClassifier(n_estimators=100, random_state=42)),
            ('gb', GradientBoostingClassifier(n_estimators=100, random_state=42)),
            ('ada', AdaBoostClassifier(n_estimators=100, random_state=42))
        ]
        
        ensemble = VotingClassifier(estimators=base_learners, voting='soft')
        ensemble.fit(X_train, y_train)
        
        y_pred = ensemble.predict(X_val)
        
        return {
            'ensemble_type': 'voting',
            'base_learners': len(base_learners),
            'accuracy': ensemble.score(X_val, y_val),
            'f1': f1_score(y_val, y_pred, average='weighted'),
            'precision': precision_score(y_val, y_pred, average='weighted'),
            'recall': recall_score(y_val, y_pred, average='weighted'),
            'model': ensemble
        }

class ModelEvaluator:
    def __init__(self):
        self.evaluation_results: List[Dict] = []
    
    def evaluate_model(self, model: Any, X_test: np.ndarray, y_test: np.ndarray,
                      model_name: str = "model") -> Dict:
        y_pred = model.predict(X_test)
        y_pred_proba = model.predict_proba(X_test)[:, 1] if hasattr(model, 'predict_proba') else y_pred
        
        evaluation = {
            'model_name': model_name,
            'timestamp': datetime.now().isoformat(),
            'metrics': {
                'accuracy': model.score(X_test, y_test),
                'precision': precision_score(y_test, y_pred, average='weighted', zero_division=0),
                'recall': recall_score(y_test, y_pred, average='weighted', zero_division=0),
                'f1': f1_score(y_test, y_pred, average='weighted', zero_division=0),
                'roc_auc': roc_auc_score(y_test, y_pred_proba) if len(np.unique(y_test)) == 2 else None
            },
            'confusion_matrix': confusion_matrix(y_test, y_pred).tolist()
        }
        
        self.evaluation_results.append(evaluation)
        return evaluation
    
    def compare_models(self, models: Dict[str, Any], X_test: np.ndarray, y_test: np.ndarray) -> Dict:
        comparison = {
            'comparison_timestamp': datetime.now().isoformat(),
            'models': {}
        }
        
        for model_name, model in models.items():
            evaluation = self.evaluate_model(model, X_test, y_test, model_name)
            comparison['models'][model_name] = evaluation
        
        best_model = max(comparison['models'].items(), 
                        key=lambda x: x[1]['metrics']['f1'])
        comparison['best_model'] = best_model[0]
        comparison['best_f1_score'] = best_model[1]['metrics']['f1']
        
        return comparison
    
    def cross_validate_model(self, model: Any, X: np.ndarray, y: np.ndarray, cv: int = 5) -> Dict:
        scores = cross_val_score(model, X, y, cv=cv, scoring='f1_weighted')
        
        return {
            'model': type(model).__name__,
            'cv_folds': cv,
            'cv_scores': scores.tolist(),
            'mean_score': float(np.mean(scores)),
            'std_dev': float(np.std(scores)),
            'min_score': float(np.min(scores)),
            'max_score': float(np.max(scores))
        }

class FeatureImportanceAnalyzer:
    def __init__(self):
        self.feature_importances: Dict[str, List[Tuple[str, float]]] = {}
    
    def analyze_feature_importance(self, model: Any, feature_names: List[str],
                                  model_name: str = "model") -> Dict:
        if not hasattr(model, 'feature_importances_'):
            return {'error': 'Model does not support feature importance analysis'}
        
        importances = model.feature_importances_
        
        feature_importance_pairs = list(zip(feature_names, importances))
        feature_importance_pairs.sort(key=lambda x: x[1], reverse=True)
        
        self.feature_importances[model_name] = feature_importance_pairs
        
        return {
            'model_name': model_name,
            'top_features': feature_importance_pairs[:10],
            'all_features': feature_importance_pairs
        }

class ModelOptimizationPipeline:
    def __init__(self):
        self.optimizer = HyperparameterOptimizer()
        self.ensemble_builder = EnsembleModelBuilder()
        self.evaluator = ModelEvaluator()
        self.feature_analyzer = FeatureImportanceAnalyzer()
    
    def run_full_optimization(self, X_train: np.ndarray, y_train: np.ndarray,
                             X_val: np.ndarray, y_val: np.ndarray,
                             X_test: np.ndarray, y_test: np.ndarray) -> Dict:
        print("Starting full ML optimization pipeline...")
        
        results = {
            'timestamp': datetime.now().isoformat(),
            'stages': {}
        }
        
        print("\n1. Optimizing individual models...")
        rf_result = self.optimizer.optimize_random_forest(X_train, y_train, X_val, y_val)
        gb_result = self.optimizer.optimize_gradient_boosting(X_train, y_train, X_val, y_val)
        ada_result = self.optimizer.optimize_adaboost(X_train, y_train, X_val, y_val)
        
        results['stages']['individual_optimization'] = {
            'random_forest': rf_result,
            'gradient_boosting': gb_result,
            'adaboost': ada_result
        }
        
        print("\n2. Building ensemble models...")
        models = [
            ('rf', self.optimizer.best_model),
            ('gb', self.optimizer.best_model),
            ('ada', self.optimizer.best_model)
        ]
        
        ensemble_result = self.ensemble_builder.build_stacking_ensemble(X_train, y_train, X_val, y_val)
        results['stages']['ensemble'] = ensemble_result
        
        print("\n3. Evaluating models on test set...")
        test_models = {
            'random_forest': RandomForestClassifier(n_estimators=300, random_state=42),
            'gradient_boosting': GradientBoostingClassifier(n_estimators=200, random_state=42),
            'ensemble': ensemble_result['model']
        }
        
        for name, model in test_models.items():
            model.fit(X_train, y_train)
        
        comparison = self.evaluator.compare_models(test_models, X_test, y_test)
        results['stages']['evaluation'] = comparison
        
        print("\n4. Analyzing feature importance...")
        if hasattr(test_models['random_forest'], 'feature_importances_'):
            feature_names = [f'feature_{i}' for i in range(X_train.shape[1])]
            importance = self.feature_analyzer.analyze_feature_importance(
                test_models['random_forest'], feature_names, 'optimized_random_forest'
            )
            results['stages']['feature_importance'] = importance
        
        results['summary'] = {
            'best_model': comparison['best_model'],
            'best_f1_score': comparison['best_f1_score'],
            'optimization_completed': True
        }
        
        return results
    
    def get_optimization_summary(self) -> Dict:
        return {
            'optimization_history': self.optimizer.optimization_history,
            'evaluation_results': self.evaluator.evaluation_results,
            'feature_importances': self.feature_importances
        }
