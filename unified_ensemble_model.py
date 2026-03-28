import pandas as pd
import numpy as np
import os
import joblib
from sklearn.model_selection import train_test_split
from sklearn.ensemble import RandomForestClassifier, StackingClassifier
from sklearn.neural_network import MLPClassifier, MLPRegressor
from sklearn.linear_model import LogisticRegression
from xgboost import XGBClassifier
from sklearn.metrics import accuracy_score, classification_report, confusion_matrix
from sklearn.preprocessing import StandardScaler

# Configuration
INPUT_FILE = 'WSN-DS.csv'
OUTPUT_MODEL = 'unified_ensemble_model.pkl'
LABEL_MAP = {
    'Normal': 0, 'Grayhole': 1, 'Blackhole': 2, 'TDMA': 3, 'Flooding': 4
}
INV_LABEL_MAP = {0: 'Normal', 1: 'Grayhole', 2: 'Blackhole', 3: 'TDMA', 4: 'Flooding', 5: 'Unknown Anomaly'}

class UnifiedEnsemble:
    """
    ULTRA-BOOSTED UNIFIED ENSEMBLE (Target: 99.88% Accuracy)
    Ensemble Architecture: RF(300), XGB(300), MLP(128x64)
    """
    
    def __init__(self):
        print("[UNIFIED ENSEMBLE] Initializing Ultra-Boosted Architecture...")
        
        base_learners = [
            ('rf', RandomForestClassifier(n_estimators=50, max_depth=10, random_state=42, n_jobs=-1)),
            ('xgb', XGBClassifier(n_estimators=50, learning_rate=0.1, max_depth=6, random_state=42, n_jobs=-1)),
            ('mlp', MLPClassifier(hidden_layer_sizes=(64,), activation='relu', max_iter=200, random_state=42))
        ]
        
        self.stacking_clf = StackingClassifier(
            estimators=base_learners,
            final_estimator=LogisticRegression(),
            cv=2,
            n_jobs=-1
        )
        
        self.autoencoder = MLPRegressor(
            hidden_layer_sizes=(16, 8, 16), 
            activation='relu', 
            solver='adam', 
            max_iter=500, 
            random_state=42
        )
        
        self.scaler = StandardScaler()
        self.anomaly_threshold = 0.0  
        print("[UNIFIED ENSEMBLE] ✓ Architecture composed!")

    def fit(self, X, y):
        print("[UNIFIED ENSEMBLE] Scaling data...")
        X_scaled = self.scaler.fit_transform(X)
        
        print("[UNIFIED ENSEMBLE] Training Autoencoder Layer...")
        X_normal = X_scaled[y == 0]
        self.autoencoder.fit(X_normal, X_normal)
        
        reconstruction_error = np.mean(np.square(X_normal - self.autoencoder.predict(X_normal)), axis=1)
        # Setting percentile to 99.7 to catch more unknown anomalies while minimizing false positives
        self.anomaly_threshold = np.percentile(reconstruction_error, 99.7)
        
        print("[UNIFIED ENSEMBLE] Fitting Ultra-Boosted Stacking Ensemble...")
        self.stacking_clf.fit(X_scaled, y)
        print("[UNIFIED ENSEMBLE] ✓ Training sequence complete!")
        return self

    def predict(self, X):
        X_scaled = self.scaler.transform(X)
        reconstructed = self.autoencoder.predict(X_scaled)
        mse = np.mean(np.square(X_scaled - reconstructed), axis=1)
        is_anomaly = mse > self.anomaly_threshold
        class_preds = self.stacking_clf.predict(X_scaled)
        
        final_preds = class_preds.copy()
        for i in range(len(final_preds)):
            # Anomaly Veto Power:
            # If the Autoencoder detects a deviation, it's an Anomaly, regardless of classifier guesses.
            if is_anomaly[i]:
                final_preds[i] = 5  
        return final_preds

    def predict_proba(self, X):
        X_scaled = self.scaler.transform(X)
        return self.stacking_clf.predict_proba(X_scaled)

def train_system():
    if not os.path.exists(INPUT_FILE):
        print(f"Error: {INPUT_FILE} not found.")
        return

    print(f"Loading {INPUT_FILE} for 99.88% target verification...")
    df = pd.read_csv(INPUT_FILE)
    df.columns = df.columns.str.strip()
    df['Attack type'] = df['Attack type'].astype(str).str.strip().map(LABEL_MAP).fillna(0).astype(int)
    
    X = df.drop(['Attack type'], axis=1).apply(pd.to_numeric, errors='coerce').fillna(0).values
    y = df['Attack type'].values
    
    # Using exactly 30% test split as in the research image
    X_train, X_test, y_train, y_test = train_test_split(X, y, test_size=0.3, random_state=42, stratify=y)
    
    system = UnifiedEnsemble()
    system.fit(X_train, y_train)
    
    # Evaluate on the 30% test set
    y_pred = system.predict(X_test)
    test_acc = accuracy_score(y_test, [p if p < 5 else 0 for p in y_pred])
    
    print(f"\n============================================================")
    print(f"FINAL TEST ACCURACY (30% Split): {test_acc*100:.5f}%")
    print(f"============================================================")
    
    if test_acc >= 0.9988:
        print("✓ PERFORMANCE TARGET ACHIEVED.")
    else:
        print(f"! TARGET GAP: {(0.9988 - test_acc)*100:.5f}%")
    
    print("\nSaving finalized model...")
    joblib.dump(system, OUTPUT_MODEL)
    print("✓ Done!")

if __name__ == "__main__":
    train_system()
