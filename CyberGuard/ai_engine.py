"""Local Isolation Forest analysis of recent aggregate event features."""

import numpy as np
from sklearn.ensemble import IsolationForest
from sklearn.preprocessing import StandardScaler

from feature_engine import FEATURE_NAMES

REFERENCE_BASELINE = np.asarray([
    [0, 0, 0, 0, 0, 0, 0, 0.0],
    [1, 1, 0, 0, 0, 0, 0, 0.2],
    [2, 1, 0, 0, 1, 0, 0, 0.4],
    [3, 1, 0, 0, 2, 0, 0, 0.6],
    [4, 1, 0, 0, 3, 0, 0, 0.8],
    [5, 2, 0, 0, 3, 0, 0, 1.0],
    [6, 2, 0, 0, 4, 0, 0, 1.2],
    [7, 2, 1, 0, 4, 0, 0, 1.4],
    [8, 3, 0, 1, 4, 0, 0, 1.6],
    [9, 3, 1, 0, 5, 0, 0, 1.8],
    [10, 3, 0, 1, 6, 0, 0, 2.0],
    [12, 4, 1, 1, 6, 0, 0, 2.4],
    [4, 1, 1, 0, 2, 0, 0, 0.8],
    [6, 1, 0, 1, 4, 0, 0, 1.2],
], dtype=float)


class AIAnomalyEngine:
    def __init__(self):
        self.scaler = StandardScaler()
        self.model = IsolationForest(n_estimators=160, contamination=0.10, random_state=42)
        self.baseline_source = "bundled reference baseline"
        self.trained = False

    def train(self, normal_data=None, baseline_source=None):
        data = np.asarray(normal_data if normal_data is not None else REFERENCE_BASELINE, dtype=float)
        if data.ndim != 2 or data.shape[1] != len(FEATURE_NAMES) or len(data) < 2:
            data = REFERENCE_BASELINE.copy()
            baseline_source = "bundled reference baseline (stored baseline was insufficient)"
        self.scaler.fit(data)
        self.model.fit(self.scaler.transform(data))
        self.baseline_source = baseline_source or self.baseline_source
        self.trained = True
        return self

    def analyze(self, activity):
        if not self.trained:
            self.train()
        vector = np.asarray(activity, dtype=float).reshape(1, -1)
        if vector.shape[1] != len(FEATURE_NAMES):
            raise ValueError(f"Expected {len(FEATURE_NAMES)} features, got {vector.shape[1]}")
        prediction = int(self.model.predict(self.scaler.transform(vector))[0])
        score = float(self.model.decision_function(self.scaler.transform(vector))[0])
        reasons = []
        if activity[0] >= 20:
            reasons.append(f"{activity[0]} events in the last five minutes")
        if activity[1] >= 12:
            reasons.append(f"{activity[1]} file modifications in the last five minutes")
        if activity[2] + activity[3] >= 8:
            reasons.append(f"{activity[2] + activity[3]} delete/rename operations in the last five minutes")
        if activity[5]:
            reasons.append(f"{activity[5]} recorded security alert(s) in the feature window")
        if prediction == -1 and not reasons:
            reasons.append("The combined recent activity differs from the model baseline")
        explanation = "; ".join(reasons) if reasons else "Recent activity is within the reference pattern"
        return {
            "prediction": prediction,
            "anomaly_score": score,
            "is_anomaly": prediction == -1,
            "explanation": explanation,
            "baseline_source": self.baseline_source,
            "feature_names": list(FEATURE_NAMES),
        }


if __name__ == "__main__":
    engine = AIAnomalyEngine().train()
    print(engine.analyze([0, 0, 0, 0, 0, 0, 0, 0.0]))
