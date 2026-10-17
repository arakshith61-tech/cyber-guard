import numpy as np
from sklearn.ensemble import IsolationForest

from database import get_recent_events
from feature_engine import extract_features


class AIAnomalyEngine:

    def __init__(self):
        self.model = IsolationForest(
            contamination=0.05,
            random_state=42
        )

    def train(self, normal_data):
        data = np.array(normal_data)
        self.model.fit(data)

    def analyze(self, activity):
        data = np.array(activity).reshape(1, -1)

        prediction = self.model.predict(data)
        score = self.model.decision_function(data)[0]

        return {
            "prediction": int(prediction[0]),
            "anomaly_score": float(score)
        }


if __name__ == "__main__":

    print()
    print("🤖 CyberGuard AI Anomaly Engine")
    print("--------------------------------")

    # Examples of normal activity.
    normal_data = [
        [3, 1, 0, 0, 2, 0, 0, 1.0],
        [4, 1, 0, 0, 3, 0, 0, 0.8],
        [5, 2, 0, 0, 3, 0, 0, 1.2],
        [4, 1, 0, 1, 2, 0, 0, 0.7],
        [6, 2, 0, 0, 4, 0, 0, 1.1],
        [5, 1, 0, 0, 4, 0, 0, 0.9],
        [7, 2, 0, 0, 5, 0, 0, 1.3],
        [4, 1, 0, 0, 3, 0, 0, 0.8],
        [6, 2, 1, 0, 3, 0, 0, 1.0],
        [5, 2, 0, 0, 3, 0, 0, 0.9]
    ]

    events = get_recent_events(100)

    features = extract_features(events)

    engine = AIAnomalyEngine()

    engine.train(normal_data)

    result = engine.analyze(features)

    print(f"Events analyzed : {len(events)}")
    print(f"Features        : {features}")
    print(f"Anomaly score   : {result['anomaly_score']:.4f}")

    if result["prediction"] == -1:
        print("🚨 AI detected unusual behavior!")
    else:
        print("🟢 AI considers the behavior normal.")