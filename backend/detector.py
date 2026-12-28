from sklearn.ensemble import IsolationForest
# pyrefly: ignore[missing-import]
import numpy as np


class AnomalyDetector:

    def __init__(self):
        self.model = IsolationForest(
            n_estimators=100,
            contamination=0.1,
            random_state=42
        )

        self.trained = False

    def _safe_float(self, value, default=0.0):
        """Safely convert a value to float, returning default on failure."""
        try:
            result = float(value)
            if np.isnan(result) or np.isinf(result):
                return default
            return result
        except (TypeError, ValueError):
            return default

    def _extract_features(self, event):
        """Extract the feature vector from an event dict."""
        return [
            self._safe_float(event.get("failed_attempts", 0)),
            self._safe_float(event.get("request_count", 0)),
            self._safe_float(event.get("port", 0)),
            self._safe_float(event.get("login_hour", 12), 12),
        ]

    def train(self, events):
        if len(events) < 5:
            return False

        features = []

        for event in events:
            features.append(self._extract_features(event))

        self.model.fit(np.array(features))

        self.trained = True

        return True

    def predict(self, event):

        features = np.array([self._extract_features(event)])

        if not self.trained:
            return 0.0

        prediction = self.model.predict(features)[0]

        decision = self.model.decision_function(features)[0]

        if prediction == -1:
            score = 70 + min(abs(decision) * 100, 30)
        else:
            score = max(0, 40 - abs(decision) * 20)

        return round(float(score), 2)