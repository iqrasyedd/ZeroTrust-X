"""Isolation Forest anomaly detection (FR-10, FR-11, C-5)."""
import random
from pathlib import Path

import joblib
import numpy as np
from sklearn.ensemble import IsolationForest

FEATURES = ["sensor_value", "msg_rate", "payload_size"]


class ModelNotFoundError(Exception):
    pass


class AnomalyDetector:
    def __init__(self, model):
        self.model = model

    @classmethod
    def load(cls, path):
        path = Path(path)
        if not path.exists():
            raise ModelNotFoundError(
                f"Model file not found: {path}\nInitialize the project first with:  python scripts/init_project.py")
        return cls(joblib.load(path)["model"])

    def score(self, sensor_value, msg_rate, payload_size):
        """Anomaly score in [0, 1]; higher = more abnormal."""
        x = np.array([[sensor_value, msg_rate, payload_size]], dtype=float)
        s = -float(self.model.score_samples(x)[0])
        return min(1.0, max(0.0, s))


def train_model(cfg, log=print):
    """Train on NORMAL telemetry only (C-5) and save it to disk (FR-10)."""
    from src.simulator import build_payload      # same generator as the live devices
    dcfg = cfg.detector
    rng = random.Random(dcfg["random_state"])
    ncfg = cfg.simulator["normal"]
    rows = []
    for _ in range(dcfg["training_samples"]):
        m = build_payload("dev00", rng, ncfg, "normal")
        rows.append([m["sensor_value"], m["msg_rate"], m["payload_size"]])
    X = np.array(rows, dtype=float)
    model = IsolationForest(n_estimators=dcfg["n_estimators"], max_samples=min(dcfg["max_samples"], len(X)),
                            contamination="auto",
                            random_state=dcfg["random_state"]).fit(X)
    path = cfg.model_path
    path.parent.mkdir(parents=True, exist_ok=True)
    joblib.dump({"model": model, "features": FEATURES}, path)
    scores = np.clip(-model.score_samples(X), 0, 1)
    log(f"Model trained on {len(X)} normal samples and saved to {path}")
    log(f"Training scores: mean={scores.mean():.3f}  max={scores.max():.3f}  "
        f"share above ANOMALY_THRESHOLD ({cfg.ANOMALY_THRESHOLD}) = {(scores > cfg.ANOMALY_THRESHOLD).mean():.2%}")
    return path
