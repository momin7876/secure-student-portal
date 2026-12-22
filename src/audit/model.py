"""AI part: finds unusual user behaviour with an Isolation Forest.

For each user we count what they did in the last 5 minutes. The model learns what
"normal" looks like and scores new windows. Training data is SYNTHETIC (generated
below), because there is no real traffic. Say so in the report and viva.

Run:  python model.py train model.joblib metrics.json
"""
import json
import sys
from collections import defaultdict, deque
from datetime import datetime, timedelta

import joblib
import numpy as np
from sklearn.ensemble import IsolationForest
from sklearn.metrics import confusion_matrix, precision_score, recall_score

FEATURES = ["events", "denied", "distinct_records", "grade_changes", "distinct_ips"]
WINDOW = timedelta(minutes=5)


class UserWindows:
    """Keeps the last 5 minutes of events per user."""

    def __init__(self):
        self.events = defaultdict(deque)

    def add(self, event):
        now = datetime.fromisoformat(event["at"])
        window = self.events[event["username"]]
        window.append((now, event))
        while window and now - window[0][0] > WINDOW:
            window.popleft()
        items = [e for _, e in window]
        return [
            len(items),
            sum(e["outcome"] == "denied" for e in items),
            len({e["detail"] for e in items if e["event_type"] == "record_read"}),
            sum(e["event_type"] == "grade_change" for e in items),
            len({e["source_ip"] for e in items}),
        ]


def synthetic(rng, normal, attacks):
    # Normal people also mistype, meet an expired session or do one single action,
    # so small windows and one to three refusals must count as normal.
    reads = rng.poisson(rng.choice([0, 2, 5, 9], normal))
    changes = rng.binomial(4, 0.15, normal)
    denied = rng.binomial(3, 0.25, normal)
    logins = rng.integers(0, 3, normal)
    total = np.maximum(reads + changes + denied + logins, 1)
    good = np.column_stack([total, denied, np.minimum(reads, rng.integers(1, 9, normal)), changes,
                            1 + rng.binomial(1, 0.05, normal)])
    kind = rng.integers(0, 3, attacks)
    bad = []
    for k in kind:
        if k == 0:    # guessing / token abuse: many refused requests
            d = rng.integers(8, 60)
            bad.append([d + rng.integers(0, 4), d, rng.integers(0, 2), 0, rng.integers(1, 4)])
        elif k == 1:  # scraping: opens many different records
            r = rng.integers(25, 120)
            bad.append([r + rng.integers(0, 5), rng.integers(0, 3), r, 0, 1])
        else:         # stolen faculty account: mass grade changes
            c = rng.integers(10, 50)
            bad.append([c * 2, 0, rng.integers(5, 40), c, rng.integers(1, 3)])
    return good, np.array(bad)


def train(model_path, metrics_path):
    rng = np.random.default_rng(42)
    train_good, _ = synthetic(rng, 5000, 1)
    test_good, test_bad = synthetic(rng, 1000, 100)
    # max_samples = all rows: with the default (256) the trees were too shallow and
    # missed scraping.
    model = IsolationForest(n_estimators=200, max_samples=len(train_good),
                            contamination=0.005, random_state=42)
    model.fit(train_good)
    truth = np.r_[np.zeros(len(test_good)), np.ones(len(test_bad))]
    guess = (model.predict(np.vstack([test_good, test_bad])) == -1).astype(int)
    tn, fp, fn, tp = (int(x) for x in confusion_matrix(truth, guess).ravel())
    metrics = {
        "data": "synthetic", "algorithm": "IsolationForest", "features": FEATURES,
        "train_windows": 5000, "test_normal": 1000, "test_attack": 100,
        "true_negative": tn, "false_positive": fp, "false_negative": fn, "true_positive": tp,
        "precision": round(float(precision_score(truth, guess)), 3),
        "recall": round(float(recall_score(truth, guess)), 3),
        "note": "Synthetic attacks are clearly separated from normal use, so these "
                "numbers would be lower on real traffic.",
    }
    joblib.dump(model, model_path)
    with open(metrics_path, "w", encoding="utf-8") as handle:
        json.dump(metrics, handle, indent=2)
    print(json.dumps(metrics, indent=2))


if __name__ == "__main__" and len(sys.argv) == 4 and sys.argv[1] == "train":
    train(sys.argv[2], sys.argv[3])
