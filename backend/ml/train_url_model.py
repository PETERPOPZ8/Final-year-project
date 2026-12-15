"""Train and evaluate URL phishing/scam classifiers (Logistic Regression vs Random Forest)."""

import json
import sys
from pathlib import Path

import joblib
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (
    accuracy_score,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
)
from sklearn.model_selection import train_test_split
from sklearn.pipeline import FeatureUnion, Pipeline
from sklearn.preprocessing import MaxAbsScaler

ROOT_DIR = Path(__file__).resolve().parents[2]
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from backend.ml.url_features import URLFeatureExtractor

DATASET_PATH = ROOT_DIR / "datasets" / "url_dataset.csv"
SAVED_DIR = Path(__file__).resolve().parent / "saved_models"
MODEL_PATH = SAVED_DIR / "url_model.joblib"
REPORT_PATH = SAVED_DIR / "url_evaluation.json"


def _build_features() -> FeatureUnion:
    return FeatureUnion([
        (
            "url_struct",
            Pipeline([
                ("extract", URLFeatureExtractor()),
                ("scale", MaxAbsScaler()),
            ]),
        ),
        (
            "url_char_tfidf",
            TfidfVectorizer(
                analyzer="char_wb",
                ngram_range=(3, 5),
                max_features=12000,
                sublinear_tf=True,
            ),
        ),
    ])


def _evaluate(name: str, model: Pipeline, X_test, y_test) -> dict:
    preds = model.predict(X_test)
    cm = confusion_matrix(y_test, preds).tolist()
    metrics = {
        "model": name,
        "accuracy": round(float(accuracy_score(y_test, preds)), 4),
        "precision": round(float(precision_score(y_test, preds, zero_division=0)), 4),
        "recall": round(float(recall_score(y_test, preds, zero_division=0)), 4),
        "f1": round(float(f1_score(y_test, preds, zero_division=0)), 4),
        "confusion_matrix": cm,
    }
    print(f"\n[{name}]")
    print(
        f"  Accuracy={metrics['accuracy']:.4f} | Precision={metrics['precision']:.4f} | "
        f"Recall={metrics['recall']:.4f} | F1={metrics['f1']:.4f}"
    )
    print(f"  Confusion Matrix [[TN, FP], [FN, TP]]: {cm}")
    return metrics


def train() -> dict:
    if not DATASET_PATH.exists():
        raise FileNotFoundError(
            f"URL dataset not found at {DATASET_PATH}. Run python backend/ml/download_datasets.py first."
        )

    df = pd.read_csv(DATASET_PATH).dropna(subset=["url", "label"])
    df["url"] = df["url"].astype(str).str.strip()
    df["label"] = df["label"].astype(int)
    df = df[df["url"].str.len() > 0].drop_duplicates(subset=["url"]).reset_index(drop=True)

    # Cap to balanced 40,000 samples so training & model artifacts remain fast and compact
    if len(df) > 40000:
        parts = [
            g.sample(n=min(len(g), 20000), random_state=42)
            for _, g in df.groupby("label")
        ]
        df = pd.concat(parts, ignore_index=True)

    X_train, X_test, y_train, y_test = train_test_split(
        df["url"].tolist(),
        df["label"].tolist(),
        test_size=0.2,
        random_state=42,
        stratify=df["label"],
    )

    print(f"Training URL models on {len(X_train):,} train / {len(X_test):,} test samples...")

    lr_pipeline = Pipeline([
        ("features", _build_features()),
        ("clf", LogisticRegression(max_iter=1000, C=2.0, class_weight="balanced", random_state=42)),
    ])
    lr_pipeline.fit(X_train, y_train)
    lr_metrics = _evaluate("Logistic Regression", lr_pipeline, X_test, y_test)

    rf_pipeline = Pipeline([
        ("features", _build_features()),
        (
            "clf",
            RandomForestClassifier(
                n_estimators=120,
                max_depth=30,
                min_samples_leaf=2,
                class_weight="balanced_subsample",
                n_jobs=-1,
                random_state=42,
            ),
        ),
    ])
    rf_pipeline.fit(X_train, y_train)
    rf_metrics = _evaluate("Random Forest", rf_pipeline, X_test, y_test)

    candidates = [
        (lr_metrics, lr_pipeline),
        (rf_metrics, rf_pipeline),
    ]
    candidates.sort(key=lambda item: (item[0]["f1"], item[0]["recall"], item[0]["accuracy"]), reverse=True)
    best_metrics, best_pipeline = candidates[0]
    other_metrics = candidates[1][0]

    reason = (
        f"Selected {best_metrics['model']} because it achieved a higher F1-score "
        f"({best_metrics['f1']:.4f} vs {other_metrics['f1']:.4f}) and Recall "
        f"({best_metrics['recall']:.4f} vs {other_metrics['recall']:.4f}) on the held-out URL test split."
    )
    print(f"\nBest URL Model: {best_metrics['model']} — {reason}")

    SAVED_DIR.mkdir(parents=True, exist_ok=True)
    joblib.dump(best_pipeline, MODEL_PATH, compress=3)

    report = {
        "pipeline": "url",
        "dataset": str(DATASET_PATH.name),
        "train_samples": len(X_train),
        "test_samples": len(X_test),
        "models": [lr_metrics, rf_metrics],
        "selected_model": best_metrics["model"],
        "selection_reason": reason,
    }
    REPORT_PATH.write_text(json.dumps(report, indent=2), encoding="utf-8")
    print(f"Saved model to {MODEL_PATH}")
    return report


if __name__ == "__main__":
    train()
