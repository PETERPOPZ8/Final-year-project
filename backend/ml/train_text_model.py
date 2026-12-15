"""Train and evaluate Message and Email text classifiers (Logistic Regression vs Random Forest)."""

import argparse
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
from sklearn.pipeline import Pipeline

ROOT_DIR = Path(__file__).resolve().parents[2]
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from backend.ml.text_preprocessing import preprocess_text

DATASETS_DIR = ROOT_DIR / "datasets"
SAVED_DIR = Path(__file__).resolve().parent / "saved_models"

CONFIGS = {
    "message": {
        "dataset": DATASETS_DIR / "message_dataset.csv",
        "model_path": SAVED_DIR / "message_model.joblib",
        "vectorizer_path": SAVED_DIR / "message_vectorizer.joblib",
        "report_path": SAVED_DIR / "message_evaluation.json",
        "max_rows": 40000,
    },
    "email": {
        "dataset": DATASETS_DIR / "email_dataset.csv",
        "model_path": SAVED_DIR / "email_model.joblib",
        "vectorizer_path": SAVED_DIR / "email_vectorizer.joblib",
        "report_path": SAVED_DIR / "email_evaluation.json",
        "max_rows": 40000,
    },
}


def _evaluate(name: str, clf, X_test_vec, y_test) -> dict:
    preds = clf.predict(X_test_vec)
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


def train_pipeline(target: str) -> dict:
    cfg = CONFIGS[target]
    dataset_path = cfg["dataset"]
    if not dataset_path.exists():
        raise FileNotFoundError(
            f"{target.title()} dataset not found at {dataset_path}. "
            "Run python backend/ml/download_datasets.py first."
        )

    df = pd.read_csv(dataset_path).dropna(subset=["text", "label"])
    df["text"] = df["text"].astype(str).str.strip()
    df["label"] = df["label"].astype(int)
    df = df[df["text"].str.len() > 0].drop_duplicates(subset=["text"]).reset_index(drop=True)

    max_rows = cfg["max_rows"]
    if len(df) > max_rows:
        per_class = max_rows // 2
        parts = [g.sample(n=min(len(g), per_class), random_state=42) for _, g in df.groupby("label")]
        df = pd.concat(parts, ignore_index=True)

    X_train, X_test, y_train, y_test = train_test_split(
        df["text"].tolist(),
        df["label"].tolist(),
        test_size=0.2,
        random_state=42,
        stratify=df["label"],
    )

    print(f"\n=== Training {target.upper()} models ({len(X_train):,} train / {len(X_test):,} test) ===")

    vectorizer = TfidfVectorizer(
        preprocessor=preprocess_text,
        ngram_range=(1, 2),
        max_features=20000,
        min_df=2,
        sublinear_tf=True,
    )
    X_train_vec = vectorizer.fit_transform(X_train)
    X_test_vec = vectorizer.transform(X_test)

    lr_clf = LogisticRegression(max_iter=1000, C=2.0, class_weight="balanced", random_state=42)
    lr_clf.fit(X_train_vec, y_train)
    lr_metrics = _evaluate("Logistic Regression", lr_clf, X_test_vec, y_test)

    rf_clf = RandomForestClassifier(
        n_estimators=120,
        max_depth=35,
        min_samples_leaf=2,
        class_weight="balanced_subsample",
        n_jobs=-1,
        random_state=42,
    )
    rf_clf.fit(X_train_vec, y_train)
    rf_metrics = _evaluate("Random Forest", rf_clf, X_test_vec, y_test)

    candidates = [(lr_metrics, lr_clf), (rf_metrics, rf_clf)]
    candidates.sort(key=lambda item: (item[0]["f1"], item[0]["recall"], item[0]["accuracy"]), reverse=True)
    best_metrics, best_clf = candidates[0]
    other_metrics = candidates[1][0]

    reason = (
        f"Selected {best_metrics['model']} because it achieved a higher F1-score "
        f"({best_metrics['f1']:.4f} vs {other_metrics['f1']:.4f}) and Recall "
        f"({best_metrics['recall']:.4f} vs {other_metrics['recall']:.4f}) on the {target} test split."
    )
    print(f"\nBest {target.title()} Model: {best_metrics['model']} — {reason}")

    SAVED_DIR.mkdir(parents=True, exist_ok=True)
    full_pipeline = Pipeline([("vectorizer", vectorizer), ("clf", best_clf)])
    joblib.dump(full_pipeline, cfg["model_path"], compress=3)
    joblib.dump(vectorizer, cfg["vectorizer_path"], compress=3)

    report = {
        "pipeline": target,
        "dataset": str(dataset_path.name),
        "train_samples": len(X_train),
        "test_samples": len(X_test),
        "models": [lr_metrics, rf_metrics],
        "selected_model": best_metrics["model"],
        "selection_reason": reason,
    }
    cfg["report_path"].write_text(json.dumps(report, indent=2), encoding="utf-8")
    print(f"Saved model to {cfg['model_path']} and vectorizer to {cfg['vectorizer_path']}")
    return report


def main() -> None:
    parser = argparse.ArgumentParser(description="Train message and/or email ML models.")
    parser.add_argument(
        "--target",
        choices=["message", "email", "all"],
        default="all",
        help="Which text pipeline to train",
    )
    args = parser.parse_args()

    targets = ["message", "email"] if args.target == "all" else [args.target]
    for tgt in targets:
        train_pipeline(tgt)


if __name__ == "__main__":
    main()
