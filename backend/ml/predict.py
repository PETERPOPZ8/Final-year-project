"""Inference module for URL, message, and email scam/phishing detection."""

from pathlib import Path
from typing import Any

import joblib
import numpy as np

from backend.ml.text_preprocessing import extract_text_indicators
from backend.ml.url_features import extract_url_indicators

SAVED_DIR = Path(__file__).resolve().parent / "saved_models"

MODEL_FILES = {
    "url": SAVED_DIR / "url_model.joblib",
    "message": SAVED_DIR / "message_model.joblib",
    "email": SAVED_DIR / "email_model.joblib",
}

DISCLAIMER = (
    "Note: ML predictions are indicative risk assessments, not a guarantee of safety "
    "or live threat-intelligence verification."
)


class ModelNotReadyError(RuntimeError):
    """Raised when a required trained model file is missing or cannot be loaded."""


_MODEL_CACHE: dict[str, Any] = {}


def clear_model_cache() -> None:
    _MODEL_CACHE.clear()


def _load_model(scan_type: str):
    if scan_type not in MODEL_FILES:
        raise ValueError(f"Unsupported scan_type: {scan_type}")

    if scan_type in _MODEL_CACHE:
        return _MODEL_CACHE[scan_type]

    model_path = MODEL_FILES[scan_type]
    if not model_path.exists():
        raise ModelNotReadyError(
            f"Trained {scan_type} model file is missing ({model_path.name}). "
            "Run the ML training scripts before running detections."
        )

    try:
        model = joblib.load(model_path)
    except Exception as exc:
        raise ModelNotReadyError(
            f"Failed to load {scan_type} model ({exc.__class__.__name__})."
        ) from exc

    _MODEL_CACHE[scan_type] = model
    return model


def _classify_probability(
    p_scam: float,
    scam_threshold: float = 0.70,
    low_confidence_threshold: float = 0.58,
) -> tuple[str, str, float]:
    """Map scam probability to (prediction, risk_level, confidence_percent)."""
    p_scam = float(max(0.0, min(1.0, p_scam)))
    p_safe = 1.0 - p_scam
    model_confidence = max(p_scam, p_safe)

    if model_confidence < low_confidence_threshold:
        return "Uncertain", "Uncertain", round(model_confidence * 100.0, 2)
    if p_scam >= scam_threshold:
        return "Scam/Phishing", "High", round(p_scam * 100.0, 2)
    if p_scam >= low_confidence_threshold:
        return "Suspicious", "Medium", round(p_scam * 100.0, 2)
    return "Safe/Legitimate", "Low", round(p_safe * 100.0, 2)


def _top_tfidf_terms(pipeline, text: str, top_k: int = 5) -> list[str]:
    try:
        vectorizer = pipeline.named_steps.get("vectorizer")
        clf = pipeline.named_steps.get("clf")
        if vectorizer is None or clf is None:
            return []
        vec = vectorizer.transform([text])
        feature_names = vectorizer.get_feature_names_out()
        indices = vec.nonzero()[1]
        if len(indices) == 0:
            return []

        if hasattr(clf, "coef_"):
            weights = clf.coef_[0]
            scored = [
                (float(vec[0, idx] * weights[idx]), str(feature_names[idx]))
                for idx in indices
                if weights[idx] > 0
            ]
        elif hasattr(clf, "feature_importances_"):
            importances = clf.feature_importances_
            scored = [
                (float(vec[0, idx] * importances[idx]), str(feature_names[idx]))
                for idx in indices
            ]
        else:
            return []

        scored.sort(key=lambda pair: pair[0], reverse=True)
        return [term for score, term in scored[:top_k] if score > 0]
    except Exception:
        return []


def predict_url(
    url: str,
    scam_threshold: float = 0.70,
    low_confidence_threshold: float = 0.58,
) -> dict:
    model = _load_model("url")
    probs = model.predict_proba([url])[0]
    p_scam = float(probs[1])
    prediction, risk_level, confidence = _classify_probability(
        p_scam,
        scam_threshold=scam_threshold,
        low_confidence_threshold=low_confidence_threshold,
    )
    indicators = extract_url_indicators(url)

    explanation = (
        f"The trained URL classifier estimated a {p_scam * 100:.1f}% phishing/scam probability "
        f"based on URL structure and lexical patterns (without visiting or fetching the URL). "
        f"Outcome: {prediction}. {DISCLAIMER}"
    )
    return {
        "scan_type": "url",
        "prediction": prediction,
        "risk_level": risk_level,
        "confidence_score": confidence,
        "scam_probability": round(p_scam * 100.0, 2),
        "indicators": indicators,
        "explanation": explanation,
        "disclaimer": DISCLAIMER,
    }


def predict_text(
    text: str,
    scan_type: str,
    scam_threshold: float = 0.70,
    low_confidence_threshold: float = 0.58,
) -> dict:
    if scan_type not in ("message", "email"):
        raise ValueError("scan_type must be 'message' or 'email'.")

    model = _load_model(scan_type)
    probs = model.predict_proba([text])[0]
    p_scam = float(probs[1])
    prediction, risk_level, confidence = _classify_probability(
        p_scam,
        scam_threshold=scam_threshold,
        low_confidence_threshold=low_confidence_threshold,
    )

    indicators = extract_text_indicators(text, scan_type=scan_type)
    top_terms = _top_tfidf_terms(model, text, top_k=5)
    if top_terms:
        indicators.append(f"Top model-weighted tokens: {', '.join(top_terms)}.")

    explanation = (
        f"The trained TF-IDF {scan_type} classifier estimated a {p_scam * 100:.1f}% "
        f"scam/phishing probability. Outcome: {prediction}. {DISCLAIMER}"
    )
    return {
        "scan_type": scan_type,
        "prediction": prediction,
        "risk_level": risk_level,
        "confidence_score": confidence,
        "scam_probability": round(p_scam * 100.0, 2),
        "indicators": indicators,
        "explanation": explanation,
        "disclaimer": DISCLAIMER,
    }
