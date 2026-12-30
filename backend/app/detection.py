import json
import re
from pathlib import Path
from urllib.parse import urlparse

import joblib

MODEL_PATH = Path(__file__).resolve().parents[2] / "models" / "sms_spam_pipeline.joblib"

PHISHING_TERMS = (
    "password", "otp", "one-time password", "verify account", "confirm identity",
    "bank login", "account suspended", "security alert", "gift card",
    "bitcoin", "click the link", "urgent action", "payment details"
)


def extract_urls(text: str) -> list[str]:
    return re.findall(r"https?://[^\s<>()]+|www\.[^\s<>()]+", text, flags=re.I)


def analyze_risk(message: str, sender: str = "", subject: str = "") -> dict:
    combined = " ".join([sender, subject, message]).lower()
    urls = extract_urls(" ".join([message, subject]))
    suspicious_terms = [term for term in PHISHING_TERMS if term in combined]
    ip_urls = []
    suspicious_url_patterns = []
    for url in urls:
        parsed = urlparse(url if "://" in url else f"https://{url}")
        hostname = parsed.hostname or ""
        if re.fullmatch(r"\d{1,3}(?:\.\d{1,3}){3}", hostname):
            ip_urls.append(url)
        if re.search(r"@|-(login|verify|secure)|\.(tk|ml|ga|cf)$", hostname, re.I):
            suspicious_url_patterns.append(url)

    urgency = any(word in combined for word in ("urgent", "immediately", "now", "expires"))
    credential_request = any(
        term in combined
        for term in (
            "password",
            "otp",
            "bank login",
            "confirm identity",
            "verify account",
            "verify now",
            "account suspended",
            "security alert",
        )
    )
    financial_request = any(
        term in combined for term in ("payment", "bank", "gift card", "bitcoin", "loan")
    )
    risk_score = min(
        100,
        20 * len(suspicious_terms)
        + 15 * len(urls)
        + 25 * len(ip_urls)
        + 20 * len(suspicious_url_patterns)
        + (15 if urgency else 0)
        + (25 if credential_request else 0)
        + (10 if financial_request else 0),
    )
    return {
        "urls": urls,
        "url_count": len(urls),
        "ip_address_urls": ip_urls,
        "suspicious_url_patterns": suspicious_url_patterns,
        "suspicious_terms": suspicious_terms,
        "urgency_detected": urgency,
        "credential_request": credential_request,
        "financial_request": financial_request,
        "risk_score": risk_score,
    }


class Detector:
    def __init__(self) -> None:
        if not MODEL_PATH.exists():
            raise FileNotFoundError(
                f"Trained model not found: {MODEL_PATH}. Run the notebook final cell."
            )
        self.model = joblib.load(MODEL_PATH)

    def predict(
        self,
        message: str,
        sender: str = "",
        subject: str = "",
        risk_sensitivity: str = "balanced",
        classification_threshold: float = 0.5,
    ) -> dict:
        analysis = analyze_risk(message, sender, subject)
        raw_prediction = str(self.model.predict([message])[0]).lower()
        probabilities = self.model.predict_proba([message])[0]
        ml_confidence = float(max(probabilities))
        ml_category = "spam" if raw_prediction == "spam" and ml_confidence >= classification_threshold else "ham"
        thresholds = {"conservative": 65, "balanced": 50, "aggressive": 35}
        phishing_threshold = thresholds.get(risk_sensitivity, 50)

        phishing_signals = (
            analysis["credential_request"]
            or len(analysis["ip_address_urls"]) > 0
            or (
                ml_category == "spam"
                and analysis["risk_score"] >= phishing_threshold
                and len(analysis["suspicious_terms"]) >= 2
            )
        )
        if phishing_signals:
            category = "phishing"
            confidence = min(0.95, 0.55 + analysis["risk_score"] / 250)
            risk_level = "high"
            explanation = (
                "Credential theft or deceptive-link indicators were detected. "
                "This is rule-assisted analysis, not a verified three-class ML prediction."
            )
        elif ml_category == "spam":
            category = "spam"
            confidence = ml_confidence
            risk_level = "medium"
            explanation = "The SMS-trained model classified the text as spam."
        else:
            category = "ham"
            confidence = ml_confidence
            risk_level = "low"
            explanation = "The SMS-trained model classified the text as legitimate."

        return {
            "classification": category,
            "confidence": round(confidence, 3),
            "risk_level": risk_level,
            "explanation": explanation,
            "details": analysis,
            "model_type": "SMS TF-IDF + MultinomialNB",
        }
