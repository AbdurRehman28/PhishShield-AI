"""PhishShield AI detection pipeline (from the original project).

Random Forest on 10 live features + rule-based typosquatting / suspicious-TLD
checks, combined with the original verdict rules. Reasons are written in plain
language for non-expert users.
"""
import ipaddress
import os
import re
import warnings
from urllib.parse import urlparse

import joblib
import pandas as pd

from extra_checks import get_extra_reasons
from feature_extractor import extract_features

warnings.filterwarnings("ignore", message=".*InconsistentVersionWarning.*")
warnings.filterwarnings("ignore", category=UserWarning, module="sklearn")

BASE = os.path.dirname(os.path.abspath(__file__))

FEATURE_ORDER = [
    "having_IP_Address", "URL_Length", "Shortining_Service",
    "having_At_Symbol", "double_slash_redirecting", "Prefix_Suffix",
    "having_Sub_Domain", "HTTPS_token", "Redirect", "Favicon",
]

MODEL_PATH = os.path.join(BASE, "phishing_model.pkl")


def _load_model():
    """Load the saved model. If it was saved with a different scikit-learn version
    (common error: "__cinit__() takes exactly 4 positional arguments"), train it
    again from the dataset (a few seconds) and save the new file."""
    try:
        return joblib.load(MODEL_PATH)
    except Exception as exc:
        print("Saved model does not match this scikit-learn version ({}).".format(type(exc).__name__))
        print("Training it again from phishing_dataset.csv, please wait a few seconds...")
        from sklearn.ensemble import RandomForestClassifier
        df = pd.read_csv(os.path.join(BASE, "phishing_dataset.csv"))
        rf = RandomForestClassifier(n_estimators=100, random_state=42)
        rf.fit(df[FEATURE_ORDER], df["Result"])
        try:
            joblib.dump(rf, MODEL_PATH)
            print("New model saved.")
        except OSError:
            print("Could not save the new model file; using it for this run only.")
        return rf


model = _load_model()

# Plain-language wording shown to users (instead of technical feature names)
REASON_TEXT = {
    "having_IP_Address": "The link uses a number address instead of a website name.",
    "URL_Length": "The link is unusually long, which can hide where it really goes.",
    "Shortining_Service": "The link is shortened, so you cannot see the real destination.",
    "having_At_Symbol": "The link contains '@', which can hide the real destination.",
    "double_slash_redirecting": "The link has an unusual '//' pattern that can redirect you elsewhere.",
    "Prefix_Suffix": "The site name contains a hyphen, a common trick to imitate real brands.",
    "having_Sub_Domain": "The address has many sub-parts, a trick to hide the real site.",
    "HTTPS_token": "The word 'https' is placed inside the site name to look secure.",
    "Redirect": "The link sends you through several redirects before loading.",
    "Favicon": "The site's small icon is loaded from a different website.",
}

LABEL = {"safe": "Looks safe", "suspicious": "Be careful", "phishing": "Likely phishing"}

ADVICE = {
    "safe": "No strong warning signs found. Still, only enter passwords on sites you reached yourself.",
    "suspicious": "Be careful. Do not enter passwords or payment details. Open the real site by typing its address yourself.",
    "phishing": "Do not open this link or enter any information. Delete the message that contained it.",
}


def normalize(url: str) -> str:
    url = url.strip()
    if not re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", url):
        url = "http://" + url
    return url


def _is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def is_valid_url(url: str) -> bool:
    if not url or len(url) > 2048 or " " in url.strip():
        return False
    host = urlparse(normalize(url)).hostname
    return bool(host) and ("." in host or _is_ip(host))


def analyze(url: str) -> dict:
    full = normalize(url)
    features = extract_features(full)
    X = pd.DataFrame([features])[FEATURE_ORDER]

    probs = model.predict_proba(X)[0]
    classes = list(model.classes_)
    phishing_prob = probs[classes.index(-1)] * 100
    legit_prob = probs[classes.index(1)] * 100

    if legit_prob >= 70:
        verdict = "safe"
    elif phishing_prob >= 60:
        verdict = "phishing"
    else:
        verdict = "suspicious"

    reasons = [{"feature": f, "detail": REASON_TEXT[f]} for f in FEATURE_ORDER if features[f] == -1]
    extra = get_extra_reasons(full)
    reasons += [{"feature": e.get("feature", "Rule"), "detail": e["detail"]} for e in extra]

    red_flags = sum(1 for v in features.values() if v == -1)
    total_flags = red_flags + len(extra)

    # Original combination rules
    if verdict == "safe" and (extra or features["Shortining_Service"] == -1
                              or features["having_IP_Address"] == -1 or red_flags >= 2):
        verdict = "suspicious"
    if total_flags >= 2 and verdict != "phishing":
        verdict = "phishing"

    confidence = round(max(phishing_prob, legit_prob), 1)
    ml_result = "{} ({:.1f}%)".format("Phishing" if phishing_prob >= legit_prob else "Legitimate", confidence)
    rule_result = ("{} warning sign(s) found".format(len(reasons)) if reasons else "No warning signs found")
    return {
        "verdict": verdict,
        "label": LABEL[verdict],
        "score": int(round(phishing_prob)),
        "confidence": confidence,
        "phish_prob": round(phishing_prob, 1),
        "legit_prob": round(legit_prob, 1),
        "ml_result": ml_result,
        "rule_result": rule_result,
        "features": {k: int(v) for k, v in features.items()},
        "reasons": reasons,
    }
