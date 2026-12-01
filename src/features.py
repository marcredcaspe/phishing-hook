"""
Security feature engineering.

Two kinds of signal are produced for every email:

1.  Text normalisation (`normalize_text`) used before TF-IDF: repairs URLs that
    were split by tokenisation (e.g. "http : / / www . site . com"), replaces
    URLs / e-mail addresses / numbers with placeholder tokens so the model learns
    *behaviour* ("contains a link") instead of memorising specific domains.

2.  Hand-crafted, security-relevant indicators (`SecurityFeatureExtractor`):
    URL-based indicators (IP-address links, URL shorteners, risky TLDs, '@' in
    URL), social-engineering lexicons (urgency, credential requests, threats,
    rewards, financial lures, calls to action), and structural statistics.

The lexicons were first proposed with LLM assistance (see
docs/LLM_ASSISTED_ANALYSIS.md) and then *validated against the data*: every
feature's prevalence in phishing vs legitimate mail is reported in
reports/tables/feature_lift.csv, and features that did not separate the
classes were not given special weight.

Only the subject and body are used, because the sender field is missing for
two of the six corpora (Enron, Ling) and would otherwise leak corpus identity.
"""
from __future__ import annotations

import math
import re
from urllib.parse import urlparse

import numpy as np
import pandas as pd
from sklearn.base import BaseEstimator, TransformerMixin

# ---------------------------------------------------------------------------
# Regular expressions
# ---------------------------------------------------------------------------
_SPLIT_SCHEME = re.compile(r"\b(https?)\s*:\s*/\s*/\s*", re.I)
_SPLIT_URL = re.compile(r"((?:https?://|www\s?\.\s?)(?:[\w\-%~]+\s?[./?=&#:]\s?)*[\w\-%~/]+)", re.I)
URL_RE = re.compile(r"(?:https?://|www\.)[^\s<>\"')\]]+", re.I)
EMAIL_RE = re.compile(r"[\w.+\-]+@[\w\-]+\.[\w.\-]+")
IP_URL_RE = re.compile(r"(?:https?://)?(?:\d{1,3}\.){3}\d{1,3}")
HTML_TAG_RE = re.compile(r"<\s*/?\s*(?:a|html|body|div|table|td|tr|font|span|p|br|img|href)\b", re.I)
MONEY_RE = re.compile(r"(?:[$£€]\s?\d[\d,.]*|\b\d[\d,.]*\s?(?:usd|dollars|euros?|pounds)\b|\bus\$)", re.I)
NUM_RE = re.compile(r"\b\d+(?:[.,]\d+)*\b")
WORD_RE = re.compile(r"[a-z]+")

SHORTENERS = {
    "bit.ly", "tinyurl.com", "goo.gl", "t.co", "ow.ly", "is.gd", "buff.ly",
    "adf.ly", "bitly.com", "cutt.ly", "rebrand.ly", "tiny.cc", "shorturl.at", "rb.gy",
}
RISKY_TLDS = {
    "ru", "cn", "tk", "ml", "ga", "cf", "gq", "xyz", "top", "info", "biz", "ws",
    "cc", "pw", "kr", "ua", "su", "work", "click", "link", "zip", "review",
}

# ---------------------------------------------------------------------------
# Social-engineering lexicons (LLM-proposed, data-validated)
# ---------------------------------------------------------------------------
LEXICONS = {
    "urgency": [
        "urgent", "immediately", "asap", "act now", "right away", "within 24 hours",
        "within 48 hours", "expire", "expires", "expiring", "deadline", "final notice",
        "last chance", "limited time", "don't delay", "do not delay", "hurry", "today only",
        "as soon as possible", "respond now", "reply soonest",
    ],
    "credential": [
        "password", "verify your", "verification", "confirm your", "login", "log in",
        "sign in", "username", "user id", "account details", "update your account",
        "validate", "credentials", "security question", "pin number", "social security",
        "billing information", "update your information", "unlock",
    ],
    "threat": [
        "suspend", "suspended", "suspension", "locked", "deactivate", "terminated",
        "unauthorized", "unusual activity", "security alert", "compromised", "restricted",
        "limited access", "will be closed", "disabled", "fraud alert", "violation",
    ],
    "reward": [
        "congratulations", "winner", "won", "prize", "lottery", "claim your", "reward",
        "free", "bonus", "gift card", "selected", "lucky", "jackpot", "100% free",
    ],
    "financial": [
        "bank", "wire transfer", "transfer", "inheritance", "next of kin", "beneficiary",
        "million", "fund", "investment", "loan", "mortgage", "credit card", "payment",
        "invoice", "western union", "atm", "compensation", "deposit", "stock",
    ],
    "call_to_action": [
        "click here", "click below", "click the link", "follow the link", "open the attachment",
        "download", "visit", "kindly", "reply to this", "contact me", "call now", "order now",
        "unsubscribe", "remove me", "opt out",
    ],
    "generic_greeting": [
        "dear customer", "dear user", "dear friend", "dear sir", "dear member",
        "dear account holder", "dear client", "dear beneficiary", "hello dear",
        "dear valued", "attention:", "dear webmaster",
    ],
    "pharma_adult": [
        "viagra", "cialis", "pills", "pharmacy", "medication", "prescription", "enlarge",
        "enlargement", "penis", "weight loss", "erection", "sexual", "meds", "rolex", "replica",
    ],
}

# Legitimate-conversation cues (reply chains, meetings, internal work) – these
# usually *lower* risk and help the model with false positives.
BENIGN_CUES = [
    "re:", "fw:", "fwd:", "meeting", "attached is", "please find", "thanks", "regards",
    "schedule", "agenda", "conference call", "minutes", "patch", "bug", "mailing list",
]


def repair_split_urls(text: str) -> str:
    """Re-join URLs broken by whitespace tokenisation ("www . site . com")."""
    text = _SPLIT_SCHEME.sub(lambda m: m.group(1).lower() + "://", text)
    return _SPLIT_URL.sub(lambda m: re.sub(r"\s+", "", m.group(0)), text)


def normalize_text(subject: str, body: str, max_chars: int = 4000) -> str:
    """Prepare subject+body for TF-IDF: repair URLs and replace volatile tokens."""
    text = f"{subject} \n {body[:max_chars]}"
    text = repair_split_urls(text)
    text = URL_RE.sub(" urltoken ", text)
    text = EMAIL_RE.sub(" emailtoken ", text)
    text = MONEY_RE.sub(" moneytoken ", text)
    text = NUM_RE.sub(" numtoken ", text)
    return text.lower()


def extract_urls(text: str) -> list[str]:
    return URL_RE.findall(repair_split_urls(text))


def _domain(url: str) -> str:
    if not url.lower().startswith("http"):
        url = "http://" + url
    try:
        host = urlparse(url).hostname or ""
    except ValueError:
        host = ""
    return host.lower()


def _count_terms(text_lower: str, terms: list[str]) -> int:
    count = 0
    for term in terms:
        if " " in term or not term.isalpha():
            count += text_lower.count(term)
        else:
            count += len(re.findall(r"\b" + re.escape(term) + r"\b", text_lower))
    return count


FEATURE_NAMES = [
    "n_urls", "has_ip_url", "n_shortener_urls", "n_risky_tld_urls", "url_has_at",
    "max_subdomains", "n_distinct_domains", "has_html", "n_money_mentions",
    "lex_urgency", "lex_credential", "lex_threat", "lex_reward", "lex_financial",
    "lex_call_to_action", "lex_generic_greeting", "lex_pharma_adult", "benign_cues",
    "subject_all_caps", "subject_has_re_fwd", "n_exclamations", "caps_ratio",
    "digit_ratio", "log_body_len", "log_subject_len", "lexical_diversity",
]


def security_features(subject: str, body: str) -> dict:
    """Compute the hand-crafted security indicators for one email."""
    subject = subject or ""
    body = (body or "")[:20000]
    full = f"{subject}\n{body}"
    low = repair_split_urls(full).lower()

    urls = extract_urls(full)
    domains = [_domain(u) for u in urls]
    words = WORD_RE.findall(low)
    letters = [c for c in full if c.isalpha()]

    feats = {
        "n_urls": len(urls),
        "has_ip_url": int(bool(IP_URL_RE.search(" ".join(urls)))),
        "n_shortener_urls": sum(d in SHORTENERS for d in domains),
        "n_risky_tld_urls": sum(d.rsplit(".", 1)[-1] in RISKY_TLDS for d in domains if "." in d),
        "url_has_at": int(any("@" in u for u in urls)),
        "max_subdomains": max((d.count(".") for d in domains if not IP_URL_RE.fullmatch(d)), default=0),
        "n_distinct_domains": len(set(d for d in domains if d)),
        "has_html": int(bool(HTML_TAG_RE.search(full))),
        "n_money_mentions": len(MONEY_RE.findall(full)),
        "benign_cues": _count_terms(low, BENIGN_CUES),
        "subject_all_caps": int(len(subject) > 5 and subject.upper() == subject and any(c.isalpha() for c in subject)),
        "subject_has_re_fwd": int(bool(re.match(r"\s*(re|fw|fwd)\s*:", subject, re.I))),
        "n_exclamations": full.count("!"),
        "caps_ratio": (sum(c.isupper() for c in letters) / len(letters)) if letters else 0.0,
        "digit_ratio": (sum(c.isdigit() for c in full) / len(full)) if full else 0.0,
        "log_body_len": math.log1p(len(body)),
        "log_subject_len": math.log1p(len(subject)),
        "lexical_diversity": (len(set(words)) / len(words)) if words else 0.0,
    }
    for name, terms in LEXICONS.items():
        feats[f"lex_{name}"] = _count_terms(low, terms)
    return {k: feats[k] for k in FEATURE_NAMES}


def security_feature_frame(df: pd.DataFrame) -> pd.DataFrame:
    rows = [security_features(s, b) for s, b in zip(df["subject"], df["body"])]
    return pd.DataFrame(rows, columns=FEATURE_NAMES)


class SecurityFeatureExtractor(BaseEstimator, TransformerMixin):
    """sklearn transformer: DataFrame(subject, body) -> security feature matrix.

    Count features are log-scaled so a single extremely long spam message does
    not dominate the linear model.
    """

    def fit(self, X, y=None):
        return self

    def transform(self, X):
        if isinstance(X, pd.DataFrame) and set(FEATURE_NAMES).issubset(X.columns):
            F = X[FEATURE_NAMES].astype(float)          # precomputed (faster training)
        else:
            F = security_feature_frame(X).astype(float)
        return np.log1p(F.clip(lower=0).values)

    def get_feature_names_out(self, input_features=None):
        return np.array(["sec__" + n for n in FEATURE_NAMES])


class TextNormalizer(BaseEstimator, TransformerMixin):
    """sklearn transformer: DataFrame(subject, body) -> list of normalised strings."""

    def __init__(self, max_chars: int = 4000):
        self.max_chars = max_chars

    def fit(self, X, y=None):
        return self

    def transform(self, X):
        if "text_norm" in X.columns:
            return X["text_norm"].tolist()
        return [normalize_text(s, b, self.max_chars) for s, b in zip(X["subject"], X["body"])]
