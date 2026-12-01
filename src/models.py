"""
Model definitions.

Five supervised models are compared (all scikit-learn Pipelines so that the
exact same preprocessing is applied at training and prediction time):

  M1  Multinomial Naive Bayes  - word TF-IDF            (classic spam-filter baseline)
  M2  Logistic Regression      - word TF-IDF            (linear text model)
  M3  Linear SVM               - word TF-IDF            (max-margin text model)
  M4  Random Forest            - security features only (interpretable indicators)
  M5  Phishing Hook LR           - word TF-IDF + security features          (FINAL)

A sixth variant that also adds character n-grams (build_hybrid_char) was tested
during model selection (experiments/select_architecture.py) and rejected: same
accuracy, no robustness gain, ~5x slower to train.

plus one unsupervised model:

  A1  Isolation Forest         - security features, trained on legitimate mail only
                                 (anomaly / novelty score, no phishing labels needed)
"""
from sklearn.compose import ColumnTransformer
from sklearn.ensemble import IsolationForest, RandomForestClassifier
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.naive_bayes import MultinomialNB
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import StandardScaler
from sklearn.svm import LinearSVC

from . import config
from .features import FEATURE_NAMES, SecurityFeatureExtractor

RS = config.RANDOM_STATE
TEXT_COL = "text_norm"
CHAR_COL = "text_char"   # first 1,500 normalised characters (subject + opening of body)


def word_tfidf(max_features=100_000):
    return TfidfVectorizer(ngram_range=(1, 2), min_df=3, max_df=0.9, max_features=max_features,
                           sublinear_tf=True, token_pattern=r"(?u)\b\w\w+\b")


def char_tfidf(max_features=100_000):
    # Character n-grams within word boundaries catch obfuscation such as "v1agra" or "pa$$word".
    return TfidfVectorizer(analyzer="char_wb", ngram_range=(3, 5), min_df=5, max_df=0.9,
                           max_features=max_features, sublinear_tf=True, dtype="float32")


def security_block():
    return Pipeline([("extract", SecurityFeatureExtractor()), ("scale", StandardScaler())])


def build_naive_bayes():
    return Pipeline([
        ("cols", ColumnTransformer([("word", word_tfidf(), TEXT_COL)])),
        ("clf", MultinomialNB(alpha=0.1)),
    ])


def build_logreg_text():
    return Pipeline([
        ("cols", ColumnTransformer([("word", word_tfidf(), TEXT_COL)])),
        ("clf", LogisticRegression(C=8.0, solver="liblinear", max_iter=2000)),
    ])


def build_linear_svm():
    return Pipeline([
        ("cols", ColumnTransformer([("word", word_tfidf(), TEXT_COL)])),
        ("clf", LinearSVC(C=0.5)),
    ])


def build_random_forest():
    return Pipeline([
        ("cols", ColumnTransformer([("sec", SecurityFeatureExtractor(), FEATURE_NAMES)])),
        ("clf", RandomForestClassifier(n_estimators=300, min_samples_leaf=2, n_jobs=-1,
                                       class_weight="balanced", random_state=RS)),
    ])


def build_phishing_hook():
    """FINAL model: word TF-IDF + scaled security indicators -> Logistic Regression."""
    return Pipeline([
        ("cols", ColumnTransformer([
            ("word", word_tfidf(), TEXT_COL),
            ("sec", security_block(), FEATURE_NAMES),
        ], sparse_threshold=1.0)),
        ("clf", LogisticRegression(C=8.0, solver="liblinear", max_iter=3000)),
    ])


def build_hybrid_char():
    """Rejected variant: word + character TF-IDF + security indicators (see module docstring)."""
    return Pipeline([
        ("cols", ColumnTransformer([
            ("word", word_tfidf(), TEXT_COL),
            ("char", char_tfidf(), CHAR_COL),
            ("sec", security_block(), FEATURE_NAMES),
        ], sparse_threshold=1.0)),
        ("clf", LogisticRegression(C=8.0, solver="liblinear", max_iter=3000)),
    ])


def build_isolation_forest():
    return Pipeline([
        ("cols", ColumnTransformer([("sec", SecurityFeatureExtractor(), FEATURE_NAMES)])),
        ("scale", StandardScaler()),
        ("iso", IsolationForest(n_estimators=300, contamination="auto", random_state=RS, n_jobs=-1)),
    ])


SUPERVISED = {
    "Naive Bayes (word TF-IDF)": build_naive_bayes,
    "Logistic Regression (word TF-IDF)": build_logreg_text,
    "Linear SVM (word TF-IDF)": build_linear_svm,
    "Random Forest (security features)": build_random_forest,
    "Phishing Hook LR (word TF-IDF + security features)": build_phishing_hook,
}
FINAL_MODEL_NAME = "Phishing Hook LR (word TF-IDF + security features)"
