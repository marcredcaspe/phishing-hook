"""
Central configuration for the Phishing Hook project.

All paths are resolved relative to the project root so the code runs the same
way on any machine (Windows, macOS, Linux) regardless of where the folder lives.
"""
from pathlib import Path

# ---------------------------------------------------------------------------
# Paths
# ---------------------------------------------------------------------------
ROOT = Path(__file__).resolve().parent.parent
DATA_RAW = ROOT / "data" / "raw"
DATA_PROCESSED = ROOT / "data" / "processed"
MODELS_DIR = ROOT / "models"
REPORTS_DIR = ROOT / "reports"
FIGURES_DIR = REPORTS_DIR / "figures"
TABLES_DIR = REPORTS_DIR / "tables"

CLEAN_DATA_FILE = DATA_PROCESSED / "emails_clean.csv.gz"
# Model files. Before the rename (PhishGuard) they were phishguard_*.joblib. If those older files are
# the ones present, keep using (and retraining into) them, so every script and the notebook still
# find the model; a fresh project with no model yet uses the Phishing Hook names.
def _model_file(new_name: str, old_name: str) -> Path:
    new, old = MODELS_DIR / new_name, MODELS_DIR / old_name
    return old if old.exists() and not new.exists() else new


FINAL_MODEL_FILE = _model_file("phishing_hook_lr.joblib", "phishguard_lr.joblib")
ANOMALY_MODEL_FILE = _model_file("phishing_hook_isoforest.joblib", "phishguard_isoforest.joblib")
METRICS_FILE = REPORTS_DIR / "metrics.json"


def model_path(preferred: Path) -> Path:
    """Kept for compatibility: FINAL_MODEL_FILE / ANOMALY_MODEL_FILE already point at the file to use."""
    return preferred

# Public dataset (Al-Subaiey et al., 2024) mirrored on GitHub.
DATASET_GIT_URL = "https://github.com/rokibulroni/Phishing-Email-Dataset"

# The six source corpora that make up the dataset, and the file each lives in.
CORPORA = {
    "CEAS_08": "CEAS_08.csv",
    "Enron": "Enron.csv",
    "Ling": "Ling.csv",
    "Nazario": "Nazario.csv",
    "Nigerian_Fraud": "Nigerian_Fraud.csv",
    "SpamAssassin": "SpamAssasin.csv",   # (sic) file name in the original repo
}

# ---------------------------------------------------------------------------
# Experiment settings
# ---------------------------------------------------------------------------
RANDOM_STATE = 42
TEST_SIZE = 0.20
CV_FOLDS = 5
MAX_BODY_CHARS = 4000       # long bodies are truncated before vectorising

# Padding-attack defence: if any single paragraph scores at least this high, the email is
# escalated to at least MEDIUM (warning banner) even when the whole-email score is low.
PARAGRAPH_ALERT = 0.90
# Adversarial training (benign-padding augmentation). Evaluated but OFF by default because it
# roughly doubles the false-positive rate on clean mail - see reports/tables/robustness.csv.
ADVERSARIAL_TRAINING = False

# Risk tiers used by the decision layer (probability of phishing -> action)
RISK_TIERS = [
    # (lower bound inclusive, tier name, recommended action)
    (0.90, "CRITICAL", "Block delivery, alert the SOC, search mailboxes for the same campaign"),
    (0.60, "HIGH", "Quarantine for analyst review; do not deliver to the user"),
    (0.30, "MEDIUM", "Deliver with a warning banner; disable links and attachments"),
    (0.00, "LOW", "Deliver normally"),
]

# ---------------------------------------------------------------------------
# Web app: history, audit log, analyst feedback, uploads
# ---------------------------------------------------------------------------
APP_NAME = "Phishing Hook"
APP_DATA_DIR = ROOT / "data" / "app"
DB_FILE = APP_DATA_DIR / "phishing_hook.db"       # SQLite: analyses, audit log, feedback, batches
PROJECT_INFO_FILE = ROOT / "project_info.json"   # group name + members shown in the app footer

# Privacy: the history keeps the verdict, sender and subject but NOT the email body (only its
# SHA-256 fingerprint). A body is stored only when an analyst submits feedback on it, because
# that labelled copy is what retraining needs.
HISTORY_STORE_SUBJECT = True

MAX_EML_BYTES = 10 * 1024 * 1024      # largest .eml file accepted (10 MB)
MAX_BATCH_UI = 500                    # most emails per batch scan in the web app
MAX_BATCH_FILES = 50                  # most .eml files per batch upload

# Retraining: add analyst-labelled emails (false positives / missed phishing) to the TRAINING
# split only. The held-out test set stays untouched so reported metrics remain comparable.
USE_ANALYST_FEEDBACK = True

for _p in (DATA_RAW, DATA_PROCESSED, MODELS_DIR, FIGURES_DIR, TABLES_DIR, APP_DATA_DIR):
    _p.mkdir(parents=True, exist_ok=True)
