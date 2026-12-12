# Phishing Hook
**AI/ML Phishing Email Detection and Threat Analysis**
IT113 – Information Assurance and Security 2 · Final Term Project
Members: Marc Red Caspe · Regie Baquiran

![Phishing Hook](branding/phishing-hook-wordmark-light.png)

Phishing Hook checks an email, pasted as text or uploaded as an `.eml` file, and shows whether it is
phishing, how risky it is (Low, Medium, High or Critical), what kind of threat it is with its MITRE ATT&CK
technique, the red flags behind the verdict, and an incident-response playbook. It can also scan a batch of
emails at once and keeps every analysis in a tamper-evident audit log.

## Results (16,368 held-out test emails)
| Metric | Value |
|---|---|
| Accuracy / Precision / Recall | 99.02% / 98.99% / 99.12% |
| F1-score / ROC-AUC | 0.9906 / 0.9992 |
| False-positive rate | 1.10% |
| 5-fold cross-validation F1 | 0.9891 ± 0.0007 |
| Recall on an unseen phishing corpus (Nazario) | 50.8% |
| Recall under a 3× padding attack: without → with paragraph layer | 25.9% → 95.3% |

## Setup (Windows)
You need **Python 3.11, 3.12 or 3.13 (64-bit)**. When installing it, tick **"Add python.exe to PATH"**.
The first setup needs internet; after that the app runs offline.

1. Clone or download this repository.
2. Double-click **`setup_windows.bat`** and wait for "Setup complete".
3. Double-click **`run_app.bat`**. The app opens at <http://127.0.0.1:5000>. Keep its window open while you use it.

**Optional AI analyst:** on the Analyzer page, click the ⚙ next to **Ask AI analyst**, choose Gemini, OpenAI
or Claude, and paste an API key (a free Gemini key: <https://aistudio.google.com/apikey>).

**macOS / Linux**
```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
python app/app.py --open
```

## Using the app
| Page | What it does |
|---|---|
| **Analyzer** | Analyse one email: verdict, risk tier, red flags, header and attachment checks, the words behind the verdict, ATT&CK technique and playbook. Exports an incident report. |
| **Batch scan** | Scan a CSV (up to 500 emails) or up to 50 `.eml` files and see the risk profile of the whole batch. |
| **History** | Past analyses and the hash-chained audit log, with **Verify integrity** to detect tampering. |
| **Model report** | Test metrics, model comparison, stress tests, strengths and limitations, and all figures. |

Demo files are in `samples/`: `demo_batch.csv` (30 labelled emails) and four `.eml` files in `samples/eml/`.

## Repository contents
| Folder | Contents |
|---|---|
| `app/` | Flask web application |
| `src/` | Data cleaning, security features, threat taxonomy, training and the analyzer |
| `models/` | Trained models (`phishguard_*` files, named after the project's earlier name) |
| `notebooks/` | Executed Jupyter notebook of the full analysis |
| `data/processed/` | Cleaned dataset (81,837 emails) |
| `reports/` | Figures, tables and `metrics.json` |
| `experiments/` | Model-selection and defence experiments |
| `docs/` | LLM-assisted analysis documentation |
| `submission requirements/To pass/` | Vulnerability Assessment Report and Analytical Report |

To retrain the model from scratch (about 30 minutes), run `retrain_model.bat`.

## Security
The app runs only on the computer it is started on (`127.0.0.1`) and refuses requests from other devices.
It stores a fingerprint (SHA-256) of each email instead of the email itself. API keys and the local history
database are never uploaded to this repository.

## Dataset and credits
Al-Subaiey, A., et al. (2024). *Novel interpretable and robust web-based AI platform for phishing email
detection.* Computers and Electrical Engineering. https://doi.org/10.1016/j.compeleceng.2024.109625

Fonts: Inter and JetBrains Mono (SIL Open Font License 1.1). The demo emails are fictional.
