# Phishing Hook: AI/ML Phishing Email Detection & Threat Analysis
**IT113 – Information Assurance and Security 2 · Final Term Project**
Members: Marc Red Caspe · Regie Baquiran

![Phishing Hook](branding/phishing-hook-wordmark-light.png)

Phishing Hook analyses an email and tells you whether it is phishing/malicious, how risky it is
(LOW / MEDIUM / HIGH / CRITICAL), what kind of threat it is (with MITRE ATT&CK mapping), **why**
the model decided that, and what to do (incident-response playbook). It reads pasted text or the
original **.eml file** (headers and attachments included), scans whole batches of emails, keeps a
history with a tamper-evident audit log, and learns from analyst corrections. An optional LLM
analyst (Gemini, OpenAI or Claude) explains the email in plain language, with privacy redaction.

*(The project was called PhishGuard before it was renamed. Models and the notebook from before the
rename keep working.)*

| Result (held-out test set, 16,368 emails) | Value |
|---|---|
| Accuracy / Precision / Recall | 99.02% / 98.99% / 99.12% |
| F1-score / ROC-AUC | 0.9906 / 0.9992 |
| False-positive rate | 1.10% |
| 5-fold CV F1 | 0.9891 ± 0.0007 |
| Recall on an **unseen** real-phishing corpus (honest stress test) | 50.8% |
| Recall under 3× padding attack: without → with paragraph layer | 25.9% → 95.3% |

---

## Setting up on a new computer

**You need:**
- **Python 3.11, 3.12 or 3.13, 64-bit** from <https://www.python.org/downloads/>. On Windows, tick
  **"Add python.exe to PATH"** on the first installer screen. (The saved model needs scikit-learn 1.9.1,
  which `requirements.txt` installs.)
- **Internet** for the one-time install (several hundred MB of libraries). The app itself then runs offline;
  only the optional LLM analyst uses the internet.
- **Git or GitHub Desktop** to download the repository (or use **Code → Download ZIP** on GitHub and unzip it).
- About 1 GB of free disk space.

**Windows**
1. Get the project: in GitHub Desktop, **File → Clone repository**, or in a terminal:
   `git clone <repository URL>`, or download the ZIP and unzip it.
2. Open the project folder and double-click **`setup_windows.bat`**. Wait for "Setup complete" (a few minutes).
3. Double-click **`run_app.bat`**. The browser opens at <http://127.0.0.1:5000>. Keep the black window open while
   you use the app; closing it stops the app.
4. Optional: fill in `project_info.json` (group name, members) and, for the AI analyst, paste an API key in
   **AI analyst settings** inside the app (the ⚙ button next to **Ask AI analyst** on the Analyzer page).

**macOS / Linux** (same app, terminal commands instead of the .bat files)
```bash
cd "FINAL PROJECT ML"            # the project folder
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
python app/app.py --open         # opens http://127.0.0.1:5000
```

**What is not in the repository, on purpose**
| Not included | Why | What happens instead |
|---|---|---|
| `.venv/` | Built for one computer | `setup_windows.bat` creates it |
| `data/app/phishing_hook.db` | History, audit log and feedback of the original computer (contains email senders and subjects) | A new, empty one is created on first run |
| `llm_config.json`, API keys | Secrets | Each person pastes their own key in AI analyst settings |
| `data/raw/` | The six original corpora | Downloaded with Git only if you rebuild the dataset |

**Troubleshooting**
- *"Python is not installed or not on PATH"*: reinstall Python with "Add python.exe to PATH" ticked, then run
  `setup_windows.bat` again.
- *"Could not load the saved model"*: the wrong scikit-learn version is installed. Run `setup_windows.bat` again,
  or inside `.venv` run `pip install -r requirements.txt`.
- *"Port 5000 is already in use"*: another Phishing Hook window is still open; close it. Or start on another
  port: `python app\app.py --port 5050 --open`.

### Uploading to GitHub (for the person sharing the project)
- With **Git** or **GitHub Desktop** everything is uploaded, including `data/processed/emails_clean.csv.gz`
  (55 MiB, the exact cleaned dataset the model was trained on); GitHub just prints a warning for files over 50 MiB.
- With **drag-and-drop on github.com** (25 MiB per file, 100 files per upload) the `data` folder is left out.
  **The app still works**: it only needs the trained model in `models/`. The first run of `retrain_model.bat` or
  the notebook rebuilds the dataset automatically by downloading the six corpora with `git`, so install
  Git for Windows (git-scm.com) first on a computer that will retrain.
- `.gitignore` already leaves out the virtual environment, secrets, the local history database, old backups and
  the files of the removed API-key feature.
- Make the repository **private** and add teammates under **Settings → Collaborators**.

## Quick start (Windows, already set up)
1. **Run the app:** double-click `run_app.bat` → opens <http://127.0.0.1:5000>.
2. **Your names:** open `project_info.json` and fill in `group_name` and `members`. They appear in the
   footer of every page and on incident reports.
3. **Optional AI analyst (LLM):** on the Analyzer page click the ⚙ button next to **Ask AI analyst**
   (or the **AI analyst** chip in the workspace header), choose a provider, paste an API key
   (a free Gemini key: <https://aistudio.google.com/apikey>), then **Ask AI analyst**.
   Or copy `llm_config.example.json` to `llm_config.json` and fill it in. Needs internet.
4. **Notebook:** `pip install notebook` → `jupyter notebook notebooks\PhishGuard_Analysis.ipynb`
   (already executed: all outputs are visible even without running it).
5. **Rebuild everything (optional, ~30 min):** `retrain_model.bat`.

## What the app does
| Page | Features |
|---|---|
| **Analyzer** | Paste an email **or upload an .eml file** (drag and drop). Verdict, risk tier and action; red flags; SPF/DKIM/DMARC results, Reply-To / Return-Path checks, deceptive HTML links and risky attachments (executables, double extensions, macro documents, HTML files); paragraph scan; word-level explanation; ATT&CK mapping; playbook; optional LLM analyst. **Analyst feedback** buttons and **export** (printable incident report → PDF, or JSON). |
| **Batch scan** | Upload a CSV (up to 500 emails: `subject`, `body`/`text`, optional `sender`, `label`) or up to 50 `.eml` files. Shows the risk profile, attack types, most common red flags and sender domains, every email's verdict, and, when the CSV has labels, accuracy/precision/recall/F1 and a confusion matrix. Download the results as CSV. |
| **History** | Every analysis (verdict, sender, subject; **no email body**, only its SHA-256), filter/search, CSV export. **Audit log** of security events (sign-ins, denied requests, API calls, key changes, exports, LLM requests), hash-chained so any edit or deletion is detected by **Verify integrity**. **Analyst feedback** list. |
| **Model report** | Test metrics, **strengths & limitations** from the stress tests, leave-one-corpus-out table, model comparison, all figures with captions. |

Demo files for the presentation are in `samples/`: `demo_batch.csv` (30 labelled emails) and four `.eml`
files in `samples/eml/` (bank credential phishing with spoofed headers, invoice with a disguised `.pdf.exe`,
CEO gift-card fraud, and a legitimate registrar notice). The app has buttons that load them.

### Rules on top of the model
The ML probability sets the starting risk tier. Rules can only **raise** it, and the result shows which rule did:
* two or more high-severity red flags → one tier higher;
* a dangerous attachment (program, disguised program, HTML file) → at least HIGH (quarantine);
* two high-severity header findings (e.g. failed DMARC, Reply-To to another domain, fake address in the
  display name) → at least MEDIUM, categorised as **Sender Impersonation / BEC** (ATT&CK T1656) when the text looks harmless;
* one paragraph scoring ≥ 90% on its own (padding attack) → at least MEDIUM.

### Analyst feedback and retraining
On the Analyzer, mark a verdict as right, a false alarm or a missed attack. With "keep a copy" ticked, the email
text is stored in `data/app/phishing_hook.db`, and the next `retrain_model.bat` adds those emails to the
**training split only** (the test split is untouched, so reported metrics stay comparable).
Set `USE_ANALYST_FEEDBACK = False` in `src/config.py` to turn this off.

## Dark / light mode
Click the sun/moon button at the top right of any page. The choice is remembered per browser;
the first visit follows the computer's own dark/light setting. Fonts are bundled, so the app looks
the same without internet.

## Security of the app itself
Phishing Hook runs **only on this computer**: the server listens on `127.0.0.1`, so other devices on the
network cannot reach it, and any request that does not come from this computer (or that arrives through a
proxy or tunnel) is refused and written to the audit log. The ML model works offline; only the optional LLM
analyst uses the internet, and it receives a redacted copy of the email. Every security-relevant event
(analyses, batch scans, exports, LLM requests, LLM setting changes, cleared history, refused requests) goes to
the hash-chained audit log, and the history stores no email bodies.

## Deliverables
| Item | Where |
|---|---|
| Vulnerability assessment report (PDF + editable Word) | `submission requirements/To pass/IT113_CASPE_BAQUIRAN_Vulnerability_Assessment_Report.pdf` / `.docx` |
| Analytical report (PDF) | `submission requirements/To pass/IT113_CASPE_BAQUIRAN_Analytical_Report.pdf` |
| Full scan results (16,368 emails) | `submission requirements/Phishing_Hook_Scan_Results.csv` |
| Working ML model | `models/phishguard_lr.joblib` (+ `phishguard_isoforest.joblib`; names kept from before the rename, and retraining updates these same files) |
| Web application | `app/` (run with `run_app.bat`) |
| Executed notebook | `notebooks/PhishGuard_Analysis.ipynb` |
| All figures, tables and metrics | `reports/figures/`, `reports/tables/`, `reports/metrics.json` |
| LLM-assisted analysis documentation | `docs/LLM_ASSISTED_ANALYSIS.md` |
| Model-selection & defence experiments | `experiments/` |
| Logo and wordmarks (SVG/PNG) | `branding/` |
| Demo emails for the presentation | `samples/` |

## Project structure
```
src/
  config.py            paths, seed, risk tiers, defence settings, app settings
  data_loader.py       download (git), merge, clean, de-duplicate the 6 corpora
  features.py          text normalisation, URL repair, 26 security indicators
  threats.py           threat taxonomy, severity, MITRE ATT&CK, IR playbooks
  threat_analysis.py   Part A: EDA, indicator validation, categories, K-Means campaigns
  models.py            candidate models (NB, LR, SVM, RF, Phishing Hook LR, Isolation Forest)
  train.py             Part B/C: CV, test evaluation, leave-one-corpus-out, robustness, explainability
  predict.py           the Phishing Hook analyzer used by the app (text + .eml)
  email_parser.py      .eml parsing: SPF/DKIM/DMARC, Reply-To, deceptive links, attachment checks
  store.py             SQLite history, hash-chained audit log, analyst feedback
  llm_explainer.py     Gemini / OpenAI / Claude analyst with redaction + prompt-injection guard
  regenerate_figures.py, architecture_diagram.py
app/                   Flask web app (app.py, templates/, static/ incl. bundled fonts, samples.json)
samples/               demo CSV and .eml files
branding/              logo (SVG, PNG) and wordmarks
data/processed/        cleaned dataset (81,837 emails) + cached indicators
data/app/              phishing_hook.db (created on first run; history, audit log, feedback)
models/                saved models
notebooks/             executed Jupyter notebook
reports/               figures, tables, metrics.json
report/                generator script from an early report draft
experiments/           architecture selection and defence experiments
docs/                  LLM-assisted analysis documentation
project_info.json      group name and members shown in the app
```

## Dataset
Phishing Email Dataset: Al-Subaiey, A., et al. (2024). *Novel interpretable and robust web-based AI
platform for phishing email detection.* Computers and Electrical Engineering.
https://doi.org/10.1016/j.compeleceng.2024.109625. Mirror used: https://github.com/rokibulroni/Phishing-Email-Dataset
(the raw corpora are downloaded with `git` only if `data/processed/emails_clean.csv.gz` is missing).

## Credits
Fonts: Inter (The Inter Project Authors) and JetBrains Mono (JetBrains), both SIL Open Font License 1.1
(`app/static/fonts/`). Demo emails in `samples/` are fictional; `example-university.edu.ph` is a placeholder domain.

## AI-use statement
Claude (Anthropic) assisted with exploratory threat analysis, code, the web application, the logo and
documentation; every suggestion was validated against the data, and every reported number is produced by the
code in this folder. See `docs/LLM_ASSISTED_ANALYSIS.md` and Section 6 of the report.
