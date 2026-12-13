"""
Phishing Hook web app (Flask).

    python app/app.py            (optional: --port 8080, --open to open the browser)
    -> http://127.0.0.1:5000

Security model
    * The server listens on 127.0.0.1 only, so other computers cannot reach it.
    * Defence in depth: any request that does not come from this computer, or that was relayed
      by a proxy/tunnel, is refused (403) and written to the audit log.
    * Security-relevant events are written to a tamper-evident (hash-chained) audit log.
"""
from __future__ import annotations

import argparse
import csv
import io
import json
import re
import secrets
import socket
import sys
import time
from collections import Counter
from pathlib import Path

from flask import Flask, Response, abort, jsonify, render_template, request, send_from_directory

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from src import config, store  # noqa: E402
from src.llm_explainer import DEFAULT_MODELS, explain_with_llm, load_settings  # noqa: E402
from src.predict import PhishingHook  # noqa: E402

app = Flask(__name__, template_folder="templates", static_folder="static")
app.config.update(
    MAX_CONTENT_LENGTH=25 * 1024 * 1024,         # largest upload (batch of .eml files / CSV)
    TEMPLATES_AUTO_RELOAD=True,                  # pick up edited pages without a stale cache
)

if not config.model_path(config.FINAL_MODEL_FILE).exists():
    sys.exit("Model not found. Train it first:  python -m src.train")
try:
    HOOK = PhishingHook.load()
except Exception as exc:  # most often a scikit-learn version mismatch
    sys.exit(f"Could not load the saved model ({exc}).\n"
             "Fix: pip install -r requirements.txt (installs scikit-learn 1.9.1), "
             "or retrain the model with retrain_model.bat.")
store.init()
SAMPLES = json.loads((Path(__file__).parent / "samples.json").read_text(encoding="utf-8"))
DEMO_DIR = ROOT / "samples"
RUNTIME_LLM: dict = {}                       # LLM settings typed in the UI: memory only

FIGURE_INFO = {
    "00_architecture": ("System architecture", "Offline pipeline (data → analysis → training → evaluation) and the online layered analyzer used by this app."),
    "01_dataset_composition": ("Dataset composition", "81,837 emails from six public corpora; phishing vs legitimate per corpus."),
    "02_body_length": ("Email length", "Body length distribution of phishing vs legitimate mail (log scale)."),
    "03_indicator_prevalence": ("Security indicators", "How often each of the 26 hand-made security indicators appears in each class."),
    "04_threat_categories": ("Threat categories", "Malicious emails per threat category found by the AI-assisted analysis."),
    "05_indicators_by_source": ("Indicators by corpus", "Indicator rates differ by corpus: one reason a model can over-fit to its sources."),
    "06_model_errors": ("Model comparison", "False alarms and missed attacks per 1,000 emails for the five candidate models (test set)."),
    "07_roc_pr_curves": ("ROC and precision-recall curves", "All candidate models separate the classes well; differences are in the low false-alarm region."),
    "08_confusion_matrix": ("Confusion matrix", "Final model on 16,368 held-out test emails at the chosen threshold."),
    "09_threshold_tradeoff": ("Threshold trade-off", "Precision, recall and false-alarm rate as the decision threshold moves."),
    "10_detection_by_category": ("Detection by threat type", "Share of each threat category that the final model catches."),
    "11_risk_tiers": ("Risk tiers", "How legitimate and malicious test emails fall into LOW / MEDIUM / HIGH / CRITICAL."),
    "12_cross_corpus_generalisation": ("Generalisation to unseen corpora", "Train on five corpora, test on the sixth. Shows the main limitation: new attack styles."),
    "13_robustness": ("Adversarial robustness", "Keyword obfuscation and good-word padding attacks, with and without the paragraph layer."),
    "14_anomaly_scores": ("Anomaly scores", "Isolation Forest scores (trained on legitimate mail only) for both classes."),
    "15_top_model_features": ("Most influential words", "Tokens with the strongest weights toward phishing and toward legitimate."),
    "16_rf_indicator_importance": ("Indicator importance", "Random-Forest importance of the 26 security indicators."),
}


@app.template_filter("defang")
def defang(url: str) -> str:
    """Make a URL non-clickable for reports (security convention: hxxp, [.])."""
    return re.sub(r"^http", "hxxp", str(url or ""), flags=re.I).replace(".", "[.]")


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------
def _metrics() -> dict:
    try:
        return json.loads(config.METRICS_FILE.read_text())
    except (OSError, json.JSONDecodeError):
        return {}


def _project_info() -> dict:
    info = {"group_name": "", "members": [], "course": "IT113 · Information Assurance and Security 2"}
    try:
        data = json.loads(config.PROJECT_INFO_FILE.read_text(encoding="utf-8"))
        info.update({k: v for k, v in data.items() if not str(k).startswith("_")})
    except (OSError, json.JSONDecodeError):
        pass
    placeholder = re.compile(r"^\s*\[.*\]\s*$|^\s*$")
    info["group_name"] = "" if placeholder.match(str(info.get("group_name") or "")) else info["group_name"]
    info["members"] = [m for m in (info.get("members") or []) if not placeholder.match(str(m))]
    return info


def is_local() -> bool:
    """True only for requests made on this computer and NOT relayed by a proxy or tunnel."""
    forwarded = any(request.headers.get(h) for h in
                    ("X-Forwarded-For", "Forwarded", "X-Real-IP", "CF-Connecting-IP", "X-Forwarded-Host"))
    return request.remote_addr in ("127.0.0.1", "::1") and not forwarded


def client_ip() -> str:
    return request.remote_addr or "unknown"




def who() -> tuple[str, str]:
    """(actor_id, readable actor name) for history and audit records."""
    return ("local", "This computer") if is_local() else ("anonymous", "anonymous")


def audit(action: str, outcome: str = "ok", detail: str = "") -> None:
    store.audit(action, actor=who()[1], ip=client_ip(), outcome=outcome, detail=detail)




def read_email(data: dict) -> tuple[str, str, str]:
    return tuple(str(data.get(k, "") or "")[:20000] for k in ("subject", "body", "sender"))  # type: ignore



def record(result: dict, channel: str, sender: str, subject: str, body: str, batch_id: str | None = None) -> dict:
    actor_id, actor = who()
    result["analysis_id"] = store.save_analysis(result, channel=channel, actor_id=actor_id, actor=actor, ip=client_ip(),
                                                sender=sender, subject=subject, body=body, batch_id=batch_id)
    return result


def summarise(results: list[dict], labels: list[int | None], seconds: float) -> dict:
    n = len(results)
    verdicts = Counter(r["verdict"] for r in results)
    tiers = Counter(r["risk_tier"] for r in results)
    flagged = [r for r in results if r["verdict"] != "LEGITIMATE"]
    cats = Counter(r["threat_category"].replace("Possible: ", "") for r in flagged)
    flag_names = Counter(f["flag"].split(": ")[0] for r in results for f in r["red_flags"])
    domains = Counter()
    for r, s in ((r, r.get("_sender", "")) for r in flagged):
        m = re.search(r"@([\w\-.]+)", s or "")
        if m:
            domains[m.group(1).lower()] += 1
    summary = {
        "n": n, "seconds": round(seconds, 1),
        "verdicts": dict(verdicts), "tiers": {t: tiers.get(t, 0) for t in ("CRITICAL", "HIGH", "MEDIUM", "LOW")},
        "categories": cats.most_common(8), "top_flags": flag_names.most_common(8), "top_sender_domains": domains.most_common(5),
        "flagged": len(flagged), "flagged_pct": round(100 * len(flagged) / n, 1) if n else 0,
        "evaluation": None,
    }
    pairs = [(lab, r["verdict"].startswith("PHISHING")) for lab, r in zip(labels, results) if lab is not None]
    if pairs:
        tp = sum(1 for lab, p in pairs if lab == 1 and p); fp = sum(1 for lab, p in pairs if lab == 0 and p)
        tn = sum(1 for lab, p in pairs if lab == 0 and not p); fn = sum(1 for lab, p in pairs if lab == 1 and not p)
        prec = tp / (tp + fp) if tp + fp else 0.0
        rec = tp / (tp + fn) if tp + fn else 0.0
        summary["evaluation"] = {
            "n": len(pairs), "tp": tp, "fp": fp, "tn": tn, "fn": fn,
            "accuracy": round((tp + tn) / len(pairs), 4), "precision": round(prec, 4), "recall": round(rec, 4),
            "f1": round(2 * prec * rec / (prec + rec), 4) if prec + rec else 0.0,
            "fpr": round(fp / (fp + tn), 4) if fp + tn else None,
        }
    return summary


LABEL_WORDS = {"1": 1, "phishing": 1, "phish": 1, "spam": 1, "malicious": 1, "phishing email": 1, "fraud": 1, "true": 1,
               "0": 0, "legitimate": 0, "legit": 0, "ham": 0, "safe": 0, "safe email": 0, "benign": 0, "false": 0}


def parse_csv_upload(raw: bytes) -> list[dict]:
    """Read a CSV of emails. Recognised columns (any case): subject, body/text/content/message, sender/from, label."""
    try:
        text = raw.decode("utf-8-sig")
    except UnicodeDecodeError:
        text = raw.decode("latin-1")
    csv.field_size_limit(10_000_000)
    reader = csv.DictReader(io.StringIO(text))
    if not reader.fieldnames:
        raise ValueError("The CSV file has no header row.")
    norm = {f: re.sub(r"[^a-z]", "", (f or "").lower()) for f in reader.fieldnames}

    def pick(*names):
        for f, n in norm.items():
            if n in names:
                return f
        return None
    c_subject = pick("subject", "title")
    c_body = pick("body", "text", "content", "message", "emailtext", "email", "emailbody", "textcombined")
    c_sender = pick("sender", "from", "fromaddress")
    c_label = pick("label", "class", "emailtype", "type", "category", "isphishing", "target")
    if not (c_subject or c_body):
        raise ValueError(f"Could not find a 'subject' or 'body' column. Columns found: {', '.join(reader.fieldnames)}")
    rows = []
    for r in reader:
        if len(rows) >= config.MAX_BATCH_UI:
            break
        subject, body = (r.get(c_subject) or "") if c_subject else "", (r.get(c_body) or "") if c_body else ""
        if not (subject.strip() or body.strip()):
            continue
        label = None
        if c_label:
            label = LABEL_WORDS.get(str(r.get(c_label, "")).strip().lower())
        rows.append({"subject": subject, "body": body, "sender": (r.get(c_sender) or "") if c_sender else "", "label": label})
    return rows


# ---------------------------------------------------------------------------
# Access control
# ---------------------------------------------------------------------------
@app.before_request
def guard():
    """Only this computer may use Phishing Hook (the server also listens on 127.0.0.1 only)."""
    if not is_local():
        store.audit("non_local_request_denied", actor="anonymous", ip=client_ip(), outcome="denied", detail=request.path[:200])
        abort(403)
    return None


@app.url_defaults
def static_cache_buster(endpoint, values):
    """Append ?v=<file mtime> to static URLs so browsers never mix old CSS/JS with new pages."""
    if endpoint == "static" and "filename" in values:
        f = Path(app.static_folder) / values["filename"]
        if f.exists():
            values["v"] = int(f.stat().st_mtime)


@app.after_request
def security_headers(resp):
    if resp.mimetype == "text/html":
        resp.headers.setdefault("Cache-Control", "no-store")
    resp.headers.setdefault("X-Content-Type-Options", "nosniff")
    resp.headers.setdefault("X-Frame-Options", "DENY")
    resp.headers.setdefault("Referrer-Policy", "no-referrer")
    return resp


@app.errorhandler(413)
def too_large(_e):
    return jsonify({"error": f"Upload too large (max {app.config['MAX_CONTENT_LENGTH'] // (1024 * 1024)} MB)."}), 413


@app.context_processor
def inject_globals():
    return {"app_name": config.APP_NAME, "project": _project_info(), "year": time.localtime().tm_year}


@app.get("/favicon.ico")
def favicon():
    return send_from_directory(app.static_folder, "favicon.ico")


# ---------------------------------------------------------------------------
# Pages
# ---------------------------------------------------------------------------
@app.get("/")
def index():
    return render_template("index.html", samples=SAMPLES, meta=HOOK.meta, metrics=_metrics(),
                           demo_emls=sorted(p.name for p in (DEMO_DIR / "eml").glob("*.eml")))


@app.get("/batch")
def batch_page():
    return render_template("batch.html", max_rows=config.MAX_BATCH_UI, max_files=config.MAX_BATCH_FILES,
                           has_demo=(DEMO_DIR / "demo_batch.csv").exists())


@app.get("/report")
def report():
    figs = sorted(p.stem for p in config.FIGURES_DIR.glob("*.png"))
    figures = [{"name": f, "title": FIGURE_INFO.get(f, (f.split("_", 1)[-1].replace("_", " ").capitalize(), ""))[0],
                "caption": FIGURE_INFO.get(f, ("", ""))[1], "num": i + 1} for i, f in enumerate(figs)]
    return render_template("report.html", metrics=_metrics(), figures=figures, meta=HOOK.meta)


@app.get("/history")
def history_page():
    tab = request.args.get("tab", "analyses")
    page = max(1, request.args.get("page", 1, type=int))
    per = 25
    ctx = {"tab": tab, "page": page, "per": per, "stats": store.stats(), "tier": request.args.get("tier", ""),
           "q": request.args.get("q", ""), "action": request.args.get("action", ""), "outcome": request.args.get("outcome", "")}
    if tab == "audit":
        rows, total, actions = store.list_audit(per, (page - 1) * per, ctx["action"], ctx["outcome"])
        ctx.update(rows=rows, total=total, actions=actions)
    elif tab == "feedback":
        ctx.update(rows=store.list_feedback(), total=None)
    else:
        rows, total = store.list_analyses(per, (page - 1) * per, ctx["tier"], ctx["q"])
        ctx.update(rows=rows, total=total)
    ctx["pages"] = max(1, -(-ctx["total"] // per)) if ctx.get("total") else 1
    return render_template("history.html", **ctx)


@app.get("/incident/<int:analysis_id>")
def incident(analysis_id):
    row = store.get_analysis(analysis_id)
    if not row:
        abort(404)
    audit("export_incident_report", detail=f"analysis #{analysis_id}")
    return render_template("incident.html", a=row, r=row["result"], meta=HOOK.meta, generated=store.now())


@app.get("/figures/<path:name>")
def figures(name):
    if not name.endswith(".png"):
        abort(404)
    return send_from_directory(config.FIGURES_DIR, name)


@app.get("/samples/<path:name>")
def demo_file(name):
    """Demo .eml / CSV files that ship with the project."""
    if not re.fullmatch(r"(eml/)?[\w\-. ]+\.(eml|csv)", name):
        abort(404)
    return send_from_directory(DEMO_DIR, name, as_attachment=True)


# ---------------------------------------------------------------------------
# Internal endpoints used by the web UI
# ---------------------------------------------------------------------------
@app.post("/api/analyze")
def api_analyze():
    subject, body, sender = read_email(request.get_json(force=True, silent=True) or {})
    if not (subject.strip() or body.strip()):
        return jsonify({"error": "Please paste an email subject or body."}), 400
    result = record(HOOK.analyze(subject=subject, body=body, sender=sender), "web", sender, subject, body)
    audit("analyze", detail=f"#{result['analysis_id']} {result['risk_tier']} ({result['probability']:.2f})")
    return jsonify(result)


def _analyze_eml_bytes(raw: bytes, filename: str, channel: str) -> tuple[dict | None, str | None]:
    if len(raw) > config.MAX_EML_BYTES:
        return None, f"{filename}: larger than {config.MAX_EML_BYTES // (1024 * 1024)} MB."
    try:
        result = HOOK.analyze_eml(raw)
    except ValueError as exc:
        return None, f"{filename}: {exc}"
    p = result["parsed"]
    return record(result, channel, p["sender"], p["subject"], p["body"]), None


@app.post("/api/analyze-eml")
def api_analyze_eml():
    f = request.files.get("file")
    if not f or not f.filename:
        return jsonify({"error": "Choose an .eml file to upload."}), 400
    result, err = _analyze_eml_bytes(f.read(), f.filename, "eml")
    if err:
        audit("analyze_eml", "error", err[:200])
        return jsonify({"error": err}), 400
    audit("analyze_eml", detail=f"#{result['analysis_id']} {f.filename[:80]} -> {result['risk_tier']}")
    return jsonify(result)


@app.post("/api/llm")
def api_llm():
    data = request.get_json(force=True, silent=True) or {}
    subject, body, sender = read_email(data)
    try:
        ml = HOOK.analyze(subject=subject, body=body, sender=sender)
        res = explain_with_llm(subject, body, sender, ml, overrides=RUNTIME_LLM)
    except Exception as exc:  # the AI analyst is optional: report the problem instead of crashing
        app.logger.exception("AI analyst request failed")
        res = {"ok": False, "error": f"AI analyst error: {type(exc).__name__}: {exc}"}
    audit("llm_request", "ok" if res.get("ok") else "error",
          f"{res.get('provider')}/{res.get('model')} (redacted email sent)" + ("" if res.get("ok") else f": {str(res.get('error'))[:120]}"))
    if res.get("ok") and data.get("analysis_id"):
        try:
            row = store.get_analysis(int(data["analysis_id"]))
            if row:
                res["analysis_id"] = row["id"]
        except (TypeError, ValueError):
            pass
    return jsonify(res)


@app.post("/api/batch")
def api_batch_ui():
    t0 = time.time()
    files = [f for f in request.files.getlist("files") if f and f.filename]
    if not files:
        return jsonify({"error": "Choose a CSV file or one or more .eml files."}), 400
    batch_id = time.strftime("%Y%m%d-%H%M%S-") + secrets.token_hex(2)
    results, labels, errors, names = [], [], [], []
    csvs = [f for f in files if f.filename.lower().endswith(".csv")]
    emls = [f for f in files if f.filename.lower().endswith((".eml", ".txt"))]
    if csvs and emls:
        return jsonify({"error": "Upload either one CSV file or a set of .eml files, not both."}), 400
    if len(csvs) > 1:
        return jsonify({"error": "Upload one CSV file at a time."}), 400
    if csvs:
        try:
            rows = parse_csv_upload(csvs[0].read())
        except ValueError as exc:
            return jsonify({"error": str(exc)}), 400
        if not rows:
            return jsonify({"error": "The CSV has no emails with a subject or body."}), 400
        for i, row in enumerate(rows):
            r = HOOK.analyze(subject=row["subject"], body=row["body"], sender=row["sender"])
            record(r, "batch", row["sender"], row["subject"], row["body"], batch_id)
            r["_sender"], r["_subject"], r["_label"] = row["sender"], row["subject"], row["label"]
            results.append(r); labels.append(row["label"])
        names.append(csvs[0].filename)
    else:
        if len(emls) > config.MAX_BATCH_FILES:
            return jsonify({"error": f"At most {config.MAX_BATCH_FILES} .eml files per batch."}), 400
        for f in emls:
            r, err = _analyze_eml_bytes(f.read(), f.filename, "batch")
            if err:
                errors.append(err); continue
            r["_sender"], r["_subject"], r["_label"], r["_file"] = r["parsed"]["sender"], r["parsed"]["subject"], None, f.filename
            results.append(r); labels.append(None)
        if not results:
            return jsonify({"error": "None of the files could be read. " + " ".join(errors[:3])}), 400
        names = [f.filename for f in emls]
        # .eml results were recorded individually; tag them with this batch
        with store.connect() as con:
            con.executemany("UPDATE analyses SET batch_id = ? WHERE id = ?", [(batch_id, r["analysis_id"]) for r in results])
    summary = summarise(results, labels, time.time() - t0)
    summary["errors"] = errors
    source_name = names[0] if len(names) == 1 else f"{len(names)} .eml files"
    actor_id, actor = who()
    store.save_batch(batch_id, actor_id=actor_id, actor=actor, source_name=source_name, n=len(results), summary=summary)
    audit("batch_scan", detail=f"{batch_id}: {len(results)} emails from {source_name[:60]}; flagged {summary['flagged']}")
    compact = [{"index": i + 1, "analysis_id": r["analysis_id"], "sender": r["_sender"][:120], "subject": r["_subject"][:160],
                "file": r.get("_file"), "verdict": r["verdict"], "probability": r["probability"], "risk_tier": r["risk_tier"],
                "threat_category": r["threat_category"], "red_flags": [f["flag"] for f in r["red_flags"]][:4],
                "n_flags": len(r["red_flags"]), "label": r["_label"],
                "correct": None if r["_label"] is None else (r["_label"] == 1) == r["verdict"].startswith("PHISHING")}
               for i, r in enumerate(results)]
    return jsonify({"batch_id": batch_id, "source": source_name, "summary": summary, "results": compact})


@app.get("/api/batch/<batch_id>.csv")
def batch_csv(batch_id):
    b = store.get_batch(batch_id)
    if not b:
        abort(404)
    rows, _ = store.list_analyses(limit=100000, batch_id=batch_id)
    audit("export_batch_csv", detail=batch_id)
    return Response(store.analyses_csv(list(reversed(rows))), mimetype="text/csv",
                    headers={"Content-Disposition": f"attachment; filename=phishing_hook_batch_{batch_id}.csv"})


@app.post("/api/feedback")
def api_feedback():
    data = request.get_json(force=True, silent=True) or {}
    label = {"phishing": 1, "legitimate": 0}.get(str(data.get("label", "")).lower())
    if label is None:
        return jsonify({"error": "label must be 'phishing' or 'legitimate'."}), 400
    row = None
    if data.get("analysis_id"):
        try:
            row = store.get_analysis(int(data["analysis_id"]))
        except (TypeError, ValueError):
            row = None
    subject, body, sender = read_email(data)
    if row:
        verdict, prob = row["verdict"], row["probability"]
    else:
        r = HOOK.analyze(subject=subject, body=body, sender=sender)
        verdict, prob = r["verdict"], r["probability"]
    keep_text = bool(data.get("keep_text", True)) and bool(subject.strip() or body.strip())
    fb = store.add_feedback(analysis_id=row["id"] if row else None, actor=who()[1], true_label=label,
                            model_verdict=verdict, model_probability=prob, note=str(data.get("note", ""))[:500],
                            sender=sender if keep_text else "", subject=subject if keep_text else "",
                            body=body if keep_text else "")
    audit("feedback", detail=f"analysis #{row['id'] if row else '-'}: {fb['outcome']}" + (" (text kept for retraining)" if keep_text else ""))
    return jsonify({"ok": True, **fb, "kept_for_training": keep_text})


@app.get("/api/history/<int:analysis_id>.json")
def history_json(analysis_id):
    row = store.get_analysis(analysis_id)
    if not row:
        abort(404)
    audit("export_json", detail=f"analysis #{analysis_id}")
    payload = {k: v for k, v in row.items() if k not in ("actor_id",)}
    payload["result"].pop("parsed", None)
    return Response(json.dumps(payload, indent=2, default=str), mimetype="application/json",
                    headers={"Content-Disposition": f"attachment; filename=phishing_hook_incident_{analysis_id}.json"})


@app.get("/api/history.csv")
def history_csv():
    rows, _ = store.list_analyses(limit=1_000_000, tier=request.args.get("tier", ""), q=request.args.get("q", ""))
    audit("export_history_csv", detail=f"{len(rows)} rows")
    return Response(store.analyses_csv(rows), mimetype="text/csv",
                    headers={"Content-Disposition": "attachment; filename=phishing_hook_history.csv"})


@app.post("/api/history/clear")
def history_clear():
    n = store.clear_analyses()
    audit("history_cleared", detail=f"{n} analyses deleted (audit log and feedback kept)")
    return jsonify({"deleted": n})


@app.get("/api/audit.csv")
def audit_csv():
    audit("export_audit_csv")
    return Response(store.audit_csv(), mimetype="text/csv",
                    headers={"Content-Disposition": "attachment; filename=phishing_hook_audit_log.csv"})


@app.get("/api/audit/verify")
def audit_verify():
    res = store.verify_audit_chain()
    audit("audit_verify", "ok" if res["ok"] else "error", json.dumps(res))
    return jsonify(res)


@app.get("/api/feedback.csv")
def feedback_csv():
    audit("export_feedback_csv")
    return Response(store.feedback_csv(), mimetype="text/csv",
                    headers={"Content-Disposition": "attachment; filename=phishing_hook_analyst_feedback.csv"})


@app.route("/api/settings", methods=["GET", "POST"])
def api_settings():
    if request.method == "POST":
        data = request.get_json(force=True, silent=True) or {}
        for k in ("provider", "api_key", "model"):
            if k in data:
                RUNTIME_LLM[k] = str(data[k]).strip()
        audit("llm_settings_change", detail=f"provider={RUNTIME_LLM.get('provider', '')} model={RUNTIME_LLM.get('model', '')}"
                                            + (" key=updated" if data.get("api_key") else ""))
    s = load_settings(RUNTIME_LLM)
    masked = (s["api_key"][:4] + "..." + s["api_key"][-4:]) if len(s["api_key"]) > 10 else ("set" if s["api_key"] else "")
    return jsonify({"provider": s["provider"], "model": s["model"], "api_key_masked": masked,
                    "defaults": DEFAULT_MODELS, "can_edit": True})


# ---------------------------------------------------------------------------
def main():
    ap = argparse.ArgumentParser(description="Phishing Hook web app (this computer only)")
    ap.add_argument("--port", type=int, default=5000)
    ap.add_argument("--open", metavar="PATH", nargs="?", const="/", help="open the browser once the server is up")
    args = ap.parse_args()

    # An older Phishing Hook window still running would keep serving the old pages.
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
        probe.settimeout(0.5)
        if probe.connect_ex(("127.0.0.1", args.port)) == 0:
            print(f"\n  [!] Port {args.port} is already in use - Phishing Hook (or another program) is already running.")
            print("      Close the other black Phishing Hook window first (or press Ctrl+C in it), then run this again.\n")
            sys.exit(1)

    store.audit("server_start", actor="system", detail=f"port {args.port}")
    print(f"\n  Phishing Hook is running -> http://127.0.0.1:{args.port}  (Ctrl+C to stop)\n")
    if args.open:
        import threading, webbrowser
        threading.Timer(1.5, webbrowser.open, [f"http://127.0.0.1:{args.port}{args.open}"]).start()
    try:
        from waitress import serve  # production-grade server when installed
        serve(app, host="127.0.0.1", port=args.port, threads=8)
    except ImportError:
        app.run(host="127.0.0.1", port=args.port, debug=False, threaded=True)


if __name__ == "__main__":
    main()
