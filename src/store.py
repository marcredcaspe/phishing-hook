"""
Local storage for the Phishing Hook web app (SQLite, Python standard library only).

Tables
    analyses   every email that was analysed: who, when, verdict, risk tier, full result (JSON).
               PRIVACY: the email body is NOT stored, only its SHA-256 fingerprint and length.
    audit_log  security-relevant events (sign-ins, API calls, key changes, exports ...).
               Tamper-evident: every row stores a SHA-256 hash of its content chained to the
               previous row's hash, so editing or deleting a past row breaks the chain
               (verify_audit_chain() finds the first broken row).
    feedback   analyst corrections ("this was actually legitimate / phishing"). The email text
               is kept here, because a labelled copy is exactly what retraining needs.
    batches    one row per batch scan with its summary.

The database file lives in data/app/phishing_hook.db (see config.DB_FILE).
"""
from __future__ import annotations

import csv
import hashlib
import io
import json
import sqlite3
import threading
from contextlib import contextmanager
from datetime import datetime, timezone

from . import config

_LOCK = threading.Lock()
GENESIS = "0" * 64

SCHEMA = """
CREATE TABLE IF NOT EXISTS analyses (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts TEXT NOT NULL,
    channel TEXT NOT NULL,          -- web | eml | batch | api | api-batch | api-eml
    actor_id TEXT NOT NULL,         -- who ran it ('local' = this computer)
    actor TEXT NOT NULL,            -- readable name
    ip TEXT,
    sender TEXT,
    subject TEXT,
    body_sha256 TEXT,
    body_chars INTEGER,
    verdict TEXT,
    probability REAL,
    risk_tier TEXT,
    threat_category TEXT,
    n_red_flags INTEGER,
    batch_id TEXT,
    result_json TEXT
);
CREATE INDEX IF NOT EXISTS ix_analyses_ts ON analyses(ts);
CREATE INDEX IF NOT EXISTS ix_analyses_batch ON analyses(batch_id);
CREATE TABLE IF NOT EXISTS audit_log (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts TEXT NOT NULL,
    actor TEXT NOT NULL,
    ip TEXT,
    action TEXT NOT NULL,
    outcome TEXT NOT NULL,          -- ok | denied | error
    detail TEXT,
    prev_hash TEXT NOT NULL,
    row_hash TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS feedback (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts TEXT NOT NULL,
    analysis_id INTEGER,
    actor TEXT,
    true_label INTEGER NOT NULL,    -- 1 = phishing, 0 = legitimate
    model_verdict TEXT,
    model_probability REAL,
    outcome TEXT,                   -- correct | false_positive | false_negative
    note TEXT,
    sender TEXT,
    subject TEXT,
    body TEXT
);
CREATE TABLE IF NOT EXISTS batches (
    id TEXT PRIMARY KEY,
    ts TEXT NOT NULL,
    actor_id TEXT,
    actor TEXT,
    source_name TEXT,
    n INTEGER,
    summary_json TEXT
);
"""


def now() -> str:
    return datetime.now(timezone.utc).astimezone().strftime("%Y-%m-%d %H:%M:%S")


@contextmanager
def connect():
    config.APP_DATA_DIR.mkdir(parents=True, exist_ok=True)
    con = sqlite3.connect(config.DB_FILE, timeout=15)
    con.row_factory = sqlite3.Row
    try:
        yield con
        con.commit()
    finally:
        con.close()


def init() -> None:
    with _LOCK, connect() as con:
        con.execute("PRAGMA journal_mode=WAL")
        con.executescript(SCHEMA)


# ---------------------------------------------------------------------------
# Analyses (history)
# ---------------------------------------------------------------------------
def save_analysis(result: dict, *, channel: str, actor_id: str, actor: str, ip: str,
                  sender: str, subject: str, body: str, batch_id: str | None = None) -> int:
    body = body or ""
    stored = dict(result)
    stored.pop("analysis_id", None)
    with _LOCK, connect() as con:
        cur = con.execute(
            "INSERT INTO analyses (ts, channel, actor_id, actor, ip, sender, subject, body_sha256, body_chars, verdict,"
            " probability, risk_tier, threat_category, n_red_flags, batch_id, result_json)"
            " VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (now(), channel, actor_id, actor, ip, (sender or "")[:300],
             (subject or "")[:300] if config.HISTORY_STORE_SUBJECT else "",
             hashlib.sha256(body.encode("utf-8", "replace")).hexdigest(), len(body),
             result.get("verdict"), result.get("probability"), result.get("risk_tier"),
             result.get("threat_category"), len(result.get("red_flags", [])), batch_id,
             json.dumps(stored, default=str)))
        return int(cur.lastrowid)


def get_analysis(analysis_id: int) -> dict | None:
    with connect() as con:
        r = con.execute("SELECT * FROM analyses WHERE id = ?", (analysis_id,)).fetchone()
        if not r:
            return None
        d = dict(r)
        d["result"] = json.loads(d.pop("result_json") or "{}")
        fb = con.execute("SELECT id, ts, actor, true_label, outcome, note FROM feedback WHERE analysis_id = ?"
                         " ORDER BY id DESC LIMIT 1", (analysis_id,)).fetchone()
        d["feedback"] = dict(fb) if fb else None
        return d


def list_analyses(limit: int = 50, offset: int = 0, tier: str = "", q: str = "", batch_id: str = "") -> tuple[list[dict], int]:
    where, args = [], []
    if tier:
        where.append("a.risk_tier = ?"); args.append(tier)
    if q:
        where.append("(a.subject LIKE ? OR a.sender LIKE ? OR a.threat_category LIKE ?)"); args += [f"%{q}%"] * 3
    if batch_id:
        where.append("a.batch_id = ?"); args.append(batch_id)
    w = ("WHERE " + " AND ".join(where)) if where else ""
    with connect() as con:
        total = con.execute(f"SELECT COUNT(*) FROM analyses a {w}", args).fetchone()[0]
        rows = con.execute(
            f"SELECT a.id, a.ts, a.channel, a.actor, a.sender, a.subject, a.verdict, a.probability, a.risk_tier,"
            f" a.threat_category, a.n_red_flags, a.batch_id,"
            f" (SELECT outcome FROM feedback f WHERE f.analysis_id = a.id ORDER BY f.id DESC LIMIT 1) AS feedback"
            f" FROM analyses a {w} ORDER BY a.id DESC LIMIT ? OFFSET ?", args + [limit, offset]).fetchall()
    return [dict(r) for r in rows], int(total)


def stats() -> dict:
    with connect() as con:
        total = con.execute("SELECT COUNT(*) FROM analyses").fetchone()[0]
        tiers = {r[0]: r[1] for r in con.execute("SELECT risk_tier, COUNT(*) FROM analyses GROUP BY risk_tier")}
        today = con.execute("SELECT COUNT(*) FROM analyses WHERE ts >= ?", (now()[:10],)).fetchone()[0]
        fb = {r[0]: r[1] for r in con.execute("SELECT outcome, COUNT(*) FROM feedback GROUP BY outcome")}
        cats = [dict(r) for r in con.execute(
            "SELECT threat_category AS category, COUNT(*) AS n FROM analyses"
            " WHERE verdict != 'LEGITIMATE' GROUP BY threat_category ORDER BY n DESC LIMIT 6")]
    reviewed = sum(fb.values())
    return {"total": total, "today": today, "tiers": tiers, "feedback": fb, "reviewed": reviewed,
            "confirmed_accuracy": (fb.get("correct", 0) / reviewed) if reviewed else None, "top_categories": cats}


def clear_analyses() -> int:
    with _LOCK, connect() as con:
        n = con.execute("SELECT COUNT(*) FROM analyses").fetchone()[0]
        con.execute("DELETE FROM analyses")
        con.execute("DELETE FROM batches")
        return int(n)


def analyses_csv(rows: list[dict]) -> str:
    buf = io.StringIO()
    cols = ["id", "ts", "channel", "actor", "sender", "subject", "verdict", "probability", "risk_tier",
            "threat_category", "n_red_flags", "feedback", "batch_id"]
    w = csv.DictWriter(buf, fieldnames=cols, extrasaction="ignore")
    w.writeheader()
    for r in rows:
        w.writerow({k: r.get(k, "") for k in cols})
    return buf.getvalue()


# ---------------------------------------------------------------------------
# Batches
# ---------------------------------------------------------------------------
def save_batch(batch_id: str, *, actor_id: str, actor: str, source_name: str, n: int, summary: dict) -> None:
    with _LOCK, connect() as con:
        con.execute("INSERT OR REPLACE INTO batches VALUES (?,?,?,?,?,?,?)",
                    (batch_id, now(), actor_id, actor, source_name[:200], n, json.dumps(summary, default=str)))


def get_batch(batch_id: str) -> dict | None:
    with connect() as con:
        r = con.execute("SELECT * FROM batches WHERE id = ?", (batch_id,)).fetchone()
    if not r:
        return None
    d = dict(r)
    d["summary"] = json.loads(d.pop("summary_json") or "{}")
    return d


# ---------------------------------------------------------------------------
# Tamper-evident audit log
# ---------------------------------------------------------------------------
def _row_hash(prev_hash: str, ts: str, actor: str, ip: str, action: str, outcome: str, detail: str) -> str:
    payload = json.dumps([prev_hash, ts, actor, ip, action, outcome, detail], ensure_ascii=False)
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def audit(action: str, *, actor: str = "system", ip: str = "", outcome: str = "ok", detail: str = "") -> None:
    detail = (detail or "")[:500]
    try:
        with _LOCK, connect() as con:
            last = con.execute("SELECT row_hash FROM audit_log ORDER BY id DESC LIMIT 1").fetchone()
            prev = last[0] if last else GENESIS
            ts = now()
            h = _row_hash(prev, ts, actor, ip or "", action, outcome, detail)
            con.execute("INSERT INTO audit_log (ts, actor, ip, action, outcome, detail, prev_hash, row_hash)"
                        " VALUES (?,?,?,?,?,?,?,?)", (ts, actor, ip or "", action, outcome, detail, prev, h))
    except sqlite3.Error:
        pass  # auditing must never take the analyzer down


def list_audit(limit: int = 100, offset: int = 0, action: str = "", outcome: str = "") -> tuple[list[dict], int, list[str]]:
    where, args = [], []
    if action:
        where.append("action = ?"); args.append(action)
    if outcome:
        where.append("outcome = ?"); args.append(outcome)
    w = ("WHERE " + " AND ".join(where)) if where else ""
    with connect() as con:
        total = con.execute(f"SELECT COUNT(*) FROM audit_log {w}", args).fetchone()[0]
        rows = con.execute(f"SELECT id, ts, actor, ip, action, outcome, detail, row_hash FROM audit_log {w}"
                           f" ORDER BY id DESC LIMIT ? OFFSET ?", args + [limit, offset]).fetchall()
        actions = [r[0] for r in con.execute("SELECT DISTINCT action FROM audit_log ORDER BY action")]
    return [dict(r) for r in rows], int(total), actions


def verify_audit_chain() -> dict:
    """Recompute every hash. Returns {'ok': bool, 'rows': n, 'first_bad_id': id or None}."""
    prev = GENESIS
    n = 0
    with connect() as con:
        for r in con.execute("SELECT * FROM audit_log ORDER BY id"):
            n += 1
            expected = _row_hash(prev, r["ts"], r["actor"], r["ip"], r["action"], r["outcome"], r["detail"])
            if r["prev_hash"] != prev or r["row_hash"] != expected:
                return {"ok": False, "rows": n, "first_bad_id": r["id"]}
            prev = r["row_hash"]
    return {"ok": True, "rows": n, "first_bad_id": None}


def audit_csv() -> str:
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["id", "ts", "actor", "ip", "action", "outcome", "detail", "prev_hash", "row_hash"])
    with connect() as con:
        for r in con.execute("SELECT id, ts, actor, ip, action, outcome, detail, prev_hash, row_hash FROM audit_log ORDER BY id"):
            w.writerow(list(r))
    return buf.getvalue()


# ---------------------------------------------------------------------------
# Analyst feedback
# ---------------------------------------------------------------------------
def add_feedback(*, analysis_id: int | None, actor: str, true_label: int, model_verdict: str,
                 model_probability: float | None, note: str, sender: str, subject: str, body: str) -> dict:
    predicted_phish = (model_verdict or "").upper().startswith("PHISHING")
    if true_label == 1:
        outcome = "correct" if predicted_phish else "false_negative"
    else:
        outcome = "false_positive" if predicted_phish else "correct"
    with _LOCK, connect() as con:
        cur = con.execute(
            "INSERT INTO feedback (ts, analysis_id, actor, true_label, model_verdict, model_probability, outcome, note,"
            " sender, subject, body) VALUES (?,?,?,?,?,?,?,?,?,?,?)",
            (now(), analysis_id, actor, int(true_label), model_verdict, model_probability, outcome,
             (note or "")[:500], (sender or "")[:300], (subject or "")[:500], (body or "")[:50000]))
        return {"id": int(cur.lastrowid), "outcome": outcome}


def list_feedback(limit: int = 200) -> list[dict]:
    with connect() as con:
        rows = con.execute("SELECT id, ts, analysis_id, actor, true_label, model_verdict, model_probability, outcome,"
                           " note, sender, subject, LENGTH(body) AS body_chars FROM feedback ORDER BY id DESC LIMIT ?",
                           (limit,)).fetchall()
    return [dict(r) for r in rows]


def feedback_training_rows() -> list[dict]:
    """Labelled emails for retraining (only rows that kept the email text)."""
    if not config.DB_FILE.exists():
        return []
    with connect() as con:
        try:
            rows = con.execute("SELECT id, subject, body, true_label FROM feedback"
                               " WHERE body IS NOT NULL AND LENGTH(body) > 0").fetchall()
        except sqlite3.Error:
            return []
    # The latest label wins if the same text was labelled twice.
    latest = {}
    for r in rows:
        latest[hashlib.sha256(((r["subject"] or "") + "\n" + (r["body"] or "")).encode()).hexdigest()] = dict(r)
    return list(latest.values())


def feedback_csv() -> str:
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["id", "ts", "analysis_id", "actor", "label", "model_verdict", "model_probability", "outcome",
                "note", "sender", "subject", "body"])
    with connect() as con:
        for r in con.execute("SELECT id, ts, analysis_id, actor, true_label, model_verdict, model_probability,"
                             " outcome, note, sender, subject, body FROM feedback ORDER BY id"):
            r = list(r)
            r[4] = "phishing" if r[4] == 1 else "legitimate"
            w.writerow(r)
    return buf.getvalue()
