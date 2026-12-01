"""
Part B/C - Model development, evaluation and interpretation.

Pipeline:
  1. Load clean data + security features, stratified 80/20 train/test split
     (stratified by corpus AND label so every corpus is represented in both).
  2. 5-fold stratified cross-validation of all candidate models on the training set.
  3. Fit every model on the full training set and evaluate once on the untouched test set.
  4. Deep evaluation of the final model: confusion matrix, threshold trade-off,
     per-corpus and per-threat-category detection, risk-tier separation.
  5. Generalisation test: leave-one-corpus-out (train on 5 corpora, test on the 6th).
  6. Adversarial robustness: keyword obfuscation and "good-word" (benign text padding) attacks,
     the paragraph-level warning layer used by Phishing Hook, and an adversarially-trained alternative.
  7. Unsupervised anomaly detector (Isolation Forest trained on legitimate mail only).
  8. Explainability: global model coefficients and Random-Forest feature importances.
  9. Save the final model bundle and every metric to reports/metrics.json.

Run:  python -m src.train          (about 15-25 minutes on a laptop)
      python -m src.train --fast   (skips cross-validation and leave-one-corpus-out)
"""
from __future__ import annotations

import json
import re
import sys
import time

import joblib
import matplotlib.pyplot as plt
import numpy as np
import pandas as pd
from sklearn.base import clone
from sklearn.metrics import (accuracy_score, auc, average_precision_score, confusion_matrix, f1_score,
                             precision_recall_curve, precision_score, recall_score, roc_auc_score, roc_curve)
from sklearn.model_selection import StratifiedKFold, train_test_split

from . import config, models, plotting as P
from .data_loader import load_clean
from .features import FEATURE_NAMES, normalize_text, security_feature_frame
from .threat_analysis import FEATURE_LABELS, get_features
from .threats import categorize

RS = config.RANDOM_STATE
ADV_AUGMENT_FRACTION = 0.25        # share of training phishing emails duplicated with benign padding
CORPORA_ORDER = ["CEAS_08", "Enron", "SpamAssassin", "Ling", "Nazario", "Nigerian_Fraud"]


def log(msg):
    print(f"[{time.strftime('%H:%M:%S')}] {msg}", flush=True)


# ---------------------------------------------------------------------------
# Data helpers
# ---------------------------------------------------------------------------
def build_matrix(df: pd.DataFrame, F: pd.DataFrame) -> pd.DataFrame:
    X = df[["email_id", "source", "subject", "body"]].copy()
    X["text_norm"] = [normalize_text(s, b, config.MAX_BODY_CHARS) for s, b in zip(df.subject, df.body)]
    X["text_char"] = X["text_norm"].str[:1500]
    return pd.concat([X.reset_index(drop=True), F.reset_index(drop=True)], axis=1)


def recompute(A: pd.DataFrame) -> pd.DataFrame:
    """Recompute derived columns after the raw subject/body were modified."""
    A = A.copy()
    A["text_norm"] = [normalize_text(s, b, config.MAX_BODY_CHARS) for s, b in zip(A.subject, A.body)]
    A["text_char"] = A["text_norm"].str[:1500]
    A[FEATURE_NAMES] = security_feature_frame(A).values
    return A


def add_analyst_feedback(Xtr: pd.DataFrame, ytr: np.ndarray, s_tr: np.ndarray):
    """Append emails that analysts labelled in the web app (false positives / missed phishing) to the
    TRAINING split only. The test split is never touched, so the reported metrics stay comparable."""
    from . import store
    rows = store.feedback_training_rows()
    if not rows:
        return Xtr, ytr, s_tr, 0
    fb = pd.DataFrame({"email_id": [f"feedback_{r['id']}" for r in rows], "source": "Analyst_Feedback",
                       "subject": [r["subject"] or "" for r in rows], "body": [r["body"] or "" for r in rows]})
    fb = recompute(fb).reindex(columns=Xtr.columns)
    y_fb = np.array([int(r["true_label"]) for r in rows])
    Xtr = pd.concat([Xtr, fb], ignore_index=True)
    return Xtr, np.concatenate([ytr, y_fb]), np.concatenate([s_tr, [f"Analyst_Feedback_{v}" for v in y_fb]]), len(rows)


def adversarial_augment(Xt: pd.DataFrame, yt: np.ndarray, seed: int = RS):
    """Adversarial training: copy a share of phishing emails and pad them with
    real legitimate text from the TRAINING set, so the model learns that benign
    padding does not cancel out a malicious payload."""
    rng = np.random.default_rng(seed)
    phish = Xt[yt == 1].sample(frac=ADV_AUGMENT_FRACTION, random_state=seed)
    legit_bodies = Xt.loc[yt == 0, "body"].values
    aug = phish.copy()
    pads = rng.choice(legit_bodies, size=len(aug))
    aug["body"] = [b + "\n\n" + p[:1500] for b, p in zip(aug.body, pads)]
    aug = recompute(aug)
    return pd.concat([Xt, aug], ignore_index=True), np.concatenate([yt, np.ones(len(aug), dtype=int)])


def fit_adversarial(Xt, yt):
    Xa, ya = adversarial_augment(Xt, yt)
    return models.build_phishing_hook().fit(Xa, ya)


def fit_final(Xt, yt):
    if config.ADVERSARIAL_TRAINING:
        return fit_adversarial(Xt, yt)
    return models.build_phishing_hook().fit(Xt, yt)


def scores_of(model, X):
    if hasattr(model, "predict_proba"):
        return model.predict_proba(X)[:, 1]
    return model.decision_function(X)


def metric_row(y, pred, score) -> dict:
    tn, fp, fn, tp = confusion_matrix(y, pred, labels=[0, 1]).ravel()
    return {"accuracy": accuracy_score(y, pred), "precision": precision_score(y, pred, zero_division=0),
            "recall": recall_score(y, pred, zero_division=0), "f1": f1_score(y, pred, zero_division=0),
            "roc_auc": roc_auc_score(y, score) if len(set(y)) > 1 else float("nan"),
            "pr_auc": average_precision_score(y, score) if len(set(y)) > 1 else float("nan"),
            "fpr": fp / max(fp + tn, 1), "fnr": fn / max(fn + tp, 1),
            "tp": int(tp), "fp": int(fp), "tn": int(tn), "fn": int(fn)}


def max_paragraph_proba(model, A: pd.DataFrame, max_chars: int = 1200) -> np.ndarray:
    """Paragraph-level scoring: the highest phishing probability of any single paragraph
    (0 when the email has fewer than two paragraphs). Defeats padding attacks where a
    malicious paragraph is hidden among benign text."""
    base = np.zeros(len(A))
    rows, owner = [], []
    for i, (s, b) in enumerate(zip(A.subject, A.body)):
        paras = [p for p in re.split(r"\n\s*\n", b) if len(p.strip()) >= 40]
        if len(paras) < 2:
            continue
        for p in paras[:30]:
            rows.append({"subject": s, "body": p[:max_chars]})
            owner.append(i)
    if not rows:
        return base
    C = recompute(pd.DataFrame(rows))
    pc = model.predict_proba(C)[:, 1]
    best = pd.Series(pc).groupby(owner).max()
    out = base.copy()
    out[best.index.values] = best.values
    return out


# ---------------------------------------------------------------------------
# Evaluation steps
# ---------------------------------------------------------------------------
def cross_validate(Xtr, ytr, strat):
    log("5-fold cross-validation of all models on the training set ...")
    skf = StratifiedKFold(n_splits=config.CV_FOLDS, shuffle=True, random_state=RS)
    rows, oof_final = [], np.zeros(len(ytr))
    for name, builder in models.SUPERVISED.items():
        fold_scores = []
        for k, (a, b) in enumerate(skf.split(Xtr, strat)):
            Xa, ya = Xtr.iloc[a], ytr[a]
            m = fit_final(Xa, ya) if name == models.FINAL_MODEL_NAME else builder().fit(Xa, ya)
            s = scores_of(m, Xtr.iloc[b]); p = m.predict(Xtr.iloc[b])
            if name == models.FINAL_MODEL_NAME:
                oof_final[b] = s
            fold_scores.append(metric_row(ytr[b], p, s))
        fs = pd.DataFrame(fold_scores)
        row = {"model": name}
        for met in ("accuracy", "precision", "recall", "f1", "roc_auc"):
            row[f"{met}_mean"] = fs[met].mean(); row[f"{met}_std"] = fs[met].std()
        rows.append(row)
        log(f"   {name:50s} F1 {row['f1_mean']:.4f} ± {row['f1_std']:.4f}")
    cv = pd.DataFrame(rows)
    cv.to_csv(config.TABLES_DIR / "cv_results.csv", index=False)
    return cv, oof_final


def choose_threshold(y, oof):
    """Pick the threshold that maximises F1 on out-of-fold predictions (never on the test set)."""
    grid = np.round(np.arange(0.20, 0.81, 0.01), 2)
    f1s = [f1_score(y, (oof >= t).astype(int)) for t in grid]
    t = float(grid[int(np.argmax(f1s))])
    return t, dict(zip(map(float, grid), map(float, f1s)))


def compare_on_test(fitted, Xte, yte, threshold):
    rows, curves = [], {}
    for name, m in fitted.items():
        s = scores_of(m, Xte)
        p = (s >= threshold).astype(int) if name == models.FINAL_MODEL_NAME else m.predict(Xte)
        r = metric_row(yte, p, s); r["model"] = name; rows.append(r)
        curves[name] = s
    comp = pd.DataFrame(rows)[["model", "accuracy", "precision", "recall", "f1", "roc_auc", "pr_auc", "fpr", "fnr",
                               "tp", "fp", "tn", "fn"]]
    comp.to_csv(config.TABLES_DIR / "test_comparison.csv", index=False)

    # Figure: errors per 1,000 emails (more informative than near-identical accuracy bars)
    c = comp.iloc[::-1]
    fig, ax = plt.subplots(figsize=(8.5, 3.9))
    y = np.arange(len(c)); h = 0.36
    ax.barh(y + h / 2, c.fpr * 1000, h, color=P.LEGIT, label="False alarms per 1,000 legitimate emails")
    ax.barh(y - h / 2, c.fnr * 1000, h, color=P.PHISH, label="Missed attacks per 1,000 malicious emails")
    for i, (a, b) in enumerate(zip(c.fpr * 1000, c.fnr * 1000)):
        ax.text(a + 0.6, i + h / 2, f"{a:.1f}", va="center", fontsize=8.5, color=P.TEXT2)
        ax.text(b + 0.6, i - h / 2, f"{b:.1f}", va="center", fontsize=8.5, color=P.TEXT2)
    ax.set_yticks(y, [n.replace(" (", "\n(") for n in c.model], fontsize=8.5)
    ax.set_xlabel("Errors per 1,000 emails (lower is better)")
    ax.set_title("Model comparison on the held-out test set")
    ax.legend(loc="lower right", fontsize=8.5)
    ax.grid(axis="y", visible=False)
    P.save(fig, "06_model_errors")

    # ROC (log-scaled FPR to show the low-false-alarm region) + PR curves
    fig, (a1, a2) = plt.subplots(1, 2, figsize=(11, 4.2))
    colors = [P.AQUA, P.YELLOW, P.VIOLET, P.MAGENTA, P.PHISH]
    for (name, s), col in zip(curves.items(), colors):
        fpr, tpr, _ = roc_curve(yte, s)
        a1.plot(np.clip(fpr, 1e-4, 1), tpr, color=col, lw=2, label=f"{name.split(' (')[0]}  AUC {auc(fpr, tpr):.4f}")
        pr, rc, _ = precision_recall_curve(yte, s)
        a2.plot(rc, pr, color=col, lw=2, label=f"{name.split(' (')[0]}  AP {average_precision_score(yte, s):.4f}")
    a1.set_xscale("log"); a1.set_xlim(1e-4, 1); a1.set_ylim(0.6, 1.005)
    a1.set_xlabel("False-positive rate (log scale)"); a1.set_ylabel("True-positive rate (recall)")
    a1.set_title("ROC curves"); a1.legend(fontsize=7.5, loc="lower right")
    a2.set_xlim(0.6, 1.005); a2.set_ylim(0.6, 1.005)
    a2.set_xlabel("Recall"); a2.set_ylabel("Precision"); a2.set_title("Precision-recall curves")
    a2.legend(fontsize=7.5, loc="lower left")
    P.save(fig, "07_roc_pr_curves")
    return comp


def plot_threshold(yte, s, threshold):
    ts = np.linspace(0.01, 0.99, 99)
    prec = [precision_score(yte, (s >= t).astype(int), zero_division=1) for t in ts]
    rec = [recall_score(yte, (s >= t).astype(int)) for t in ts]
    fpr = [((s >= t) & (yte == 0)).sum() / (yte == 0).sum() for t in ts]
    fig, ax = plt.subplots(figsize=(8.5, 4.2))
    ax.plot(ts, prec, color=P.VIOLET, label="Precision")
    ax.plot(ts, rec, color=P.PHISH, label="Recall (detection rate)")
    ax.plot(ts, 1 - np.array(fpr), color=P.LEGIT, lw=1.5, ls="--", label="1 - false-positive rate")
    for b, n in [(0.30, "MEDIUM"), (0.60, "HIGH"), (0.90, "CRITICAL")]:
        ax.axvline(b, color=P.TEXT2, lw=0.8, ls=":")
        ax.text(b + 0.01, 0.9435, n, fontsize=8, color=P.TEXT2)
    ax.axvline(threshold, color=P.TEXT, lw=1.2)
    ax.text(threshold - 0.01, 0.9435, f"decision\nthreshold {threshold}", fontsize=8, ha="right")
    ax.set_ylim(0.94, 1.002); ax.set_xlabel("Probability threshold"); ax.set_ylabel("Score (y-axis starts at 0.94)")
    ax.set_title("Threshold trade-off and risk-tier boundaries")
    ax.legend(loc="upper center", bbox_to_anchor=(0.5, -0.16), ncol=3, fontsize=8.5)
    P.save(fig, "09_threshold_tradeoff")


def plot_tiers(yte, s):
    from matplotlib.patches import Patch
    tiers = pd.cut(s, [-0.01, 0.30, 0.60, 0.90, 1.01], labels=["LOW", "MEDIUM", "HIGH", "CRITICAL"])
    tier_tab = pd.crosstab(pd.Series(np.where(yte == 1, "Phishing", "Legitimate"), name="actual"), tiers)
    tier_pct = tier_tab.div(tier_tab.sum(axis=1), axis=0) * 100
    tier_tab.to_csv(config.TABLES_DIR / "test_risk_tiers.csv")
    fig, ax = plt.subplots(figsize=(8.5, 3.0))
    for i, cls in enumerate(["Legitimate", "Phishing"]):
        left = 0
        for tier in ["LOW", "MEDIUM", "HIGH", "CRITICAL"]:
            v = tier_pct.loc[cls, tier] if tier in tier_pct.columns else 0
            ax.barh(i, v, left=left, color=P.STATUS[tier], height=0.55, edgecolor=P.SURFACE, linewidth=2)
            if v > 4:
                ax.text(left + v / 2, i, f"{tier}\n{v:.1f}%", ha="center", va="center", fontsize=8,
                        color="white" if tier in ("LOW", "CRITICAL") else P.TEXT)
            left += v
    ax.set_yticks([0, 1], ["Legitimate", "Phishing"]); ax.set_xlim(0, 100)
    ax.set_xlabel("% of test emails in each risk tier"); ax.grid(False)
    ax.set_title("Risk-tier assignment by actual class")
    small = {t: tier_pct[t].round(1).to_dict() for t in ["LOW", "MEDIUM", "HIGH", "CRITICAL"] if t in tier_pct.columns}
    handles = [Patch(color=P.STATUS[t], label=f"{t}  (legit {small[t]['Legitimate']}% / phish {small[t]['Phishing']}%)")
               for t in small]
    ax.legend(handles=handles, loc="upper center", bbox_to_anchor=(0.5, -0.3), ncol=2, fontsize=8)
    P.save(fig, "11_risk_tiers")
    return tier_tab


def final_model_deep_dive(final, Xte, yte, threshold, cats_te):
    s = final.predict_proba(Xte)[:, 1]
    p = (s >= threshold).astype(int)
    res = metric_row(yte, p, s)

    # Confusion matrix
    cm = confusion_matrix(yte, p)
    fig, ax = plt.subplots(figsize=(4.8, 4.2))
    ax.imshow(cm, cmap=P.SEQ_CMAP)
    labels = ["Legitimate", "Phishing"]
    for i in range(2):
        for j in range(2):
            pct = cm[i, j] / cm[i].sum() * 100
            ax.text(j, i, f"{cm[i, j]:,}\n({pct:.2f}%)", ha="center", va="center", fontsize=11,
                    color="white" if cm[i, j] > cm.max() * 0.5 else P.TEXT)
    ax.set_xticks([0, 1], labels); ax.set_yticks([0, 1], labels)
    ax.set_xlabel("Predicted"); ax.set_ylabel("Actual"); ax.grid(False)
    ax.set_title("Final model: confusion matrix (test set)")
    P.save(fig, "08_confusion_matrix")

    plot_threshold(yte, s, threshold)

    # Per-corpus performance
    rows = []
    for src in CORPORA_ORDER:
        m = (Xte.source == src).values
        yy, pp = yte[m], p[m]
        rows.append({"source": src, "n": int(m.sum()),
                     "recall": recall_score(yy, pp) if yy.sum() else np.nan,
                     "fpr": ((pp == 1) & (yy == 0)).sum() / max((yy == 0).sum(), 1) if (yy == 0).any() else np.nan,
                     "accuracy": accuracy_score(yy, pp)})
    per_src = pd.DataFrame(rows)
    per_src.to_csv(config.TABLES_DIR / "test_per_source.csv", index=False)

    # Detection rate per threat category
    ph = yte == 1
    cat_df = pd.DataFrame({"category": cats_te[ph], "detected": p[ph]})
    per_cat = cat_df.groupby("category").agg(n=("detected", "size"), detection_rate=("detected", "mean"))
    per_cat = per_cat.sort_values("detection_rate")
    per_cat.to_csv(config.TABLES_DIR / "test_detection_by_category.csv")
    fig, ax = plt.subplots(figsize=(8.5, 3.8))
    yv = np.arange(len(per_cat))
    ax.barh(yv, per_cat.detection_rate * 100, color=P.PHISH, height=0.6)
    for i, (r, n) in enumerate(zip(per_cat.detection_rate, per_cat.n)):
        ax.text(r * 100 - 0.4, i, f"{r * 100:.1f}%  (n={n:,})", va="center", ha="right", fontsize=8.5, color="white")
    ax.set_yticks(yv, per_cat.index); ax.set_xlim(80, 100.5)
    ax.set_xlabel("Detection rate on test set (%) - axis starts at 80%")
    ax.set_title("Detection rate by threat category"); ax.grid(axis="y", visible=False)
    P.save(fig, "10_detection_by_category")

    tier_tab = plot_tiers(yte, s)
    return res, per_src, per_cat, tier_tab


def plot_loco(loco):
    d = loco[loco.model == "Phishing Hook (final)"].set_index("held_out_corpus").loc[CORPORA_ORDER]
    nb = loco[loco.model == "Naive Bayes baseline"].set_index("held_out_corpus").loc[CORPORA_ORDER]
    fig, (a1, a2) = plt.subplots(1, 2, figsize=(11, 3.8), sharey=True)
    yv = np.arange(len(d)); h = 0.36
    a1.barh(yv + h / 2, d.recall * 100, h, color=P.PHISH, label="Phishing Hook")
    a1.barh(yv - h / 2, nb.recall * 100, h, color=P.AQUA, label="Naive Bayes")
    for i, (a, b) in enumerate(zip(d.recall, nb.recall)):
        a1.text(a * 100 + 0.5, i + h / 2, f"{a * 100:.1f}", va="center", fontsize=8)
        a1.text(b * 100 + 0.5, i - h / 2, f"{b * 100:.1f}", va="center", fontsize=8)
    a1.set_yticks(yv, d.index); a1.set_xlim(0, 112); a1.set_xlabel("Recall on unseen corpus (%)")
    a1.set_title("Detection of attacks from an unseen corpus")
    a1.legend(loc="upper center", bbox_to_anchor=(1.05, -0.17), ncol=2, fontsize=8.5)
    a1.grid(axis="y", visible=False)
    a2.barh(yv + h / 2, d.fpr.fillna(0) * 100, h, color=P.PHISH)
    a2.barh(yv - h / 2, nb.fpr.fillna(0) * 100, h, color=P.AQUA)
    for i, (a, b) in enumerate(zip(d.fpr, nb.fpr)):
        if np.isnan(a):
            a2.text(0.5, i, "no legitimate emails in corpus", va="center", fontsize=8, color=P.TEXT2)
        else:
            a2.text(a * 100 + 0.3, i + h / 2, f"{a * 100:.1f}", va="center", fontsize=8)
            a2.text(b * 100 + 0.3, i - h / 2, f"{b * 100:.1f}", va="center", fontsize=8)
    a2.set_xlabel("False-positive rate on unseen corpus (%)"); a2.set_title("False alarms on unseen corpus")
    a2.grid(axis="y", visible=False)
    P.save(fig, "12_cross_corpus_generalisation")


def leave_one_corpus_out(X, y):
    log("Leave-one-corpus-out generalisation test ...")
    rows = []
    for name, fit in [("Phishing Hook (final)", fit_final), ("Naive Bayes baseline", lambda a, b: models.build_naive_bayes().fit(a, b))]:
        for src in CORPORA_ORDER:
            tr = (X.source != src).values
            m = fit(X[tr], y[tr])
            p = m.predict(X[~tr]); yt = y[~tr]
            rows.append({"model": name, "held_out_corpus": src, "n": int((~tr).sum()),
                         "recall": recall_score(yt, p) if yt.sum() else np.nan,
                         "fpr": ((p == 1) & (yt == 0)).sum() / (yt == 0).sum() if (yt == 0).any() else np.nan,
                         "f1": f1_score(yt, p) if (yt == 0).any() else np.nan})
            log(f"   {name:22s} held-out {src:15s} recall {rows[-1]['recall']:.3f}  fpr {rows[-1]['fpr']}")
    loco = pd.DataFrame(rows)
    loco.to_csv(config.TABLES_DIR / "leave_one_corpus_out.csv", index=False)

    plot_loco(loco)
    return loco


ROB_COLS = ["Phishing Hook (blocking decision)", "Phishing Hook + paragraph warning layer", "Adversarially-trained alternative"]


def plot_robustness(rob, fpr):
    cols, colors = ROB_COLS, [P.PHISH, P.VIOLET, P.AQUA]
    fig, (ax, ax2) = plt.subplots(1, 2, figsize=(11.5, 4.4), gridspec_kw={"width_ratios": [3, 1.25]})
    yv = np.arange(len(rob))[::-1]; h = 0.26
    for k, (c, col) in enumerate(zip(cols, colors)):
        ax.barh(yv + (1 - k) * h, rob[c] * 100, h, color=col, label=c)
        for i, v in zip(yv, rob[c]):
            ax.text(v * 100 + 0.5, i + (1 - k) * h, f"{v * 100:.1f}", va="center", fontsize=8)
    ax.set_yticks(yv, rob.attack); ax.set_xlim(0, 108)
    ax.set_xlabel("Detection rate on 2,000 attacked phishing emails (%)")
    ax.set_title("Robustness to evasion attacks")
    ax.legend(loc="upper center", bbox_to_anchor=(0.62, -0.17), ncol=3, fontsize=8)
    ax.grid(axis="y", visible=False)
    vals = [fpr[c] * 100 for c in cols]
    ax2.barh([2, 1, 0], vals, color=colors, height=0.55)
    for i, v in zip([2, 1, 0], vals):
        ax2.text(v + 0.15, i, f"{v:.1f}%", va="center", fontsize=8.5)
    ax2.set_yticks([2, 1, 0], ["blocking", "+ warning layer", "adv. trained"], fontsize=8.5)
    ax2.set_xlim(0, max(vals) * 1.35); ax2.set_xlabel("% of clean legitimate mail flagged")
    ax2.set_title("Cost: false alarms"); ax2.grid(axis="y", visible=False)
    P.save(fig, "13_robustness")


def robustness(final, Xtr, ytr, Xte, yte, threshold):
    """Evasion attacks and defences.

    Compared configurations:
      * Phishing Hook (blocking decision)        - final model, prob >= threshold
      * Phishing Hook + paragraph warning layer  - flagged if prob >= threshold OR any paragraph >= PARAGRAPH_ALERT
                                                (deployed: escalates to a MEDIUM warning, never blocks)
      * Adversarially-trained alternative     - same model trained with benign-padding augmentation
    """
    log("Adversarial robustness tests ...")
    rng = np.random.default_rng(1)
    ph = Xte[yte == 1].sample(2000, random_state=1).copy()
    legit_test = Xte[yte == 0].sample(3000, random_state=2).copy()
    pad_pool = Xtr.loc[ytr == 0, "body"].sample(3000, random_state=5).str[:600].values

    def obfuscate(t):
        def w(m):
            x = m.group(0)
            if len(x) >= 5 and rng.random() < 0.5:
                i = int(rng.integers(1, len(x) - 1)); return x[:i] + rng.choice([".", "-", "*", " "]) + x[i:]
            return x
        return re.sub(r"[A-Za-z]{5,}", w, t)

    attacks = {"No attack": ph}
    a = ph.copy(); a["subject"] = a.subject.map(obfuscate); a["body"] = a.body.map(obfuscate)
    attacks["Keyword obfuscation"] = recompute(a)
    for k in (1, 3):
        a = ph.copy()
        a["body"] = [b + "\n\n" + "\n\n".join(pad_pool[(i * 3 + j) % len(pad_pool)] for j in range(k))
                     for i, b in enumerate(a.body)]
        attacks[f"Good-word padding (x{k})"] = recompute(a)

    log("   training the adversarially-trained alternative ...")
    adv = fit_adversarial(Xtr, ytr)
    pa = config.PARAGRAPH_ALERT
    cols = ROB_COLS

    def detect(A):
        full = final.predict_proba(A)[:, 1]
        para = max_paragraph_proba(final, A)
        return {cols[0]: float((full >= threshold).mean()),
                cols[1]: float(((full >= threshold) | (para >= pa)).mean()),
                cols[2]: float((adv.predict_proba(A)[:, 1] >= threshold).mean())}

    rows = [{"attack": an, **detect(A)} for an, A in attacks.items()]
    rob = pd.DataFrame(rows)
    fpr = {"test": "False-positive rate on 3,000 clean legitimate emails", **detect(legit_test)}
    rob.to_csv(config.TABLES_DIR / "robustness.csv", index=False)
    pd.DataFrame([fpr]).to_csv(config.TABLES_DIR / "robustness_fpr.csv", index=False)

    plot_robustness(rob, fpr)
    return rob, fpr


def anomaly_detector(Xtr, ytr, Xte, yte):
    log("Training Isolation Forest on legitimate mail only ...")
    iso = models.build_isolation_forest().fit(Xtr.loc[ytr == 0, FEATURE_NAMES])
    s_te = -iso.score_samples(Xte[FEATURE_NAMES])
    s_tr = -iso.score_samples(Xtr.loc[ytr == 0, FEATURE_NAMES])
    auc_iso = roc_auc_score(yte, s_te)
    cut = np.quantile(s_tr, 0.95)      # flag the 5% most unusual relative to normal mail
    flagged = s_te >= cut
    res = {"roc_auc": auc_iso, "threshold_95pct_legit": float(cut),
           "recall_at_5pct_legit_flag": float(flagged[yte == 1].mean()),
           "fpr_at_5pct_legit_flag": float(flagged[yte == 0].mean()),
           "score_range": [float(np.quantile(s_tr, 0.01)), float(np.quantile(s_te, 0.99))]}
    fig, ax = plt.subplots(figsize=(8.5, 3.4))
    bins = np.linspace(min(s_te.min(), s_tr.min()), np.quantile(s_te, 0.995), 60)
    ax.hist(s_te[yte == 0], bins=bins, color=P.LEGIT, alpha=0.6, label="Legitimate", density=True)
    ax.hist(s_te[yte == 1], bins=bins, color=P.PHISH, alpha=0.6, label="Phishing / malicious", density=True)
    ax.axvline(cut, color=P.TEXT, lw=1.2)
    ax.text(cut, ax.get_ylim()[1] * 0.92, "  top 5% most unusual\n  vs. normal mail", fontsize=8)
    ax.set_xlabel("Anomaly score (higher = more unusual)"); ax.set_ylabel("Density")
    ax.set_title(f"Unsupervised Isolation Forest anomaly scores (ROC-AUC {auc_iso:.3f}, no labels used)")
    ax.legend(loc="upper right")
    P.save(fig, "14_anomaly_scores")
    return iso, res


def explain_global(final, rf):
    cols = final.named_steps["cols"]; clf = final.named_steps["clf"]
    names = np.array([n.split("__", 1)[-1] for n in cols.get_feature_names_out()])
    is_sec = np.array([n.startswith("sec__") for n in cols.get_feature_names_out()])
    names = np.array([FEATURE_LABELS.get(n, n) + " [indicator]" if s else n for n, s in zip(names, is_sec)])
    coef = clf.coef_.ravel()
    order = np.argsort(coef)
    top_p, top_n = order[::-1][:15], order[:15]
    pd.DataFrame({"feature": names[top_p], "coef": coef[top_p]}).to_csv(config.TABLES_DIR / "top_phishing_features.csv", index=False)
    pd.DataFrame({"feature": names[top_n], "coef": coef[top_n]}).to_csv(config.TABLES_DIR / "top_legit_features.csv", index=False)
    fig, (a1, a2) = plt.subplots(1, 2, figsize=(11, 4.8))
    a1.barh(range(15), coef[top_p][::-1], color=P.PHISH, height=0.6); a1.set_yticks(range(15), names[top_p][::-1], fontsize=8.5)
    a1.set_title("Strongest phishing evidence"); a1.set_xlabel("Model coefficient (log-odds)"); a1.grid(axis="y", visible=False)
    a2.barh(range(15), -coef[top_n][::-1], color=P.LEGIT, height=0.6); a2.set_yticks(range(15), names[top_n][::-1], fontsize=8.5)
    a2.set_title("Strongest legitimate evidence"); a2.set_xlabel("- Model coefficient (log-odds)"); a2.grid(axis="y", visible=False)
    P.save(fig, "15_top_model_features")

    sec_coef = pd.DataFrame({"indicator": [FEATURE_LABELS[n] for n in FEATURE_NAMES], "coef": coef[is_sec]})
    sec_coef.to_csv(config.TABLES_DIR / "security_indicator_coefficients.csv", index=False)

    imp = pd.Series(rf.named_steps["clf"].feature_importances_, index=[FEATURE_LABELS[n] for n in FEATURE_NAMES]).sort_values()
    imp.to_csv(config.TABLES_DIR / "rf_feature_importance.csv")
    fig, ax = plt.subplots(figsize=(8.5, 6))
    ax.barh(range(len(imp)), imp.values, color=P.AQUA, height=0.6)
    ax.set_yticks(range(len(imp)), imp.index, fontsize=8.5)
    ax.set_xlabel("Mean decrease in impurity"); ax.grid(axis="y", visible=False)
    ax.set_title("Random Forest: importance of each security indicator")
    P.save(fig, "16_rf_indicator_importance")
    return sec_coef


# ---------------------------------------------------------------------------
def main(fast=False):
    t0 = time.time()
    log("Loading data ...")
    df = load_clean()
    F = get_features(df)
    X = build_matrix(df, F)
    y = df["label"].values
    strat_all = (df.source + "_" + df.label.astype(str)).values
    Xtr, Xte, ytr, yte, s_tr, s_te = train_test_split(X, y, strat_all, test_size=config.TEST_SIZE,
                                                      stratify=strat_all, random_state=RS)
    Xtr, Xte = Xtr.reset_index(drop=True), Xte.reset_index(drop=True)
    n_feedback = 0
    if config.USE_ANALYST_FEEDBACK:
        Xtr, ytr, s_tr, n_feedback = add_analyst_feedback(Xtr, ytr, s_tr)
        if n_feedback:
            log(f"Added {n_feedback} analyst-labelled emails from the web app to the training split")
    log(f"Train {len(Xtr):,}  |  Test {len(Xte):,}")
    metrics = {"n_total": int(len(X)), "n_train": int(len(Xtr)), "n_test": int(len(Xte)),
               "analyst_feedback_rows": int(n_feedback)}

    if not fast:
        cv, oof = cross_validate(Xtr, ytr, s_tr)
        threshold, f1_by_t = choose_threshold(ytr, oof)
        metrics["cross_validation"] = cv.to_dict(orient="records")
        metrics["threshold_search_oof_f1"] = f1_by_t
    else:
        threshold = 0.5
    metrics["threshold"] = threshold
    log(f"Decision threshold (max out-of-fold F1): {threshold}")

    log("Fitting all models on the full training set ...")
    fitted = {}
    for name, builder in models.SUPERVISED.items():
        fitted[name] = fit_final(Xtr, ytr) if name == models.FINAL_MODEL_NAME else builder().fit(Xtr, ytr)
    final = fitted[models.FINAL_MODEL_NAME]
    comp = compare_on_test(fitted, Xte, yte, threshold)
    metrics["comparison"] = comp.to_dict(orient="records")
    log("\n" + comp[["model", "accuracy", "precision", "recall", "f1", "roc_auc", "fpr"]].round(4).to_string(index=False))

    cats_te = np.array([categorize(s, b)[0] for s, b in zip(Xte.subject, Xte.body)])
    res, per_src, per_cat, tiers = final_model_deep_dive(final, Xte, yte, threshold, cats_te)
    metrics["final_model"] = res
    metrics["per_source"] = per_src.to_dict(orient="records")
    metrics["per_category"] = per_cat.reset_index().to_dict(orient="records")
    metrics["risk_tiers"] = tiers.to_dict()

    rob, rob_fpr = robustness(final, Xtr, ytr, Xte, yte, threshold)
    metrics["robustness"] = rob.to_dict(orient="records"); metrics["robustness_fpr"] = rob_fpr
    log("\n" + rob.round(4).to_string(index=False) + f"\n{rob_fpr}")

    iso, iso_res = anomaly_detector(Xtr, ytr, Xte, yte)
    metrics["anomaly_detector"] = iso_res
    log(f"Isolation Forest: {iso_res}")

    sec_coef = explain_global(final, fitted["Random Forest (security features)"])

    if not fast:
        loco = leave_one_corpus_out(X, y)
        metrics["leave_one_corpus_out"] = loco.to_dict(orient="records")

    meta = {"name": models.FINAL_MODEL_NAME, "threshold": threshold, "n_train": int(len(Xtr)),
            "test_f1": float(res["f1"]), "test_auc": float(res["roc_auc"]),
            "anomaly_range": iso_res["score_range"], "trained_at": time.strftime("%Y-%m-%d %H:%M"),
            "adversarial_training": config.ADVERSARIAL_TRAINING, "paragraph_alert": config.PARAGRAPH_ALERT,
            "analyst_feedback_rows": int(n_feedback)}
    joblib.dump({"pipeline": final, "meta": meta}, config.FINAL_MODEL_FILE, compress=3)
    joblib.dump(iso, config.ANOMALY_MODEL_FILE, compress=3)
    metrics["meta"] = meta
    config.METRICS_FILE.write_text(json.dumps(metrics, indent=2, default=float))
    log(f"Saved model -> {config.FINAL_MODEL_FILE.name}; metrics -> {config.METRICS_FILE.name}")
    log(f"Total time {(time.time() - t0) / 60:.1f} min")


if __name__ == "__main__":
    main(fast="--fast" in sys.argv)
