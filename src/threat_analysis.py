"""
Part A - Vulnerability assessment & threat analysis of the email dataset.

Produces (in reports/):
  * dataset overview tables and figures
  * feature_lift.csv  - prevalence of every security indicator in phishing vs
                        legitimate mail (this is how LLM-proposed indicators are
                        validated against real data)
  * threat_categories.csv - distribution of threat types among phishing emails
  * campaign_clusters.csv - unsupervised K-Means campaign discovery (top terms)
  * cluster_vs_category.csv - cross-check of clusters against the rule taxonomy
  * validation_samples.csv - example emails per category for manual review

Run:  python -m src.threat_analysis
"""
from __future__ import annotations

import json
import re

import numpy as np
import pandas as pd
from sklearn.cluster import MiniBatchKMeans
from sklearn.feature_extraction.text import TfidfVectorizer

from . import config, plotting as P
from .data_loader import load_clean
from .features import FEATURE_NAMES, normalize_text, security_feature_frame
from .threats import ATTACK_MAPPING, SEVERITY, categorize

import matplotlib.pyplot as plt

FEATURES_CACHE = config.DATA_PROCESSED / "security_features.csv.gz"

FEATURE_LABELS = {
    "n_urls": "Contains a URL", "has_ip_url": "Raw IP-address URL", "n_shortener_urls": "URL shortener",
    "n_risky_tld_urls": "High-risk TLD (.ru, .cn, .tk, ...)", "url_has_at": "'@' inside URL",
    "max_subdomains": "Subdomains in URL host", "n_distinct_domains": "Distinct link domains",
    "has_html": "HTML markup", "n_money_mentions": "Money amounts", "lex_urgency": "Urgency language",
    "lex_credential": "Credential / login request", "lex_threat": "Threat / account suspension",
    "lex_reward": "Reward / prize language", "lex_financial": "Financial lure terms",
    "lex_call_to_action": "Call to action ('click here')", "lex_generic_greeting": "Generic greeting ('Dear customer')",
    "lex_pharma_adult": "Pharma / adult terms", "benign_cues": "Work / reply-chain cues",
    "subject_all_caps": "ALL-CAPS subject", "subject_has_re_fwd": "Subject starts with RE:/FW:",
    "n_exclamations": "Exclamation marks", "caps_ratio": "Upper-case ratio", "digit_ratio": "Digit ratio",
    "log_body_len": "Body length (log)", "log_subject_len": "Subject length (log)",
    "lexical_diversity": "Lexical diversity",
}


def get_features(df: pd.DataFrame) -> pd.DataFrame:
    if FEATURES_CACHE.exists():
        f = pd.read_csv(FEATURES_CACHE)
        if len(f) == len(df) and (f["email_id"].values == df["email_id"].values).all():
            return f[FEATURE_NAMES]
    print("[analysis] computing security features for all emails (about 1-2 minutes)...")
    f = security_feature_frame(df)
    out = f.copy()
    out.insert(0, "email_id", df["email_id"].values)
    out.to_csv(FEATURES_CACHE, index=False, compression="gzip")
    return f


def redact(text: str) -> str:
    text = re.sub(r"[\w.+\-]+@[\w\-]+\.[\w.\-]+", "[email]", str(text))
    text = re.sub(r"\+?\d[\d\s\-]{7,}\d", "[phone]", text)
    return text


# ---------------------------------------------------------------------------
def dataset_overview(df):
    tab = df.groupby(["source", "label"]).size().unstack(fill_value=0)
    tab.columns = ["Legitimate", "Phishing"]
    tab["Total"] = tab.sum(axis=1)
    tab.loc["TOTAL"] = tab.sum()
    tab.to_csv(config.TABLES_DIR / "dataset_by_source.csv")

    t = tab.drop("TOTAL").sort_values("Total")
    fig, ax = plt.subplots(figsize=(8, 3.8))
    y = np.arange(len(t))
    ax.barh(y, t["Legitimate"], color=P.LEGIT, height=0.6, label="Legitimate")
    ax.barh(y, t["Phishing"], left=t["Legitimate"] + 150, color=P.PHISH, height=0.6, label="Phishing / malicious")
    ax.set_yticks(y, t.index)
    for i, (l, p) in enumerate(zip(t["Legitimate"], t["Phishing"])):
        ax.text(l + p + 600, i, f"{l + p:,}", va="center", color=P.TEXT2, fontsize=9)
    ax.set_xlabel("Emails")
    ax.set_title("Dataset composition by source corpus (after cleaning)")
    ax.legend(loc="lower right")
    ax.grid(axis="y", visible=False)
    ax.set_xlim(0, t["Total"].max() * 1.15)
    P.save(fig, "01_dataset_composition")

    # Length distribution
    fig, ax = plt.subplots(figsize=(8, 3.4))
    bins = np.linspace(0, 10, 50)
    for lab, color, name in [(0, P.LEGIT, "Legitimate"), (1, P.PHISH, "Phishing / malicious")]:
        ax.hist(np.log10(df.loc[df.label == lab, "body"].str.len() + 1), bins=bins, color=color,
                alpha=0.55, label=name)
    ax.set_xlim(1, 6)
    ax.set_xticks([1, 2, 3, 4, 5, 6], ["10", "100", "1k", "10k", "100k", "1M"])
    ax.set_xlabel("Body length (characters, log scale)")
    ax.set_ylabel("Emails")
    ax.set_title("Email body length: phishing vs legitimate")
    ax.legend()
    P.save(fig, "02_body_length")
    return tab


def feature_lift(df, F):
    rows = []
    phish, legit = F[df.label.values == 1], F[df.label.values == 0]
    for col in FEATURE_NAMES:
        if col in ("caps_ratio", "digit_ratio", "log_body_len", "log_subject_len", "lexical_diversity", "max_subdomains"):
            p_val, l_val, kind = phish[col].mean(), legit[col].mean(), "mean"
        else:
            p_val, l_val, kind = (phish[col] > 0).mean() * 100, (legit[col] > 0).mean() * 100, "% of emails"
        rows.append({"feature": col, "description": FEATURE_LABELS[col], "measure": kind,
                     "phishing": round(p_val, 3), "legitimate": round(l_val, 3),
                     "lift (phish/legit)": round((p_val + 1e-9) / (l_val + 1e-9), 2)})
    lift = pd.DataFrame(rows)
    lift.to_csv(config.TABLES_DIR / "feature_lift.csv", index=False)

    pct = lift[lift.measure == "% of emails"].copy()
    pct["diff"] = pct["phishing"] - pct["legitimate"]
    pct = pct.sort_values("diff")
    fig, ax = plt.subplots(figsize=(8.5, 6.2))
    y = np.arange(len(pct))
    ax.hlines(y, pct["legitimate"], pct["phishing"], color=P.GRID, lw=2.5, zorder=1)
    ax.scatter(pct["legitimate"], y, color=P.LEGIT, s=48, zorder=2, label="Legitimate", edgecolor=P.SURFACE, linewidth=1.5)
    ax.scatter(pct["phishing"], y, color=P.PHISH, s=48, zorder=3, label="Phishing / malicious", edgecolor=P.SURFACE, linewidth=1.5)
    ax.set_yticks(y, pct["description"])
    ax.set_xlabel("% of emails containing the indicator")
    ax.set_title("Security indicators: prevalence in phishing vs legitimate email")
    ax.legend(loc="lower right")
    ax.grid(axis="y", visible=False)
    P.save(fig, "03_indicator_prevalence")
    return lift


def indicators_by_source(df, F):
    """% of emails with each key indicator, per corpus and class (heatmap)."""
    keys = ["lex_credential", "lex_threat", "lex_urgency", "lex_generic_greeting", "lex_financial",
            "lex_reward", "lex_pharma_adult", "n_urls", "url_has_at", "subject_has_re_fwd", "benign_cues"]
    grp = df["source"] + " · " + np.where(df.label == 1, "phish", "legit")
    tab = (F[keys] > 0).groupby(grp.values).mean().mul(100).round(1)
    order = [g for g in ["Nazario · phish", "Nigerian_Fraud · phish", "CEAS_08 · phish", "Enron · phish",
                         "SpamAssassin · phish", "Ling · phish", "CEAS_08 · legit", "Enron · legit",
                         "SpamAssassin · legit", "Ling · legit"] if g in tab.index]
    tab = tab.loc[order]
    tab.columns = [FEATURE_LABELS[k] for k in keys]
    tab.to_csv(config.TABLES_DIR / "indicators_by_source.csv")

    fig, ax = plt.subplots(figsize=(10, 4.8))
    im = ax.imshow(tab.values, cmap=P.SEQ_CMAP, aspect="auto", vmin=0, vmax=100)
    ax.set_xticks(range(tab.shape[1]), tab.columns, rotation=35, ha="right", fontsize=8.5)
    ax.set_yticks(range(tab.shape[0]), tab.index, fontsize=9)
    for i in range(tab.shape[0]):
        for j in range(tab.shape[1]):
            v = tab.values[i, j]
            ax.text(j, i, f"{v:.0f}", ha="center", va="center", fontsize=8, color="white" if v > 55 else P.TEXT)
    ax.grid(False)
    ax.axhline(5.5, color=P.TEXT, lw=1)
    ax.set_title("Indicator prevalence (% of emails) by corpus and class")
    fig.colorbar(im, ax=ax, fraction=0.025, pad=0.01, label="% of emails")
    P.save(fig, "05_indicators_by_source")
    return tab


def threat_categories(df):
    ph = df[df.label == 1].copy()
    cats = [categorize(s, b) for s, b in zip(ph.subject, ph.body)]
    ph["category"] = [c for c, _ in cats]
    ph["evidence"] = [", ".join(e) for _, e in cats]
    dist = ph.category.value_counts().rename("count").to_frame()
    dist["percent"] = (dist["count"] / len(ph) * 100).round(1)
    dist["inherent_severity"] = [SEVERITY[c] for c in dist.index]
    dist["mitre_attack"] = [ATTACK_MAPPING[c] for c in dist.index]
    dist.to_csv(config.TABLES_DIR / "threat_categories.csv")

    by_src = pd.crosstab(ph.category, ph.source)
    by_src.to_csv(config.TABLES_DIR / "threat_categories_by_source.csv")

    d = dist.sort_values("count")
    fig, ax = plt.subplots(figsize=(8.5, 3.9))
    sev_color = {"Critical": P.STATUS["CRITICAL"], "High": P.STATUS["HIGH"], "Medium": P.STATUS["MEDIUM"], "Low": P.STATUS["LOW"]}
    bars = ax.barh(np.arange(len(d)), d["count"], color=[sev_color[s] for s in d.inherent_severity], height=0.62)
    ax.set_yticks(np.arange(len(d)), d.index)
    for i, (c, pc, sev) in enumerate(zip(d["count"], d["percent"], d.inherent_severity)):
        ax.text(c + d["count"].max() * 0.01, i, f"{c:,} ({pc}%)  · {sev} severity", va="center", fontsize=8.5, color=P.TEXT2)
    ax.set_xlim(0, d["count"].max() * 1.45)
    ax.set_xlabel("Phishing / malicious emails")
    ax.set_title("Threat categories found in the malicious emails")
    ax.grid(axis="y", visible=False)
    P.save(fig, "04_threat_categories")

    samples = (ph.sample(frac=1.0, random_state=1).groupby("category").head(4)
                 .sort_values("category")[["email_id", "source", "category", "evidence", "subject", "body"]].copy())
    samples["subject"] = samples.subject.map(lambda s: redact(s)[:90])
    samples["body"] = samples.body.map(lambda s: redact(re.sub(r"\s+", " ", s))[:220])
    samples.to_csv(config.TABLES_DIR / "validation_samples.csv", index=False)
    return ph, dist


def campaign_clusters(ph, k=10):
    """Unsupervised discovery of phishing campaign types (no labels used)."""
    texts = [normalize_text(s, b, 2000) for s, b in zip(ph.subject, ph.body)]
    vec = TfidfVectorizer(stop_words="english", max_features=20000, min_df=5, max_df=0.5,
                          token_pattern=r"(?u)\b[a-z][a-z]{2,}\b")
    X = vec.fit_transform(texts)
    km = MiniBatchKMeans(n_clusters=k, random_state=config.RANDOM_STATE, n_init=5, batch_size=4096)
    labels = km.fit_predict(X)
    terms = np.array(vec.get_feature_names_out())
    rows = []
    for c in range(k):
        top = terms[np.argsort(km.cluster_centers_[c])[::-1][:12]]
        members = ph[labels == c]
        rows.append({"cluster": c, "size": int((labels == c).sum()),
                     "top_terms": ", ".join(t for t in top if t not in ("urltoken", "numtoken", "emailtoken", "moneytoken")),
                     "dominant_category": members.category.value_counts().index[0],
                     "category_purity_%": round(members.category.value_counts(normalize=True).iloc[0] * 100, 1),
                     "dominant_source": members.source.value_counts().index[0]})
    clusters = pd.DataFrame(rows).sort_values("size", ascending=False)
    clusters.to_csv(config.TABLES_DIR / "campaign_clusters.csv", index=False)
    ph = ph.assign(cluster=labels)
    pd.crosstab(ph.cluster, ph.category).to_csv(config.TABLES_DIR / "cluster_vs_category.csv")
    return clusters


def main():
    df = load_clean()
    F = get_features(df)
    overview = dataset_overview(df)
    lift = feature_lift(df, F)
    by_src = indicators_by_source(df, F)
    print(by_src.to_string(), "\n")
    ph, dist = threat_categories(df)
    clusters = campaign_clusters(ph)
    summary = {
        "rows": int(len(df)), "phishing": int(df.label.sum()), "legitimate": int((df.label == 0).sum()),
        "threat_categories": dist["count"].to_dict(),
    }
    (config.REPORTS_DIR / "analysis_summary.json").write_text(json.dumps(summary, indent=2))
    pd.set_option("display.width", 220, "display.max_colwidth", 120)
    print(overview, "\n")
    print(lift.sort_values("lift (phish/legit)", ascending=False).to_string(index=False), "\n")
    print(dist, "\n")
    print(clusters.to_string(index=False))


if __name__ == "__main__":
    main()
