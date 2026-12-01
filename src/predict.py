"""
Phishing Hook analyzer - turns one raw email into a full security verdict.

    from src.predict import PhishingHook
    ph = PhishingHook.load()
    result = ph.analyze(sender="...", subject="...", body="...")
    result = ph.analyze_eml(open("message.eml", "rb").read())     # full email file incl. headers

The result contains: phishing probability, risk tier + recommended action,
threat category, MITRE ATT&CK mapping, red flags (rule-based, human-readable),
the words/indicators that pushed the model's decision (explainability),
an anomaly score from the unsupervised model, and an incident-response playbook.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field

import joblib
import numpy as np
import pandas as pd

from . import config
from .features import (FEATURE_NAMES, IP_URL_RE, SHORTENERS, RISKY_TLDS, _domain, extract_urls,
                       normalize_text, security_features)
from .email_parser import parse_eml
from .threats import ATTACK_MAPPING, IMPERSONATION_CATEGORY, PLAYBOOK, SEVERITY, categorize

FREE_MAIL = {"gmail.com", "yahoo.com", "hotmail.com", "outlook.com", "aol.com", "ymail.com",
             "yahoo.co.uk", "msn.com", "live.com", "mail.ru", "gmx.com", "protonmail.com"}
BRANDS = ["paypal", "apple", "microsoft", "amazon", "netflix", "facebook", "google", "dhl", "fedex",
          "bdo", "bpi", "metrobank", "landbank", "gcash", "maya", "chase", "wells fargo",
          "bank of america", "amex", "american express", "ebay", "cnn", "irs", "bir", "sss", "lazada", "shopee"]


def risk_tier(prob: float) -> tuple[str, str]:
    for lower, name, action in config.RISK_TIERS:
        if prob >= lower:
            return name, action
    return "LOW", config.RISK_TIERS[-1][2]


def sender_flags(sender: str, body: str) -> list[dict]:
    """Header-level checks (only possible when the user supplies a sender)."""
    flags = []
    if not sender:
        return flags
    m = re.search(r"[\w.+\-]+@([\w\-]+\.[\w.\-]+)", sender)
    domain = m.group(1).lower() if m else ""
    display = sender.split("<")[0].strip().strip('"').lower()
    if domain:
        for brand in BRANDS:
            if brand in display and brand.replace(" ", "") not in domain:
                flags.append({"severity": "high", "flag": "Display-name spoofing",
                              "detail": f"Sender name mentions '{brand}' but the address is from '{domain}'."})
                break
        if domain in FREE_MAIL and any(b in (display + body.lower()[:500]) for b in BRANDS + ["bank", "support", "admin"]):
            flags.append({"severity": "medium", "flag": "Free webmail sender posing as an organisation",
                          "detail": f"Organisations do not send official notices from {domain}."})
        link_domains = {_domain(u) for u in extract_urls(body)}
        root = ".".join(domain.split(".")[-2:])
        foreign = [d for d in link_domains if d and root not in d]
        if foreign and len(link_domains) > 0 and len(foreign) == len(link_domains):
            flags.append({"severity": "medium", "flag": "Links point to a different domain than the sender",
                          "detail": f"Sender domain '{domain}' vs link domain(s): {', '.join(sorted(foreign)[:3])}."})
    return flags


def content_flags(subject: str, body: str, feats: dict) -> list[dict]:
    """Human-readable red flags derived from the security indicators."""
    f, flags = feats, []
    urls = extract_urls(f"{subject}\n{body}")
    if f["has_ip_url"]:
        flags.append({"severity": "high", "flag": "Link uses a raw IP address",
                      "detail": "Legitimate services use domain names; IP links hide the real destination."})
    if f["url_has_at"]:
        flags.append({"severity": "high", "flag": "'@' symbol inside a URL",
                      "detail": "Browsers ignore everything before '@', a classic trick to disguise the real site."})
    if f["n_shortener_urls"]:
        flags.append({"severity": "medium", "flag": "Shortened link",
                      "detail": "URL shorteners hide the final destination."})
    if f["n_risky_tld_urls"]:
        tlds = sorted({_domain(u).rsplit('.', 1)[-1] for u in urls if _domain(u).rsplit('.', 1)[-1] in RISKY_TLDS})
        flags.append({"severity": "medium", "flag": "High-risk domain extension",
                      "detail": f"Link domain ends in .{', .'.join(tlds)} (frequently abused)."})
    if f["lex_credential"] and urls:
        flags.append({"severity": "high", "flag": "Asks for credentials and includes a link",
                      "detail": "Requests to log in / verify / update account details via a link are the core of credential phishing."})
    elif f["lex_credential"]:
        flags.append({"severity": "medium", "flag": "Mentions passwords / account verification",
                      "detail": "Be careful with any request for login details."})
    if f["lex_threat"]:
        flags.append({"severity": "medium", "flag": "Threatens account suspension or security problem",
                      "detail": "Fear is used to make the reader act before thinking."})
    if f["lex_urgency"]:
        flags.append({"severity": "medium", "flag": "Urgency / time pressure",
                      "detail": "Phrases like 'immediately' or 'within 24 hours' push hasty action."})
    if f["lex_generic_greeting"]:
        flags.append({"severity": "low", "flag": "Generic greeting",
                      "detail": "'Dear customer/friend' suggests a mass-mailed message, not someone who knows you."})
    if f["lex_reward"] >= 2:
        flags.append({"severity": "medium", "flag": "Too-good-to-be-true reward",
                      "detail": "Prizes, winnings or free offers are common bait."})
    if f["lex_financial"] >= 2 and f["n_money_mentions"]:
        flags.append({"severity": "medium", "flag": "Money / transfer lure",
                      "detail": "Large sums, transfers or payment requests are typical of fraud."})
    if f["lex_pharma_adult"]:
        flags.append({"severity": "low", "flag": "Pharmaceutical / adult product terms",
                      "detail": "Typical of spam storefronts that harvest card data."})
    if f["subject_all_caps"] or f["n_exclamations"] >= 3:
        flags.append({"severity": "low", "flag": "Shouting style (ALL CAPS / many '!')",
                      "detail": "Aggressive formatting is common in scams."})
    if re.search(r"\b\w+(?:[.\-*_ ]\w){3,}\b", body[:3000]) and re.search(r"v\W?i\W?a\W?g|p\W?a\W?y\W?p\W?a\W?l|v\W?e\W?r\W?i\W?f\W?y", body.lower()):
        flags.append({"severity": "medium", "flag": "Obfuscated keywords",
                      "detail": "Words are broken up with symbols to evade spam filters."})
    return flags


@dataclass
class PhishingHook:
    model: object
    meta: dict
    anomaly: object | None = None
    _names: object = field(default=None, repr=False)

    @classmethod
    def load(cls):
        bundle = joblib.load(config.model_path(config.FINAL_MODEL_FILE))
        anomaly_file = config.model_path(config.ANOMALY_MODEL_FILE)
        anomaly = joblib.load(anomaly_file) if anomaly_file.exists() else None
        meta = dict(bundle["meta"])
        # Models saved before the rename carry the old project name.
        meta["name"] = str(meta.get("name", config.APP_NAME)).replace("PhishGuard", config.APP_NAME)
        return cls(model=bundle["pipeline"], meta=meta, anomaly=anomaly)

    # ------------------------------------------------------------------
    def _frame(self, subject: str, body: str) -> tuple[pd.DataFrame, dict]:
        feats = security_features(subject, body)
        row = {"subject": subject, "body": body,
               "text_norm": normalize_text(subject, body, config.MAX_BODY_CHARS)}
        row["text_char"] = row["text_norm"][:1500]
        row.update(feats)
        return pd.DataFrame([row]), feats

    def explain(self, X: pd.DataFrame, top_k: int = 8) -> dict:
        """Per-email contribution of each feature (x_i * w_i) for linear models."""
        cols = self.model.named_steps["cols"]
        clf = self.model.named_steps["clf"]
        if not hasattr(clf, "coef_"):
            return {"toward_phishing": [], "toward_legitimate": []}
        vec = cols.transform(X)
        vec = vec.tocsr() if hasattr(vec, "tocsr") else vec
        if self._names is None:                       # ~100k names: build once, not per email
            self._names = cols.get_feature_names_out()
        names = self._names
        coef = clf.coef_.ravel()
        idx = vec.indices
        contrib = vec.data * coef[idx]
        order = np.argsort(contrib)
        from .threat_analysis import FEATURE_LABELS
        vals = vec.data

        def clean(n, v):
            block, name = n.split("__", 1)
            if block == "sec":                       # standardised indicator: above or below typical mail
                name = name.replace("sec__", "")
                return f"[{FEATURE_LABELS.get(name, name)}: {'high' if v > 0 else 'low/absent'}]"
            return name
        pos = [(clean(names[idx[i]], vals[i]), round(float(contrib[i]), 3)) for i in order[::-1][:top_k] if contrib[i] > 0]
        neg = [(clean(names[idx[i]], vals[i]), round(float(contrib[i]), 3)) for i in order[:top_k] if contrib[i] < 0]
        return {"toward_phishing": pos, "toward_legitimate": neg}

    def paragraph_scan(self, subject: str, body: str) -> dict | None:
        """Score each paragraph separately (defence against benign-text padding)."""
        paras = [p.strip() for p in re.split(r"\n\s*\n", body) if len(p.strip()) >= 40]
        if len(paras) < 2:
            return None
        frames = [self._frame(subject, p[:1200])[0] for p in paras[:30]]
        probs = self.model.predict_proba(pd.concat(frames, ignore_index=True))[:, 1]
        i = int(np.argmax(probs))
        return {"max_probability": round(float(probs[i]), 4), "paragraph": paras[i][:400], "index": i + 1,
                "n_paragraphs": len(paras)}

    def analyze(self, subject: str = "", body: str = "", sender: str = "",
                extra_flags: list[dict] | None = None) -> dict:
        """Analyze one email. `extra_flags` are header/attachment findings from a parsed .eml file."""
        subject, body, sender = (subject or "").strip(), (body or "").strip(), (sender or "").strip()
        X, feats = self._frame(subject, body)
        threshold = self.meta.get("threshold", 0.5)
        prob = float(self.model.predict_proba(X)[0, 1])
        tier, action = risk_tier(prob)
        model_tier = tier
        is_phish = prob >= threshold
        actions = dict((n, a) for _, n, a in config.RISK_TIERS)
        escalations: list[str] = []          # every rule that changed the model's tier, in plain words

        extra_flags = list(extra_flags or [])
        flags = extra_flags + sender_flags(sender, body) + content_flags(subject, body, feats)
        category, evidence = categorize(subject, body)
        anomaly = None
        if self.anomaly is not None:
            raw = float(-self.anomaly.score_samples(X[FEATURE_NAMES])[0])   # higher = more unusual
            lo, hi = self.meta.get("anomaly_range", (0.3, 0.8))
            anomaly = {"score": round(raw, 3), "percent": int(np.clip((raw - lo) / (hi - lo), 0, 1) * 100)}

        # Escalation rule: two or more strong technical red flags raise the tier by one level.
        high_flags = sum(f["severity"] == "high" for f in flags)
        if high_flags >= 2 and tier in ("MEDIUM", "HIGH"):
            new = "HIGH" if tier == "MEDIUM" else "CRITICAL"
            escalations.append(f"{tier} → {new}: {high_flags} high-severity red flags")
            tier, action = new, actions[new]

        # Email-file evidence (headers / attachments) can raise the tier on its own, because a
        # dangerous attachment or a spoofed sender is risky even when the wording looks normal.
        attach_high = [f for f in extra_flags if f.get("source") == "attachment" and f["severity"] == "high"]
        header_high = [f for f in extra_flags if f.get("source") == "header" and f["severity"] == "high"]
        if attach_high and tier in ("LOW", "MEDIUM"):
            escalations.append(f"{tier} → HIGH: dangerous attachment ({attach_high[0]['flag'].split(': ', 1)[-1]})")
            tier, action = "HIGH", actions["HIGH"]
            if not is_phish:
                category, evidence = "Malware Delivery Lure", [attach_high[0]["flag"].split(": ", 1)[-1]]
        impersonation = [f for f in header_high if f["flag"].startswith(("Reply-To", "Fake address", "Sender authentication"))]
        if len(header_high) >= 2 and tier == "LOW":
            escalations.append(f"LOW → MEDIUM: {len(header_high)} high-severity header findings")
            tier, action = "MEDIUM", actions["MEDIUM"]
            if not is_phish and impersonation:
                category, evidence = IMPERSONATION_CATEGORY, [f["flag"] for f in impersonation][:3]

        # Padding-attack defence: one highly malicious paragraph hidden among benign text.
        # Warning-only layer: raises a LOW email to MEDIUM (banner), never blocks by itself.
        para = self.paragraph_scan(subject, body)
        para_alert = bool(para and para["max_probability"] >= config.PARAGRAPH_ALERT and prob < threshold)
        if para:
            para["alert"] = para_alert
            para["alert_threshold"] = config.PARAGRAPH_ALERT
        if para_alert:
            flags.insert(0, {"severity": "high", "flag": "Malicious paragraph hidden among normal text",
                             "detail": f"Paragraph {para['index']} of {para['n_paragraphs']} alone scores "
                                       f"{para['max_probability'] * 100:.0f}% phishing: \"{para['paragraph'][:160]}...\""})
            if tier == "LOW":
                escalations.append(f"LOW → MEDIUM: paragraph {para['index']} scores "
                                   f"{para['max_probability'] * 100:.0f}% on its own (padding-attack defence)")
                tier, action = "MEDIUM", actions["MEDIUM"]
            category, evidence = categorize(subject, para["paragraph"])

        if is_phish:
            category_out = category
        else:
            category_out = "None (looks legitimate)" if tier == "LOW" else f"Possible: {category}"
        key = category if category in PLAYBOOK else None
        return {
            "verdict": "PHISHING / MALICIOUS" if is_phish else ("SUSPICIOUS" if tier != "LOW" else "LEGITIMATE"),
            "paragraph_scan": para,
            "probability": round(prob, 4),
            "threshold": threshold,
            "model_risk_tier": model_tier,
            "escalations": escalations,
            "risk_tier": tier,
            "recommended_action": action,
            "threat_category": category_out,
            "category_evidence": evidence,
            "inherent_severity": SEVERITY.get(category, "-") if (is_phish or tier != "LOW") else "-",
            "mitre_attack": ATTACK_MAPPING.get(category, "-") if is_phish or tier != "LOW" else "-",
            "red_flags": flags,
            "explanation": self.explain(X),
            "anomaly": anomaly,
            "playbook": PLAYBOOK.get(key, []) if (is_phish or tier != "LOW") else
                        ["No action needed. Stay alert: verify unexpected requests through a known channel."],
            "urls": extract_urls(f"{subject}\n{body}")[:10],
            "model": self.meta.get("name", config.APP_NAME),
        }

    def analyze_eml(self, raw: bytes) -> dict:
        """Parse a raw .eml file, analyze its content and merge the header/attachment findings."""
        parsed = parse_eml(raw)
        result = self.analyze(subject=parsed["subject"], body=parsed["body"], sender=parsed["sender"],
                              extra_flags=parsed["header_flags"])
        result["email_file"] = {k: parsed[k] for k in ("headers", "attachments", "html_links", "body_source", "size_bytes")}
        result["parsed"] = {"sender": parsed["sender"], "subject": parsed["subject"], "body": parsed["body"]}
        return result


# Backwards-compatible name from before the project was renamed.
PhishGuard = PhishingHook
