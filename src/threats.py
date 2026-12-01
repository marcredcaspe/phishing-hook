"""
Threat taxonomy, MITRE ATT&CK mapping and mitigation playbook.

The categories come from the AI-assisted threat analysis (LLM review of
sampled phishing emails + unsupervised clustering, see threat_analysis.py and
docs/LLM_ASSISTED_ANALYSIS.md). Each email flagged as phishing is assigned the
first category whose rule matches, in priority order (most dangerous first).
"""
from __future__ import annotations

import re

CATEGORY_RULES = [
    ("Credential Harvesting", [
        "password", "verify your", "verification", "confirm your", "log in", "login", "sign in",
        "account will be", "suspend", "suspended", "locked", "unusual activity", "security alert",
        "mailbox", "webmail", "quota", "update your account", "validate", "paypal", "ebay",
        "online banking", "apple id", "itunes", "amex", "account holder", "unlock", "billing information",
    ], 2),
    ("Advance-Fee Fraud (419)", [
        "next of kin", "beneficiary", "inheritance", "foreign partner", "barrister", "late husband",
        "late father", "deceased", "consignment", "transfer of", "fund transfer", "million united states",
        "million us dollars", "percent of the total", "% of the total", "strictly confidential",
        "trusted partner", "diplomat", "compensation fund", "abandoned", "bank account to transfer",
    ], 2),
    ("Malware Delivery Lure", [
        "attached file", "open the attachment", "see attached", "attached invoice", "invoice attached",
        "zip file", ".exe", ".scr", ".zip", "delivery failure", "parcel", "shipment", "your document",
        "enable macros", "enable content", "fax message", "voicemail", "scanned document",
        # Brand-impersonating fake news alerts (CNN "Daily Top 10"/"Custom Alert" campaign, Aug 2008)
        "cnn alerts", "daily top 10", "my custom alert", "codec", "flash player", "watch the video",
    ], 1),
    ("Prize / Lottery Scam", [
        "lottery", "winner", "you have won", "prize", "jackpot", "claim your", "congratulations",
        "lucky", "sweepstake", "award notification", "winning",
    ], 2),
    ("Financial / Investment Scam", [
        "stock", "shares", "investment", "invest", "mortgage", "loan", "refinance", "interest rate",
        "debt", "credit", "grant", "trading", "profit", "pre-approved", "pre - approved",
    ], 2),
    ("Pharma / Adult Spam", [
        "viagra", "cialis", "pills", "pharmacy", "medication", "prescription", "enlarge", "penis",
        "erection", "sexual", "meds", "weight loss", "herbal", "levitra", "manhood", "erectile",
        "pilules", "libido", "libidos", "potency", "viag", "inches",
    ], 1),
    ("Counterfeit Goods / Software", [
        "software", "oem", "adobe", "microsoft office", "windows xp", "rolex", "replica", "watches",
        "luxury", "handbags", "cheap", "discount", "wholesale", "patek", "breitling",
    ], 2),
]
DEFAULT_CATEGORY = "Bulk Marketing / Other Spam"
# Assigned by the app (not by the keyword rules) when an .eml file's headers show sender
# impersonation, e.g. CEO / gift-card fraud that contains no links or attachments.
IMPERSONATION_CATEGORY = "Sender Impersonation / BEC"

# MITRE ATT&CK mapping (Enterprise matrix) for each category
ATTACK_MAPPING = {
    "Credential Harvesting": "T1566.002 Phishing: Spearphishing Link; T1598 Phishing for Information; leads to T1078 Valid Accounts",
    "Advance-Fee Fraud (419)": "T1566 Phishing (social-engineering fraud); T1598 Phishing for Information",
    "Malware Delivery Lure": "T1566.001 Phishing: Spearphishing Attachment; T1204.002 User Execution: Malicious File",
    "Prize / Lottery Scam": "T1566 Phishing; T1598 Phishing for Information (personal/financial data)",
    "Financial / Investment Scam": "T1566 Phishing (fraud / pump-and-dump); T1598 Phishing for Information",
    "Pharma / Adult Spam": "T1566.002 Phishing: Spearphishing Link (fraudulent storefronts)",
    "Counterfeit Goods / Software": "T1566.002 Phishing: Spearphishing Link; pirated software may carry malware (T1204)",
    DEFAULT_CATEGORY: "T1566 Phishing (bulk, low-targeting)",
    IMPERSONATION_CATEGORY: "T1656 Impersonation; T1566 Phishing; T1534 Internal Spearphishing (if a real account is used)",
}

SEVERITY = {  # inherent impact if a user falls for it
    "Credential Harvesting": "Critical",
    "Malware Delivery Lure": "Critical",
    "Advance-Fee Fraud (419)": "High",
    "Financial / Investment Scam": "High",
    "Prize / Lottery Scam": "High",
    "Counterfeit Goods / Software": "Medium",
    "Pharma / Adult Spam": "Medium",
    DEFAULT_CATEGORY: "Low",
    IMPERSONATION_CATEGORY: "High",
}

PLAYBOOK = {
    "Credential Harvesting": [
        "Do not click links or enter credentials; open the service by typing its address yourself.",
        "If credentials were entered: reset the password, revoke sessions and enforce MFA immediately.",
        "SOC: block sender and URL domains at the mail gateway and web proxy; search all mailboxes for the same campaign.",
    ],
    "Advance-Fee Fraud (419)": [
        "Never reply or send personal/bank details; no legitimate stranger shares millions by email.",
        "Report to the IT/security team; block the sender address and reply-to domain.",
        "If money was sent: contact the bank at once and report to the PNP Anti-Cybercrime Group / NBI Cybercrime Division.",
    ],
    "Malware Delivery Lure": [
        "Do not open the attachment or enable macros; detonate it in a sandbox instead.",
        "If opened: isolate the host from the network, run EDR/antivirus scan, escalate as a security incident.",
        "SOC: block the file hash and sender; strip risky attachment types (.exe, .scr, .js, macro documents) at the gateway.",
    ],
    "Prize / Lottery Scam": [
        "Ignore and delete; you cannot win a lottery you did not enter.",
        "Do not pay any 'processing fee' or share ID documents.",
        "Report and block the sender domain.",
    ],
    "Financial / Investment Scam": [
        "Do not act on unsolicited investment or loan offers; verify the company with the SEC/BSP registry.",
        "Report and block the sender; warn finance staff if the lure is invoice- or payment-themed.",
        "If payment details changed by email, verify via a known phone number before paying (BEC control).",
    ],
    "Pharma / Adult Spam": [
        "Delete; do not click links (fraudulent storefronts steal card data).",
        "Tune spam filtering and block the advertised domains.",
    ],
    "Counterfeit Goods / Software": [
        "Delete; pirated software is a common malware carrier.",
        "Install software only from approved sources (application allow-listing).",
    ],
    IMPERSONATION_CATEGORY: [
        "Do not reply to the email; contact the person through a phone number or chat you already know.",
        "Never buy gift cards, change bank details or send money because of an email request alone.",
        "SOC: block the look-alike sender and Reply-To addresses; warn staff about the campaign; enforce DMARC p=reject.",
    ],
    DEFAULT_CATEGORY: [
        "Mark as spam / unsubscribe only from senders you recognise.",
        "Tune spam filter thresholds; review sender reputation (SPF/DKIM/DMARC results).",
    ],
}


def _hits(text: str, terms: list[str]) -> list[str]:
    found = []
    for t in terms:
        if (" " in t or not t.isalpha()):
            if t in text:
                found.append(t)
        elif re.search(r"\b" + re.escape(t) + r"\b", text):
            found.append(t)
    return found


def categorize(subject: str, body: str) -> tuple[str, list[str]]:
    """Return (threat category, evidence terms) for an email."""
    text = f"{subject}\n{body}".lower()[:20000]
    best = None
    for name, terms, min_hits in CATEGORY_RULES:
        hits = _hits(text, terms)
        if len(hits) >= min_hits:
            return name, hits[:6]
        if hits and best is None:
            best = (name, hits)
    # Single strong hit for top-priority categories is still meaningful
    if best and best[0] in ("Credential Harvesting", "Malware Delivery Lure", "Advance-Fee Fraud (419)") \
            and len(best[1]) >= 1 and any(len(h) > 6 for h in best[1]):
        return best[0], best[1][:6]
    return DEFAULT_CATEGORY, []
