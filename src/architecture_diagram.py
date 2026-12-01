"""Draws the Phishing Hook architecture diagram (reports/figures/00_architecture.png)."""
import matplotlib.pyplot as plt
from matplotlib.patches import FancyArrowPatch, FancyBboxPatch

from . import plotting as P


def box(ax, x, y, w, h, title, lines, color):
    ax.add_patch(FancyBboxPatch((x, y), w, h, boxstyle="round,pad=0.02,rounding_size=0.08",
                                fc="white", ec=color, lw=1.8))
    ax.add_patch(FancyBboxPatch((x, y + h - 0.42), w, 0.42, boxstyle="round,pad=0.02,rounding_size=0.08",
                                fc=color, ec=color, lw=1.8))
    ax.text(x + w / 2, y + h - 0.21, title, ha="center", va="center", color="white", fontsize=9.5, weight="bold")
    for i, l in enumerate(lines):
        ax.text(x + 0.12, y + h - 0.68 - i * 0.30, l, ha="left", va="center", fontsize=8, color=P.TEXT)


def arrow(ax, a, b, text=None):
    ax.add_patch(FancyArrowPatch(a, b, arrowstyle="-|>", mutation_scale=14, lw=1.5, color=P.TEXT2))
    if text:
        ax.text((a[0] + b[0]) / 2, (a[1] + b[1]) / 2 + 0.13, text, ha="center", fontsize=7.5, color=P.TEXT2)


def main():
    fig, ax = plt.subplots(figsize=(13, 6.1))
    ax.set_xlim(0, 13); ax.set_ylim(0.1, 6.2); ax.axis("off")
    BL, OR, AQ, VI, RD = P.BLUE, P.ORANGE, P.AQUA, P.VIOLET, "#d03b3b"
    # offline training pipeline (top)
    ax.text(0.1, 6.0, "OFFLINE: analysis & training pipeline", fontsize=10.5, weight="bold", color=P.TEXT)
    box(ax, 0.1, 3.75, 2.3, 2.0, "1. Data", ["6 public corpora", "81,837 emails (cleaned)", "dedupe + label checks", "Enron URL repair"], BL)
    box(ax, 2.75, 3.75, 2.5, 2.0, "2. Threat analysis", ["26 security indicators", "lift validation", "K-Means campaigns", "LLM-assisted taxonomy"], AQ)
    box(ax, 5.6, 3.75, 2.5, 2.0, "3. Model training", ["word TF-IDF (1-2 grams)", "+ scaled indicators", "Logistic Regression", "5-fold CV, threshold 0.53"], OR)
    box(ax, 8.45, 3.75, 2.2, 2.0, "4. Evaluation", ["test set (16,368)", "leave-one-corpus-out", "evasion attacks", "explainability"], VI)
    box(ax, 11.0, 3.75, 1.9, 2.0, "Artifacts", ["model .joblib", "Isolation Forest", "metrics + figures"], P.TEXT2)
    for a, b in [((2.4, 4.75), (2.75, 4.75)), ((5.25, 4.75), (5.6, 4.75)), ((8.1, 4.75), (8.45, 4.75)), ((10.65, 4.75), (11.0, 4.75))]:
        arrow(ax, a, b)
    # online analysis (bottom)
    ax.text(0.1, 3.25, "ONLINE: Phishing Hook analyzer (Flask web app)", fontsize=10.5, weight="bold", color=P.TEXT)
    box(ax, 0.1, 0.25, 2.3, 2.5, "Email input", ["paste: sender, subject,", "  body", ".eml file: headers +", "  attachments", "batch: CSV / many .eml", "local only (127.0.0.1)"], BL)
    box(ax, 2.75, 0.25, 3.0, 2.5, "Detection layers", ["ML probability (LR)", "paragraph scan (padding)", "Isolation Forest anomaly", "content + sender red flags", "SPF/DKIM/DMARC, Reply-To", "attachment + link rules"], OR)
    box(ax, 6.1, 0.25, 3.0, 2.5, "Decision & response", ["risk tier LOW..CRITICAL", "MITRE ATT&CK + IR playbook", "token explanations", "incident report (PDF/JSON)", "history + hash-chained audit", "analyst feedback"], RD)
    box(ax, 9.45, 0.25, 3.45, 2.5, "LLM analyst (optional)", ["Gemini / OpenAI / Claude", "PII redaction first", "prompt-injection guard", "advisory: never overrides", "plain-language explanation"], VI)
    arrow(ax, (2.4, 1.5), (2.75, 1.5)); arrow(ax, (5.75, 1.5), (6.1, 1.5)); arrow(ax, (9.1, 1.5), (9.45, 1.5))
    arrow(ax, (11.95, 3.75), (4.25, 2.75), "loads model")
    arrow(ax, (6.45, 2.75), (6.0, 3.75), "analyst labels")
    P.save(fig, "00_architecture")


if __name__ == "__main__":
    main()
