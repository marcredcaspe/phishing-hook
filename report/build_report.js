const fs = require("fs");
const path = require("path");
const {
  Document, Packer, Paragraph, TextRun, ImageRun, Table, TableRow, TableCell, AlignmentType,
  HeadingLevel, LevelFormat, WidthType, ShadingType, BorderStyle, Header, Footer, PageNumber,
  PageBreak, TabStopType,
} = require("docx");

const ROOT = "/home/claude/fp";
const FIG = (n) => path.join(ROOT, "reports/figures", n + ".png");
const D = JSON.parse(fs.readFileSync("/home/claude/scratch/rdata.json", "utf8"));
const M = JSON.parse(fs.readFileSync(path.join(ROOT, "reports/metrics.json"), "utf8").replace(/\bNaN\b/g, "null"));
const FM = M.final_model;

const FONT = "Arial";
const W = 9360; // content width (DXA) for Letter with 1" margins
const INK = "1F2933", MUTED = "52514E", ACCENT = "184F95", HEAD_FILL = "E8EEF7", LINE = "C9CED6";
let figNo = 0, tabNo = 0;
const pct = (x, d = 1) => (x * 100).toFixed(d) + "%";
const f4 = (x) => Number(x).toFixed(4);

// ---------- text helpers ----------
function runs(text, base = {}) {
  // **bold** and _italic_ markup
  const out = [];
  text.split(/(\*\*[^*]+\*\*|~~[^~]+~~)/).forEach((t) => {
    if (!t) return;
    if (t.startsWith("**")) out.push(new TextRun({ text: t.slice(2, -2), bold: true, font: FONT, ...base }));
    else if (t.startsWith("~~")) out.push(new TextRun({ text: t.slice(2, -2), italics: true, font: FONT, ...base }));
    else out.push(new TextRun({ text: t, font: FONT, ...base }));
  });
  return out;
}
const P = (text, opts = {}) => new Paragraph({ children: runs(text, opts.run || {}), spacing: { after: 120, line: 288 }, alignment: opts.align || AlignmentType.JUSTIFIED, ...(opts.p || {}) });
const H1 = (t) => new Paragraph({ heading: HeadingLevel.HEADING_1, children: [new TextRun({ text: t, font: FONT })], pageBreakBefore: true });
const H1n = (t) => new Paragraph({ heading: HeadingLevel.HEADING_1, children: [new TextRun({ text: t, font: FONT })] });
const H2 = (t) => new Paragraph({ heading: HeadingLevel.HEADING_2, children: [new TextRun({ text: t, font: FONT })] });
const H3 = (t) => new Paragraph({ heading: HeadingLevel.HEADING_3, children: [new TextRun({ text: t, font: FONT })] });
const B = (items, level = 0) => items.map((t) => new Paragraph({ numbering: { reference: "bullets", level }, children: runs(t), spacing: { after: 60, line: 276 } }));
const N = (items, ref = "numbers") => items.map((t) => new Paragraph({ numbering: { reference: ref, level: 0 }, children: runs(t), spacing: { after: 60, line: 276 } }));

function caption(kind, text) {
  const n = kind === "Figure" ? ++figNo : ++tabNo;
  return new Paragraph({
    alignment: kind === "Figure" ? AlignmentType.CENTER : AlignmentType.LEFT,
    spacing: { before: kind === "Figure" ? 60 : 200, after: kind === "Figure" ? 220 : 80 },
    keepNext: kind === "Table",
    children: [new TextRun({ text: `${kind} ${n}. `, bold: true, font: FONT, size: 18, color: INK }),
               new TextRun({ text, font: FONT, size: 18, color: MUTED })],
  });
}

function figure(name, widthIn, cap) {
  const buf = fs.readFileSync(FIG(name));
  const w = buf.readUInt32BE(16), h = buf.readUInt32BE(20);
  const wpx = widthIn * 96, hpx = (h / w) * wpx;
  return [
    new Paragraph({ alignment: AlignmentType.CENTER, spacing: { before: 120, after: 0 }, keepNext: true,
      children: [new ImageRun({ type: "png", data: buf, transformation: { width: wpx, height: hpx },
        altText: { title: cap, description: cap, name } })] }),
    caption("Figure", cap),
  ];
}

const border = { style: BorderStyle.SINGLE, size: 4, color: LINE };
const borders = { top: border, bottom: border, left: border, right: border };
function table(headers, rows, widths, opts = {}) {
  const total = widths.reduce((a, b) => a + b, 0);
  const scale = W / total;
  const cw = widths.map((w) => Math.round(w * scale));
  cw[cw.length - 1] += W - cw.reduce((a, b) => a + b, 0);
  const size = opts.size || 17;
  const numeric = opts.numeric || [];
  const mk = (txt, i, head, shade) => new TableCell({
    borders, width: { size: cw[i], type: WidthType.DXA },
    shading: head ? { fill: HEAD_FILL, type: ShadingType.CLEAR, color: "auto" } : (shade ? { fill: shade, type: ShadingType.CLEAR, color: "auto" } : undefined),
    margins: { top: 50, bottom: 50, left: 90, right: 90 },
    children: [new Paragraph({ alignment: numeric.includes(i) && !head ? AlignmentType.RIGHT : AlignmentType.LEFT,
      children: runs(String(txt), { size, bold: head || undefined, color: INK }) })],
  });
  const hl = opts.highlight;
  return new Table({
    width: { size: W, type: WidthType.DXA }, columnWidths: cw,
    rows: [new TableRow({ tableHeader: true, children: headers.map((h, i) => mk(h, i, true)) }),
      ...rows.map((r, ri) => new TableRow({ children: r.map((c, i) => mk(c, i, false, hl && hl(r, ri) ? "FFF4E5" : undefined)) }))],
  });
}
const tableBlock = (cap, ...args) => [caption("Table", cap), table(...args), new Paragraph({ spacing: { after: 120 }, children: [] })];

function callout(title, text, fill = "EEF4FC", edge = "2A78D6") {
  return new Table({
    width: { size: W, type: WidthType.DXA }, columnWidths: [W],
    rows: [new TableRow({ children: [new TableCell({
      width: { size: W, type: WidthType.DXA }, shading: { fill, type: ShadingType.CLEAR, color: "auto" },
      borders: { top: { style: BorderStyle.NONE, size: 0, color: "FFFFFF" }, bottom: { style: BorderStyle.NONE, size: 0, color: "FFFFFF" },
                 right: { style: BorderStyle.NONE, size: 0, color: "FFFFFF" }, left: { style: BorderStyle.SINGLE, size: 24, color: edge } },
      margins: { top: 110, bottom: 110, left: 180, right: 160 },
      children: [new Paragraph({ spacing: { after: 60 }, children: [new TextRun({ text: title, bold: true, font: FONT, size: 20, color: INK })] }),
        ...(Array.isArray(text) ? text : [text]).map((t) => new Paragraph({ spacing: { after: 40, line: 276 }, children: runs(t, { size: 19 }) }))],
    })] })],
  });
}
const gap = () => new Paragraph({ spacing: { after: 80 }, children: [] });

// =====================================================================
// CONTENT
// =====================================================================
const C = [];

// ---------- Cover ----------
const coverLine = (t, o = {}) => new Paragraph({ alignment: AlignmentType.CENTER, spacing: { after: o.after ?? 80 },
  children: [new TextRun({ text: t, font: FONT, size: o.size || 22, bold: o.bold, color: o.color || INK, italics: o.italics })] });
C.push(
  coverLine("BUTUAN DOCTORS' COLLEGE", { size: 22, bold: true, after: 40 }),
  coverLine("Information Technology Department", { size: 20, color: MUTED, after: 40 }),
  coverLine("IT113 – Information Assurance and Security 2", { size: 20, color: MUTED, after: 40 }),
  coverLine("1st Semester, A.Y. 2025-2026", { size: 20, color: MUTED, after: 1100 }),
  coverLine("FINAL TERM PROJECT", { size: 22, bold: true, color: ACCENT, after: 160 }),
  coverLine("Phishing Hook", { size: 64, bold: true, after: 120 }),
  coverLine("An AI- and Machine Learning–Based Vulnerability Assessment", { size: 28, after: 20 }),
  coverLine("and Threat Analysis System for Phishing Email", { size: 28, after: 300 }),
  coverLine("Detection • Risk Classification • Anomaly Analysis • LLM-Assisted Threat Intelligence", { size: 19, color: MUTED, italics: true, after: 1300 }),
  coverLine("Submitted by", { size: 20, color: MUTED, after: 60 }),
  coverLine("[GROUP NAME]", { size: 24, bold: true, after: 60 }),
  coverLine("[Surname 1], [First Name]   •   [Surname 2], [First Name]   •   [Surname 3], [First Name]", { size: 21, after: 500 }),
  coverLine("Submitted to", { size: 20, color: MUTED, after: 60 }),
  coverLine("John Michael F. Cutamora, LPT, MSc.", { size: 22, bold: true, after: 40 }),
  coverLine("Faculty, Information Technology Department", { size: 20, color: MUTED, after: 500 }),
  coverLine("December 2026", { size: 21 }),
);

// ---------- Contents ----------
C.push(H1("Contents"));
[
  ["Executive Summary", 0], ["1  Introduction", 0], ["2  Dataset and Vulnerability Assessment", 0],
  ["2.1 Dataset understanding · 2.2 Security indicators · 2.3 Threat and vulnerability identification · 2.4 AI-assisted analysis · 2.5 Validation of findings", 1],
  ["3  AI/ML Model Development", 0], ["3.1 Architecture · 3.2 Feature engineering · 3.3 Model selection · 3.4 Implementation and tools", 1],
  ["4  Model Evaluation and Interpretation", 0], ["4.1 Metrics · 4.2 Results · 4.3 Risk tiers · 4.4 Generalisation · 4.5 Adversarial robustness · 4.6 Anomaly detection · 4.7 Explainability · 4.8 Strengths and limitations · 4.9 Practical applicability", 1],
  ["5  Mitigation and Security Recommendations", 0], ["6  Ethical Considerations and AI-Use Statement", 0], ["7  Conclusion and Future Work", 0],
  ["References", 0], ["Appendices: A – How to run · B – Project structure · C – LLM system prompt · D – Demo results", 0],
].forEach(([t, lvl]) => C.push(new Paragraph({ spacing: { after: lvl ? 140 : 60 }, indent: { left: lvl ? 420 : 0 },
  children: [new TextRun({ text: t, font: FONT, size: lvl ? 18 : 22, bold: !lvl, color: lvl ? MUTED : INK })] })));

// ---------- Executive summary ----------
C.push(H1("Executive Summary"));
C.push(P("Phishing is the most common first step of cyber-attacks: it exploits people rather than software, and in the Philippines it is now specifically penalised under the Anti-Financial Account Scamming Act (RA 12010, 2024). This project designed, built and critically evaluated **Phishing Hook**, an AI/ML system that analyses an email, decides whether it is malicious, classifies the type and severity of the threat, explains its decision, and recommends an incident-response action."));
C.push(P(`The system was developed on the public **Phishing Email Dataset** (Al-Subaiey et al., 2024): ${(81837).toLocaleString()} unique emails from six corpora after cleaning. Five supervised models and one unsupervised model were compared. The final model, **Logistic Regression over word TF-IDF features plus 26 hand-engineered security indicators**, was chosen for its accuracy, calibrated probabilities (needed for risk tiers), interpretability and robustness.`));
C.push(callout("Key results", [
  `**Held-out test set (16,368 emails):** accuracy ${pct(FM.accuracy, 2)}, precision ${pct(FM.precision, 2)}, recall ${pct(FM.recall, 2)}, F1 ${f4(FM.f1)}, ROC-AUC ${f4(FM.roc_auc)}; false-positive rate ${pct(FM.fpr, 2)}. 5-fold cross-validation F1 0.9891 ± 0.0007.`,
  "**Risk tiers work:** 95.0% of malicious test emails land in CRITICAL and 97.7% of legitimate emails in LOW.",
  "**Threat intelligence:** 8 threat categories mapped to MITRE ATT&CK. LLM-assisted clustering rediscovered the August 2008 fake \"CNN Alerts\" malware campaign (≈5,000 emails) that keyword rules had missed.",
  "**Honest stress tests:** on an entirely unseen corpus of real credential phishing (Nazario), recall falls to 50.8%, and a simple \"good-word padding\" attack cuts recall to 25.9%. A paragraph-level warning layer restores detection to 95.3%.",
  "**Deliverables:** documented Python pipeline, executed Jupyter notebook, Flask web application with an optional privacy-preserving LLM analyst (Gemini / OpenAI / Claude), and this report.",
]));
C.push(gap());
C.push(P("The most important lesson is that **a 99% test score is not the same as 99% protection**. Corpus artefacts, the dominance of bulk spam in public data, and evasion attacks all reduce real-world performance. The mitigation plan in Section 5 therefore combines the model with technical email controls (SPF/DKIM/DMARC, MFA, URL and attachment sandboxing), human awareness, continuous retraining and an incident-response playbook aligned with NIST SP 800-61r3 / CSF 2.0 and Philippine law."));

// ---------- 1 Introduction ----------
C.push(H1("1  Introduction"));
C.push(H2("1.1 Background"));
C.push(P("Email remains the main delivery channel for social-engineering attacks. A phishing email does not need a software vulnerability: it exploits **human vulnerabilities** such as trust in authority, fear of losing access, urgency and greed, and **process vulnerabilities** such as the absence of sender authentication or of a way to report suspicious mail. Successful phishing leads to credential theft (MITRE ATT&CK T1566 → T1078 Valid Accounts), malware installation (T1204), financial fraud and data breaches. For a school or a business in the Philippines, these incidents also create obligations under the Data Privacy Act of 2012 (RA 10173), the Cybercrime Prevention Act of 2012 (RA 10175) and the Anti-Financial Account Scamming Act (RA 12010)."));
C.push(P("Rule-based spam filters struggle because attackers constantly change wording, brands and links. Machine learning learns statistical patterns from thousands of examples. Unless it is evaluated carefully, though, it can also learn the wrong patterns, be evaded, and fail silently on new kinds of attacks. This project therefore treats the model itself as part of the attack surface and assesses it as critically as the emails."));
C.push(H2("1.2 Objectives"));
C.push(...N([
  "Conduct a structured, data-driven vulnerability and threat assessment of a large public email corpus, using AI and LLM assistance for threat-intelligence extraction and feature discovery.",
  "Design and implement ML models that detect malicious email, classify risk (LOW / MEDIUM / HIGH / CRITICAL) and threat type, and flag anomalous messages.",
  "Evaluate the models with metrics that are meaningful for security (false alarms vs missed attacks), and stress-test generalisation and robustness.",
  "Translate the findings into practical mitigation strategies aligned with recognised frameworks and incident-response practice.",
]));
C.push(H2("1.3 Scope and limitations of the project"));
C.push(P("The system analyses the **subject and body** of English-language emails (plus optional sender header checks in the application). It does not open attachments, follow links or check live DNS/reputation data. The data are historical (mostly 1998–2008, plus Nazario phishing up to the 2020s), and the malicious class includes spam and fraud as well as credential phishing. These limits are measured and discussed in Section 4.8."));

// ---------- 2 Vulnerability assessment ----------
C.push(H1("2  Dataset and Vulnerability Assessment"));
C.push(H2("2.1 Dataset understanding"));
C.push(P("The **Phishing Email Dataset** (Al-Subaiey et al., 2024) merges six well-known public corpora. Label 1 means phishing/malicious (phishing, fraud and spam campaigns), and label 0 means legitimate (\"ham\"). The raw files contain 82,486 records. The cleaning pipeline (src/data_loader.py) validated labels, removed 53 empty bodies, checked for messages that appear with both labels (none were found) and removed 596 duplicates, leaving **81,837 unique emails** (42,601 malicious, 52.1%; 39,236 legitimate)."));
C.push(...tableBlock("Composition of the cleaned dataset by source corpus.",
  ["Corpus", "Origin and content", "Legitimate", "Malicious", "Total"],
  D.by_source.map((r) => [r[0], {
    CEAS_08: "2008 Conference on Email and Anti-Spam challenge; mailing lists vs spam/malware",
    Enron: "Enron corporate mailboxes (ham) + spam collection",
    Ling: "Linguistics mailing list (ham) + spam",
    Nazario: "Real phishing collected by J. Nazario (credential theft, brand impersonation)",
    Nigerian_Fraud: "Advance-fee (419) fraud letters",
    SpamAssassin: "SpamAssassin public corpus (ham + spam)",
    TOTAL: "",
  }[r[0]], r[1].toLocaleString(), r[2].toLocaleString(), r[3].toLocaleString()]).map((r) => r[0] === "TOTAL" ? r.map((c) => c ? `**${c}**` : c) : r),
  [1.3, 4.2, 1.1, 1.1, 1.0], { numeric: [2, 3, 4] }));
C.push(...figure("01_dataset_composition", 5.6, "Dataset composition by source corpus after cleaning."));
C.push(P("**Security-relevant properties of the data.** Three properties shaped the design:"));
C.push(...B([
  "**Corpus identity can leak the label.** Nazario and Nigerian Fraud contain only malicious mail, and the Enron and Ling emails have no sender field. A model could learn \"which corpus is this from?\" instead of \"is this malicious?\". Mitigation: only subject and body are used; volatile tokens (URLs, e-mail addresses, numbers, money amounts) are replaced by placeholders; a leave-one-corpus-out test measures how much shortcut learning remains (Section 4.4).",
  "**Data-quality defect: pre-tokenised Enron text.** Enron emails are stored as \"http : / / www . site . com\", which hides every link from a normal URL detector. The LLM review spotted this and a URL-repair function was added and tested.",
  "**The malicious class is heterogeneous.** It mixes bulk spam, fraud and targeted credential phishing. Section 2.2 shows that these behave very differently.",
]));
C.push(...figure("02_body_length", 5.4, "Body length distribution (log scale): malicious messages are typically shorter."));

C.push(H2("2.2 Security indicators: discovery and validation"));
C.push(P("Twenty-six security indicators were defined in src/features.py, grouped into URL-based indicators (raw IP links, shorteners, high-risk TLDs, '@' in URL, subdomain depth), eight social-engineering lexicons (urgency, credential requests, threats, rewards, financial lures, calls to action, generic greetings, pharma/adult terms), legitimate-conversation cues (RE:/FW:, meetings, mailing-list words) and stylistic statistics. The candidate lists were **proposed with LLM assistance and then validated on the data**: Table 2 shows how much more often each indicator occurs in malicious than in legitimate mail (lift)."));
C.push(...tableBlock("Validation of security indicators: prevalence in malicious vs legitimate email (top and bottom of the ranking).",
  ["Indicator", "Measure", "Malicious", "Legitimate", "Lift"],
  [...D.lift.slice(0, 9), ...D.lift.slice(-5)].map((r) => [r[0], r[1], Number(r[2]).toFixed(2), Number(r[3]).toFixed(2), Number(r[4]).toFixed(2) + "×"]),
  [3.6, 1.4, 1.1, 1.1, 0.9], { numeric: [2, 3, 4], highlight: (r) => parseFloat(r[4]) < 1 }));
C.push(P("Strong malicious signals include pharma/adult vocabulary (33.6×), generic greetings such as \"Dear customer\" (20.8×), ALL-CAPS subjects (17.3×), '@' inside a URL (8.7×) and raw-IP links (6.7×). Reply-chain subjects (RE:/FW:, 0.10×) and work vocabulary (0.28×) are strong **legitimate** signals. Two LLM suggestions were **rejected by the data**: URL shorteners are ~~more~~ common in legitimate mail in this mostly pre-2010 corpus, and credential/threat language shows no lift (≈1.0×) when all corpora are pooled."));
C.push(...figure("05_indicators_by_source", 6.4, "Indicator prevalence (% of emails) per corpus and class. Real phishing (Nazario) differs sharply from bulk spam."));
C.push(callout("Finding A1: averaging hides the most dangerous threat", [
  "Broken down by corpus (Figure 3), credential/login requests appear in **52%** of Nazario phishing emails and threat/suspension language in **24%**, compared with **2–6%** and **3%** of legitimate mail. The pooled statistic is diluted because bulk spam (CEAS, Enron, SpamAssassin) makes up most of the malicious class. Any assessment that only reports pooled metrics will under-estimate credential-harvesting risk. This motivates the per-threat evaluation in Section 4.",
], "FFF4E5", "EB6834"));

C.push(H2("2.3 Threat and vulnerability identification"));
C.push(P("Each malicious email was assigned to one of eight threat categories using rule sets derived from the AI-assisted analysis (src/threats.py). Categories are checked in priority order, most damaging first. Each category was given an **inherent severity** (impact if a user falls for it) and mapped to **MITRE ATT&CK** techniques."));
C.push(...tableBlock("Threat categories among the 42,601 malicious emails, with severity and MITRE ATT&CK mapping.",
  ["Threat category", "Emails", "%", "Severity", "MITRE ATT&CK techniques"],
  D.cats.map((r) => [r[0], Number(r[1]).toLocaleString(), r[2], r[3], r[4]]),
  [2.2, 0.8, 0.6, 0.85, 4.2], { numeric: [1, 2], size: 16 }));
C.push(...figure("04_threat_categories", 5.6, "Threat categories coloured by inherent severity (labels show count, share and severity)."));
C.push(P("**Vulnerabilities exploited.** The emails exploit the following weaknesses, which the mitigations in Section 5 address one by one:"));
C.push(...B([
  "**Human: authority and trust.** Brand and role impersonation (banks, Apple, CNN, \"IT Helpdesk\", barristers, government) in credential-harvesting, 419 and malware lures.",
  "**Human: urgency and fear.** \"Your account will be suspended within 24 hours\" pushes users to act before verifying; urgency language appears in 59% of 419 letters and 24% of Nazario phishing.",
  "**Human: greed and curiosity.** Prizes, inheritances, investments and sensational news headlines (the CNN campaign).",
  "**Technical: no sender authentication.** Display-name spoofing and look-alike domains work wherever SPF, DKIM and DMARC are not enforced.",
  "**Technical: link and content obfuscation.** Raw-IP links, '@' tricks, risky TLDs, and deliberately broken words (\"viag @ ra\", \"Pe vbz nis\") that defeat keyword filters.",
  "**Process: single-layer filtering.** Section 4 shows that a single classifier can be evaded or can fail on new attack styles, so defence in depth and a reporting workflow are needed.",
]));

C.push(H2("2.4 AI-assisted analysis (LLM and unsupervised learning)"));
C.push(P("LLMs were used in two distinct, documented roles (full prompts and validation steps in docs/LLM_ASSISTED_ANALYSIS.md):"));
C.push(...tableBlock("How AI/LLMs were used and how each output was validated.",
  ["Task", "LLM contribution", "Validation against data"],
  [
    ["Threat-intelligence extraction", "Reviewed random samples from all six corpora; proposed the threat taxonomy and social-engineering tactics", "Taxonomy encoded as rules; category distribution and per-corpus cross-tab checked (Table 3)"],
    ["Feature discovery", "Proposed 26 security indicators and the keyword lexicons", "Lift analysis (Table 2, Figure 3); two suggestions rejected"],
    ["Data-quality review", "Spotted the pre-tokenised Enron URLs", "URL-repair function written and unit-tested"],
    ["Campaign labelling", "Named the K-Means clusters from their top terms and samples", "Cross-checked against contemporary security reports; cluster–category purity (Table 5)"],
    ["Risk interpretation", "Drafted ATT&CK mapping, severity and IR playbooks", "Checked by the group against ATT&CK, NIST SP 800-61r3 and Philippine law"],
    ["Run-time analyst (app)", "Gemini/OpenAI/Claude explains a single email in plain language", "Advisory only; disagreement with the ML model is flagged for human review"],
  ], [1.8, 3.6, 3.6], { size: 16 }));
C.push(P("**Unsupervised campaign discovery.** K-Means (k = 10) was run on TF-IDF vectors of the malicious emails only, without using any labels. Table 5 lists the clusters, their top terms, the dominant rule-based category and how pure that cluster is."));
C.push(...tableBlock("Unsupervised campaign clusters (malicious emails only) and agreement with the threat taxonomy.",
  ["#", "Size", "Top terms", "Dominant category", "Purity", "Main corpus"],
  D.clusters.map((r) => [r[0], Number(r[1]).toLocaleString(), r[2].split(", ").slice(0, 8).join(", "), r[3], r[4] + "%", r[5]]),
  [0.35, 0.7, 4.0, 2.1, 0.75, 1.2], { numeric: [1, 4], size: 15 }));
C.push(callout("Finding A2: the LLM identified a real 2008 malware campaign", [
  "Four clusters (≈4,975 emails, all from CEAS-08) shared the terms ~~cnn, alerts, custom, daily, videos, stories~~. The LLM recognised them as the **August 2008 fake \"CNN.com Daily Top 10\" and \"CNN Alerts: My Custom Alert\" campaign**: brand-impersonating emails whose links led to a fake Flash Player download (malware). Contemporary reports from Trend Micro, the SANS Internet Storm Center and Sophos (August 2008) confirm the campaign; MX Logic counted more than 160 million such messages in 48 hours.",
  "The first version of the keyword rules had filed all of them as harmless bulk spam (Low severity). After the rules were corrected, three of the four clusters are 100% consistent with **Malware Delivery Lure** (Critical). Without the AI-assisted review, the assessment would have under-rated a Critical threat.",
]));

C.push(H2("2.5 Validation of findings"));
C.push(P("Findings were cross-checked in four independent ways: (1) **statistical validation**: every indicator's lift was measured on all 81,837 emails; (2) **method triangulation**: rule categories were compared with unsupervised clusters built without the rules; (3) **external validation**: the CNN campaign was confirmed in 2008 security reports; and (4) **manual review of samples**. Table 6 shows one representative, redacted example per category with the evidence terms that triggered the rule."));
C.push(...tableBlock("Representative samples per threat category (e-mail addresses and numbers redacted).",
  ["Corpus", "Category", "Subject line", "Evidence terms"],
  D.val.map((r) => [r[0], r[1], r[2], r[3] || "(no specific rule; default category)"]),
  [1.2, 2.0, 3.6, 2.6], { size: 15 }));
C.push(P("The manual review also showed the limits of keyword rules. The categoriser is a heuristic for ~~interpreting~~ detections (ranking severity and choosing a playbook), not the detector itself. Its occasional mistakes (for example, generic spam that mentions \"confirm your\") are why the ML model, not the rules, makes the malicious/legitimate decision."));

// ---------- 3 Model development ----------
C.push(H1("3  AI/ML Model Development"));
C.push(H2("3.1 System architecture"));
C.push(P("Phishing Hook has an offline pipeline that analyses data and trains and evaluates models, and an online analyser that applies the saved models to new emails through a Flask web application (Figure 5)."));
C.push(...figure("00_architecture", 6.5, "Phishing Hook architecture: offline analysis/training pipeline and online layered analyser."));
C.push(H2("3.2 Pre-processing and feature engineering"));
C.push(...B([
  "**Text normalisation:** subject and body are joined (body truncated to 4,000 characters), split URLs are repaired, and URLs, e-mail addresses, money amounts and numbers are replaced by the tokens urltoken, emailtoken, moneytoken and numtoken. The model therefore learns behaviour (\"contains a link next to a number\") instead of memorising specific domains, which also reduces corpus fingerprinting.",
  "**Word TF-IDF:** unigrams and bigrams, up to 100,000 terms, minimum document frequency 3, sublinear term frequency.",
  "**Security indicators:** the 26 validated indicators (Section 2.2), log-transformed and standardised, appended to the TF-IDF vector. They give the model explicit, explainable security knowledge (for example, a raw-IP link) that word counts alone represent poorly.",
  "**No header features in the model:** sender data are missing for two corpora and would leak corpus identity. Sender checks (display-name spoofing, free-mail sender posing as an organisation, link domain ≠ sender domain) are applied as separate rule-based red flags in the application.",
]));
C.push(H2("3.3 Model selection and justification"));
C.push(...tableBlock("Candidate algorithms and the reason each was included.",
  ["Model", "Type", "Why it was considered"],
  [
    ["Multinomial Naive Bayes (word TF-IDF)", "Supervised", "Classic spam-filter baseline; fast and well understood"],
    ["Logistic Regression (word TF-IDF)", "Supervised", "Strong linear text model with calibrated probabilities"],
    ["Linear SVM (word TF-IDF)", "Supervised", "Max-margin text classifier, often the most accurate linear model"],
    ["Random Forest (26 indicators only)", "Supervised", "Tests how far the interpretable indicators alone can go"],
    ["**Phishing Hook LR (word TF-IDF + indicators)**", "Supervised (hybrid features)", "**Final:** accuracy + probabilities for risk tiers + explanations at token and indicator level"],
    ["Isolation Forest (indicators, legit mail only)", "Unsupervised", "Anomaly score that needs no attack labels (zero-day style)"],
    ["LR + character n-grams (rejected)", "Supervised", "Expected to resist obfuscation; tested and rejected (Table 8)"],
  ], [3.2, 1.6, 4.2], { size: 16 }));
C.push(P("Before the final training run, six architectures were compared on a common split for accuracy, robustness to two evasion attacks and training cost (experiments/select_architecture.py):"));
C.push(...tableBlock("Architecture selection experiment (test F1 and recall on 2,000 attacked phishing emails).",
  ["Architecture", "Train (s)", "Test F1", "Recall clean", "Recall obfuscated", "Recall padded"],
  D.sel.map((r) => [r[0], r[1], f4(r[2]), f4(r[3]), f4(r[4]), f4(r[5])]),
  [3.6, 0.9, 0.9, 1.0, 1.15, 1.0], { numeric: [1, 2, 3, 4, 5], size: 16, highlight: (r) => r[0].includes("chosen") }));
C.push(P("**Justification of the final choice.** Linear SVM had the highest raw F1, but it outputs no probabilities, which the four-level risk tiers need, and it was the least robust to padding attacks (53.7%). Character n-grams added no accuracy or robustness and took five times longer to train. Adding the security indicators to Logistic Regression gave the best padding robustness of the text models (65.0% vs 57.4%) at almost the same accuracy, while keeping every decision explainable. Phishing Hook LR therefore offers the best balance of **accuracy, risk-scoring ability, robustness and interpretability** for a security tool."));
C.push(H2("3.4 Implementation and tools"));
C.push(P("The system is written in Python 3 with scikit-learn (Pipelines, ColumnTransformer, TF-IDF, classifiers, metrics), pandas, NumPy, matplotlib, joblib and Flask. Every preprocessing step lives inside a scikit-learn Pipeline, so the exact same transformations run at training and prediction time (no train/serve skew). The random seed is fixed (42) and the full pipeline is reproduced with two commands (Appendix A). The code is organised as modules with docstrings (Appendix B): data loading, features, threat taxonomy, analysis, models, training/evaluation, prediction, LLM assistant and the web app."));
C.push(P("**Training protocol.** Stratified 80/20 split (stratified by corpus and label: 65,469 training and 16,368 test emails). All tuning (5-fold stratified cross-validation and the choice of decision threshold, 0.53, which maximises out-of-fold F1) used the training set only. The test set was used once, for final reporting."));

// ---------- 4 Evaluation ----------
C.push(H1("4  Model Evaluation and Interpretation"));
C.push(H2("4.1 Metrics and their security meaning"));
C.push(...tableBlock("Evaluation metrics and why they matter for email security.",
  ["Metric", "Definition", "Security interpretation"],
  [
    ["Recall (detection rate)", "TP / (TP + FN)", "Share of attacks caught. Each miss is an attack reaching a user's inbox."],
    ["False-positive rate", "FP / (FP + TN)", "Share of legitimate mail wrongly flagged: lost business mail, alert fatigue, users ignoring warnings."],
    ["Precision", "TP / (TP + FP)", "How trustworthy an alert is, which drives SOC workload."],
    ["F1-score", "Harmonic mean of precision and recall", "Single balanced score for model comparison."],
    ["ROC-AUC / PR-AUC", "Ranking quality over all thresholds", "Whether risk scores order emails correctly, which risk tiers depend on."],
    ["Anomaly score", "Isolation Forest path length", "How unusual an email is compared with normal mail (no labels needed)."],
  ], [1.9, 2.4, 4.7], { size: 16 }));
C.push(H2("4.2 Results"));
C.push(...tableBlock("5-fold cross-validation on the training set (mean ± standard deviation).",
  ["Model", "F1", "ROC-AUC", "Precision", "Recall"],
  D.cv.map((r) => [r[0], `${f4(r[1])} ± ${f4(r[2])}`, f4(r[3]), f4(r[4]), f4(r[5])]),
  [3.9, 1.6, 1.0, 1.0, 1.0], { numeric: [1, 2, 3, 4], size: 16 }));
C.push(...tableBlock("Performance on the held-out test set (16,368 emails, used once).",
  ["Model", "Acc.", "Prec.", "Recall", "F1", "ROC-AUC", "FPR", "FNR"],
  D.test.map((r) => [r[0], f4(r[1]), f4(r[2]), f4(r[3]), f4(r[4]), f4(r[5]), pct(r[6], 2), pct(r[7], 2)]),
  [3.4, 0.8, 0.8, 0.8, 0.8, 0.9, 0.8, 0.8], { numeric: [1, 2, 3, 4, 5, 6, 7], size: 15, highlight: (r) => r[0].startsWith("Phishing Hook") }));
C.push(P(`The final model detected **8,446 of 8,521 malicious emails (${pct(FM.recall, 2)})** and wrongly flagged **86 of 7,847 legitimate emails (${pct(FM.fpr, 2)})**. Cross-validation scores have very small standard deviations (≤ 0.002), and the test results agree with them, so the results are stable rather than lucky. The three linear text models are statistically very close. Naive Bayes is conservative (lowest FPR, 0.74%, but misses 4.4% of attacks). The indicators-only Random Forest reaches F1 0.953 from just 26 human-readable features, which shows that the indicators carry real signal, but text features are needed for state-of-the-art accuracy.`));
C.push(...figure("06_model_errors", 5.8, "Errors per 1,000 emails on the test set: false alarms (blue) and missed attacks (orange)."));
C.push(...figure("07_roc_pr_curves", 6.5, "ROC (log-scaled false-positive axis) and precision–recall curves of all models."));
C.push(...figure("08_confusion_matrix", 3.0, "Confusion matrix of the final model on the test set."));

C.push(H2("4.3 Risk classification and per-threat results"));
C.push(P("The phishing probability is mapped to four risk tiers, each with an incident-response action: **LOW** (< 0.30, deliver), **MEDIUM** (0.30–0.60, deliver with a warning banner and links disabled), **HIGH** (0.60–0.90, quarantine for analyst review) and **CRITICAL** (≥ 0.90, block, alert the SOC and search mailboxes for the campaign). In the application, two or more high-severity technical red flags raise the tier by one level."));
C.push(...figure("11_risk_tiers", 5.8, "Risk-tier assignment by actual class on the test set."));
C.push(P("Only 14 of 7,847 legitimate emails (0.18%) reached CRITICAL, so blocking is reserved for near-certain cases, and only 28 of 8,521 malicious emails (0.33%) were scored LOW. The intermediate tiers act as a buffer that routes uncertain cases to human review instead of making hard mistakes."));
C.push(...figure("09_threshold_tradeoff", 5.6, "Precision, recall and 1 – FPR against the decision threshold, with the risk-tier boundaries."));
C.push(...figure("10_detection_by_category", 5.6, "Detection rate per threat category on the test set (axis starts at 80%)."));
C.push(callout("Finding C1: the most dangerous category is detected least well", [
  "Detection is above 99.5% for pharma, 419 fraud, malware lures and counterfeit spam, but **lowest for Credential Harvesting (97.4%)**, the category with the highest impact. Per corpus, recall on real Nazario phishing is 95.5% compared with 99.9% on CEAS-08. Credential phishing imitates genuine service notifications, so it is closer to legitimate mail. It is also under-represented in training (≈1,800 of 42,601 malicious emails).",
], "FFF4E5", "EB6834"));

C.push(H2("4.4 Generalisation: leave-one-corpus-out"));
C.push(P("A random split places emails from the same corpus in both the training and test sets, so it cannot show how the model behaves on a ~~new kind~~ of mail. In this test the model was trained on five corpora and tested on the sixth, which simulates deployment in a different organisation or against a new campaign."));
const lp = D.loco.filter((r) => r[0].startsWith("Phishing Hook")), ln = D.loco.filter((r) => r[0].startsWith("Naive"));
C.push(...tableBlock("Leave-one-corpus-out results (recall and false-positive rate on the unseen corpus).",
  ["Held-out corpus", "Emails", "Phishing Hook recall", "Phishing Hook FPR", "Naive Bayes recall", "Naive Bayes FPR"],
  lp.map((r, i) => [r[1], Number(r[2]).toLocaleString(), pct(r[3]), r[4] < 0 ? "n/a (no ham)" : pct(r[4]), pct(ln[i][3]), ln[i][4] < 0 ? "n/a (no ham)" : pct(ln[i][4])]),
  [1.8, 1.0, 1.4, 1.4, 1.4, 1.4], { numeric: [1, 2, 3, 4, 5], size: 16, highlight: (r) => r[0] === "Nazario" }));
C.push(...figure("12_cross_corpus_generalisation", 6.5, "Recall and false-positive rate when an entire corpus is held out."));
C.push(callout("Finding C2: in-distribution accuracy over-states real-world protection", [
  "On unseen mixed corpora, recall drops to **83–96%** and false positives rise to **5–18%**. Most importantly, when the Nazario credential-phishing corpus is held out, **only 50.8% of real phishing is detected**. Naive Bayes manages only 34.7%. The model has learned a lot about ~~spam~~ and comparatively little about targeted credential phishing.",
  "Interpretation for the organisation: the ML model should not be the only control against credential phishing. It needs to be retrained with locally reported phishing and combined with MFA, sender authentication and user reporting (Section 5).",
], "FDECEA", "D03B3B"));

C.push(H2("4.5 Adversarial robustness"));
C.push(P("Attackers actively try to evade filters. Two realistic evasion attacks were applied to 2,000 malicious test emails: **keyword obfuscation** (symbols inserted inside words, e.g. \"ver.ify\") and **good-word padding** (one or three paragraphs of genuine business email appended after the malicious text). Two defences were evaluated:"));
C.push(...B([
  "**Paragraph-level warning layer (deployed):** each paragraph is also scored on its own. If any paragraph scores ≥ 0.90 while the whole email does not, the email is raised to at least MEDIUM (warning banner, links disabled). It never blocks mail on its own.",
  "**Adversarial training (evaluated alternative):** 25% of training phishing emails were duplicated with benign padding, so the model learns that padding does not cancel a malicious payload.",
]));
const rb = D.rob, rf = D.robfpr;
C.push(...tableBlock("Detection rate under evasion attacks and false-positive cost on 3,000 clean legitimate emails.",
  ["Scenario", "Phishing Hook (blocking)", "+ paragraph warning layer", "Adversarially trained"],
  [...rb.map((r) => [r[0], pct(r[1]), pct(r[2]), pct(r[3])]), ["**False alarms on clean mail**", pct(rf[1]), pct(rf[2]), pct(rf[3])]],
  [2.6, 1.8, 2.2, 1.8], { numeric: [1, 2, 3], size: 16 }));
C.push(...figure("13_robustness", 6.5, "Robustness to evasion attacks (left) and the false-alarm cost of each defence (right)."));
C.push(P("Obfuscation does not hurt the model: broken words become rare tokens that are themselves typical of spam. **Padding is very effective, though**: one paragraph cuts detection to 62.9% and three paragraphs to 25.9%, because benign words outweigh the malicious ones in a linear model. The paragraph layer restores detection to about 95% at the cost of warning banners on about 3% more legitimate mail. Adversarial training is cheaper in false alarms (1.7%) but weaker against heavy padding (78.2%). Phishing Hook therefore deploys the warning layer and keeps adversarial training as a configurable option (ADVERSARIAL_TRAINING in src/config.py). Warnings are less disruptive than blocking, and the trade-off is visible and adjustable."));

C.push(H2("4.6 Unsupervised anomaly detection"));
const AD = M.anomaly_detector;
C.push(P(`An Isolation Forest was trained on the security indicators of **legitimate mail only**, so it needs no attack labels and could in principle notice new attack styles. It reaches ROC-AUC **${AD.roc_auc.toFixed(3)}**. Flagging the 5% most unusual emails relative to normal mail catches ${pct(AD.recall_at_5pct_legit_flag)} of malicious mail at a ${pct(AD.fpr_at_5pct_legit_flag)} false-positive rate. That is far weaker than the supervised model, which is expected because much spam looks structurally normal. In Phishing Hook the anomaly score is therefore shown as **supporting evidence** (\"how unusual is this email?\") and not used as a decision-maker. This is an honest negative result: label-free detection alone is not sufficient for email.`));
C.push(...figure("14_anomaly_scores", 5.4, "Isolation Forest anomaly scores for legitimate and malicious test emails."));

C.push(H2("4.7 Explainability: what did the model learn?"));
C.push(P("Because the final model is linear, every decision can be broken down into contributions (TF-IDF weight × coefficient). The web application shows the top contributing words and indicators for each email. Globally (Figure 15), the strongest phishing evidence includes second-person persuasion (\"your\", \"you\", \"our\"), links next to numbers, \"account\", \"remove\" (unsubscribe text) and spam vocabulary (\"watch\", \"love\", \"men\")."));
C.push(...figure("15_top_model_features", 6.5, "Global model coefficients: strongest phishing and legitimate evidence."));
C.push(callout("Finding C3: shortcut learning is visible in the explanations", [
  "Several of the strongest ~~legitimate~~ features are **corpus artefacts**: \"enron\", \"vince\", \"louise\", \"opensuse\", \"bush\", \"university\". These are names and topics specific to the legitimate mailboxes, not real signs of safety. The model is partly recognising ~~where~~ an email comes from, which explains the generalisation gap in Section 4.4. An attacker who knew this could add such words to an email (a targeted version of the padding attack). Recommended fixes: train on the organisation's own mail, remove corpus-specific names, and monitor the drift in the top coefficients after each retraining.",
], "FDECEA", "D03B3B"));
C.push(...figure("16_rf_indicator_importance", 4.8, "Random Forest importance of the 26 security indicators."));

C.push(H2("4.8 Strengths and limitations"));
C.push(...tableBlock("Strengths and limitations of the system.",
  ["Strengths", "Limitations"],
  [
    ["High, stable accuracy (test F1 0.9906; CV std ≤ 0.001) on a large public benchmark", "Historical data (mostly ≤ 2008); modern lures (QR codes, OAuth consent, AI-written text) are absent"],
    ["Calibrated probabilities drive four actionable risk tiers", "Malicious class mixes spam with phishing; credential phishing is only ≈4% of it"],
    ["Explainable at email level (tokens + indicators) and globally", "Shortcut learning on corpus artefacts; weak transfer to unseen phishing (50.8%)"],
    ["Layered defence against padding attacks (95% detection)", "Warning layer adds ≈3% banner false positives"],
    ["Threat taxonomy, ATT&CK mapping and playbooks give security context", "Keyword taxonomy is heuristic and can mislabel categories"],
    ["Fast (2 MB model, milliseconds per email), runs offline; LLM is optional and privacy-preserving", "No attachment, URL-reputation or header-authentication analysis; English only"],
  ], [4.5, 4.5], { size: 16 }));
C.push(H2("4.9 Practical applicability"));
C.push(P("In a real deployment, Phishing Hook would sit after the mail gateway's SPF/DKIM/DMARC and anti-malware checks, as an additional content-analysis layer: CRITICAL mail is blocked, HIGH mail is quarantined for an analyst, MEDIUM mail gets a warning banner, and every \"Report phishing\" click from users is fed back as new training data. For an institution such as a college, the most realistic first use is a **triage assistant for the IT office**: staff paste or forward suspicious emails and receive a verdict, red flags, an ATT&CK reference, a plain-language explanation (optionally from the LLM) and the playbook steps. The evaluation shows that it should complement, not replace, authentication controls and user awareness."));

// ---------- 5 Mitigation ----------
C.push(H1("5  Mitigation and Security Recommendations"));
C.push(P("Each recommendation below responds to a specific finding from Sections 2 and 4 and is aligned with NIST CSF 2.0 functions, CIS Critical Security Controls v8.1, MITRE ATT&CK mitigations and NIST SP 800-61r3 incident-response guidance."));
C.push(...tableBlock("Mitigation matrix: findings, controls and framework alignment.",
  ["Finding / vulnerability", "Mitigation", "Alignment", "Priority"],
  [
    ["Credential harvesting: highest impact, lowest detection (97.4%; 50.8% unseen)", "Enforce MFA (phishing-resistant where possible) on email, LMS and SIS; block look-alike domains; password-reset and session-revocation playbook", "CSF PR.AA · CIS 6.3–6.5 · ATT&CK M1032", "Critical"],
    ["Spoofed brands and display names (CNN, banks, IT Helpdesk)", "Publish and enforce SPF, DKIM and DMARC (p=reject); external-sender banner; flag display-name/brand mismatch", "CSF PR.PS · CIS 9.5 · ATT&CK M1054", "Critical"],
    ["Malware delivery lures (11.1% of malicious mail)", "Strip or sandbox risky attachments (.exe, .scr, .js, macros); URL rewriting and time-of-click scanning; EDR on endpoints", "CIS 9.6, 10 · ATT&CK M1049, M1021, M1031", "High"],
    ["Human vulnerabilities: urgency, authority, greed", "Phishing-awareness training using real examples from this analysis; quarterly simulations; one-click \"Report phishing\" button", "CSF PR.AT · CIS 14 · ATT&CK M1017", "High"],
    ["ML evasion by padding (recall 25.9%)", "Keep the paragraph-level warning layer; retrain with adversarial examples each semester; never rely on one classifier", "NIST AI 100-2 (adversarial ML)", "High"],
    ["Generalisation gap and shortcut learning", "Retrain on local, labelled mail (user reports + analyst decisions); remove corpus artefacts; monitor recall/FPR monthly", "CSF ID.IM, DE.CM", "High"],
    ["Advance-fee and financial scams", "Verify any payment-detail change through a known phone number (BEC control); report fraud to the bank and PNP-ACG / NBI-CCD", "RA 12010 · RA 10175", "Medium"],
    ["LLM assistant as an attack surface", "PII redaction, prompt-injection guard, human-in-the-loop, API keys outside code", "OWASP LLM Top 10 (LLM01, LLM02) · RA 10173", "Medium"],
  ], [2.6, 3.6, 2.0, 0.8], { size: 15 }));
C.push(H2("5.1 Phishing incident-response playbook (NIST SP 800-61r3 / CSF 2.0)"));
C.push(P("SP 800-61r3 (April 2025) organises incident response around the six CSF 2.0 functions. The Phishing Hook playbook follows that structure:"));
C.push(...tableBlock("Phishing incident-response playbook mapped to CSF 2.0 functions.",
  ["CSF 2.0 function", "Actions for a phishing incident"],
  [
    ["Govern (GV)", "Approve an email-security and acceptable-use policy; assign an incident owner (IT office) and a Data Protection Officer contact; define when an incident is reportable to the National Privacy Commission (RA 10173)."],
    ["Identify (ID)", "Inventory email-facing assets and high-risk users (finance, registrar, administrators); review this report's threat categories each semester."],
    ["Protect (PR)", "MFA, SPF/DKIM/DMARC, attachment and URL controls, awareness training, least-privilege mailboxes."],
    ["Detect (DE)", "Phishing Hook risk tiers and red flags; user reports; gateway alerts; monitoring of impossible-travel logins after a CRITICAL email."],
    ["Respond (RS)", "Triage with Phishing Hook and the LLM explanation → contain (block sender/URL, purge the campaign from all mailboxes) → if credentials were entered, reset passwords and revoke sessions → if an attachment was opened, isolate the host → preserve evidence (headers, URLs, hashes) → notify affected users, the DPO and, for financial fraud, the bank and PNP-ACG / NBI."],
    ["Recover (RC)", "Restore accounts and devices; confirm no persistence; lessons learned; add the incident's emails to the retraining set; update the playbook."],
  ], [1.6, 7.4], { size: 16 }));
C.push(H2("5.2 Recommendations for the ML system itself"));
C.push(...B([
  "**Data governance:** build a local, privacy-reviewed dataset from user-reported emails and analyst decisions; collect more credential-phishing and current (2024–2026) lures, including Filipino/Taglish scams (GCash, bank OTP, delivery fees).",
  "**Model lifecycle:** retrain each semester; track recall per threat category, FPR and the top coefficients; roll back if metrics degrade (model drift monitoring).",
  "**Human oversight:** HIGH-tier quarantine and LLM disagreements always go to a person; log every decision for audit.",
  "**Security of the tool:** run the web app on an internal network only, behind authentication; keep API keys in environment variables; never send unredacted mail to external LLMs.",
]));

// ---------- 6 Ethics ----------
C.push(H1("6  Ethical Considerations and AI-Use Statement"));
C.push(H2("6.1 Data ethics and privacy"));
C.push(...B([
  "The dataset is public and was published for phishing research (Al-Subaiey et al., 2024). It is used only for academic purposes and is not redistributed in this report.",
  "Example emails shown in this report and in the notebook have e-mail addresses and phone numbers redacted. The legitimate emails come from public research corpora (e.g. the Enron corpus released during a public investigation), but they still contain personal information, so the group avoided quoting personal content.",
  "The LLM assistant applies data minimisation (Data Privacy Act of 2012, proportionality principle): addresses, phone/account numbers and URL paths are removed before any text leaves the computer, and the user can see exactly what is sent.",
  "Automated decisions can harm legitimate senders (false positives). The design therefore blocks only at very high confidence (CRITICAL) and routes uncertain cases to people.",
]));
C.push(H2("6.2 AI-use statement"));
C.push(P("In line with academic-integrity expectations, the group discloses the following use of AI:"));
C.push(...B([
  "**Claude (Anthropic)** was used as a research and engineering assistant: reviewing sampled emails to propose the threat taxonomy and indicator lexicons, labelling unsupervised clusters, spotting the Enron URL defect, scaffolding code and drafting parts of the documentation. All AI suggestions were validated against the data (Sections 2.2–2.5), and two suggestions were rejected because the data did not support them.",
  "**All reported numbers were produced by code** in this project and can be regenerated with the commands in Appendix A. No metric was produced or estimated by an LLM.",
  "The **run-time LLM analyst** (Gemini, OpenAI or Claude, chosen by the user) is advisory only and its outputs are labelled as AI-generated in the interface.",
  "The group members reviewed, tested and are able to explain every part of the system for the oral presentation.",
]));

// ---------- 7 Conclusion ----------
C.push(H1("7  Conclusion and Future Work"));
C.push(P(`Phishing Hook shows how AI and ML can support a structured email vulnerability assessment from end to end: data understanding, AI-assisted threat discovery, an accurate and explainable detection model (test F1 ${f4(FM.f1)}, ROC-AUC ${f4(FM.roc_auc)}), risk tiers tied to concrete response actions, and a usable application with an optional, privacy-preserving LLM analyst.`));
C.push(P("The critical evaluation is as important as the headline accuracy. It showed that pooled statistics hide credential-harvesting risk, that the model partly relies on corpus artefacts, that it detects only half of unseen real phishing, and that simple padding can evade it. The deployed paragraph-level defence largely fixes the padding problem. The other issues are addressed by the layered mitigation plan: authentication (SPF/DKIM/DMARC, MFA), user awareness and reporting, continuous retraining on local data, and an incident-response process aligned with NIST CSF 2.0 / SP 800-61r3 and Philippine law."));
C.push(H2("Future work"));
C.push(...B([
  "Add header-authentication results, URL reputation and attachment sandbox verdicts as model inputs.",
  "Collect a modern, multilingual dataset (English, Filipino/Taglish, Cebuano) including SMS and messaging-app scams.",
  "Compare with fine-tuned transformer models (e.g. DistilBERT) and with zero-shot LLM classification for cost and robustness.",
  "Deploy as an Outlook/Gmail add-in with a \"Report phishing\" button feeding an active-learning loop.",
]));

// ---------- References ----------
C.push(H1("References"));
[
  "Al-Subaiey, A., Al-Thani, M., Alam, N. A., Antora, K. F., Khandakar, A., & Zaman, S. A. U. (2024). Novel interpretable and robust web-based AI platform for phishing email detection. Computers and Electrical Engineering, 109625. https://doi.org/10.1016/j.compeleceng.2024.109625 (preprint: arXiv:2405.11619).",
  "Nelson, A., Rekhi, S., Souppaya, M., & Scarfone, K. (2025). Incident response recommendations and considerations for cybersecurity risk management: A CSF 2.0 community profile (NIST SP 800-61r3). National Institute of Standards and Technology. https://doi.org/10.6028/NIST.SP.800-61r3",
  "National Institute of Standards and Technology. (2024). The NIST Cybersecurity Framework (CSF) 2.0 (NIST CSWP 29). https://doi.org/10.6028/NIST.CSWP.29",
  "National Institute of Standards and Technology. (2025). Adversarial machine learning: A taxonomy and terminology of attacks and mitigations (NIST AI 100-2 E2025).",
  "MITRE. (n.d.). ATT&CK technique T1566: Phishing; T1598: Phishing for Information; T1204: User Execution. https://attack.mitre.org/techniques/T1566/",
  "Center for Internet Security. (2024). CIS Critical Security Controls, Version 8.1.",
  "OWASP Foundation. (2025). OWASP Top 10 for Large Language Model Applications (LLM01: Prompt Injection; LLM02: Sensitive Information Disclosure). https://genai.owasp.org/",
  "Republic of the Philippines. (2012). Republic Act No. 10173: Data Privacy Act of 2012.",
  "Republic of the Philippines. (2012). Republic Act No. 10175: Cybercrime Prevention Act of 2012.",
  "Republic of the Philippines. (2024). Republic Act No. 12010: Anti-Financial Account Scamming Act (AFASA). https://lawphil.net/statutes/repacts/ra2024/ra_12010_2024.html",
  "Pedregosa, F., et al. (2011). Scikit-learn: Machine learning in Python. Journal of Machine Learning Research, 12, 2825–2830.",
  "Liu, F. T., Ting, K. M., & Zhou, Z.-H. (2008). Isolation forest. Proceedings of the 8th IEEE International Conference on Data Mining, 413–422.",
  "SANS Internet Storm Center. (2008, August). Fake \"CNN.com Daily Top 10\" and \"CNN Alerts: My Custom Alert\" spam (ISC diaries 4828, 4841). https://isc.sans.edu/diary/4828",
  "Prince, B. (2008, August 14). Security firms warn of hackers spoofing CNN, MSNBC news alerts. eWeek. https://www.eweek.com/security/security-firms-warn-of-hackers-spoofing-cnn-msnbc-news-alerts/",
].forEach((r) => C.push(new Paragraph({ spacing: { after: 100, line: 264 }, indent: { left: 540, hanging: 540 }, children: runs(r, { size: 19 }) })));

// ---------- Appendices ----------
C.push(H1("Appendix A – How to Run the System"));
C.push(...tableBlock("Commands (Windows; run inside the FINAL PROJECT ML folder).",
  ["Step", "Command / action", "Result"],
  [
    ["1. Setup (once)", "Double-click setup_windows.bat (or: python -m venv .venv, then pip install -r requirements.txt)", "Virtual environment with scikit-learn, pandas, Flask"],
    ["2. Demo app", "Double-click run_app.bat (or: python app\\app.py)", "Opens http://127.0.0.1:5000 with the analyzer and model report"],
    ["3. LLM analyst (optional)", "In the app: LLM settings → choose provider → paste API key (free Gemini key at aistudio.google.com/apikey)", "\"Ask AI analyst\" returns a redacted, plain-language analysis"],
    ["4. Notebook", "pip install notebook, then jupyter notebook notebooks\\PhishGuard_Analysis.ipynb", "Executed walkthrough of every result"],
    ["5. Full rebuild (optional)", "retrain_model.bat (or: python -m src.threat_analysis, then python -m src.train)", "Downloads the dataset with git, regenerates all tables, figures and models (≈30 min)"],
  ], [1.6, 4.4, 3.0], { size: 16 }));
C.push(H1n("Appendix B – Project Structure"));
C.push(...tableBlock("Main files and their purpose.",
  ["Path", "Purpose"],
  [
    ["src/config.py", "Paths, random seed, risk tiers, defence settings"],
    ["src/data_loader.py", "Download, merge, clean and de-duplicate the six corpora"],
    ["src/features.py", "Text normalisation, URL repair, 26 security indicators"],
    ["src/threats.py", "Threat taxonomy, severity, MITRE ATT&CK mapping, IR playbooks"],
    ["src/threat_analysis.py", "Part A: EDA, indicator validation, categories, clustering"],
    ["src/models.py · src/train.py", "Part B/C: model definitions, CV, test evaluation, LOCO, robustness, anomaly, explainability"],
    ["src/predict.py", "Phishing Hook analyzer used by the app (verdict, tier, flags, explanations, paragraph scan)"],
    ["src/llm_explainer.py", "LLM analyst (Gemini/OpenAI/Claude) with redaction and injection guard"],
    ["app/", "Flask web app (app.py, templates, static, demo samples)"],
    ["notebooks/PhishGuard_Analysis.ipynb", "Executed notebook with all results"],
    ["experiments/", "Model-selection and defence experiments"],
    ["reports/figures · reports/tables · reports/metrics.json", "All generated figures, result tables and metrics"],
    ["docs/LLM_ASSISTED_ANALYSIS.md", "LLM prompts, outputs and validation"],
  ], [3.4, 5.6], { size: 16 }));
C.push(H1n("Appendix C – LLM System Prompt (run-time analyst)"));
const sp = fs.readFileSync(path.join(ROOT, "src/llm_explainer.py"), "utf8").match(/SYSTEM_PROMPT = """([\s\S]*?)"""/)[1];
sp.split("\n").forEach((l) => C.push(new Paragraph({ spacing: { after: 0 }, children: [new TextRun({ text: l || " ", font: "Courier New", size: 16, color: INK })] })));
C.push(gap());
C.push(H1n("Appendix D – Demo Email Results"));
const demo = JSON.parse(fs.readFileSync("/home/claude/scratch/demo_results.json", "utf8"));
C.push(...tableBlock("Phishing Hook output for the eight demo emails included in the application.",
  ["Demo email", "Verdict", "P(phish)", "Tier", "Threat category", "Flags"],
  demo.map((r) => [r.email, r.verdict, Number(r.p).toFixed(3), r.tier, r.cat, r.flags]),
  [3.0, 1.6, 0.8, 0.9, 2.2, 0.6], { numeric: [2, 5], size: 15 }));
C.push(P("The last two rows are evasion tests: the obfuscated pharma spam is still CRITICAL, and the phishing paragraph hidden among business text (whole-email score 3%) is caught by the paragraph-level warning layer and raised to MEDIUM."));

// =====================================================================
const doc = new Document({
  creator: "[GROUP NAME]", title: "Phishing Hook – IT113 Final Project", description: "AI/ML phishing detection and threat analysis",
  styles: {
    default: { document: { run: { font: FONT, size: 21, color: INK } } },
    paragraphStyles: [
      { id: "Heading1", name: "Heading 1", basedOn: "Normal", next: "Normal", quickFormat: true,
        run: { size: 32, bold: true, font: FONT, color: ACCENT }, paragraph: { spacing: { before: 240, after: 180 }, keepNext: true, outlineLevel: 0 } },
      { id: "Heading2", name: "Heading 2", basedOn: "Normal", next: "Normal", quickFormat: true,
        run: { size: 25, bold: true, font: FONT, color: INK }, paragraph: { spacing: { before: 260, after: 120 }, keepNext: true, outlineLevel: 1 } },
      { id: "Heading3", name: "Heading 3", basedOn: "Normal", next: "Normal", quickFormat: true,
        run: { size: 22, bold: true, font: FONT, color: INK }, paragraph: { spacing: { before: 200, after: 100 }, keepNext: true, outlineLevel: 2 } },
    ],
  },
  numbering: { config: [
    { reference: "bullets", levels: [{ level: 0, format: LevelFormat.BULLET, text: "•", alignment: AlignmentType.LEFT, style: { paragraph: { indent: { left: 540, hanging: 270 } } } },
                                      { level: 1, format: LevelFormat.BULLET, text: "–", alignment: AlignmentType.LEFT, style: { paragraph: { indent: { left: 1000, hanging: 270 } } } }] },
    { reference: "numbers", levels: [{ level: 0, format: LevelFormat.DECIMAL, text: "%1.", alignment: AlignmentType.LEFT, style: { paragraph: { indent: { left: 540, hanging: 300 } } } }] },
  ] },
  sections: [{
    properties: { page: { size: { width: 12240, height: 15840 }, margin: { top: 1440, right: 1440, bottom: 1300, left: 1440 } }, titlePage: true },
    headers: { default: new Header({ children: [new Paragraph({ alignment: AlignmentType.RIGHT, border: { bottom: { style: BorderStyle.SINGLE, size: 4, color: LINE, space: 4 } },
      children: [new TextRun({ text: "Phishing Hook · IT113 Final Project · [GROUP NAME]", font: FONT, size: 16, color: MUTED })] })] }),
      first: new Header({ children: [new Paragraph({ children: [] })] }) },
    footers: { default: new Footer({ children: [new Paragraph({ alignment: AlignmentType.CENTER,
      children: [new TextRun({ children: ["Page ", PageNumber.CURRENT], font: FONT, size: 16, color: MUTED })] })] }),
      first: new Footer({ children: [new Paragraph({ children: [] })] }) },
    children: C,
  }],
});
Packer.toBuffer(doc).then((buf) => { fs.writeFileSync(process.argv[2], buf); console.log("written", process.argv[2]); });
