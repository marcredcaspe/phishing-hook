# LLM-Assisted Threat Analysis: Method, Prompts and Validation

The IT113 specification asks for "use of Large Language Models (LLMs) or analytical
tools to support threat intelligence extraction, feature identification, and risk
interpretation". This project used LLMs in two separate roles. In both, the LLM
**proposed** and the data or a human **decided**.

| Role | When | LLM | Output | How it was validated |
|---|---|---|---|---|
| 1. Research assistant during development | Analysis and design phase | Claude (Anthropic), via Claude.ai | Threat taxonomy, candidate indicator lexicons, cluster labels, data-quality checks | Every suggestion was tested against the 81,837-email dataset (lift tables, cluster purity, manual sample review) |
| 2. Live "AI analyst" inside the Phishing Hook app | Run time, on demand | Gemini / OpenAI / Claude (user-selectable) | Plain-language explanation, tactics, recommended actions for one email | Advisory only. Shown next to the ML verdict, never overrides it, and flags any disagreement for manual review |

---

## Role 1: LLM as research assistant

### Step 1: Threat-intelligence extraction from samples
**Prompt (abridged):** *"Here are 5 randomly sampled malicious emails from each of the six
corpora (Nazario, Nigerian Fraud, CEAS-08, SpamAssassin, Enron, Ling) and 6 legitimate emails.
Identify the distinct attack types, the social-engineering tactics used, and observable
indicators an analyst could turn into features."*

**LLM output (summarised):**
- Attack types: credential harvesting (mailbox quota, account suspension, bank/Apple/Amex
  security alerts), advance-fee (419) fraud, pharmaceutical/adult spam, counterfeit
  software/watches, investment and loan scams (pump-and-dump, mortgage), lottery/prize
  scams, bulk marketing, bounce/back-scatter messages.
- Tactics: urgency, fear (suspension), authority/brand impersonation, greed (millions,
  prizes), generic greetings, calls to action.
- Data-quality issue spotted: **Enron text is pre-tokenised** (`http : / / www . site . com`),
  which would hide URLs from any naive URL regex.

**Validation / action taken:** a URL-repair step (`features.repair_split_urls`) was written
and unit-tested on Enron samples. The taxonomy was turned into keyword rules in
`src/threats.py`.

### Step 2: Feature (indicator) discovery
**Prompt (abridged):** *"Propose phishing indicators that can be computed from subject and
body text only (no headers, because two corpora have no sender field). Group them into
lexicons and URL-based checks."*

**LLM output:** 26 indicators: URL count, raw-IP links, URL shorteners, risky TLDs, '@' in
URL, subdomain depth, HTML markup, money amounts, eight social-engineering lexicons
(urgency, credential, threat, reward, financial, call to action, generic greeting,
pharma/adult), benign work cues, and stylometric statistics.

**Validation (`reports/tables/feature_lift.csv`, `indicators_by_source.csv`):** each indicator's
prevalence was measured in malicious vs legitimate mail.
- **Confirmed:** pharma/adult terms (lift 33.6×), generic greetings (20.8×), ALL-CAPS subject
  (17.3×), '@' in URL (8.7×), raw-IP URL (6.7×), risky TLD (4.4×). RE:/FW: subjects (0.10×)
  and work cues (0.28×) are strong *legitimate* signals.
- **Rejected or qualified:** URL shorteners appear *more* often in legitimate mail in this
  (mostly 2000-2008) corpus. The LLM's suggestion reflects modern phishing, not this data.
  Credential and threat lexicons show no lift on the *pooled* data (≈1.0×). Broken down by
  corpus, though, they appear in **52%** of Nazario credential-phishing emails against
  2–6% of legitimate mail. This led to one of the report's main findings: the composite
  "phishing" label is dominated by bulk spam, so per-threat analysis is needed.

### Step 3: Unsupervised campaign discovery and cluster labelling
K-Means (k=10) was run on TF-IDF vectors of the malicious emails only (no labels used). The
LLM was given the top terms and random samples of each cluster and asked to name the
campaign.

**Key LLM finding:** four clusters (≈5,000 emails, CEAS-08) with terms such as *cnn, alerts,
custom, daily, videos, stories* are the **August 2008 fake "CNN.com Daily Top 10" /
"CNN Alerts: My Custom Alert" campaign**. These brand-impersonation emails led to a fake
Flash Player download (malware), and the keyword rules had misfiled them as "bulk spam".
This was confirmed against contemporary reports (Trend Micro, SANS ISC, Sophos, Dark Reading,
August 2008). The rule set was corrected and the campaign moved to *Malware Delivery Lure*.
After the fix, clusters 1, 2 and 6 are 100% consistent with that category
(`reports/tables/campaign_clusters.csv`).

The LLM also pointed out **deliberate obfuscation** (`viag @ ra`, `Pe vbz nis`) in the spam.
This led to the obfuscation-robustness test in `src/train.py`.

### Step 4: Risk interpretation and mitigation mapping
The LLM was asked to map each threat category to MITRE ATT&CK techniques (T1566.001/.002,
T1598, T1204.002, T1078), give it an inherent-severity level, and draft an incident-response
playbook. The group checked every mapping against the ATT&CK knowledge base and aligned the
playbooks with NIST SP 800-61r3 / CSF 2.0 and Philippine law (RA 10173, RA 10175, RA 12010).

---

## Role 2: Live LLM analyst inside the app (`src/llm_explainer.py`)

**Security controls** (an LLM in a security tool is itself an attack surface):
1. **Data minimisation:** e-mail addresses, phone and account numbers, and URL paths are
   redacted before the email leaves the computer (Data Privacy Act of 2012, proportionality).
   The redacted prompt is shown in the UI for transparency.
2. **Prompt-injection defence** (OWASP Top 10 for LLM Applications, LLM01): the email is
   wrapped in delimiters, and the system prompt tells the model that it is untrusted
   attacker-controlled data whose instructions must never be followed.
3. **Human-in-the-loop:** the LLM is advisory. It cannot change the ML verdict or the risk
   tier. If it disagrees with the model, the UI says so and asks for manual review.
4. **Key hygiene:** API keys come from an environment variable, a git-ignored
   `llm_config.json`, or the settings dialog (memory only). They are never logged or
   written to disk by the app.

**System prompt:** see `SYSTEM_PROMPT` in `src/llm_explainer.py`. It requires a fixed JSON
schema (verdict, confidence, attack type, impersonated entity, tactics, indicators, agreement
with the model, actions, plain-language explanation).

---

## Ethical statement on AI use
- AI assistance (Claude) was used for code scaffolding, exploratory analysis, and drafting
  documentation. Every metric in the report comes from code that the group can re-run
  (`python -m src.threat_analysis`, `python -m src.train`). No numbers were produced by an LLM.
- The dataset is public and was published for phishing research (Al-Subaiey et al., 2024).
  Example emails reproduced in the report have e-mail addresses and phone numbers redacted.
- Limitations of LLM output (possible hallucination, outdated knowledge, e.g. shortener
  prevalence) are the reason every suggestion was validated against data before use.
