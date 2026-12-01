"""
Raw email (.eml) parsing and header analysis for Phishing Hook.

A pasted email only has a sender, subject and body. A real .eml file also carries the
headers that mail servers add on the way, and those headers expose many attacks that the
text alone cannot:

    * SPF / DKIM / DMARC results (Authentication-Results, Received-SPF)
    * a Reply-To or Return-Path that sends answers to a different domain than the sender
    * display-name tricks ("PayPal Security" <random@gmail.com>)
    * HTML links whose visible text shows one site while the real target is another
    * dangerous attachments (executables, scripts, macro documents, disk images, double extensions)

Everything here is rule-based and transparent: each finding is returned as a red flag with a
severity and a plain-language explanation, in the same format as the content red flags.
Only Python's standard library is used.

    from src.email_parser import parse_eml
    parsed = parse_eml(open("message.eml", "rb").read())
    parsed["subject"], parsed["body"], parsed["sender"], parsed["header_flags"], ...
"""
from __future__ import annotations

import hashlib
import html
import re
from email import policy
from email.parser import BytesParser
from email.utils import getaddresses, parseaddr
from html.parser import HTMLParser

DANGEROUS_EXT = {
    "exe", "scr", "com", "pif", "bat", "cmd", "msi", "msp", "cpl", "jar", "js", "jse", "vbs", "vbe",
    "wsf", "wsh", "ps1", "psm1", "hta", "lnk", "reg", "dll", "sys", "app", "apk", "dmg", "pkg",
}
CONTAINER_EXT = {"iso", "img", "vhd", "vhdx", "zip", "rar", "7z", "gz", "tar", "cab", "ace", "arj"}
MACRO_EXT = {"docm", "dotm", "xlsm", "xltm", "xlam", "pptm", "potm", "ppam", "sldm", "xls", "doc", "ppt", "one"}
HTML_EXT = {"htm", "html", "shtml", "svg", "xht", "xhtml"}
DOC_EXT = {"pdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx", "rtf", "txt", "csv", "jpg", "jpeg", "png", "gif"}

_DOMAIN_IN_TEXT = re.compile(r"(?:https?://)?(?:www\.)?((?:[a-z0-9\-]+\.)+[a-z]{2,})(?:[/:?#]|$)", re.I)


# ---------------------------------------------------------------------------
# HTML helpers
# ---------------------------------------------------------------------------
class _HTMLToText(HTMLParser):
    """Turns an HTML body into readable text and collects every <a href> with its visible text."""

    BLOCK = {"p", "div", "br", "tr", "li", "h1", "h2", "h3", "h4", "h5", "h6", "table", "section", "article"}

    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.parts: list[str] = []
        self.links: list[dict] = []
        self._href: str | None = None
        self._anchor_text: list[str] = []
        self._skip = 0

    def handle_starttag(self, tag, attrs):
        if tag in ("script", "style", "head", "title"):
            self._skip += 1
        if tag in self.BLOCK:
            self.parts.append("\n")
        if tag == "a":
            self._href = dict(attrs).get("href") or ""
            self._anchor_text = []

    def handle_endtag(self, tag):
        if tag in ("script", "style", "head", "title") and self._skip:
            self._skip -= 1
        if tag == "a" and self._href is not None:
            text = " ".join("".join(self._anchor_text).split())
            self.links.append({"href": self._href.strip(), "text": text})
            if self._href.strip().lower().startswith(("http://", "https://")):
                self.parts.append(f" ({self._href.strip()})")    # keep the real target visible to the model
            self._href = None
        if tag in self.BLOCK:
            self.parts.append("\n")

    def handle_data(self, data):
        if self._skip:
            return
        self.parts.append(data)
        if self._href is not None:
            self._anchor_text.append(data)

    def text(self) -> str:
        t = "".join(self.parts)
        t = re.sub(r"[ \t\r\f\v]+", " ", t)
        return re.sub(r"\n\s*\n\s*(\n\s*)+", "\n\n", t).strip()


def html_to_text(markup: str) -> tuple[str, list[dict]]:
    p = _HTMLToText()
    try:
        p.feed(markup)
        p.close()
    except Exception:  # malformed HTML: fall back to stripping tags
        return html.unescape(re.sub(r"<[^>]+>", " ", markup)), []
    return p.text(), p.links


def _host(url: str) -> str:
    m = re.match(r"^[a-z][a-z0-9+.\-]*://(?:[^@/]*@)?([^/:?#]+)", url.strip(), re.I)
    return m.group(1).lower().rstrip(".") if m else ""


def _root(domain: str) -> str:
    """Registrable part of a domain, good enough for comparisons (handles .com.ph, .co.uk ...)."""
    parts = [p for p in domain.lower().strip(".").split(".") if p]
    if len(parts) >= 3 and parts[-2] in {"co", "com", "net", "org", "gov", "edu", "ac"} and len(parts[-1]) == 2:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])


def _addr_domain(addr: str) -> str:
    _, email_addr = parseaddr(addr or "")
    return email_addr.rsplit("@", 1)[-1].lower().strip(">").strip() if "@" in email_addr else ""


# ---------------------------------------------------------------------------
# Header checks
# ---------------------------------------------------------------------------
def _auth_results(msg) -> dict:
    """Read SPF / DKIM / DMARC verdicts recorded by the receiving server."""
    out = {"spf": "none", "dkim": "none", "dmarc": "none"}
    headers = msg.get_all("Authentication-Results", []) + msg.get_all("ARC-Authentication-Results", [])
    blob = " ".join(str(h) for h in headers).lower()
    for mech in out:
        m = re.search(rf"\b{mech}\s*=\s*([a-z]+)", blob)
        if m:
            out[mech] = m.group(1)
    if out["spf"] == "none":
        rs = " ".join(str(h) for h in msg.get_all("Received-SPF", [])).lower().strip()
        m = re.match(r"([a-z]+)", rs)
        if m:
            out["spf"] = m.group(1)
    if out["dkim"] == "none" and msg.get("DKIM-Signature"):
        out["dkim"] = "present (not verified)"
    return out


def _received_chain(msg) -> list[dict]:
    hops = []
    for h in msg.get_all("Received", []) or []:
        h = " ".join(str(h).split())
        frm = re.search(r"\bfrom\s+(\S+)", h, re.I)
        by = re.search(r"\bby\s+(\S+)", h, re.I)
        ip = re.search(r"\[(\d{1,3}(?:\.\d{1,3}){3}|[0-9a-f:]+)\]", h, re.I)
        hops.append({"from": frm.group(1) if frm else "", "by": by.group(1) if by else "",
                     "ip": ip.group(1) if ip else "", "raw": h[:300]})
    return hops


def header_findings(msg, from_hdr: str, body_text: str, links: list[dict], html_blob: str = "") -> list[dict]:
    flags: list[dict] = []
    from_domain = _addr_domain(from_hdr)
    from_root = _root(from_domain) if from_domain else ""

    # 1. Email authentication results
    auth = _auth_results(msg)
    bad = [k.upper() for k in ("spf", "dkim", "dmarc") if auth[k] in ("fail", "softfail", "permerror", "temperror")]
    if bad:
        sev = "high" if "DMARC" in bad or ("SPF" in bad and "DKIM" in bad) or auth["spf"] == "fail" else "medium"
        flags.append({"severity": sev, "flag": f"Sender authentication failed ({', '.join(bad)})",
                      "detail": "The receiving server could not confirm that this message really comes from "
                                f"'{from_domain or 'the claimed sender'}'. Spoofed senders typically fail these checks.",
                      "source": "header"})
    elif all(auth[k] in ("none", "neutral") for k in ("spf", "dmarc")) and auth["dkim"] in ("none", "neutral"):
        flags.append({"severity": "low", "flag": "No sender authentication results",
                      "detail": "No SPF/DKIM/DMARC results were recorded, so the sender cannot be verified "
                                "(common in exported or forwarded copies; check the original).",
                      "source": "header"})

    # 2. Reply-To / Return-Path pointing elsewhere
    reply_to = ", ".join(a for _, a in getaddresses(msg.get_all("Reply-To", []) or []) if a)
    rt_domain = _addr_domain(reply_to) if reply_to else ""
    if rt_domain and from_root and _root(rt_domain) != from_root:
        flags.append({"severity": "high", "flag": "Reply-To goes to a different domain",
                      "detail": f"Replies would go to '{rt_domain}', not to the sender's domain '{from_domain}'. "
                                "Fraudsters use this to receive answers from victims.",
                      "source": "header"})
    rp_domain = _addr_domain(str(msg.get("Return-Path", "")))
    if rp_domain and from_root and _root(rp_domain) != from_root and not bad:
        flags.append({"severity": "low", "flag": "Return-Path differs from the sender",
                      "detail": f"Bounces go to '{rp_domain}'. Normal for mailing services, suspicious for a bank or colleague.",
                      "source": "header"})

    # 3. Display name containing an e-mail address of another domain
    display, _addr = parseaddr(from_hdr or "")
    m = re.search(r"[\w.+\-]+@([\w\-]+\.[\w.\-]+)", display or "")
    if m and from_root and _root(m.group(1)) != from_root:
        flags.append({"severity": "high", "flag": "Fake address inside the display name",
                      "detail": f"The name shows '{m.group(0)}' but the real address is '{_addr}'.",
                      "source": "header"})

    # 4. Deceptive HTML links (visible text shows one domain, link goes to another)
    deceptive = []
    for ln in links:
        href_host = _host(ln["href"])
        tm = _DOMAIN_IN_TEXT.search(ln["text"] or "")
        if href_host and tm:
            shown = tm.group(1).lower()
            if _root(shown) != _root(href_host):
                deceptive.append(f"shows '{shown}' but opens '{href_host}'")
    if deceptive:
        flags.append({"severity": "high", "flag": "Link text disguises the real destination",
                      "detail": "; ".join(deceptive[:3]) + ("" if len(deceptive) <= 3 else f" (+{len(deceptive) - 3} more)"),
                      "source": "header"})
    hidden_forms = re.search(r"<form\b", html_blob, re.I)
    if hidden_forms:
        flags.append({"severity": "high", "flag": "Embedded HTML form",
                      "detail": "The email contains a form that can submit typed data (e.g. passwords) directly to an attacker.",
                      "source": "header"})
    return flags


def attachment_findings(attachments: list[dict]) -> list[dict]:
    flags = []
    for a in attachments:
        name = a["filename"].lower()
        parts = name.rsplit(".", 2)
        ext = parts[-1] if len(parts) > 1 else ""
        prev = parts[-2] if len(parts) > 2 else ""
        if ext in DANGEROUS_EXT and prev in DOC_EXT:
            a["risk"] = "high"
            flags.append({"severity": "high", "flag": f"Program disguised as a document: {a['filename']}",
                          "detail": f"The name ends in .{prev}.{ext}: it looks like a .{prev} file but runs as a program when opened.",
                          "source": "attachment"})
        elif ext in DANGEROUS_EXT:
            a["risk"] = "high"
            flags.append({"severity": "high", "flag": f"Executable or script attachment: {a['filename']}",
                          "detail": "Opening it runs code on the computer. Legitimate senders almost never email programs.",
                          "source": "attachment"})
        elif prev in DOC_EXT and ext and ext not in DOC_EXT:
            a["risk"] = "high"
            flags.append({"severity": "high", "flag": f"Double file extension: {a['filename']}",
                          "detail": f"Looks like a .{prev} file but is really a .{ext} file.",
                          "source": "attachment"})
        elif ext in MACRO_EXT:
            a["risk"] = "medium"
            flags.append({"severity": "medium", "flag": f"Office file that can contain macros: {a['filename']}",
                          "detail": "Never click 'Enable content/macros' on documents received by email.",
                          "source": "attachment"})
        elif ext in CONTAINER_EXT:
            a["risk"] = "medium"
            flags.append({"severity": "medium", "flag": f"Archive or disk image: {a['filename']}",
                          "detail": "Archives and disk images are used to smuggle malware past mail filters.",
                          "source": "attachment"})
        elif ext in HTML_EXT:
            a["risk"] = "high"
            flags.append({"severity": "high", "flag": f"HTML attachment: {a['filename']}",
                          "detail": "HTML attachments usually open a fake login page stored on your own computer.",
                          "source": "attachment"})
        else:
            a.setdefault("risk", "low")
    return flags


# ---------------------------------------------------------------------------
# Main entry point
# ---------------------------------------------------------------------------
def parse_eml(raw: bytes) -> dict:
    """Parse a raw RFC 5322 message. Returns the fields the analyzer needs plus header findings."""
    if not raw or not raw.strip():
        raise ValueError("The file is empty.")
    msg = BytesParser(policy=policy.default).parsebytes(raw)
    if not (msg.get("From") or msg.get("Subject") or msg.get("Received")):
        raise ValueError("This does not look like an email file (.eml). No From, Subject or Received headers found.")

    from_hdr = str(msg.get("From", "") or "")
    subject = str(msg.get("Subject", "") or "")

    plain, html_parts, attachments, links = [], [], [], []
    for part in msg.walk():
        if part.is_multipart():
            continue
        disp = (part.get_content_disposition() or "").lower()
        filename = part.get_filename()
        ctype = part.get_content_type()
        if disp == "attachment" or (filename and disp != "inline") or (filename and not ctype.startswith("text/")):
            payload = part.get_payload(decode=True) or b""
            attachments.append({"filename": filename or "(unnamed)", "content_type": ctype, "size": len(payload),
                                "sha256": hashlib.sha256(payload).hexdigest()})
            continue
        if ctype in ("text/plain", "text/html"):
            try:
                content = part.get_content()
            except (LookupError, UnicodeDecodeError, AssertionError):
                content = (part.get_payload(decode=True) or b"").decode("utf-8", "replace")
            (plain if ctype == "text/plain" else html_parts).append(str(content))

    for h in html_parts:
        _, found = html_to_text(h)
        links.extend(found)
    if plain and any(p.strip() for p in plain):
        body = "\n\n".join(p.strip() for p in plain if p.strip())
        body_source = "text/plain"
        # The plain-text version can show a harmless-looking address while the HTML version
        # (the one most mail apps display) links somewhere else. Give the model the real targets.
        hidden = []
        for ln in links:
            href = ln["href"]
            if href.lower().startswith(("http://", "https://")) and href not in body and href not in hidden:
                hidden.append(href)
        if hidden:
            body += "\n\n[Link targets in the HTML version]\n" + "\n".join(hidden[:20])
            body_source = "text/plain + HTML link targets"
    elif html_parts:
        body = "\n\n".join(html_to_text(h)[0] for h in html_parts)
        body_source = "text/html (converted)"
    else:
        body, body_source = "", "none"

    flags = header_findings(msg, from_hdr, body, links, "\n".join(html_parts)) + attachment_findings(attachments)
    auth = _auth_results(msg)
    hops = _received_chain(msg)
    return {
        "sender": from_hdr,
        "subject": subject,
        "body": body,
        "header_flags": flags,
        "headers": {
            "from": from_hdr,
            "to": str(msg.get("To", "") or ""),
            "reply_to": str(msg.get("Reply-To", "") or ""),
            "return_path": str(msg.get("Return-Path", "") or ""),
            "date": str(msg.get("Date", "") or ""),
            "message_id": str(msg.get("Message-ID", "") or ""),
            "authentication": auth,
            "received_hops": len(hops),
            "origin": hops[-1] if hops else None,       # the oldest hop: closest to the real sender
        },
        "attachments": attachments,
        "html_links": links[:50],
        "body_source": body_source,
        "size_bytes": len(raw),
    }
