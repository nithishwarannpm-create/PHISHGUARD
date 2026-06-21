"""
detector.py
-----------
Rule-based Phishing Email Detection Engine.

IMPORTANT: This module contains NO machine learning and NO calls to any
AI / LLM API. Every decision is made through deterministic, explainable
rules so that the output can always be traced back to a concrete reason.

Detection pipeline:
    1. Keyword pattern matching   -> social-engineering / credential-harvesting
                                      language commonly used in phishing emails.
    2. URL extraction & analysis  -> pulls every URL out of the raw text and
                                      flags IP-based hosts, known shortener
                                      domains, structurally suspicious hosts,
                                      and an excessive number of links.
    3. Weighted risk scoring      -> each finding contributes a capped amount
                                      of "risk points" to a final 0-100 score.
    4. Classification             -> the score is mapped to Safe / Suspicious
                                      / Phishing using fixed thresholds.

Public API:
    PhishingDetector().analyze(email_text: str) -> dict
"""

import re
from urllib.parse import urlparse
from typing import Any, Dict, List


class PhishingDetector:
    """Encapsulates all rule-based phishing detection logic."""

    # ------------------------------------------------------------------
    # Static rule data
    # ------------------------------------------------------------------

    # General phishing / social-engineering keywords & phrases.
    # Matched as case-insensitive substrings against the email body.
    SUSPICIOUS_KEYWORDS = [
        "verify your account", "verify", "urgent", "urgent action required",
        "click here", "password", "account suspended", "login", "log in",
        "otp", "one time password", "bank account", "update account",
        "update your account", "security alert", "confirm your identity",
        "confirm your details", "unusual activity", "unauthorized access",
        "limited time", "act now", "act immediately", "claim your prize",
        "you have won", "congratulations you", "wire transfer",
        "social security number", "credit card number", "suspended",
        "restricted", "expires today", "validate your account",
        "billing problem", "payment failed", "pin number",
    ]

    # Subset of keywords that represent a direct request for credentials
    # or other sensitive data. Triggers a stronger penalty than generic
    # keyword matches because it indicates clear credential-harvesting intent.
    CREDENTIAL_KEYWORDS = [
        "password", "login", "log in", "otp", "one time password",
        "bank account", "verify your account", "update account",
        "update your account", "credit card number", "social security number",
        "confirm your identity", "confirm your details", "validate your account",
        "pin number", "security question",
    ]

    # Subset of keywords that indicate manufactured urgency / scarcity,
    # a classic social-engineering pressure tactic.
    URGENCY_KEYWORDS = [
        "urgent", "urgent action required", "act now", "act immediately",
        "immediately", "limited time", "expires today", "suspended",
        "account suspended", "security alert", "unusual activity",
        "restricted", "within 24 hours", "final notice",
    ]

    # Known URL-shortening services frequently abused to mask a malicious
    # destination behind an innocuous-looking short link.
    SHORTENER_DOMAINS = {
        "bit.ly", "tinyurl.com", "goo.gl", "t.co", "ow.ly", "is.gd",
        "buff.ly", "adf.ly", "shorte.st", "bc.vc", "soo.gd", "s2r.co",
        "cutt.ly", "rebrand.ly", "rb.gy", "shorturl.at", "tiny.cc",
        "lnkd.in", "v.gd", "qr.ae",
    }

    # Top-level domains disproportionately used in cheap, disposable
    # phishing infrastructure due to low cost and weak registration checks.
    SUSPICIOUS_TLDS = {
        ".xyz", ".top", ".club", ".gq", ".tk", ".ml", ".cf", ".ga",
        ".work", ".support", ".loan", ".racing", ".win", ".bid", ".click",
    }

    # Matches http(s):// links as well as bare "www." links in free text.
    URL_PATTERN = re.compile(
        r"(?:https?://[^\s<>\"')\]]+|www\.[^\s<>\"')\]]+)", re.IGNORECASE
    )

    # Matches a hostname that is a raw IPv4 address, e.g. "192.168.1.1".
    IP_HOST_PATTERN = re.compile(r"^\d{1,3}(?:\.\d{1,3}){3}$")

    # ---- Risk score weighting constants (tunable in one place) --------
    WEIGHT_KEYWORD = 5
    WEIGHT_KEYWORD_CAP = 30
    WEIGHT_CREDENTIAL_BONUS = 18
    WEIGHT_URGENCY_BONUS = 12
    WEIGHT_IP_URL = 20
    WEIGHT_IP_URL_CAP = 40
    WEIGHT_SHORTENED_URL = 15
    WEIGHT_SHORTENED_URL_CAP = 30
    WEIGHT_SUSPICIOUS_URL = 10
    WEIGHT_SUSPICIOUS_URL_CAP = 30
    WEIGHT_EXCESSIVE_LINKS = 15
    EXCESSIVE_LINK_THRESHOLD = 5

    # ---- Classification thresholds (0-30 / 31-60 / 61-100) -------------
    SAFE_MAX = 30
    SUSPICIOUS_MAX = 60

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------

    def analyze(self, email_text: str) -> Dict[str, Any]:
        """
        Run the full detection pipeline on a piece of raw email text.

        Args:
            email_text: The raw email content (headers and/or body) as plain text.

        Returns:
            A dictionary containing the classification result, numeric risk
            score, matched keywords, annotated extracted URLs, human-readable
            reasons for the score, and tailored security recommendations.
        """
        text_lower = email_text.lower()

        keywords_found = self._find_keywords(text_lower)
        credential_hit = self._has_credential_keyword(text_lower)
        urgency_hit = self._has_urgency_pattern(text_lower)
        urls = self._extract_urls(email_text)

        score, reasons = self._calculate_risk_score(
            keywords_found, credential_hit, urgency_hit, urls
        )
        classification = self._classify(score)
        recommendations = self._build_recommendations(classification, urls, credential_hit)

        return {
            "result": classification,
            "risk_score": score,
            "keywords_found": keywords_found,
            "urls": urls,
            "reasons": reasons,
            "recommendations": recommendations,
            "stats": {
                "keyword_count": len(keywords_found),
                "url_count": len(urls),
            },
        }

    # ------------------------------------------------------------------
    # Keyword analysis
    # ------------------------------------------------------------------

    def _find_keywords(self, text_lower: str) -> List[str]:
        """Return the distinct list of suspicious keywords/phrases present."""
        found = []
        for kw in self.SUSPICIOUS_KEYWORDS:
            if kw in text_lower and kw not in found:
                found.append(kw)
        return found

    def _has_credential_keyword(self, text_lower: str) -> bool:
        return any(kw in text_lower for kw in self.CREDENTIAL_KEYWORDS)

    def _has_urgency_pattern(self, text_lower: str) -> bool:
        """Urgency is only flagged once at least two distinct urgency cues appear."""
        hits = sum(1 for kw in self.URGENCY_KEYWORDS if kw in text_lower)
        return hits >= 2

    # ------------------------------------------------------------------
    # URL analysis
    # ------------------------------------------------------------------

    def _extract_urls(self, original_text: str) -> List[Dict[str, Any]]:
        """Extract every URL from the text and annotate it with risk flags."""
        raw_urls = self.URL_PATTERN.findall(original_text)

        # De-duplicate while preserving first-seen order.
        seen = set()
        unique_urls = []
        for u in raw_urls:
            cleaned = u.rstrip(".,;:!?")  # strip trailing sentence punctuation
            if cleaned not in seen:
                seen.add(cleaned)
                unique_urls.append(cleaned)

        annotated = []
        for url in unique_urls:
            normalized = url if url.lower().startswith("http") else f"http://{url}"
            try:
                hostname = urlparse(normalized).hostname or ""
            except ValueError:
                hostname = ""

            is_ip = bool(self.IP_HOST_PATTERN.match(hostname))
            is_shortened = hostname.lower() in self.SHORTENER_DOMAINS
            is_suspicious = self._is_suspicious_url(url, hostname)

            annotated.append({
                "url": url,
                "hostname": hostname,
                "is_ip_based": is_ip,
                "is_shortened": is_shortened,
                "is_suspicious": is_suspicious,
            })
        return annotated

    def _is_suspicious_url(self, url: str, hostname: str) -> bool:
        """Flag structurally suspicious URLs using several independent heuristics."""
        if not hostname:
            return True  # malformed / unparseable URL is itself a red flag

        # '@' lets attackers hide the real destination, e.g.
        # http://trusted-bank.com@evil-phish.net/ actually goes to evil-phish.net
        if "@" in url:
            return True

        # Excessive subdomain nesting is a common trick to smuggle a trusted
        # brand name into a subdomain, e.g. paypal.com.verify-login.xyz
        if hostname.count(".") >= 4:
            return True

        # Heavy hyphenation is a classic typo-squatting / lookalike-domain signal.
        if hostname.count("-") >= 3:
            return True

        # Disposable / low-trust top-level domain.
        if any(hostname.lower().endswith(tld) for tld in self.SUSPICIOUS_TLDS):
            return True

        return False

    # ------------------------------------------------------------------
    # Risk scoring
    # ------------------------------------------------------------------

    def _calculate_risk_score(self, keywords_found, credential_hit, urgency_hit, urls):
        """Combine all findings into a single capped 0-100 risk score."""
        reasons: List[str] = []
        score = 0

        keyword_score = min(len(keywords_found) * self.WEIGHT_KEYWORD, self.WEIGHT_KEYWORD_CAP)
        if keyword_score:
            score += keyword_score
            plural = "s" if len(keywords_found) != 1 else ""
            reasons.append(f"{len(keywords_found)} suspicious keyword{plural}/phrase{plural} detected")

        if credential_hit:
            score += self.WEIGHT_CREDENTIAL_BONUS
            reasons.append("Credential request detected")

        if urgency_hit:
            score += self.WEIGHT_URGENCY_BONUS
            reasons.append("Urgent language detected")

        ip_count = sum(1 for u in urls if u["is_ip_based"])
        if ip_count:
            score += min(ip_count * self.WEIGHT_IP_URL, self.WEIGHT_IP_URL_CAP)
            plural = "s" if ip_count != 1 else ""
            reasons.append(f"{ip_count} IP-address-based URL{plural} found")

        shortened_count = sum(1 for u in urls if u["is_shortened"])
        if shortened_count:
            score += min(shortened_count * self.WEIGHT_SHORTENED_URL, self.WEIGHT_SHORTENED_URL_CAP)
            plural = "s" if shortened_count != 1 else ""
            reasons.append(f"{shortened_count} shortened URL{plural} found")

        # Avoid double-flagging IP-based URLs as both "suspicious" and "IP-based".
        suspicious_count = sum(1 for u in urls if u["is_suspicious"] and not u["is_ip_based"])
        if suspicious_count:
            score += min(suspicious_count * self.WEIGHT_SUSPICIOUS_URL, self.WEIGHT_SUSPICIOUS_URL_CAP)
            plural = "s" if suspicious_count != 1 else ""
            reasons.append(f"{suspicious_count} structurally suspicious URL{plural} found")

        if len(urls) > self.EXCESSIVE_LINK_THRESHOLD:
            score += self.WEIGHT_EXCESSIVE_LINKS
            reasons.append(f"Multiple suspicious links found ({len(urls)} total)")

        score = max(0, min(100, score))

        if not reasons:
            reasons.append("No significant phishing indicators detected")

        return score, reasons

    def _classify(self, score: int) -> str:
        """Map a numeric score to a Safe / Suspicious / Phishing label."""
        if score <= self.SAFE_MAX:
            return "Safe"
        elif score <= self.SUSPICIOUS_MAX:
            return "Suspicious"
        else:
            return "Phishing"

    # ------------------------------------------------------------------
    # Recommendations
    # ------------------------------------------------------------------

    def _build_recommendations(self, classification: str, urls, credential_hit: bool) -> List[str]:
        """Produce tailored, actionable security guidance for the user."""
        recs: List[str] = []

        if classification == "Phishing":
            recs.append("Do not click any links or download attachments in this email.")
            recs.append("Do not reply, or provide any personal, financial, or login information.")
            recs.append("Report the email to your IT/security team, then delete it.")
            if urls:
                recs.append("Verify the sender's identity through a separate, trusted channel before taking any action.")
        elif classification == "Suspicious":
            recs.append("Treat this email with caution and avoid clicking embedded links directly.")
            recs.append("Hover over links (without clicking) to confirm their real destination.")
            recs.append("Contact the supposed sender through an official, independently verified channel.")
            if credential_hit:
                recs.append("Never enter your password, OTP, or banking details via a link from an email.")
        else:
            recs.append("No major red flags detected, but always stay alert with unexpected emails.")
            recs.append("Confirm the sender's address matches the organization's official domain.")

        recs.append("When in doubt, contact your IT/security department before acting on this email.")
        return recs
