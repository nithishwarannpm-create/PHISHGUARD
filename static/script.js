/**
 * script.js
 * ---------
 * Client-side logic for the PhishGuard console.
 *
 * Responsibilities:
 *   - Track textarea character count
 *   - Submit email content to the Flask /analyze endpoint
 *   - Render the returned verdict: risk gauge, badge, reasons, keywords,
 *     URLs, and recommendations
 *   - Handle loading and error states
 *   - Provide a "load sample email" convenience action for demos
 */

(function () {
  "use strict";

  // ---- DOM references ----------------------------------------------------
  const emailInput = document.getElementById("email-input");
  const charCount = document.getElementById("char-count");
  const analyzeBtn = document.getElementById("analyze-btn");
  const analyzeBtnLabel = document.getElementById("analyze-btn-label");
  const analyzeSpinner = document.getElementById("analyze-spinner");
  const sampleBtn = document.getElementById("sample-btn");
  const errorBanner = document.getElementById("error-banner");

  const emptyState = document.getElementById("empty-state");
  const scanningState = document.getElementById("scanning-state");
  const resultsContent = document.getElementById("results-content");

  const gaugeFill = document.getElementById("gauge-fill");
  const scoreValue = document.getElementById("score-value");
  const resultBadge = document.getElementById("result-badge");
  const resultSummary = document.getElementById("result-summary");
  const reasonsList = document.getElementById("reasons-list");
  const keywordsList = document.getElementById("keywords-list");
  const urlsList = document.getElementById("urls-list");
  const recommendationsList = document.getElementById("recommendations-list");

  const MAX_LEN = 50000;
  const GAUGE_CIRCUMFERENCE = 427.26; // 2 * PI * r(68), matches the SVG in index.html

  // Minimum time (ms) to show the "scanning" animation so fast responses
  // still feel like a deliberate scan rather than an instant flash.
  const MIN_SCAN_DURATION = 650;

  // ---- Sample phishing email for demo purposes ---------------------------
  const SAMPLE_EMAIL = `From: "Security Team" <alerts@secure-banking-update.xyz>
Subject: URGENT: Unusual Activity Detected - Account Suspended

Dear Customer,

We have detected unusual activity on your account. For your protection,
your account has been suspended due to this security alert.

You must verify your account immediately or it will be permanently
disabled within 24 hours. This is an urgent action required - act now
to avoid permanent suspension.

Please click here to confirm your identity and update your account
information:
http://192.168.45.12/secure-login

If the link above does not work, use this alternative link:
http://bit.ly/3xKj9Lm-verify

For security purposes, you will be asked to provide your password and
OTP to restore full access to your bank account.

Regards,
Security Team`;

  // ---- Character counter --------------------------------------------------
  function updateCharCount() {
    charCount.textContent = emailInput.value.length.toLocaleString();
  }
  emailInput.addEventListener("input", updateCharCount);
  updateCharCount();

  // ---- Sample email loader -------------------------------------------------
  sampleBtn.addEventListener("click", function () {
    emailInput.value = SAMPLE_EMAIL.trim();
    updateCharCount();
    hideError();
    emailInput.focus();
  });

  // ---- Error banner helpers -------------------------------------------------
  function showError(message) {
    errorBanner.textContent = message;
    errorBanner.hidden = false;
  }
  function hideError() {
    errorBanner.hidden = true;
    errorBanner.textContent = "";
  }

  // ---- View state switching --------------------------------------------------
  function showEmptyState() {
    emptyState.hidden = false;
    scanningState.hidden = true;
    resultsContent.hidden = true;
  }
  function showScanningState() {
    emptyState.hidden = true;
    scanningState.hidden = false;
    resultsContent.hidden = true;
  }
  function showResultsState() {
    emptyState.hidden = true;
    scanningState.hidden = true;
    resultsContent.hidden = false;
  }

  // ---- Analyze button handler ----------------------------------------------
  analyzeBtn.addEventListener("click", function () {
    const content = emailInput.value.trim();
    hideError();

    if (!content) {
      showError("Please paste some email content before analyzing.");
      emailInput.focus();
      return;
    }

    if (content.length > MAX_LEN) {
      showError("Email content is too long (max " + MAX_LEN.toLocaleString() + " characters).");
      return;
    }

    runAnalysis(content);
  });

  // Allow Ctrl/Cmd + Enter inside the textarea to trigger analysis.
  emailInput.addEventListener("keydown", function (e) {
    if ((e.ctrlKey || e.metaKey) && e.key === "Enter") {
      e.preventDefault();
      analyzeBtn.click();
    }
  });

  async function runAnalysis(content) {
    setLoading(true);
    showScanningState();
    const startedAt = Date.now();

    try {
      const response = await fetch("/analyze", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ email_content: content }),
      });

      let data;
      try {
        data = await response.json();
      } catch (parseErr) {
        throw new Error("The server returned an unexpected response. Please try again.");
      }

      if (!response.ok) {
        throw new Error(data && data.error ? data.error : "Analysis failed. Please try again.");
      }

      // Ensure the scanning animation is visible for a minimum duration
      // so the UI reads as a deliberate scan, not a flicker.
      const elapsed = Date.now() - startedAt;
      if (elapsed < MIN_SCAN_DURATION) {
        await new Promise((resolve) => setTimeout(resolve, MIN_SCAN_DURATION - elapsed));
      }

      renderResults(data);
      showResultsState();
    } catch (err) {
      showEmptyState();
      showError(err.message || "Something went wrong while analyzing the email.");
    } finally {
      setLoading(false);
    }
  }

  function setLoading(isLoading) {
    analyzeBtn.disabled = isLoading;
    sampleBtn.disabled = isLoading;
    analyzeSpinner.hidden = !isLoading;
    analyzeBtnLabel.textContent = isLoading ? "Analyzing..." : "Analyze Email";
  }

  // ---- Rendering ---------------------------------------------------------

  function renderResults(data) {
    renderGauge(data.risk_score, data.result);
    renderBadgeAndSummary(data.result, data.risk_score);
    renderReasons(data.reasons || []);
    renderKeywords(data.keywords_found || []);
    renderUrls(data.urls || []);
    renderRecommendations(data.recommendations || []);
  }

  function levelKey(result) {
    return (result || "").toLowerCase();
  }

  function renderGauge(score, result) {
    const clamped = Math.max(0, Math.min(100, Number(score) || 0));
    const offset = GAUGE_CIRCUMFERENCE * (1 - clamped / 100);

    // Force a reflow so the transition reliably animates from the
    // previous offset every time, even for repeated analyses.
    gaugeFill.style.transition = "none";
    gaugeFill.style.strokeDashoffset = GAUGE_CIRCUMFERENCE;
    // eslint-disable-next-line no-unused-expressions
    gaugeFill.getBoundingClientRect();
    gaugeFill.style.transition = "";

    requestAnimationFrame(function () {
      gaugeFill.style.strokeDashoffset = String(offset);
    });

    const colorVar =
      levelKey(result) === "phishing"
        ? "var(--danger)"
        : levelKey(result) === "suspicious"
        ? "var(--suspicious)"
        : "var(--safe)";
    gaugeFill.style.stroke = colorVar;

    scoreValue.textContent = String(clamped);
  }

  function renderBadgeAndSummary(result, score) {
    const level = levelKey(result);
    resultBadge.textContent = (result || "UNKNOWN").toUpperCase();
    resultBadge.setAttribute("data-level", level);

    const summaries = {
      safe: "No significant phishing indicators were found. This email appears low-risk.",
      suspicious: "Some warning signs were detected. Proceed with caution and verify before acting.",
      phishing: "Strong phishing indicators detected. Treat this email as malicious.",
    };
    resultSummary.textContent = summaries[level] || "Analysis complete.";
  }

  function renderReasons(reasons) {
    reasonsList.innerHTML = "";
    reasons.forEach(function (reason) {
      const li = document.createElement("li");
      li.textContent = reason;
      reasonsList.appendChild(li);
    });
  }

  function renderKeywords(keywords) {
    keywordsList.innerHTML = "";
    if (!keywords.length) {
      const note = document.createElement("p");
      note.className = "empty-note";
      note.textContent = "No suspicious keywords detected.";
      keywordsList.appendChild(note);
      return;
    }
    keywords.forEach(function (kw) {
      const chip = document.createElement("span");
      chip.className = "chip";
      chip.textContent = kw;
      keywordsList.appendChild(chip);
    });
  }

  function renderUrls(urls) {
    urlsList.innerHTML = "";
    if (!urls.length) {
      const note = document.createElement("p");
      note.className = "empty-note";
      note.textContent = "No URLs found in this email.";
      urlsList.appendChild(note);
      return;
    }

    urls.forEach(function (u) {
      const item = document.createElement("div");
      item.className = "url-item";

      const link = document.createElement("span");
      link.className = "url-item__link";
      link.textContent = u.url;
      item.appendChild(link);

      const badges = document.createElement("div");
      badges.className = "url-item__badges";

      if (u.is_ip_based) {
        badges.appendChild(makeBadge("IP-BASED", "danger"));
      }
      if (u.is_shortened) {
        badges.appendChild(makeBadge("SHORTENED", "warning"));
      }
      if (u.is_suspicious && !u.is_ip_based) {
        badges.appendChild(makeBadge("SUSPICIOUS PATTERN", "warning"));
      }
      if (!u.is_ip_based && !u.is_shortened && !u.is_suspicious) {
        badges.appendChild(makeBadge("NO FLAGS", "safe"));
      }

      item.appendChild(badges);
      urlsList.appendChild(item);
    });
  }

  function makeBadge(text, kind) {
    const span = document.createElement("span");
    span.className = "url-badge url-badge--" + kind;
    span.textContent = text;
    return span;
  }

  function renderRecommendations(recs) {
    recommendationsList.innerHTML = "";
    recs.forEach(function (rec) {
      const li = document.createElement("li");
      li.textContent = rec;
      recommendationsList.appendChild(li);
    });
  }

  // ---- Initial view ----------------------------------------------------
  showEmptyState();
})();
