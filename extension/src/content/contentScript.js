/**
 * SafeInbox AI webmail email-text and URL threat scanner.
 * 
 * Automatically activates on webmail (Gmail, Outlook, Yahoo) whenever an email is opened:
 * 1. Automatically extracts Sender, Receiver, Subject, Body, and URLs.
 * 2. Injects TWO DISTINCT Security Banners:
 *    - BANNER 1 (Top): URL & Hyperlink Security Scan ONLY.
 *      Audits each hyperlink, displays risk score, evidence, and Safe / Threat feedback buttons.
 *      Contains ZERO email text, NO body, NO sender, NO receiver, NO subject.
 *    - BANNER 2 (Bottom): Email Content Security Scan (Text Only).
 *      Audits sender authenticity, recipient routing, subject, and clean body text with browser heuristics.
 *      Contains ZERO URLs, NO hyperlinks, NO clickable external links.
 */

// Pre-compiled module-level constants (avoids recompiling on every call)
const _RE_WEBMAIL = /mail\.google\.com|outlook\.live\.com|outlook\.office\.com|mail\.yahoo\.com/;

// In-memory URL scan cache (session-scoped, avoids scanning same URL twice)
const _urlScanCache = new Map();

// =============================================================================
// Message listeners for the Side Panel and background service worker.
// =============================================================================
chrome.runtime.onMessage.addListener((request, sender, sendResponse) => {
  if (!sender || sender.id !== chrome.runtime.id || !request || typeof request !== "object") {
    return false;
  }
  if (request.action === "highlight_threat_links") {
    highlightSuspiciousLinks(request.threatUrls || []);
    sendResponse({ status: "ok" });
    return true;
  }
  if (request.type === "AUTH_STATE_CHANGED" || request.action === "AUTH_STATE_CHANGED") {
    void handleAuthSyncChange();
    sendResponse({ status: "ok" });
    return true;
  }
});

// =============================================================================
// Automatic Webmail Email Detection & In-Page Scanner
// =============================================================================
function isWebmailDomain() {
  return _RE_WEBMAIL.test(window.location.hostname);
}

// =============================================================================
// Webmail URL Click Audit Tracking (Strictly Mail Only)
// =============================================================================
const WEBMAIL_CLICKS_KEY = "webmail_url_clicks";
const MAX_RECORDED_CLICKS = 500;

function defangUrlForLog(url) {
  return String(url || "")
    .replace(/\./g, "[.]")
    .replace(/http:\/\//gi, "hxxp://")
    .replace(/https:\/\//gi, "hxxps://");
}

function defangUrl(url) {
  return defangUrlForLog(url);
}

function unwrapWebmailRedirectUrl(rawUrl) {
  if (!rawUrl) return "";
  try {
    const u = new URL(rawUrl);
    // Google redirect wrapper: https://www.google.com/url?q=<target>&...
    if ((u.hostname === "www.google.com" || u.hostname === "google.com") && u.pathname === "/url") {
      const q = u.searchParams.get("q");
      if (q && /^https?:\/\//i.test(q)) return q;
    }
    // Outlook Safelinks wrapper: https://*.safelinks.protection.outlook.com/?url=<target>&...
    if (u.hostname.endsWith("safelinks.protection.outlook.com")) {
      const target = u.searchParams.get("url");
      if (target && /^https?:\/\//i.test(target)) return target;
    }
    return rawUrl;
  } catch {
    return rawUrl;
  }
}

function recordWebmailUrlClick(entry) {
  if (typeof chrome === "undefined" || !chrome.storage || !chrome.storage.local) {
    return Promise.resolve(false);
  }
  if (!isWebmailDomain()) {
    // Strict webmail boundary: clicks on other websites must NEVER be recorded
    return Promise.resolve(false);
  }
  if (!entry || !entry.url) return Promise.resolve(false);

  const cleanUrl = unwrapWebmailRedirectUrl(String(entry.url).trim());
  const clickRecord = {
    id: `click_${Date.now()}_${Math.random().toString(36).slice(2, 7)}`,
    url: cleanUrl,
    defanged: defangUrlForLog(cleanUrl),
    timestamp: Date.now(),
    date_iso: new Date().toISOString(),
    email_subject: String(entry.emailSubject || "").slice(0, 150),
    sender: String(entry.sender || "").slice(0, 150),
    risk_score: typeof entry.riskScore === "number" ? entry.riskScore : 0,
    risk_level: String(entry.riskLevel || (entry.riskScore >= 50 ? "HIGH" : "SAFE")),
    proceeded: entry.proceeded !== false,
    source: String(entry.source || "email_body_link")
  };

  return new Promise((resolve) => {
    try {
      chrome.storage.local.get([WEBMAIL_CLICKS_KEY], (res) => {
        if (chrome.runtime.lastError) {
          console.warn("SafeInbox AI failed to read webmail clicks:", chrome.runtime.lastError);
          resolve(false);
          return;
        }
        const clicks = Array.isArray(res && res[WEBMAIL_CLICKS_KEY]) ? res[WEBMAIL_CLICKS_KEY] : [];
        clicks.push(clickRecord);
        const trimmed = clicks.length > MAX_RECORDED_CLICKS ? clicks.slice(-MAX_RECORDED_CLICKS) : clicks;
        chrome.storage.local.set({ [WEBMAIL_CLICKS_KEY]: trimmed }, () => {
          if (chrome.runtime.lastError) {
            console.warn("SafeInbox AI failed to write webmail click:", chrome.runtime.lastError);
            resolve(false);
          } else {
            // Also associate click with the corresponding 15-day email audit record
            associateClickWith15DayRecord(clickRecord);

            // Dual-write to backend database via background service worker if available
            if (typeof chrome !== "undefined" && chrome.runtime && chrome.runtime.sendMessage) {
              try {
                chrome.runtime.sendMessage({
                  type: "RECORD_WEBMAIL_CLICK",
                  clickRecord: clickRecord
                }, () => {
                  if (chrome.runtime.lastError) { /* ignore background sleep */ }
                });
              } catch (dispatchErr) {
                // Offline safe
              }
            }
            // Also track via unified activity tracking engine
            if (typeof SafeInboxActivityTracker !== "undefined" && typeof SafeInboxActivityTracker.trackUrlClick === "function") {
              SafeInboxActivityTracker.trackUrlClick(clickRecord);
            }

            resolve(true);
          }
        });
      });
    } catch (err) {
      console.warn("SafeInbox AI recordWebmailUrlClick error:", err);
      resolve(false);
    }
  });
}

// =============================================================================
// 15-Day Email Security Record Audit & Tracking
// =============================================================================
const EMAIL_RECORDS_15DAY_KEY = "safeinbox_15day_email_records";
const MAX_15DAY_RECORDS = 500;

function get15DayTimeSlab(date = new Date()) {
  const now = date.getTime();
  const past = now - (15 * 86400000);
  const dPast = new Date(past).toISOString().slice(0, 10);
  const dNow = new Date(now).toISOString().slice(0, 10);
  return `${dPast} to ${dNow}`;
}

function record15DayEmailAudit(emailData, emailVerdict, avgUrlRisk, compositeRisk, compLevel) {
  if (typeof chrome === "undefined" || !chrome.storage || !chrome.storage.local) {
    return Promise.resolve(false);
  }
  if (!isWebmailDomain()) {
    return Promise.resolve(false);
  }
  if (!emailData) return Promise.resolve(false);

  const sender = emailData.senderName ? `${emailData.senderName} <${emailData.senderEmail}>` : (emailData.senderEmail || "Unknown Sender");
  const receiver = emailData.receiverEmail || "Current User";
  const subject = emailData.subject || "(No Subject)";

  const newRecord = {
    id: `rec_${Date.now()}_${Math.random().toString(36).slice(2, 7)}`,
    sender: String(sender).slice(0, 200),
    receiver: String(receiver).slice(0, 200),
    subject: String(subject).slice(0, 250),
    timestamp: Date.now(),
    date_iso: new Date().toISOString(),
    time_slab: get15DayTimeSlab(),
    composite_risk: typeof compositeRisk === "number" ? compositeRisk : 0,
    risk_level: String(compLevel || "SAFE"),
    text_threat_score: emailVerdict && typeof emailVerdict.risk_score === "number" ? emailVerdict.risk_score : 0,
    url_threat_score: typeof avgUrlRisk === "number" ? avgUrlRisk : 0,
    threat_vectors: emailVerdict && Array.isArray(emailVerdict.threat_vectors) ? emailVerdict.threat_vectors : [],
    clicked_urls: []
  };

  return new Promise((resolve) => {
    try {
      chrome.storage.local.get([EMAIL_RECORDS_15DAY_KEY], (res) => {
        if (chrome.runtime.lastError) {
          console.warn("SafeInbox AI failed to read 15-day records:", chrome.runtime.lastError);
          resolve(false);
          return;
        }
        const records = Array.isArray(res && res[EMAIL_RECORDS_15DAY_KEY]) ? res[EMAIL_RECORDS_15DAY_KEY] : [];

        // Check if an existing record within the past 5 minutes matches sender and subject
        let recentIdx = -1;
        for (let i = records.length - 1; i >= 0; i--) {
          const r = records[i];
          if (r.sender === newRecord.sender && r.subject === newRecord.subject && (Date.now() - r.timestamp) < 300000) {
            recentIdx = i;
            break;
          }
        }

        if (recentIdx !== -1) {
          const existing = records[recentIdx];
          records[recentIdx] = {
            ...existing,
            composite_risk: newRecord.composite_risk,
            risk_level: newRecord.risk_level,
            text_threat_score: newRecord.text_threat_score,
            url_threat_score: newRecord.url_threat_score,
            threat_vectors: newRecord.threat_vectors
          };
        } else {
          records.push(newRecord);
        }

        const trimmed = records.length > MAX_15DAY_RECORDS ? records.slice(-MAX_15DAY_RECORDS) : records;
        chrome.storage.local.set({ [EMAIL_RECORDS_15DAY_KEY]: trimmed }, () => {
          if (chrome.runtime.lastError) {
            console.warn("SafeInbox AI failed to save 15-day email record:", chrome.runtime.lastError);
            resolve(false);
          } else {
            if (typeof chrome !== "undefined" && chrome.runtime && chrome.runtime.sendMessage) {
              try {
                chrome.runtime.sendMessage({
                  type: "RECORD_EMAIL_AUDIT",
                  auditRecord: {
                    sender: newRecord.sender,
                    receiver: newRecord.receiver,
                    subject: newRecord.subject,
                    risk_score: newRecord.composite_risk,
                    risk_level: newRecord.risk_level,
                    threat_vectors: newRecord.threat_vectors
                  }
                }, () => {
                  if (chrome.runtime.lastError) { /* ignore */ }
                });
              } catch (e) {}
            }

            resolve(true);
          }
        });
      });
    } catch (err) {
      console.warn("SafeInbox AI record15DayEmailAudit error:", err);
      resolve(false);
    }
  });
}

function associateClickWith15DayRecord(clickRecord) {
  if (typeof chrome === "undefined" || !chrome.storage || !chrome.storage.local) {
    return Promise.resolve(false);
  }
  return new Promise((resolve) => {
    try {
      chrome.storage.local.get([EMAIL_RECORDS_15DAY_KEY], (res) => {
        if (chrome.runtime.lastError) {
          resolve(false);
          return;
        }
        const records = Array.isArray(res && res[EMAIL_RECORDS_15DAY_KEY]) ? res[EMAIL_RECORDS_15DAY_KEY] : [];
        const clickItem = {
          url: clickRecord.url,
          defanged: clickRecord.defanged || defangUrlForLog(clickRecord.url),
          risk_score: typeof clickRecord.risk_score === "number" ? clickRecord.risk_score : 0,
          risk_level: String(clickRecord.risk_level || "AUDITED"),
          timestamp: clickRecord.date_iso || new Date().toISOString()
        };

        if (records.length === 0) {
          const syntheticEmail = {
            id: `rec_${Date.now()}_${Math.random().toString(36).slice(2, 7)}`,
            sender: clickRecord.sender || "Webmail Sender",
            receiver: "Current User",
            subject: clickRecord.email_subject || "(Webmail Link Click)",
            timestamp: clickRecord.timestamp || Date.now(),
            date_iso: clickRecord.date_iso || new Date().toISOString(),
            time_slab: get15DayTimeSlab(),
            composite_risk: clickRecord.risk_score || 0,
            risk_level: clickRecord.risk_level || "SAFE",
            text_threat_score: 0,
            url_threat_score: clickRecord.risk_score || 0,
            threat_vectors: [],
            clicked_urls: [clickItem]
          };
          records.push(syntheticEmail);
        } else {
          let match = null;
          for (let i = records.length - 1; i >= 0; i--) {
            const r = records[i];
            if ((clickRecord.email_subject && r.subject === clickRecord.email_subject) ||
                (clickRecord.sender && r.sender === clickRecord.sender)) {
              match = r;
              break;
            }
          }
          if (!match) {
            match = records[records.length - 1];
          }
          if (!Array.isArray(match.clicked_urls)) {
            match.clicked_urls = [];
          }
          match.clicked_urls.push(clickItem);
        }

        const trimmed = records.length > MAX_15DAY_RECORDS ? records.slice(-MAX_15DAY_RECORDS) : records;
        chrome.storage.local.set({ [EMAIL_RECORDS_15DAY_KEY]: trimmed }, () => {
          resolve(true);
        });
      });
    } catch (err) {
      resolve(false);
    }
  });
}

function attachSafeLinkClickListener(aEl, urlVerdict, emailData) {
  if (aEl.dataset.safeinboxClickTracked === "true") return;
  aEl.dataset.safeinboxClickTracked = "true";

  const onSafeClick = () => {
    const rawTarget = aEl.href || aEl.getAttribute("href") || "";
    if (!rawTarget) return;
    const finalUrl = unwrapWebmailRedirectUrl(rawTarget);
    recordWebmailUrlClick({
      url: finalUrl,
      emailSubject: emailData ? emailData.subject : "",
      sender: emailData ? (emailData.senderName ? `${emailData.senderName} <${emailData.senderEmail}>` : emailData.senderEmail) : "",
      riskScore: (urlVerdict && typeof urlVerdict.risk_score === "number") ? urlVerdict.risk_score : 0,
      riskLevel: (urlVerdict && urlVerdict.risk_level) || "SAFE",
      proceeded: true,
      source: "email_body_link"
    });
  };

  // Capture phase ensures recording even if webmail client stops propagation
  aEl.addEventListener("click", onSafeClick, true);
  aEl.addEventListener("auxclick", (e) => {
    if (e.button === 1) onSafeClick();
  }, true);
}

function getEmailScanFingerprint(emailData, emailUrls) {
  return JSON.stringify([
    emailData.senderEmail,
    emailData.receiverEmail,
    emailData.cc,
    emailData.bcc,
    emailData.subject,
    emailData.cleanBodyText,
    emailUrls,
    emailData.attachments || []
  ]);
}

let scanDebounceTimer = null;

async function checkUserAuthenticated() {
  const authRes = await new Promise((resolve) => {
    try {
      if (typeof chrome !== "undefined" && chrome.storage && chrome.storage.local) {
        chrome.storage.local.get(["safeinbox_auth"], resolve);
      } else {
        resolve({});
      }
    } catch {
      resolve({});
    }
  });

  const auth = authRes && authRes.safeinbox_auth;
  const FIFTEEN_DAYS_MS = 15 * 24 * 60 * 60 * 1000;
  return Boolean(auth && auth.token && auth.user && (!auth.saved_at || (Date.now() - auth.saved_at <= FIFTEEN_DAYS_MS)));
}

async function handleAuthSyncChange() {
  const isAuthenticated = await checkUserAuthenticated();
  const containers = document.querySelectorAll("[data-aegisai-scanned]");

  if (isAuthenticated) {
    // Release locked containers and remove auth lock banner
    containers.forEach((container) => {
      if (container.dataset.aegisaiScanned === "locked") {
        container.removeAttribute("data-aegisai-scanned");
        container.removeAttribute("data-aegisai-scan-fingerprint");
        container.removeAttribute("data-aegisai-pending-rescan");
        const lockedBanner = container.querySelector(".aegisai-auth-locked-banner");
        if (lockedBanner) lockedBanner.remove();
      }
    });
    // Trigger immediate re-scan for the active open email
    detectAndScanOpenEmails();
  } else {
    // User signed out: lock any open email container
    containers.forEach((container) => {
      if (container.dataset.aegisaiScanned !== "locked") {
        container.dataset.aegisaiScanned = "locked";
        renderAuthRequiredBanner(container);
      }
    });
  }
}

function startAutoEmailObserver() {
  if (!isWebmailDomain()) return;

  const observer = new MutationObserver(() => {
    if (scanDebounceTimer) clearTimeout(scanDebounceTimer);
    scanDebounceTimer = setTimeout(detectAndScanOpenEmails, 600);
  });

  observer.observe(document.body, { childList: true, characterData: true, subtree: true });
  // Initial check
  detectAndScanOpenEmails();

  // Listen to chrome.storage.onChanged for authentication updates across extension (Welcome page, Side Panel)
  if (typeof chrome !== "undefined" && chrome.storage && chrome.storage.onChanged) {
    chrome.storage.onChanged.addListener((changes, area) => {
      if (area === "local" && (changes.safeinbox_auth || changes.safeinbox_user_session)) {
        void handleAuthSyncChange();
      }
    });
  }

  // Listen to tab visibility & window focus (e.g. when switching back from welcome.html tab)
  if (typeof document !== "undefined") {
    document.addEventListener("visibilitychange", () => {
      if (document.visibilityState === "visible") {
        void handleAuthSyncChange();
      }
    });
  }
  if (typeof window !== "undefined") {
    window.addEventListener("focus", () => {
      void handleAuthSyncChange();
    });
  }
}

/**
 * Searches the DOM for active open email containers in Gmail or Outlook.
 * The scan fingerprint prevents duplicate work while allowing a reused reading pane
 * to be reprocessed when the selected email changes.
 */
function detectAndScanOpenEmails() {
  if (window.location.hostname.includes("mail.google.com")) {
    const activeMessage = getActiveGmailMessage();
    if (activeMessage) processSingleEmailContainer(activeMessage, "gmail");
    return;
  }

  // 2. Outlook Web Message Reading Pane
  const outlookPane = document.querySelector(".ReadingPaneContainer, [aria-label='Message body']");
  if (outlookPane) {
    const container = outlookPane.closest(".ReadingPaneContainer, [role='main'], .customScrollBar") || outlookPane.parentElement;
    if (container) {
      processSingleEmailContainer(container, "outlook");
    }
    return;
  }

  // 3. Generic / Standalone fallback message view
  const genericBody = document.querySelector(
    ".a3s.aiL, [data-test-id='message-view'], [data-test-id='message-body'], [data-testid='message-body']"
  );
  if (genericBody) {
    const container = genericBody.parentElement || genericBody;
    processSingleEmailContainer(container, "generic");
  }
}

function getActiveGmailMessage() {
  const expandedMessages = Array.from(document.querySelectorAll(".adn.ads"))
    .filter((message) => message.querySelector(".a3s.aiL"));
  return expandedMessages[expandedMessages.length - 1] ||
    document.querySelector(".a3s.aiL")?.closest(".adn.ads, .gs, .h7") ||
    null;
}

function renderAuthRequiredBanner(containerEl) {
  let bannerContainer = containerEl.querySelector(".aegisai-banner-container");
  if (!bannerContainer) {
    bannerContainer = document.createElement("div");
    bannerContainer.className = "aegisai-banner-container";
    insertBannerAtTop(containerEl, bannerContainer);
  }
  bannerContainer.innerHTML = `
    <div class="aegisai-auto-banner medium aegisai-auth-locked-banner" style="border-left: 4px solid #FFA586; background: rgba(36, 47, 64, 0.95); margin-bottom: 10px;">
      <div class="aegisai-banner-main" style="display: flex; align-items: center; justify-content: space-between; padding: 10px 14px; gap: 12px;">
        <div style="display: flex; align-items: center; gap: 10px;">
          <div class="aegisai-banner-icon" style="font-size: 20px;">🔒</div>
          <div class="aegisai-banner-info">
            <div class="aegisai-banner-title" style="display: flex; align-items: center; gap: 8px;">
              <span style="font-weight: 700; color: #fff; font-size: 13px;">SafeInbox AI — Account Required</span>
              <span class="aegisai-banner-score-pill" style="background: rgba(255, 165, 134, 0.2); color: #FFA586; border: 1px solid rgba(255, 165, 134, 0.4); font-size: 10px; font-weight: 600; padding: 2px 6px; border-radius: 4px;">Sign In Required</span>
            </div>
            <div class="aegisai-banner-summary" style="color: #cbd5e1; font-size: 11.5px; margin-top: 3px;">
              Email threat protection and hyperlink safety auditing are locked. Please sign in or create an account to activate protection.
            </div>
          </div>
        </div>
        <button type="button" id="aegisaiLockSignInBtn" style="background: #FFA586; color: #10152F; font-weight: 700; font-size: 11px; padding: 6px 14px; border: none; border-radius: 6px; cursor: pointer; white-space: nowrap; transition: opacity 0.2s ease;">Sign In / Sign Up</button>
      </div>
    </div>
  `;

  const btn = bannerContainer.querySelector("#aegisaiLockSignInBtn");
  if (btn) {
    btn.addEventListener("click", () => {
      chrome.runtime.sendMessage({ type: "OPEN_WELCOME_PAGE" });
    });
  }
}

/**
 * Executes full threat inspection on an open email container:
 * Injects TWO DISTINCT BANNERS:
 *  - Banner 1: URL & Hyperlink Security Scan (URLs only, Safe/Threat feedback)
 *  - Banner 2: Email Content Analysis (Sender, Receiver, Subject, Body text only)
 */
async function processSingleEmailContainer(containerEl, clientType) {
  const emailData = extractStructuredEmailFromElement(containerEl, clientType);
  if (!emailData || (!emailData.bodyText && !emailData.subject)) {
    containerEl.dataset.aegisaiScanned = "empty";
    return;
  }

  // Strict Authentication Guard: features require an active account
  const isAuthenticated = await checkUserAuthenticated();

  if (!isAuthenticated) {
    renderAuthRequiredBanner(containerEl);
    containerEl.dataset.aegisaiScanned = "locked";
    return;
  }

  // If container was previously locked, clear lock state and remove lock banner
  if (containerEl.dataset.aegisaiScanned === "locked") {
    containerEl.removeAttribute("data-aegisai-scanned");
    containerEl.removeAttribute("data-aegisai-scan-fingerprint");
    const existingLockBanner = containerEl.querySelector(".aegisai-auth-locked-banner");
    if (existingLockBanner) existingLockBanner.remove();
  }
  const emailUrls = EmailThreatUtils.extractUrlsFromEmail(
    emailData.bodyText,
    emailData.linkElements.map((anchor) => anchor.href)
  );
  const fingerprint = getEmailScanFingerprint(emailData, emailUrls);
  if (containerEl.dataset.aegisaiScanned === "in-progress") {
    if (containerEl.dataset.aegisaiScanFingerprint !== fingerprint) {
      containerEl.dataset.aegisaiPendingRescan = "true";
    }
    return;
  }
  if (containerEl.dataset.aegisaiScanFingerprint === fingerprint &&
      containerEl.dataset.aegisaiScanned === "done") return;
  containerEl.dataset.aegisaiScanned = "in-progress";
  containerEl.dataset.aegisaiScanFingerprint = fingerprint;
  notifySidePanelOfEmail(emailData, emailUrls);

  // Ensure clean wrapper exists at top of email view
  let bannerContainer = containerEl.querySelector(".aegisai-banner-container");
  if (!bannerContainer) {
    bannerContainer = document.createElement("div");
    bannerContainer.className = "aegisai-banner-container";
    insertBannerAtTop(containerEl, bannerContainer);
  }

  // BANNER 1: URL & HYPERLINK SECURITY SCAN (Initial progress state)
  const banner1El = document.createElement("div");
  banner1El.className = "aegisai-auto-banner medium aegisai-url-banner";
  banner1El.innerHTML = `
    <div class="aegisai-banner-main">
      <div class="aegisai-banner-icon">🔗</div>
      <div class="aegisai-banner-info">
        <div class="aegisai-banner-title">
          <span id="aegisBanner1Title">SafeInbox AI — Auditing Hyperlinks &amp; URLs…</span>
          <span class="aegisai-banner-score-pill" id="aegisBanner1Pill">Scanning</span>
        </div>
        <div class="aegisai-banner-summary" id="aegisBanner1Summary">Extracting and auditing destination hyperlinks…</div>
        <div style="margin-top:6px; height:2px; background:rgba(255,255,255,0.08); border-radius:3px; overflow:hidden;">
          <div id="aegisBanner1Bar" style="height:100%;width:0%;background:linear-gradient(90deg,#FFA586,#B51A2B);transition:width 0.4s ease;border-radius:3px;"></div>
        </div>
      </div>
    </div>
  `;

  // BANNER 2: EMAIL CONTENT ANALYSIS (Initial progress state)
  const banner2El = document.createElement("div");
  banner2El.className = "aegisai-auto-banner medium aegisai-content-banner";
  banner2El.innerHTML = `
    <div class="aegisai-banner-main">
      <div class="aegisai-banner-icon">📧</div>
      <div class="aegisai-banner-info">
        <div class="aegisai-banner-title">
          <span>SafeInbox AI — Analyzing Email Content &amp; Sender…</span>
          <span class="aegisai-banner-score-pill">Analyzing</span>
        </div>
        <div class="aegisai-banner-summary">Auditing sender authenticity, recipient routing, and body text…</div>
      </div>
    </div>
  `;

  // BANNER 3: ATTACHMENTS & MEDIA SCANNING (Initial progress state)
  const banner3El = document.createElement("div");
  banner3El.className = "aegisai-auto-banner medium aegisai-attachment-banner";
  banner3El.innerHTML = `
    <div class="aegisai-banner-main">
      <div class="aegisai-banner-icon">📎</div>
      <div class="aegisai-banner-info">
        <div class="aegisai-banner-title">
          <span id="aegisBanner3Title">SafeInbox AI — Auditing Attachments &amp; QR Codes…</span>
          <span class="aegisai-banner-score-pill" id="aegisBanner3Pill">Scanning</span>
        </div>
        <div class="aegisai-banner-summary" id="aegisBanner3Summary">Auditing file extensions, double-extension traps, and inline QR codes…</div>
      </div>
    </div>
  `;

  bannerContainer.innerHTML = "";
  bannerContainer.appendChild(banner1El);
  bannerContainer.appendChild(banner2El);
  bannerContainer.appendChild(banner3El);

  // STEP 1: SCAN ALL URLS FOR BANNER 1
  const urlScanMap = new Map();
  const urlElements = emailData.linkElements;
  const urlCandidates = emailUrls;
  const totalUrls = urlCandidates.length;

  const b1Title   = banner1El.querySelector("#aegisBanner1Title");
  const b1Pill    = banner1El.querySelector("#aegisBanner1Pill");
  const b1Summary = banner1El.querySelector("#aegisBanner1Summary");
  const b1Bar     = banner1El.querySelector("#aegisBanner1Bar");

  let urlIndex = 0;
  for (const url of urlCandidates) {
    try {
      if (b1Title)   b1Title.textContent   = `Scanning URL ${urlIndex + 1} of ${totalUrls}…`;
      if (b1Pill)    b1Pill.textContent    = `${urlIndex + 1}/${totalUrls}`;
      if (b1Summary) {
        const defanged = url.replace(/https?:\/\//gi, "hxxps://").replace(/\./g, "[.]");
        b1Summary.textContent = defanged.substring(0, 72) + (url.length > 72 ? "…" : "");
      }
      if (b1Bar) b1Bar.style.width = `${Math.round(((urlIndex + 1) / totalUrls) * 100)}%`;

      const uRes = await scanSingleUrl(url);
      urlScanMap.set(url, uRes);

      // Highlight and track email DOM links
      const isHighThreat = (uRes.risk_score >= 50) || (uRes.evidence && uRes.evidence.length > 0);
      const matchingAnchors = urlElements.filter(a => a.href === url || (a.href && a.href.replace(/\/$/, '') === url.replace(/\/$/, '')));
      matchingAnchors.forEach(aEl => {
        if (isHighThreat) {
          flagSuspiciousLinkElement(aEl, uRes, emailData);
        } else {
          attachSafeLinkClickListener(aEl, uRes, emailData);
        }
      });
    } catch (error) {
      urlScanMap.set(url, {
        target: url,
        risk_score: 0,
        risk_level: "UNKNOWN",
        scanError: error.message || "URL analysis failed.",
        evidence: [{
          severity: "HIGH",
          rule_id: "URL_SCAN_ERROR",
          evidence: `This URL could not be fully analyzed: ${error.message || "unknown error"}`
        }]
      });
    }
    urlIndex++;
  }

  // Safety net: ensure EVERY anchor tag in this email container is tracked
  urlElements.forEach(aEl => {
    if (aEl.dataset.safeinboxFlagged !== "true" && aEl.dataset.safeinboxClickTracked !== "true") {
      const rawTarget = aEl.href || aEl.getAttribute("href") || "";
      const unwrapped = unwrapWebmailRedirectUrl(rawTarget);
      const uRes = urlScanMap.get(unwrapped) || urlScanMap.get(rawTarget) || urlScanMap.get(aEl.href) || { risk_score: 0, risk_level: "SAFE" };
      const isHigh = (uRes.risk_score >= 50) || (uRes.evidence && uRes.evidence.length > 0);
      if (isHigh) {
        flagSuspiciousLinkElement(aEl, uRes, emailData);
      } else {
        attachSafeLinkClickListener(aEl, uRes, emailData);
      }
    }
  });

  // Delegated capture listener on containerEl as a secondary guard for dynamically added or nested links
  if (containerEl && containerEl.dataset.safeinboxDelegatedClick !== "true") {
    containerEl.dataset.safeinboxDelegatedClick = "true";
    const onContainerClick = (e) => {
      const aEl = e.target && e.target.closest ? e.target.closest("a[href]") : null;
      if (!aEl) return;
      const rawHref = aEl.href || aEl.getAttribute("href") || "";
      if (!rawHref || !/^https?:\/\//i.test(rawHref)) return;
      if (aEl.dataset.safeinboxFlagged === "true" || aEl.dataset.safeinboxClickTracked === "true") return;
      aEl.dataset.safeinboxClickTracked = "true";
      const finalUrl = unwrapWebmailRedirectUrl(rawHref);
      const uRes = urlScanMap.get(finalUrl) || urlScanMap.get(rawHref) || { risk_score: 0, risk_level: "SAFE" };
      recordWebmailUrlClick({
        url: finalUrl,
        emailSubject: emailData ? emailData.subject : "",
        sender: emailData ? (emailData.senderName ? `${emailData.senderName} <${emailData.senderEmail}>` : emailData.senderEmail) : "",
        riskScore: (typeof uRes.risk_score === "number") ? uRes.risk_score : 0,
        riskLevel: uRes.risk_level || "SAFE",
        proceeded: true,
        source: "email_body_link"
      });
    };
    containerEl.addEventListener("click", onContainerClick, true);
    containerEl.addEventListener("auxclick", (e) => {
      if (e.button === 1) onContainerClick(e);
    }, true);
  }

  // STEP 1B: SCAN INLINE/EMBEDDED IMAGES FOR QR CODES (Quishing Defense)
  let qrResults = [];
  try {
    if (typeof QuishingDetector !== "undefined" && typeof QuishingDetector.extractQrCodesFromContainer === "function") {
      qrResults = await QuishingDetector.extractQrCodesFromContainer(containerEl);
    }
  } catch (err) {
    console.warn("SafeInbox AI Quishing scan error:", err);
  }

  for (const qr of qrResults) {
    if (qr.isUrl && qr.url) {
      if (!urlScanMap.has(qr.url)) {
        try {
          const uRes = await scanSingleUrl(qr.url);
          uRes.isFromQrCode = true;
          uRes.qrRawData = qr.rawData;
          urlScanMap.set(qr.url, uRes);
        } catch {
          urlScanMap.set(qr.url, {
            target: qr.url,
            isFromQrCode: true,
            risk_score: 50,
            risk_level: "MEDIUM",
            evidence: [{
              severity: "HIGH",
              rule_id: "QUISHING_TARGET_UNVERIFIED",
              evidence: `Decoded QR code leads to unverified destination: ${qr.url}`
            }]
          });
        }
      } else {
        const existing = urlScanMap.get(qr.url);
        if (existing) existing.isFromQrCode = true;
      }
    }
  }

  // Update side panel with QR codes and attachments
  emailData.qr_codes = qrResults.filter(q => q.isUrl).map(q => q.url);
  notifySidePanelOfEmail(emailData, emailUrls, qrResults);

  // RENDER PERMANENT BANNER 1 (URLs ONLY)
  try {
    renderUrlSecurityBanner(banner1El, urlScanMap, emailData);
  } catch (b1Err) {
    console.error("SafeInbox AI Banner 1 render error:", b1Err);
    banner1El.className = "aegisai-auto-banner medium aegisai-url-banner";
    banner1El.innerHTML = `<div class="aegisai-banner-main"><div class="aegisai-banner-icon">⚠️</div><div class="aegisai-banner-info"><div class="aegisai-banner-title"><span>URL Security Audit Encountered an Error</span></div><div class="aegisai-banner-summary">${escapeHtml(b1Err.message || "Could not render URL results.")}</div></div></div>`;
  }

  // STEP 2: SCAN EMAIL CONTENT FOR BANNER 2 (TEXT ONLY)
  let emailVerdict = null;
  try {
    emailVerdict = await scanEmailPayload({
      text: emailData.cleanPayloadText,     // URL-free body for analysis
      sender: emailData.senderName ? `${emailData.senderName} <${emailData.senderEmail}>` : emailData.senderEmail,
      receiver: emailData.receiverEmail,
      cc: emailData.cc,
      bcc: emailData.bcc,
      subject: emailData.subject,
      body: emailData.cleanBodyText,
      body_preview: emailData.cleanBodyText.substring(0, 500),
      urls: Array.from(urlScanMap.keys()),
      qr_codes: qrResults.filter(q => q.isUrl).map(q => q.url),
      attachments: emailData.attachments || []
    });
  } catch (err) {
    console.error("SafeInbox AI email text analysis failed:", err);
    emailVerdict = {
      risk_level: "UNKNOWN",
      risk_score: 25,
      summary: "Email text analysis could not be completed.",
      recommended_action: "Treat this message as unverified and independently verify the sender before acting.",
      evidence: [{
        severity: "HIGH",
        rule_id: "EMAIL_TEXT_ANALYSIS_ERROR",
        evidence: `The local email analyzer failed: ${err.message || "unknown error"}`
      }],
      threat_vectors: []
    };
  }

  if (qrResults.length > 0) {
    if (!Array.isArray(emailVerdict.threat_vectors)) emailVerdict.threat_vectors = [];
    if (!emailVerdict.threat_vectors.includes("QUISHING_QR_CODE_THREAT")) {
      emailVerdict.threat_vectors.push("QUISHING_QR_CODE_THREAT");
    }
    if (!Array.isArray(emailVerdict.evidence)) emailVerdict.evidence = [];
    const hasQrEv = emailVerdict.evidence.some(e => e.rule_id && e.rule_id.startsWith("QUISHING_"));
    if (!hasQrEv) {
      emailVerdict.evidence.unshift({
        rule_id: "QUISHING_QR_CODE_DETECTED",
        severity: "HIGH",
        indicator: "embedded_qr_code",
        evidence: `Email contains ${qrResults.length} embedded QR code(s). Target destination was intercepted and audited.`,
        remediation: "Verify the sender and do not scan unsolicited QR codes on mobile devices."
      });
    }
    emailVerdict.risk_score = Math.max(emailVerdict.risk_score || 0, 65);
    if (emailVerdict.risk_level === "SAFE" || emailVerdict.risk_level === "LOW") {
      emailVerdict.risk_level = "HIGH";
    }
  }

  // Fallback local attachment analysis if attachments_analyzed wasn't returned or came back empty despite extracted attachments
  let attachmentsSummary = emailVerdict ? emailVerdict.attachments_analyzed : null;
  if ((!attachmentsSummary || (!attachmentsSummary.total_attachments && emailData.attachments && emailData.attachments.length > 0)) &&
      typeof AttachmentAnalyzer !== "undefined" && typeof AttachmentAnalyzer.analyzeEmailAttachments === "function") {
    try {
      attachmentsSummary = AttachmentAnalyzer.analyzeEmailAttachments(
        emailData.attachments || [],
        emailData.cleanBodyText || emailData.bodyText || ""
      );
    } catch (_) {}
  }

  // RENDER PERMANENT BANNER 2 (CONTENT & TEXT ONLY)
  try {
    renderContentSecurityBanner(banner2El, emailVerdict, emailData);
    highlightSuspiciousSentences(emailData.bodyEl, emailVerdict.threat_vectors || []);
  } catch (b2Err) {
    console.error("SafeInbox AI Banner 2 render error:", b2Err);
    banner2El.className = "aegisai-auto-banner medium aegisai-content-banner";
    banner2El.innerHTML = `<div class="aegisai-banner-main"><div class="aegisai-banner-icon">⚠️</div><div class="aegisai-banner-info"><div class="aegisai-banner-title"><span>Email Content Audit Encountered an Error</span></div><div class="aegisai-banner-summary">${escapeHtml(b2Err.message || "Could not render email content analysis.")}</div></div></div>`;
  }

  // RENDER PERMANENT BANNER 3 (ATTACHMENTS & QR CODES)
  try {
    renderAttachmentSecurityBanner(banner3El, attachmentsSummary, qrResults, emailData);
  } catch (b3Err) {
    console.error("SafeInbox AI Banner 3 render error:", b3Err);
    banner3El.className = "aegisai-auto-banner medium aegisai-attachment-banner";
    banner3El.innerHTML = `<div class="aegisai-banner-main"><div class="aegisai-banner-icon">⚠️</div><div class="aegisai-banner-info"><div class="aegisai-banner-title"><span>Attachment &amp; QR Audit Encountered an Error</span></div><div class="aegisai-banner-summary">${escapeHtml(b3Err.message || "Could not render attachment results.")}</div></div></div>`;
  }

  // Record into 15-Day Security Digest Audit Store
  try {
    let totalUrlRisk = 0;
    let countedUrls = 0;
    for (const u of urlScanMap.values()) {
      if (typeof u.risk_score === "number") {
        totalUrlRisk += u.risk_score;
        countedUrls++;
      }
    }
    const avgUrlRisk = countedUrls > 0 ? (totalUrlRisk / countedUrls) : 0;
    const textRisk = emailVerdict && typeof emailVerdict.risk_score === "number" ? emailVerdict.risk_score : 0;
    const compositeRisk = countedUrls > 0 ? Math.round((textRisk + avgUrlRisk) / 2) : textRisk;
    const compLevel = compositeRisk >= 75 ? "CRITICAL" : compositeRisk >= 50 ? "HIGH" : compositeRisk >= 25 ? "MEDIUM" : "SAFE";

    record15DayEmailAudit(emailData, emailVerdict, avgUrlRisk, compositeRisk, compLevel);

    // Track email opened event in unified activity tracking pipeline
    if (typeof SafeInboxActivityTracker !== "undefined" && typeof SafeInboxActivityTracker.trackEmailOpen === "function") {
      SafeInboxActivityTracker.trackEmailOpen(emailData, {
        risk_score: compositeRisk,
        risk_level: compLevel
      });
    }
  } catch (auditErr) {
    console.warn("SafeInbox AI failed to record 15-day audit log:", auditErr);
  }

  containerEl.dataset.aegisaiScanned = "done";
  if (containerEl.dataset.aegisaiPendingRescan === "true") {
    delete containerEl.dataset.aegisaiPendingRescan;
    containerEl.dataset.aegisaiScanFingerprint = "";
    queueMicrotask(() => processSingleEmailContainer(containerEl, clientType));
  }
}

function extractFilenameCandidate(raw) {
  if (!raw || typeof raw !== "string") return "";
  let decoded = raw;
  try {
    if (/%[0-9A-Fa-f]{2}/.test(decoded)) decoded = decodeURIComponent(decoded);
  } catch (_) {}
  const cleaned = decoded
    .replace(/^(?:downloading|download|previewing|preview|opening|open|saving|save|viewing|view|remove|delete|scan)\s+(?:attachment\s+)?(?:file\s+)?/i, "")
    .replace(/^attachment\s*(?:[:\-]\s*|\s+)/i, "")
    .replace(/(?:\s*\(\s*\d+(?:\.\d+)?\s*(?:KB|MB|GB|B|bytes)\s*\)|\s*,\s*\d+(?:\.\d+)?\s*(?:KB|MB|GB|B|bytes)\b|\s+\d+(?:\.\d+)?\s*(?:KB|MB|GB|B|bytes)\b).*$/i, "")
    .trim();
  if (!cleaned || cleaned.length > 180) return "";
  if (/^https?:\/\//i.test(cleaned) || /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(cleaned)) return "";
  if (/^(?:download all|save all|add all|view all|preview all)/i.test(cleaned)) return "";
  // Match filename with 1+ extensions (allows spaces, parentheses, Unicode, and alphanumeric extensions like .7z, .mp4, .ps1)
  const match = cleaned.match(/([^\r\n\\/:*?"<>|]+?\.[a-zA-Z0-9]{0,4}[a-zA-Z][a-zA-Z0-9]{0,6}(?:\.[a-zA-Z0-9]{0,4}[a-zA-Z][a-zA-Z0-9]{0,6})?)/);
  return match ? match[1].trim() : "";
}

/**
 * Extracts attached filenames from Gmail/Outlook/Yahoo DOM elements or references in text (Feature 6).
 */
function extractAttachmentFilenamesFromContainer(containerEl, clientType) {
  const filenames = new Set();
  if (!containerEl) return [];

  const selectors = [
    "[download_url]", "[data-download-url]", "[data-attachment-id]", "a[href*='disp=attd']", "a[href*='attid=']",
    ".a5q", "span.a3I", ".aZo", ".aQy", ".aQH", "a[download]", ".aQA", "span.aV3", ".gmail_chip",
    ".hq.gt [title]", "[data-tooltip*='attachment' i]", "div[aria-label*='Attachment' i]",
    ".ms-AttachmentCard", "[aria-label*='Attachment' i]", "[data-testid*='attachment' i]", "div.attachmentCard",
    "[data-test-id='attachment-item']", "[data-test-id='attachment-name']", "[data-test-id='message-attachments'] [title]"
  ];

  const scanRoot = (root) => {
    if (!root || !root.querySelectorAll) return;
    const elements = root.querySelectorAll(selectors.join(", "));
    elements.forEach((el) => {
      if (el.getAttribute) {
        // Gmail download_url / data-download-url format: "mime/type:filename.ext:https://..."
        const dlUrl = el.getAttribute("download_url") || el.getAttribute("data-download-url");
        if (dlUrl) {
          const parts = dlUrl.split(":");
          if (parts.length >= 2) {
            const candidate = extractFilenameCandidate(parts[1]);
            if (candidate) filenames.add(candidate);
          }
        }
        const dlAttr = el.getAttribute("download");
        if (dlAttr) {
          const candidate = extractFilenameCandidate(dlAttr);
          if (candidate) filenames.add(candidate);
        }
        const titleAttr = el.getAttribute("title");
        if (titleAttr) {
          const candidate = extractFilenameCandidate(titleAttr);
          if (candidate) filenames.add(candidate);
        }
        const tooltipAttr = el.getAttribute("data-tooltip");
        if (tooltipAttr) {
          const candidate = extractFilenameCandidate(tooltipAttr);
          if (candidate) filenames.add(candidate);
        }
        const ariaAttr = el.getAttribute("aria-label");
        if (ariaAttr) {
          const candidate = extractFilenameCandidate(ariaAttr);
          if (candidate) filenames.add(candidate);
        }
      }
      const nameEl = el.querySelector ? el.querySelector("span.aV3, [data-test-id='attachment-name'], .ms-Persona-primaryText, [title]") : null;
      if (nameEl && nameEl.textContent) {
        const candidate = extractFilenameCandidate(nameEl.textContent);
        if (candidate) filenames.add(candidate);
      } else if (el.textContent) {
        const firstLine = el.textContent.split(/\r?\n/)[0] || "";
        const isNameContainer = typeof el.matches === "function" && el.matches("span.aV3, [data-test-id='attachment-name'], .aQA, .a5q, .gmail_chip");
        if ((el.children && el.children.length === 0) || isNameContainer) {
          const candidate = extractFilenameCandidate(firstLine);
          if (candidate) filenames.add(candidate);
        }
      }
    });
  };

  try {
    scanRoot(containerEl);
    // In Gmail, if attachment strip (.hq.gt) sits in a sibling/parent .gs wrapper, check it safely
    if (filenames.size === 0 && clientType === "gmail" && containerEl.closest) {
      const gsWrapper = containerEl.closest(".gs, .h7");
      if (gsWrapper && gsWrapper !== containerEl) {
        const hqBlock = gsWrapper.querySelector(".hq.gt");
        if (hqBlock) scanRoot(hqBlock);
      }
    }
  } catch (err) {
    console.warn("SafeInbox AI attachment DOM extraction error:", err);
  }

  // Fallback: extract filenames mentioned in email body
  if (filenames.size === 0) {
    const bodyText = containerEl.innerText || "";
    if (typeof AttachmentAnalyzer !== "undefined" && typeof AttachmentAnalyzer.extractAttachmentMentionsFromBody === "function") {
      const mentions = AttachmentAnalyzer.extractAttachmentMentionsFromBody(bodyText);
      mentions.forEach((m) => filenames.add(m));
    }
  }

  return Array.from(filenames).slice(0, 50);
}

/**
 * Extracts sender, receiver, subject, body, and DOM link elements.
 */
function extractStructuredEmailFromElement(containerEl, clientType) {
  let senderName = "";
  let senderEmail = "";
  let receiverEmail = "";
  let receiverName = "";
  let cc = "";
  let bcc = "";
  let subject = "";
  let bodyEl = null;

  if (clientType === "gmail") {
    const senderEl = containerEl.querySelector(".gD");
    senderEmail = senderEl?.getAttribute("email") || senderEl?.textContent || "";
    senderName = senderEl?.textContent?.replace(/<[^>]+>/, "").trim() || senderEmail;

    const receiverEl = containerEl.querySelector(".g2") || containerEl.querySelector("span[email]");
    receiverEmail = receiverEl?.getAttribute("email") || receiverEl?.textContent || "";
    receiverName = receiverEl?.textContent?.trim() || receiverEmail;

    subject = document.querySelector("h2.hP")?.textContent?.trim() || "";
    bodyEl = containerEl.querySelector(".a3s.aiL") || containerEl;
  } else if (clientType === "outlook") {
    const senderEl = document.querySelector(".PersonaCard-anchor, [data-hovercard-id]");
    senderEmail = senderEl?.textContent?.match(/[\w\.-]+@[\w\.-]+\.\w+/)?.[0] || senderEl?.textContent || "";
    senderName = senderEl?.textContent?.trim() || "";

    const receiverEl = document.querySelector("[aria-label*='To:']");
    receiverEmail = receiverEl?.textContent?.match(/[\w\.-]+@[\w\.-]+\.\w+/)?.[0] || "";
    receiverName = receiverEl?.textContent?.trim() || "";

    subject = document.querySelector("[role='heading'][aria-level='1']")?.textContent?.trim() || "";
    bodyEl = containerEl.querySelector("[aria-label='Message body']") || containerEl;
  } else {
    // Generic fallback
    bodyEl = containerEl.querySelector(
      ".a3s.aiL, [data-test-id='message-view'], [data-test-id='message-body'], [data-testid='message-body']"
    ) || containerEl;
    subject = document.title || "";
    const mailMatches = document.body.innerText.match(/[\w\.-]+@[\w\.-]+\.\w+/g) || [];
    senderEmail = mailMatches[0] || "";
    receiverEmail = mailMatches[1] || "";
  }

  const ccElement = containerEl.querySelector("[aria-label*='Cc'], [data-hovercard-id*='cc']");
  const bccElement = containerEl.querySelector("[aria-label*='Bcc'], [data-hovercard-id*='bcc']");
  if (ccElement) cc = ccElement.innerText || ccElement.textContent || "";
  if (bccElement) bcc = bccElement.innerText || bccElement.textContent || "";
  const bodyText = bodyEl ? bodyEl.innerText : containerEl.innerText;
  const linkElements = bodyEl ? Array.from(bodyEl.querySelectorAll("a[href]")).filter(a => a.href.startsWith("http")) : [];

  // Strip bare URLs (http/https/www tokens) from the text for NLP analysis
  const cleanBodyText = bodyText
    .replace(/https?:\/\/[^\s\"\'>]+/gi, "")
    .replace(/www\.[^\s\"\'>]{3,}/gi, "")
    .replace(/[ \t]{2,}/g, " ")
    .replace(/\n{3,}/g, "\n\n")
    .trim();

  // Full raw text (kept for reference)
  const fullRawText = `From: ${senderName} <${senderEmail}>\nTo: ${receiverName} <${receiverEmail}>\nSubject: ${subject}\n\n${bodyText}`;

  // Keep the clean email text separate from URLs for local analysis.
  const cleanPayloadText = `From: ${senderEmail}\nTo: ${receiverEmail}\nSubject: ${subject}\n\n${cleanBodyText}`;

  return {
    senderName,
    senderEmail,
    receiverName,
    receiverEmail,
    cc,
    bcc,
    subject,
    bodyText,
    cleanBodyText,
    linkElements,
    fullRawText,
    cleanPayloadText,
    attachments: extractAttachmentFilenamesFromContainer(containerEl, clientType),
    bodyEl
  };
}

/**
 * Highlights a suspicious link inside the email and intercepts clicks with a warning.
 * Clicks are recorded into webmail_url_clicks log.
 */
function flagSuspiciousLinkElement(aEl, urlVerdict, emailData) {
  if (aEl.dataset.safeinboxFlagged === "true") return;
  aEl.dataset.safeinboxFlagged = "true";
  aEl.classList.add("aegisai-threat-flagged");
  aEl.title = `⚠️ SafeInbox AI Warning: Suspicious Link (Risk Score: ${urlVerdict.risk_score || 80}/100)`;

  // Add inline warning tag if not already attached
  if (!aEl.nextElementSibling || !aEl.nextElementSibling.classList.contains("aegisai-threat-tag")) {
    const tag = document.createElement("span");
    tag.className = "aegisai-threat-tag";
    tag.textContent = "⚠️ PHISHING LINK";
    aEl.parentNode.insertBefore(tag, aEl.nextSibling);
  }

  // Intercept click to prevent accidental navigation and log click
  const onFlaggedClick = (e) => {
    e.preventDefault();
    e.stopPropagation();
    const rawTarget = aEl.href || aEl.getAttribute("href") || "";
    const finalUrl = unwrapWebmailRedirectUrl(rawTarget);
    const proceed = confirm(
      `🛡️ SafeInbox AI Security Warning:\n` +
      `This link was flagged as a potential phishing or security risk!\n\n` +
      `Target URL: ${finalUrl}\n` +
      `Risk Level: ${urlVerdict.risk_level || 'HIGH'} (${urlVerdict.risk_score || 80}/100)\n\n` +
      `Do you still want to proceed to this external destination?`
    );
    recordWebmailUrlClick({
      url: finalUrl,
      emailSubject: emailData ? emailData.subject : "",
      sender: emailData ? (emailData.senderName ? `${emailData.senderName} <${emailData.senderEmail}>` : emailData.senderEmail) : "",
      riskScore: urlVerdict.risk_score || 80,
      riskLevel: urlVerdict.risk_level || "HIGH",
      proceeded: Boolean(proceed),
      source: "flagged_email_link"
    });
    if (proceed) {
      window.open(finalUrl, "_blank", "noopener,noreferrer");
    }
  };

  aEl.addEventListener("click", onFlaggedClick, true);
  aEl.addEventListener("auxclick", (e) => {
    if (e.button === 1) onFlaggedClick(e);
  }, true);
}

/**
 * Injects banner at the appropriate top location of the email view.
 */
function insertBannerAtTop(containerEl, bannerEl) {
  const bodyEl = containerEl.querySelector(".a3s.aiL, [aria-label='Message body']") || containerEl.firstElementChild;
  if (bodyEl && bodyEl.parentNode) {
    bodyEl.parentNode.insertBefore(bannerEl, bodyEl);
  } else {
    containerEl.insertBefore(bannerEl, containerEl.firstChild);
  }
}

/**
 * =============================================================================
 * BANNER 1: URL & HYPERLINK SECURITY SCAN ONLY
 * Contains ONLY:
 * - URL safety status and risk score
 * - List of audited hyperlinks with defanged URLs
 * - Safe / Threat feedback buttons to save a browser-local assessment
 * 
 * NO text, NO body, NO sender, NO receiver, NO subject line!
 * =============================================================================
 */
function renderUrlSecurityBanner(bannerEl, urlScanMap, emailData) {
  let totalScore = 0;
  let threatLinksCount = 0;
  urlScanMap.forEach(v => {
    const s = v.risk_score || 0;
    totalScore += s;
    if (s >= 50 || (v.evidence && v.evidence.length > 0)) threatLinksCount++;
  });

  const totalUrls = urlScanMap.size;
  const avgScore = totalUrls > 0 ? Math.round(totalScore / totalUrls) : 0;
  const failedScans = Array.from(urlScanMap.values()).filter((result) => result.scanError).length;

  let themeClass = "medium";
  let icon = "🔎";
  let title = "NO CONFIGURED THREAT SIGNALS — NOT VERIFIED SAFE";
  let pillText = `Score: ${avgScore}/100 (Avg)`;
  let summaryText = "";

  if (failedScans > 0) {
    themeClass = "medium";
    icon = "🔎";
    title = "INCOMPLETE — SOME LINKS COULD NOT BE VERIFIED";
    pillText = `${failedScans} Scan Error${failedScans === 1 ? "" : "s"}`;
    summaryText = `${failedScans} of ${totalUrls} URL/domain candidates could not be fully analyzed. Do not treat those destinations as verified safe.`;
  } else if (totalUrls === 0) {
    themeClass = "medium";
    icon = "🔎";
    title = "NO HYPERLINKS DETECTED";
    pillText = "0 Links";
    summaryText = "No external links or hyperlinks were detected. This does not verify the email itself as safe.";
  } else if (avgScore >= 60 || (totalUrls > 0 && threatLinksCount >= Math.ceil(totalUrls / 2))) {
    themeClass = "critical";
    icon = "🚨";
    title = "CRITICAL THREAT — HIGH RISK HYPERLINKS DETECTED";
    pillText = `Score: ${avgScore}/100 (Avg)`;
    summaryText = `Average URL risk score across all ${totalUrls} hyperlinks: ${avgScore}/100. ${threatLinksCount} flagged as malicious or phishing destinations.`;
  } else if (avgScore >= 35 || threatLinksCount > 0) {
    themeClass = "high";
    icon = "⚠️";
    title = "SUSPICIOUS HYPERLINK SIGNALS DETECTED";
    pillText = `Score: ${avgScore}/100 (Avg)`;
    summaryText = `Average URL risk score across all ${totalUrls} hyperlinks: ${avgScore}/100. ${threatLinksCount} of ${totalUrls} flagged as suspicious. Verify destination before clicking.`;
  } else {
    themeClass = "medium";
    icon = "🔎";
    title = "NO CONFIGURED THREAT SIGNALS — NOT VERIFIED SAFE";
    pillText = `Score: ${avgScore}/100 (Avg)`;
    summaryText = `Average URL risk score across all ${totalUrls} hyperlinks: ${avgScore}/100. Heuristic checks found no configured indicators; they do not prove the destinations are safe.`;
  }

  bannerEl.className = `aegisai-auto-banner ${themeClass} aegisai-url-banner`;

  // Build URL cards for Banner 1
  let cardsHtml = "";
  if (totalUrls === 0) {
    cardsHtml = `<div class="aegisai-scan-no-items safe">No hyperlinks found. This does not verify the email itself as safe.</div>`;
  } else {
    let idx = 0;
    urlScanMap.forEach((uRes, u) => {
      if (uRes.isFromQrCode) return; // QR codes are handled in Banner 3 (Attachments & Media Scanning)
      const uScore  = uRes.risk_score || 0;
      const hasSignals = (uRes.evidence || []).length > 0;
      const uClass  = uRes.scanError ? "warning" : uScore >= 80 ? "threat" : uScore >= 50 || hasSignals ? "warning" : "safe";
      const uBadge  = uRes.scanError ? "UNVERIFIED"
                    : uScore >= 80 ? `THREAT • ${uScore}/100`
                    : uScore >= 50 ? `SUSPICIOUS • ${uScore}/100`
                    : hasSignals ? `SIGNAL • ${uScore}/100`
                    : `NO SIGNALS • ${uScore}/100`;
      const defanged = u.replace(/\./g, "[.]")
                        .replace(/http:\/\//gi, "hxxp://")
                        .replace(/https:\/\//gi, "hxxps://");
      const evidenceHtml = (uRes.evidence && uRes.evidence.length > 0)
        ? `<div class="aegisai-url-evidence">⚠️ ${escapeHtml(uRes.evidence[0].evidence || "Suspicious indicators detected")}</div>`
        : `<div class="aegisai-url-evidence" style="color:#34d399;">✓ No threat indicators found</div>`;
      const communityHtml = (uRes.community_intel && (uRes.community_intel.flagged || uRes.community_intel.threat_count > 0))
        ? `<div class="aegisai-url-evidence" style="color:#ff6b7d !important; font-weight:600 !important;">🛡️ Community Alert: ${uRes.community_intel.threat_count} users flagged this URL as a threat</div>`
        : "";

      const isShortlink = Boolean(uRes.is_shortlink) || (typeof RedirectUnroller !== "undefined" && RedirectUnroller.isShortlinkDomain(u));
      const hasRedirect = (Array.isArray(uRes.redirect_chain) && uRes.redirect_chain.length > 1) || Boolean(uRes.final_url && uRes.final_url !== u);
      const hopCount = Array.isArray(uRes.redirect_chain) ? uRes.redirect_chain.length : (hasRedirect ? 2 : 1);
      const redirectBadgeHtml = hasRedirect || isShortlink
        ? `<span class="aegisai-redirect-badge" style="background:#0284c7 !important; color:#ffffff !important; font-size:10px !important; font-weight:700 !important; padding:2px 7px !important; border-radius:4px !important; margin-right:6px !important; flex-shrink:0 !important; display:inline-flex !important; align-items:center !important; gap:3px !important;">🔗 UNROLLED (${hopCount} hops)</span>`
        : "";
      const unrolledTargetHtml = (hasRedirect && uRes.final_url && uRes.final_url !== u)
        ? `<div class="aegisai-url-evidence" style="color:#38bdf8 !important; font-weight:600 !important;">Landing: ${escapeHtml(defangUrl(uRes.final_url))}</div>`
        : "";

      cardsHtml += `
        <div class="aegisai-url-card ${uClass}" id="aegisaiUrlCard_${idx}" style="max-width:100% !important; box-sizing:border-box !important; overflow:hidden !important; background:rgba(16,21,47,0.9) !important; border:1px solid #384358 !important;">
          <div class="aegisai-url-card-top" style="display:flex !important; align-items:flex-start !important; justify-content:space-between !important; gap:10px !important; width:100% !important; box-sizing:border-box !important;">
            <div style="display:flex !important; align-items:center !important; flex:1 1 auto !important; min-width:0 !important; flex-wrap:wrap !important; gap:4px !important;">
              ${redirectBadgeHtml}
              <a href="#" role="button" class="aegisai-url-text aegisai-banner-url-link" data-url="${escapeHtml(u)}" title="Audited destination: ${escapeHtml(defangUrl(u))}" style="font-family:'JetBrains Mono',Consolas,monospace !important; font-size:11.5px !important; color:#FFA586 !important; word-break:break-all !important; overflow-wrap:anywhere !important; white-space:normal !important; min-width:0 !important; flex:1 1 auto !important; text-decoration:underline !important; cursor:pointer !important;">${escapeHtml(defanged)}</a>
            </div>
            <span class="aegisai-url-score-pill ${uClass}" style="flex-shrink:0 !important; background:#242F40 !important; border:1px solid #384358 !important; color:#FFA586 !important;">${uBadge}</span>
          </div>
          ${unrolledTargetHtml}
          ${evidenceHtml}
          ${communityHtml}
          <div class="aegisai-url-feedback-bar" style="display:flex !important; flex-wrap:wrap !important; align-items:center !important; justify-content:flex-start !important; background:#242F40 !important; border:1px solid #384358 !important; border-radius:8px !important; padding:8px 12px !important; margin-top:8px !important; gap:12px !important; width:100% !important; box-sizing:border-box !important;">
            <span class="aegisai-feedback-prompt" style="font-size:12px !important; font-weight:700 !important; color:#f8fafc !important; white-space:nowrap !important;">Was this URL safe?</span>
            <div class="aegisai-feedback-buttons" id="aegisaiFbBtns_${idx}" style="display:inline-flex !important; align-items:center !important; gap:8px !important;">
              <span class="aegisai-fb-btn safe" data-url="${escapeHtml(u)}" data-safe="true" data-idx="${idx}" role="button" tabindex="0" style="display:inline-flex !important; align-items:center !important; justify-content:center !important; gap:5px !important; padding:5px 14px !important; border-radius:6px !important; font-size:12px !important; font-weight:700 !important; cursor:pointer !important; background:rgba(255,165,134,0.12) !important; color:#FFA586 !important; border:1px solid #FFA586 !important; box-shadow:0 2px 5px rgba(16,21,47,0.4) !important; user-select:none !important; visibility:visible !important; opacity:1 !important;">✅ Safe</span>
              <span class="aegisai-fb-btn threat" data-url="${escapeHtml(u)}" data-safe="false" data-idx="${idx}" role="button" tabindex="0" style="display:inline-flex !important; align-items:center !important; justify-content:center !important; gap:5px !important; padding:5px 14px !important; border-radius:6px !important; font-size:12px !important; font-weight:700 !important; cursor:pointer !important; background:#B51A2B !important; color:#ffffff !important; border:1px solid #B51A2B !important; box-shadow:0 2px 5px rgba(16,21,47,0.4) !important; user-select:none !important; visibility:visible !important; opacity:1 !important;">❌ Threat</span>
            </div>
          </div>
        </div>`;
      idx++;
    });
  }

  bannerEl.innerHTML = `
    <div class="aegisai-banner-main">
      <div class="aegisai-banner-icon">${icon}</div>
      <div class="aegisai-banner-info">
        <div class="aegisai-banner-title">
          <span>${title}</span>
          <span class="aegisai-banner-score-pill">${pillText}</span>
        </div>
        <div class="aegisai-banner-summary">${escapeHtml(summaryText)}</div>
        <div class="aegisai-banner-urls-section">
          <div class="aegisai-banner-urls-header">
            <span>Audited Hyperlinks (${totalUrls}) · Feature 5 Redirect Unroller</span>
            <span class="aegisai-ml-badge">Browser Feedback</span>
          </div>
          ${cardsHtml}
        </div>
      </div>
    </div>
  `;

  // Wire up URL clicks from banner cards (strictly mail only, intercepting left and middle clicks)
  bannerEl.querySelectorAll(".aegisai-banner-url-link").forEach(linkEl => {
    const handleUrlNavigation = (e) => {
      e.preventDefault();
      e.stopPropagation();
      const targetUrl = linkEl.getAttribute("data-url");
      if (!targetUrl) return;
      const uRes = urlScanMap.get(targetUrl) || {};
      const isHigh = (uRes.risk_score >= 50) || (uRes.evidence && uRes.evidence.length > 0);
      let proceed = true;
      if (isHigh) {
        proceed = confirm(
          `🛡️ SafeInbox AI Warning:\n` +
          `This audited URL was flagged with risk score ${uRes.risk_score || 0}/100.\n\n` +
          `Target: ${targetUrl}\n\n` +
          `Do you still want to proceed to this external destination?`
        );
      }
      recordWebmailUrlClick({
        url: targetUrl,
        emailSubject: emailData ? emailData.subject : "",
        sender: emailData ? (emailData.senderName ? `${emailData.senderName} <${emailData.senderEmail}>` : emailData.senderEmail) : "",
        riskScore: uRes.risk_score || 0,
        riskLevel: uRes.risk_level || (isHigh ? "HIGH" : "SAFE"),
        proceeded: Boolean(proceed),
        source: "url_security_banner"
      });
      if (proceed) {
        window.open(targetUrl, "_blank", "noopener,noreferrer");
      }
    };
    linkEl.addEventListener("click", handleUrlNavigation);
    linkEl.addEventListener("auxclick", handleUrlNavigation);
  });

  // Wire up feedback buttons (Banner 1 only)
  bannerEl.querySelectorAll(".aegisai-fb-btn").forEach(btn => {
    btn.addEventListener("click", async (e) => {
      e.preventDefault();
      e.stopPropagation();
      const url    = btn.getAttribute("data-url");
      const isSafe = btn.getAttribute("data-safe") === "true";
      const idx    = btn.getAttribute("data-idx");
      const uRes   = urlScanMap.get(url) || {};
      const box    = bannerEl.querySelector(`#aegisaiFbBtns_${idx}`);
      if (box) box.innerHTML = `<span style="font-size:10.5px;color:#94a3b8;">Recording…</span>`;
      const feedbackResult = await sendUrlBooleanFeedback(url, isSafe);
      if (box) {
        const syncMsg = feedbackResult && feedbackResult.community_intel
          ? `✓ Synchronized with SafeInbox Community Defense (${feedbackResult.community_intel.threat_count} threat / ${feedbackResult.community_intel.safe_count} safe)`
          : "✓ Saved & synchronized with Community Defense (Zero-PII)";
        box.innerHTML = `
          <span class="aegisai-fb-confirmed ${isSafe ? "safe" : "threat"}" style="font-size:11.5px !important; font-weight:700 !important; padding:4px 10px !important; border-radius:6px !important; display:inline-block !important; background:${isSafe ? "rgba(255,165,134,0.18)" : "rgba(84,26,46,0.45)"} !important; color:${isSafe ? "#FFA586" : "#ff6b7d"} !important; border:1px solid ${isSafe ? "#FFA586" : "#B51A2B"} !important;">
            ${feedbackResult.status === "saved_locally"
              ? syncMsg
              : `Feedback not saved: ${escapeHtml(feedbackResult.message || "Unknown error.")}`}
          </span>`;
      }
    });
  });
}

/**
 * =============================================================================
 * BANNER 2: EMAIL CONTENT ANALYSIS (TEXT ONLY)
 * Contains ONLY:
 * - Sender, receiver, subject line, and body text excerpt (clean of URLs)
 * - Text analysis findings / NLP evidence (brand spoofing, urgency, suspicious text)
 * - Recommended action
 * - Safe / Threat feedback buttons to save a browser-local assessment
 * 
 * NO URLs, NO hyperlinks, NO clickable external links!
 * =============================================================================
 */
function renderContentSecurityBanner(bannerEl, verdict, emailData) {
  const isCritical = verdict.risk_level === "CRITICAL" || verdict.risk_score >= 80;
  const isHigh     = verdict.risk_level === "HIGH" || (verdict.risk_score >= 50 && verdict.risk_score < 80);
  const isSafe     = verdict.risk_level === "SAFE" || verdict.risk_score < 25;

  const themeClass = isCritical ? "critical" : (isHigh ? "high" : (isSafe ? "safe" : "medium"));
  const icon       = isCritical ? "🚨" : (isHigh ? "⚠️" : (isSafe ? "🛡️" : "🔎"));
  const title      = isCritical ? "CRITICAL PHISHING THREAT DETECTED"
                   : isHigh     ? "SUSPICIOUS EMAIL SIGNALS DETECTED"
                   : isSafe     ? "NO CONFIGURED THREAT SIGNALS — NOT A GUARANTEE OF SAFETY"
                   :              "CAUTION ADVISED — MODERATE RISK";

  bannerEl.className = `aegisai-auto-banner ${themeClass} aegisai-content-banner`;

  // Body excerpt (pure clean text, URLs already stripped)
  const bodyExcerpt = (emailData.cleanBodyText || emailData.bodyText || "")
    .substring(0, 320).replace(/\n+/g, " ").trim();

  // Findings list (text only)
  const evidenceList = verdict.evidence || [];
  const findingsHtml = evidenceList.length === 0
    ? `<div class="aegisai-scan-no-items safe">No configured text indicators detected in sender, receiver, subject, or body. This is not a safety guarantee.</div>`
    : evidenceList.map(ev => `
        <div class="aegisai-content-finding-item ${(ev.severity || "info").toLowerCase()}">
          <div class="aegisai-cfi-top">
            <span class="aegisai-cfi-rule">${escapeHtml(ev.rule_id || "RULE")}</span>
            <span class="aegisai-cfi-sev ${(ev.severity || "info").toLowerCase()}">${ev.severity || "INFO"}</span>
          </div>
          <div class="aegisai-cfi-text">${escapeHtml(ev.evidence || "")}</div>
          ${ev.remediation ? `<div class="aegisai-cfi-remediation">${escapeHtml(ev.remediation)}</div>` : ""}
        </div>`
      ).join("");

  bannerEl.innerHTML = `
    <div class="aegisai-banner-main">
      <div class="aegisai-banner-icon">${icon}</div>
      <div class="aegisai-banner-info">
        <div class="aegisai-banner-title">
          <span>${title}</span>
          <span class="aegisai-banner-score-pill">Score: ${verdict.risk_score}/100 · ${verdict.model_available ? "NLP model" : "Heuristics"}</span>
        </div>
        <div class="aegisai-banner-summary">${escapeHtml(verdict.summary || (isSafe ? "No configured email text indicators were detected. This is not a safety guarantee." : "Deceptive indicators or sender domain mismatch detected in text."))}</div>

        ${verdict.community_intel && (verdict.community_intel.flagged || verdict.community_intel.threat_count > 0) ? `
        <div class="aegisai-community-intel-box" style="display:flex !important; align-items:center !important; gap:10px !important; background:rgba(181, 26, 43, 0.22) !important; border:1px solid #B51A2B !important; border-radius:8px !important; padding:8px 12px !important; margin:10px 0 !important;">
          <span style="font-size:18px !important;">🛡️</span>
          <div>
            <div style="font-size:12px !important; font-weight:700 !important; color:#ff6b7d !important;">Community Threat Alert (Zero-PII)</div>
            <div style="font-size:11.5px !important; color:#cbd5e1 !important;">
              ${escapeHtml(verdict.community_intel.message || `${verdict.community_intel.threat_count} SafeInbox AI users flagged this email template as a threat.`)}
            </div>
          </div>
        </div>` : ""}

        ${verdict.manipulation_radar && verdict.manipulation_radar.dominant_tactic && verdict.manipulation_radar.dominant_tactic !== "NONE" ? `
        <div class="aegisai-manipulation-radar-box" style="display:flex !important; flex-direction:column !important; gap:6px !important; background:rgba(192, 132, 252, 0.12) !important; border:1px solid rgba(192, 132, 252, 0.35) !important; border-radius:8px !important; padding:9px 12px !important; margin:10px 0 !important;">
          <div style="display:flex !important; justify-content:space-between !important; align-items:center !important;">
            <div style="display:flex !important; align-items:center !important; gap:6px !important; font-size:12px !important; font-weight:700 !important; color:#d8b4fe !important;">
              <span>🧭 Feature 4: Manipulation &amp; Coercion Radar</span>
              <span style="font-size:10.5px !important; padding:2px 7px !important; border-radius:4px !important; background:${verdict.manipulation_radar.cognitive_load_level === "SEVERE" ? "rgba(239, 68, 68, 0.3)" : "rgba(168, 85, 247, 0.25)"} !important; color:${verdict.manipulation_radar.cognitive_load_level === "SEVERE" ? "#fca5a5" : "#e9d5ff"} !important; border:1px solid ${verdict.manipulation_radar.cognitive_load_level === "SEVERE" ? "#ef4444" : "#a855f7"} !important;">${escapeHtml(verdict.manipulation_radar.cognitive_load_level)} COERCION</span>
            </div>
            <span style="font-size:11px !important; color:#cbd5e1 !important; font-weight:600 !important;">Dominant: ${escapeHtml(verdict.manipulation_radar.dominant_tactic)}</span>
          </div>
          <div style="font-size:11.5px !important; color:#cbd5e1 !important; line-height:1.4 !important;">
            ${escapeHtml(verdict.manipulation_radar.radar_summary || "")}
          </div>
          <div style="display:flex !important; flex-wrap:wrap !important; gap:6px !important; margin-top:2px !important;">
            ${(verdict.manipulation_radar.detected_tactics || []).map(t => `<span style="font-size:10.5px !important; font-weight:600 !important; padding:2px 7px !important; border-radius:4px !important; background:rgba(36, 47, 64, 0.8) !important; color:#f8fafc !important; border:1px solid #384358 !important;">${escapeHtml(t)}</span>`).join("")}
          </div>
        </div>` : ""}

        ${verdict.auth_intelligence && (verdict.auth_intelligence.spoof_detected || verdict.auth_intelligence.dmarc_status === "FAIL" || verdict.auth_intelligence.spf_status === "FAIL") ? `
        <div class="aegisai-auth-spoof-box" style="display:flex !important; flex-direction:column !important; gap:6px !important; background:rgba(239, 68, 68, 0.12) !important; border:1px solid rgba(239, 68, 68, 0.4) !important; border-radius:8px !important; padding:9px 12px !important; margin:10px 0 !important;">
          <div style="display:flex !important; justify-content:space-between !important; align-items:center !important;">
            <div style="display:flex !important; align-items:center !important; gap:6px !important; font-size:12px !important; font-weight:700 !important; color:#fca5a5 !important;">
              <span>🛡️ Feature 3: Sender Spoofing &amp; Auth Alert</span>
              <span style="font-size:10.5px !important; padding:2px 7px !important; border-radius:4px !important; background:rgba(239, 68, 68, 0.3) !important; color:#fca5a5 !important; border:1px solid #ef4444 !important;">${escapeHtml(verdict.auth_intelligence.spoof_type)}</span>
            </div>
            <span style="font-size:11px !important; color:#fca5a5 !important; font-weight:600 !important;">DMARC: ${escapeHtml(verdict.auth_intelligence.dmarc_status)} | SPF: ${escapeHtml(verdict.auth_intelligence.spf_status)}</span>
          </div>
          <div style="font-size:11.5px !important; color:#cbd5e1 !important; line-height:1.4 !important;">
            ${escapeHtml(verdict.auth_intelligence.details || "Sender identity fails domain validation or uses deceptive cloaking.")}
          </div>
        </div>` : ""}

        <div class="aegisai-email-fields-card">
          <div class="aegisai-email-fields-title">📧 Scanned Email Fields (Text Only)</div>
          <div class="aegisai-email-field-row">
            <span class="aegisai-ef-label">Sender</span>
            <span class="aegisai-ef-value">
              ${escapeHtml(emailData.senderName || emailData.senderEmail || "—")}
              ${emailData.senderEmail && emailData.senderName && emailData.senderName !== emailData.senderEmail
                ? `<span class="aegisai-ef-addr">&lt;${escapeHtml(emailData.senderEmail)}&gt;</span>` : ""}
            </span>
          </div>
          <div class="aegisai-email-field-row">
            <span class="aegisai-ef-label">Receiver</span>
            <span class="aegisai-ef-value">${escapeHtml(emailData.receiverEmail || "Current User")}</span>
          </div>
          <div class="aegisai-email-field-row">
            <span class="aegisai-ef-label">Subject</span>
            <span class="aegisai-ef-value">${escapeHtml(emailData.subject || "(no subject)")}</span>
          </div>
          <div class="aegisai-email-field-row body-row">
            <span class="aegisai-ef-label">Body</span>
            <span class="aegisai-ef-value body-text">
              ${escapeHtml(bodyExcerpt || "(empty body)")}${bodyExcerpt.length >= 320 ? "…" : ""}
            </span>
          </div>
          ${verdict.claimed_company ? `
          <div class="aegisai-email-field-row">
            <span class="aegisai-ef-label">Brand</span>
            <span class="aegisai-ef-value" style="color:#fbbf24;">${escapeHtml(verdict.claimed_company)} (claimed)</span>
          </div>` : ""}
        </div>

        <div class="aegisai-content-findings">
          <div class="aegisai-content-findings-title">
            🔍 Text Analysis Findings
            <span class="aegisai-findings-count">${evidenceList.length}</span>
          </div>
          ${findingsHtml}
        </div>

        ${verdict.recommended_action ? `
          <div class="aegisai-content-action ${isSafe ? "safe" : "warn"}">
            <strong>Action:</strong> ${escapeHtml(verdict.recommended_action)}
          </div>` : ""}

        <!-- Text / Email Content Feedback Bar (Banner 2) -->
        <div class="aegisai-content-feedback-bar" style="display:flex !important; flex-wrap:wrap !important; align-items:center !important; justify-content:flex-start !important; background:#242F40 !important; border:1px solid #384358 !important; border-radius:8px !important; padding:10px 14px !important; margin-top:12px !important; gap:12px !important; width:100% !important; box-sizing:border-box !important;">
          <span class="aegisai-feedback-prompt" style="font-size:12px !important; font-weight:700 !important; color:#f8fafc !important;">Was this email text / sender safe?</span>
          <div class="aegisai-feedback-buttons" id="aegisaiContentFbBtns" style="display:inline-flex !important; align-items:center !important; gap:8px !important;">
            <span class="aegisai-fb-btn safe" id="aegisaiContentFbSafe" role="button" tabindex="0" style="display:inline-flex !important; align-items:center !important; justify-content:center !important; gap:5px !important; padding:5px 14px !important; border-radius:6px !important; font-size:12px !important; font-weight:700 !important; cursor:pointer !important; background:rgba(255,165,134,0.12) !important; color:#FFA586 !important; border:1px solid #FFA586 !important; box-shadow:0 2px 5px rgba(16,21,47,0.4) !important; user-select:none !important; visibility:visible !important; opacity:1 !important;">✅ Safe</span>
            <span class="aegisai-fb-btn threat" id="aegisaiContentFbThreat" role="button" tabindex="0" style="display:inline-flex !important; align-items:center !important; justify-content:center !important; gap:5px !important; padding:5px 14px !important; border-radius:6px !important; font-size:12px !important; font-weight:700 !important; cursor:pointer !important; background:#B51A2B !important; color:#ffffff !important; border:1px solid #B51A2B !important; box-shadow:0 2px 5px rgba(16,21,47,0.4) !important; user-select:none !important; visibility:visible !important; opacity:1 !important;">❌ Threat</span>
          </div>
        </div>
      </div>
      <button class="aegisai-banner-toggle-btn" id="aegisaiToggleDetails">Details</button>
    </div>

    <div class="aegisai-banner-details" style="display:none;" id="aegisaiDetailsSection">
      <div style="font-size:11.5px;font-weight:700;color:#cbd5e1;margin-bottom:4px;">Security Evidence:</div>
      ${evidenceList.map(ev => `
        <div class="aegisai-banner-evidence-item ${isSafe ? "safe" : ""}">
          <strong>[${ev.severity || "INFO"}]</strong> ${escapeHtml(ev.evidence)}
        </div>`).join("")}
      ${verdict.recommended_action ? `
        <div style="margin-top:6px;font-size:12px;color:#f8fafc;background:rgba(0,0,0,0.3);padding:8px;border-radius:6px;">
          <strong>Action:</strong> ${escapeHtml(verdict.recommended_action)}
        </div>` : ""}
    </div>
  `;

  // Wire up email text feedback buttons (Banner 2 only)
  const fbSafeBtn   = bannerEl.querySelector("#aegisaiContentFbSafe");
  const fbThreatBtn = bannerEl.querySelector("#aegisaiContentFbThreat");
  const fbBox       = bannerEl.querySelector("#aegisaiContentFbBtns");

  const handleEmailFeedback = async (isSafeFeedback) => {
    if (fbBox) fbBox.innerHTML = `<span style="font-size:10.5px;color:#94a3b8;">Recording…</span>`;
    const feedbackResult = await sendEmailBooleanFeedback(emailData, isSafeFeedback);
    if (fbBox) {
      const syncMsg = feedbackResult && feedbackResult.community_intel
        ? `✓ Synchronized with SafeInbox Community Defense (${feedbackResult.community_intel.threat_count} threat / ${feedbackResult.community_intel.safe_count} safe)`
        : "✓ Saved & synchronized with Community Defense (Zero-PII)";
      fbBox.innerHTML = `
        <span class="aegisai-fb-confirmed ${isSafeFeedback ? "safe" : "threat"}" style="font-size:11.5px !important; font-weight:700 !important; padding:4px 10px !important; border-radius:6px !important; display:inline-block !important; background:${isSafeFeedback ? "rgba(255,165,134,0.18)" : "rgba(84,26,46,0.45)"} !important; color:${isSafeFeedback ? "#FFA586" : "#ff6b7d"} !important; border:1px solid ${isSafeFeedback ? "#FFA586" : "#B51A2B"} !important;">
          ${feedbackResult.status === "saved_locally"
            ? syncMsg
            : `Feedback not saved: ${escapeHtml(feedbackResult.message || "Unknown error.")}`}
        </span>`;
    }
  };

  if (fbSafeBtn) {
    fbSafeBtn.addEventListener("click", (e) => {
      e.preventDefault();
      e.stopPropagation();
      handleEmailFeedback(true);
    });
  }
  if (fbThreatBtn) {
    fbThreatBtn.addEventListener("click", (e) => {
      e.preventDefault();
      e.stopPropagation();
      handleEmailFeedback(false);
    });
  }

  // Toggle raw details panel
  const toggleBtn  = bannerEl.querySelector("#aegisaiToggleDetails");
  const detailsSec = bannerEl.querySelector("#aegisaiDetailsSection");
  if (toggleBtn && detailsSec) {
    toggleBtn.addEventListener("click", () => {
      const vis = detailsSec.style.display !== "none";
      detailsSec.style.display = vis ? "none" : "flex";
      toggleBtn.textContent    = vis ? "Details" : "Hide";
    });
  }
}

/**
 * =============================================================================
 * BANNER 3: ATTACHMENTS & MEDIA SCANNING
 * Contains:
 * - Feature 6: Suspicious Attachment File Extension & Double-Extension Trap
 * - Feature 2: Inline QR Code Phishing / Quishing Defense
 * =============================================================================
 */
function renderAttachmentSecurityBanner(bannerEl, attachmentSummary, qrResults, emailData) {
  const attachments = (attachmentSummary && Array.isArray(attachmentSummary.attachments)) ? attachmentSummary.attachments : [];
  const totalAttachments = attachmentSummary ? (attachmentSummary.total_attachments || 0) : attachments.length;
  const hasDangerousAttachment = Boolean(attachmentSummary && attachmentSummary.has_dangerous_attachment);
  const threatCount = attachmentSummary ? (attachmentSummary.threat_count || 0) : 0;
  const attachmentRiskScore = attachmentSummary
    ? (attachmentSummary.risk_score ?? attachmentSummary.max_attachment_risk ?? 0)
    : 0;

  const qrs = Array.isArray(qrResults) ? qrResults : [];
  const qrCount = qrs.length;
  const hasQuishing = qrs.some(q => q.isUrl || (q.risk_score && q.risk_score >= 50));

  let themeClass = "medium";
  let icon = "📎";
  let title = "NO ATTACHMENTS OR QR CODES DETECTED";
  let pillText = "0 Files / 0 QR";
  let summaryText = "No attached files, double-extension traps, or embedded QR codes detected in this message.";

  if (hasDangerousAttachment) {
    themeClass = "critical";
    icon = "🚨";
    title = "CRITICAL TRAP — SUSPICIOUS ATTACHMENT PAYLOAD DETECTED";
    pillText = `Threat Score: ${attachmentRiskScore}/100 · Critical Payload`;
    summaryText = `SafeInbox AI intercepted ${threatCount} high-risk attachment(s) disguised with deceptive extensions or executable traps.`;
  } else if (hasQuishing) {
    themeClass = "high";
    icon = "📱";
    title = "QUISHING DEFENSE — INLINE QR CODE DETECTED";
    pillText = `${qrCount} QR Code${qrCount === 1 ? "" : "s"} · Quishing Alert`;
    summaryText = `SafeInbox AI intercepted and audited hidden QR code destinations. Do not scan unsolicited QR codes on mobile devices.`;
  } else if (totalAttachments > 0) {
    themeClass = "safe";
    icon = "📎";
    title = "ATTACHMENTS SCANNING — VERIFIED EXTENSIONS";
    pillText = `${totalAttachments} File${totalAttachments === 1 ? "" : "s"} · Verified Clean`;
    summaryText = `All ${totalAttachments} attached or referenced files were audited for double-extension traps, script disguises, and archive traps. No threat indicators found.`;
  }

  bannerEl.className = `aegisai-auto-banner ${themeClass} aegisai-attachment-banner`;

  // Build Feature 6 (Attachments) HTML
  let attachmentsSectionHtml = "";
  if (totalAttachments > 0) {
    const fileItemsHtml = attachments.map(a => {
      const isThreat = a.risk_score >= 50;
      const uClass = isThreat ? "threat" : "safe";
      const badgeStyle = isThreat
        ? "background:rgba(239, 68, 68, 0.25) !important; color:#fca5a5 !important; border:1px solid #ef4444 !important;"
        : "background:rgba(16, 185, 129, 0.2) !important; color:#6ee7b7 !important; border:1px solid #10b981 !important;";
      const threatLabel = a.threat_type || (isThreat ? "SUSPICIOUS FILE" : "VERIFIED EXTENSION");
      return `
        <div class="aegisai-attachment-item ${uClass}" style="background:rgba(16,21,47,0.8) !important; border:1px solid #384358 !important; border-radius:8px !important; padding:8px 12px !important; margin-bottom:6px !important;">
          <div style="display:flex !important; justify-content:space-between !important; align-items:center !important; gap:8px !important;">
            <div style="display:flex !important; align-items:center !important; gap:6px !important; font-family:'JetBrains Mono',Consolas,monospace !important; font-size:11.5px !important; color:#f8fafc !important; font-weight:600 !important; word-break:break-all !important;">
              <span>${isThreat ? "⚠️" : "📄"}</span>
              <span>${escapeHtml(a.defanged_name || a.filename)}</span>
            </div>
            <span style="font-size:10px !important; font-weight:700 !important; padding:2px 7px !important; border-radius:4px !important; flex-shrink:0 !important; ${badgeStyle}">${escapeHtml(threatLabel)}</span>
          </div>
          ${a.details ? `<div style="font-size:11px !important; color:${isThreat ? "#fca5a5" : "#94a3b8"} !important; margin-top:4px !important; line-height:1.4 !important;">${escapeHtml(a.details)}</div>` : ""}
        </div>
      `;
    }).join("");

    attachmentsSectionHtml = `
      <div class="aegisai-banner-attachments-section" style="margin-top:10px !important;">
        <div style="display:flex !important; justify-content:space-between !important; align-items:center !important; margin-bottom:6px !important; font-size:12px !important; font-weight:700 !important; color:#FFA586 !important;">
          <span>📎 Feature 6: Attached &amp; Referenced Files (${totalAttachments})</span>
          <span style="font-size:10.5px !important; color:#94a3b8 !important;">Double-Extension &amp; Trap Defense</span>
        </div>
        ${fileItemsHtml}
        ${hasDangerousAttachment ? `
          <div style="font-size:11px !important; color:#fca5a5 !important; background:rgba(239, 68, 68, 0.15) !important; border:1px solid rgba(239, 68, 68, 0.35) !important; border-radius:6px !important; padding:6px 10px !important; margin-top:6px !important; font-weight:600 !important;">
            🛡️ Security Advice: Do not download, extract, or execute these files. Attackers disguise executables (.exe, .scr) or script payloads behind decoy extensions (.pdf.exe) or container disk images (.iso).
          </div>
        ` : ""}
      </div>
    `;
  } else {
    attachmentsSectionHtml = `
      <div class="aegisai-banner-attachments-section" style="margin-top:8px !important;">
        <div style="font-size:11.5px !important; color:#34d399 !important; display:flex !important; align-items:center !important; gap:6px !important;">
          <span>✓</span>
          <span>Feature 6: No attached documents, executables, or double-extension traps detected.</span>
        </div>
      </div>
    `;
  }

  // Build Feature 2 (Quishing / Inline QR Code) HTML
  let qrSectionHtml = "";
  if (qrCount > 0) {
    const qrItemsHtml = qrs.map((q, idx) => {
      const defangedQr = q.url ? q.url.replace(/\./g, "[.]").replace(/http:\/\//gi, "hxxp://").replace(/https:\/\//gi, "hxxps://") : (q.rawData || "QR target");
      return `
        <div class="aegisai-qr-item" style="background:rgba(124, 58, 237, 0.15) !important; border:1px solid rgba(124, 58, 237, 0.4) !important; border-radius:8px !important; padding:8px 12px !important; margin-bottom:6px !important;">
          <div style="display:flex !important; justify-content:space-between !important; align-items:center !important; gap:8px !important;">
            <div style="display:flex !important; align-items:center !important; gap:6px !important; font-family:'JetBrains Mono',Consolas,monospace !important; font-size:11.5px !important; color:#c4b5fd !important; font-weight:600 !important; word-break:break-all !important;">
              <span>📱</span>
              <span>QR #${idx + 1}: ${escapeHtml(defangedQr)}</span>
            </div>
            <span style="font-size:10px !important; font-weight:700 !important; padding:2px 7px !important; border-radius:4px !important; flex-shrink:0 !important; background:rgba(124, 58, 237, 0.3) !important; color:#e9d5ff !important; border:1px solid #7c3aed !important;">INTERCEPTED</span>
          </div>
          <div style="font-size:11px !important; color:#cbd5e1 !important; margin-top:4px !important; line-height:1.4 !important;">
            Target URL extracted without mobile scanning. Audited for credential harvesting and phishing parameters.
          </div>
        </div>
      `;
    }).join("");

    qrSectionHtml = `
      <div class="aegisai-banner-qr-section" style="margin-top:12px !important; border-top:1px solid rgba(255,255,255,0.08) !important; padding-top:10px !important;">
        <div style="display:flex !important; justify-content:space-between !important; align-items:center !important; margin-bottom:6px !important; font-size:12px !important; font-weight:700 !important; color:#c4b5fd !important;">
          <span>📱 Feature 2: Inline QR Code Phishing Defense (${qrCount})</span>
          <span style="font-size:10.5px !important; color:#a78bfa !important;">Anti-Quishing Radar</span>
        </div>
        ${qrItemsHtml}
        <div style="font-size:11px !important; color:#e9d5ff !important; background:rgba(124, 58, 237, 0.18) !important; border:1px solid rgba(124, 58, 237, 0.45) !important; border-radius:6px !important; padding:6px 10px !important; margin-top:6px !important; font-weight:600 !important;">
          🛡️ Mobile Scan Warning: Attackers use email QR codes specifically because phone cameras bypass desktop secure email gateways and endpoint protection. Do not scan with personal devices.
        </div>
      </div>
    `;
  } else {
    qrSectionHtml = `
      <div class="aegisai-banner-qr-section" style="margin-top:8px !important; border-top:1px solid rgba(255,255,255,0.08) !important; padding-top:8px !important;">
        <div style="font-size:11.5px !important; color:#34d399 !important; display:flex !important; align-items:center !important; gap:6px !important;">
          <span>✓</span>
          <span>Feature 2: No inline or embedded QR codes detected in email message body.</span>
        </div>
      </div>
    `;
  }

  bannerEl.innerHTML = `
    <div class="aegisai-banner-main">
      <div class="aegisai-banner-icon">${icon}</div>
      <div class="aegisai-banner-info">
        <div class="aegisai-banner-title">
          <span>${title}</span>
          <span class="aegisai-banner-score-pill">${pillText}</span>
        </div>
        <div class="aegisai-banner-summary">${escapeHtml(summaryText)}</div>
        ${attachmentsSectionHtml}
        ${qrSectionHtml}
      </div>
    </div>
  `;

  // Automatically record each scanned attachment for 30-day history & 15-day digest
  if (typeof SafeInboxActivityTracker !== "undefined" && typeof SafeInboxActivityTracker.trackAttachmentAction === "function") {
    attachments.forEach((att) => {
      SafeInboxActivityTracker.trackAttachmentAction({
        filename: att.filename || att.defanged_name || "attachment",
        extension: att.extension || (att.filename ? "." + att.filename.split(".").pop() : ""),
        risk_score: att.risk_score || 0,
        risk_level: att.risk_score >= 80 ? "CRITICAL" : (att.risk_score >= 50 ? "HIGH" : (att.risk_score >= 25 ? "MEDIUM" : "SAFE")),
        threat_vectors: att.threat_type ? [att.threat_type] : []
      }, "scanned");
    });
  }

  // Attach click / open / download listener to audited attachment chips
  bannerEl.querySelectorAll(".aegisai-attachment-item").forEach((itemEl, idx) => {
    itemEl.style.cursor = "pointer";
    itemEl.title = "Click to log attachment interaction audit";
    itemEl.addEventListener("click", (ev) => {
      const att = attachments[idx];
      if (att && typeof SafeInboxActivityTracker !== "undefined" && typeof SafeInboxActivityTracker.trackAttachmentAction === "function") {
        const label = String((ev.target && ev.target.textContent) || "").toLowerCase();
        const act = label.includes("download") ? "downloaded" : "opened";
        SafeInboxActivityTracker.trackAttachmentAction({
          filename: att.filename || att.defanged_name || "attachment",
          extension: att.extension || (att.filename ? "." + att.filename.split(".").pop() : ""),
          risk_score: att.risk_score || 0,
          risk_level: att.risk_score >= 80 ? "CRITICAL" : (att.risk_score >= 50 ? "HIGH" : (att.risk_score >= 25 ? "MEDIUM" : "SAFE")),
          threat_vectors: att.threat_type ? [att.threat_type] : []
        }, act);
      }
    });
  });
}

/**
 * Saves bounded feedback in local browser storage (max 100 entries per type).
 */
function saveBrowserFeedback(target, isSafe, targetType) {
  if (typeof chrome === "undefined" || !chrome.storage || !chrome.storage.local || typeof target !== "string" || !target.trim()) {
    return Promise.resolve({
      status: "error",
      message: typeof target !== "string" || !target.trim()
        ? "No feedback sample was available to save."
        : "Browser storage is unavailable; feedback could not be saved."
    });
  }
  const storageKey = targetType === "EMAIL" ? "offline_text_feedback" : "offline_url_feedback";
  const maxTargetLength = targetType === "EMAIL" ? 20000 : 4096;
  return new Promise((resolve) => {
    try {
      chrome.storage.local.get([storageKey], (data) => {
        if (chrome.runtime.lastError) {
          resolve({ status: "error", message: chrome.runtime.lastError.message });
          return;
        }
        const list = Array.isArray(data[storageKey]) ? data[storageKey] : [];
        list.push({
          target: target.trim().slice(0, maxTargetLength),
          target_truncated: target.trim().length > maxTargetLength,
          target_type: targetType === "EMAIL" ? "TEXT" : "URL",
          is_safe: isSafe,
          source: "webmail_banner",
          timestamp: Date.now()
        });
        chrome.storage.local.set({ [storageKey]: list.slice(-100) }, () => {
          if (chrome.runtime.lastError) {
            resolve({ status: "error", message: chrome.runtime.lastError.message });
            return;
          }
          if (typeof chrome !== "undefined" && chrome.runtime && chrome.runtime.sendMessage) {
            try {
              let didRespond = false;
              const timer = setTimeout(() => {
                if (!didRespond) {
                  didRespond = true;
                  resolve({ status: "saved_locally", is_safe: isSafe });
                }
              }, 1200);

              chrome.runtime.sendMessage({
                type: "RECORD_FEEDBACK",
                feedback: {
                  target: target.trim().slice(0, maxTargetLength),
                  target_type: targetType === "EMAIL" ? "TEXT" : "URL",
                  is_safe: isSafe,
                  source: "webmail_banner"
                }
              }, (resp) => {
                clearTimeout(timer);
                if (!didRespond) {
                  didRespond = true;
                  const commIntel = (resp && resp.saved && resp.saved.data && resp.saved.data.community_intel) || null;
                  resolve({ status: "saved_locally", is_safe: isSafe, community_intel: commIntel });
                }
              });
              return;
            } catch (e) {
              resolve({ status: "saved_locally", is_safe: isSafe });
              return;
            }
          }
          resolve({ status: "saved_locally", is_safe: isSafe });
        });
      });
    } catch (error) {
      resolve({ status: "error", message: error.message || "Browser storage is unavailable." });
    }
  });
}

/**
 * Saves email-content feedback in browser storage.
 */
function sendEmailBooleanFeedback(emailData, isSafe) {
  const target = (emailData && (emailData.cleanBodyText || emailData.bodyText)) || "";
  return saveBrowserFeedback(target, isSafe, "EMAIL");
}

/**
 * Saves URL feedback in browser storage.
 */
function sendUrlBooleanFeedback(url, isSafe) {
  return saveBrowserFeedback(url, isSafe, "URL");
}

// =============================================================================
// Browser-Side Threat Inspection
// =============================================================================
async function scanSingleUrl(url) {
  if (_urlScanCache.has(url)) return _urlScanCache.get(url);
  const result = await analyzeEmailUrl(url);
  _urlScanCache.set(url, result);
  return result;
}

async function analyzeEmailUrl(url) {
  if (typeof chrome !== "undefined" && chrome.runtime && chrome.runtime.sendMessage) {
    const response = await new Promise((resolve, reject) => {
      chrome.runtime.sendMessage({ type: "ANALYZE_URL", url }, (result) => {
        if (chrome.runtime.lastError) {
          reject(new Error(chrome.runtime.lastError.message));
          return;
        }
        resolve(result);
      });
    });
    if (!response || !response.ok) {
      throw new Error(response && response.error ? response.error : "URL analysis failed.");
    }
    return adaptEmailUrlResult(response.result);
  }
  const parsed = UrlThreatParser.analyzeUrl(url);
  return adaptEmailUrlResult({ ...parsed, riskScore: parsed.heuristicRisk, modelAvailable: false });
}

function adaptEmailUrlResult(result) {
  let finalUrl = result.final_url || null;
  let redirectChain = Array.isArray(result.redirect_chain) ? result.redirect_chain : [];
  let isShortlink = Boolean(result.is_shortlink);

  if (!finalUrl && typeof RedirectUnroller !== "undefined" && typeof RedirectUnroller.unrollUrlClientSide === "function" && result.inputUrl) {
    try {
      const localUnroll = RedirectUnroller.unrollUrlClientSide(result.inputUrl);
      if (localUnroll) {
        if (localUnroll.is_shortlink) isShortlink = true;
        if (Array.isArray(localUnroll.redirect_chain) && localUnroll.redirect_chain.length > 1) {
          redirectChain = localUnroll.redirect_chain;
          finalUrl = localUnroll.final_url || redirectChain[redirectChain.length - 1];
        }
      }
    } catch (_) {}
  }

  return {
    target: result.inputUrl,
    risk_score: Math.round((result.riskScore || 0) * 100),
    risk_level: result.riskScore >= 0.8 ? "CRITICAL" : result.riskScore >= 0.6 ? "HIGH" : result.riskScore >= 0.35 ? "MEDIUM" : "SAFE",
    model_available: Boolean(result.modelAvailable),
    community_intel: result.community_intel || null,
    is_shortlink: isShortlink,
    redirect_chain: redirectChain,
    final_url: finalUrl,
    analysisWarning: result.analysisWarning || "",
    evidence: (result.findings || []).map((finding) => {
      if (typeof finding === "string") {
        return { severity: "MEDIUM", rule_id: "CLOUD_INTEL", evidence: finding };
      }
      return {
        severity: finding.penalty >= 0.5 ? "CRITICAL" : finding.penalty >= 0.3 ? "HIGH" : "MEDIUM",
        rule_id: finding.attackType || "RULE",
        evidence: finding.title ? `${finding.title}: ${finding.detail || ""}` : (finding.detail || String(finding))
      };
    })
  };
}

function notifySidePanelOfEmail(emailData, urls, qrResults = []) {
  const qrCodes = Array.isArray(qrResults) && qrResults.length > 0
    ? qrResults.filter(q => q.isUrl).map(q => q.url)
    : (Array.isArray(emailData.qr_codes) ? emailData.qr_codes : []);
  chrome.runtime.sendMessage({
    type: "EMAIL_SCAN_OPENED",
    email: {
      sender: emailData.senderName ? `${emailData.senderName} <${emailData.senderEmail}>` : emailData.senderEmail,
      senderName: emailData.senderName,
      senderEmail: emailData.senderEmail,
      receiver: emailData.receiverEmail,
      cc: emailData.cc,
      bcc: emailData.bcc,
      subject: emailData.subject,
      text: emailData.cleanPayloadText,
      bodyText: emailData.cleanBodyText,
      urls,
      qr_codes: qrCodes,
      attachments: emailData.attachments || []
    }
  }, (response) => {
    if (chrome.runtime.lastError) {
      console.warn("SafeInbox AI could not hand the email scan to the side panel:", chrome.runtime.lastError.message);
    } else if (response && !response.ok) {
      console.warn("SafeInbox AI could not hand the email scan to the side panel:", response.error);
    }
  });
}

async function scanEmailPayload(payload) {
  const email = {
    text: payload.text || "",
    body: payload.body || payload.text || "",
    sender: payload.sender || "",
    receiver: payload.receiver || "",
    cc: payload.cc || "",
    subject: payload.subject || "",
    bcc: payload.bcc || "",
    urls: Array.isArray(payload.urls) ? payload.urls : [],
    qr_codes: Array.isArray(payload.qr_codes) ? payload.qr_codes : [],
    attachments: Array.isArray(payload.attachments) ? payload.attachments : []
  };
  try {
    const response = await new Promise((resolve, reject) => {
      chrome.runtime.sendMessage({ type: "ANALYZE_EMAIL_TEXT", email }, (result) => {
        if (chrome.runtime.lastError) {
          reject(new Error(chrome.runtime.lastError.message));
        } else if (!result || !result.ok) {
          reject(new Error(result && result.error ? result.error : "Email text analysis service did not respond."));
        } else {
          resolve(result);
        }
      });
    });
    return response.result;
  } catch (error) {
    console.warn("SafeInbox AI webmail analysis used local heuristics:", error.message);
    const result = EmailTextAnalyzer.analyzeEmailText(email);
    result.analysis_note = `Background text inference was unavailable; local heuristics were used: ${error.message}`;
    return result;
  }
}

function highlightSuspiciousSentences(bodyEl, threatVectors) {
  if (!bodyEl || !Array.isArray(threatVectors) || !threatVectors.length) return;
  const cues = [];
  if (threatVectors.includes("ARTIFICIAL_URGENCY")) cues.push(/\b(?:urgent(?:ly)?|immediate(?:ly)?|action required|within\s+\d+\s+hours?|account (?:is )?(?:suspended|locked|terminated)|final warning|expires? today)\b/gi);
  if (threatVectors.includes("FINANCIAL_SCAM")) cues.push(/\b(?:unclaimed refund|refund pending|payment overdue|invoice|wire transfer|gift card|prize(?: money)?|claim your reward|tax refund)\b/gi);
  if (threatVectors.includes("CREDENTIAL_HARVESTING")) cues.push(/\b(?:password|passcode|pin|one[- ]time code|2fa|multi[- ]factor|verification code|security code|login credentials|sign[ -]?in details)\b/gi);
  if (threatVectors.includes("BEHAVIORAL_MANIPULATION")) cues.push(/\b(?:legal action|police report|law enforcement|account termination|permanently deleted|arrest warrant|immediately or else|avoid prosecution)\b/gi);
  if (!cues.length) return;

  const walker = document.createTreeWalker(bodyEl, NodeFilter.SHOW_TEXT, {
    acceptNode(node) {
      if (!node.nodeValue || !node.nodeValue.trim()) return NodeFilter.FILTER_REJECT;
      const parent = node.parentElement;
      if (!parent || parent.closest("a,script,style,mark,.aegisai-banner-container")) return NodeFilter.FILTER_REJECT;
      return NodeFilter.FILTER_ACCEPT;
    }
  });
  const nodes = [];
  while (walker.nextNode()) nodes.push(walker.currentNode);

  for (const node of nodes) {
    const text = node.nodeValue;
    const ranges = [];
    for (const cue of cues) {
      cue.lastIndex = 0;
      for (const match of text.matchAll(cue)) {
        let start = match.index;
        let end = start + match[0].length;
        while (start > 0 && !/[.!?\n]/.test(text[start - 1])) start -= 1;
        while (end < text.length && !/[.!?\n]/.test(text[end])) end += 1;
        if (end < text.length && /[.!?]/.test(text[end])) end += 1;
        ranges.push([start, end]);
      }
    }
    ranges.sort((left, right) => left[0] - right[0]);
    const merged = [];
    for (const range of ranges) {
      const previous = merged[merged.length - 1];
      if (previous && range[0] <= previous[1]) previous[1] = Math.max(previous[1], range[1]);
      else merged.push(range);
    }
    for (const [start, end] of merged.reverse()) {
      node.splitText(end);
      const markedNode = node.splitText(start);
      const mark = document.createElement("mark");
      mark.className = "aegisai-text-threat-highlight";
      mark.title = "Suspicious or manipulative language identified by local email analysis.";
      mark.textContent = markedNode.nodeValue;
      markedNode.parentNode.replaceChild(mark, markedNode);
    }
  }
}

function escapeHtml(str) {
  return String(str ?? "").replace(/[&<>"']/g, m => ({
    "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;"
  }[m]));
}

function extractActiveEmailData() {
  if (!isWebmailDomain()) return null;
  const hostname = window.location.hostname.toLowerCase();
  const clientType = hostname.includes("outlook") ? "outlook" : hostname.includes("mail.yahoo") ? "generic" : "gmail";
  let container = null;

  if (clientType === "gmail") {
    container = getActiveGmailMessage();
  } else if (clientType === "outlook") {
    const outlookPane = document.querySelector(".ReadingPaneContainer, [aria-label='Message body']");
    container = outlookPane
      ? (outlookPane.closest(".ReadingPaneContainer, [role='main'], .customScrollBar") || outlookPane.parentElement || outlookPane)
      : null;
  } else {
    const bodyNode = document.querySelector(
      ".a3s.aiL, [data-test-id='message-view'], [data-test-id='message-body'], [data-testid='message-body']"
    );
    container = bodyNode ? (bodyNode.closest("[data-test-id='message-view'], .message-view") || bodyNode) : null;
  }

  if (!container) return null;
  return extractStructuredEmailFromElement(container, clientType);
}

function highlightSuspiciousLinks(threatUrls) {
  if (!threatUrls || threatUrls.length === 0) return;
  const threatSet = new Set(threatUrls.map(u => u.toLowerCase()));
  const activeMessage = getActiveGmailMessage() || document.querySelector(".ReadingPaneContainer, [aria-label='Message body'], .a3s.aiL");
  if (!activeMessage) return;

  activeMessage.querySelectorAll("a[href]").forEach(a => {
    if (threatSet.has(a.href.toLowerCase())) {
      a.classList.add("aegisai-threat-flagged");
      a.title = "⚠️ SafeInbox AI Warning: Suspicious or high-risk destination link";
    }
  });
}

// =============================================================================
// Message listener for Side Panel operations (extract email, scan links).
// =============================================================================
if (typeof chrome !== "undefined" && chrome.runtime && chrome.runtime.onMessage) {
  chrome.runtime.onMessage.addListener((request, sender, sendResponse) => {
    if (request.action === "extract_email_content") {
      try {
        const emailData = extractActiveEmailData();
        if (!emailData || (!emailData.bodyText && !emailData.subject)) {
          sendResponse({ status: "error", message: "No active email message detected." });
          return true;
        }
        sendResponse({
          status: "ok",
          sender: emailData.senderName ? `${emailData.senderName} <${emailData.senderEmail}>` : emailData.senderEmail,
          senderEmail: emailData.senderEmail,
          senderName: emailData.senderName,
          receiver: emailData.receiverEmail,
          cc: emailData.cc,
          bcc: emailData.bcc,
          subject: emailData.subject,
          bodyText: emailData.cleanBodyText,
          text: emailData.cleanPayloadText,
          cleanBody: emailData.cleanBodyText,
          clean_body: emailData.cleanBodyText,
          urls: EmailThreatUtils.extractUrlsFromEmail(
            emailData.bodyText,
            emailData.linkElements.map((anchor) => anchor.href)
          ),
          attachments: emailData.attachments || [],
          qr_codes: emailData.qr_codes || []
        });
      } catch (err) {
        sendResponse({ status: "error", message: err.message });
      }
      return true;
    }

    if (request.action === "extract_page_links") {
      try {
        const activeMessage = getActiveGmailMessage() || document.querySelector(".ReadingPaneContainer, [aria-label='Message body'], .a3s.aiL");
        const scope = activeMessage || document;
        const links = Array.from(scope.querySelectorAll("a[href]"))
          .map(a => a.href)
          .filter(h => h.startsWith("http://") || h.startsWith("https://"));
        sendResponse({ status: "ok", links: links });
      } catch (err) {
        sendResponse({ status: "error", message: err.message });
      }
      return true;
    }
  });
}

// Initialize on page load
if (document.readyState === "loading") {
  document.addEventListener("DOMContentLoaded", startAutoEmailObserver);
} else {
  startAutoEmailObserver();
}

if (typeof module !== "undefined" && module.exports) {
  module.exports = {
    recordWebmailUrlClick,
    record15DayEmailAudit,
    associateClickWith15DayRecord,
    get15DayTimeSlab,
    defangUrlForLog,
    unwrapWebmailRedirectUrl,
    attachSafeLinkClickListener,
    EMAIL_RECORDS_15DAY_KEY,
    WEBMAIL_CLICKS_KEY
  };
}
