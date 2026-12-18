/**
 * AegisAI Threat Inspector - Browser Extension Side Panel Controller
 * Runs client-side brand intelligence and heuristic checks.
 */

let lastScanResult = null;
let inferenceWorker = null;
let inferencePort = null;
let lastAutoEmailScanKey = "";
let currentScanSequenceId = 0;

// =============================================================================
// Non-Blocking Accessible Toast Notification System
// =============================================================================
function showToast(message, type = "info", durationMs = 4000) {
  const container = document.getElementById("toastContainer");
  if (!container) {
    console.warn(`[SafeInbox AI Toast ${type}] ${message}`);
    return;
  }
  const toast = document.createElement("div");
  toast.className = `toast-item toast-${type}`;
  toast.setAttribute("role", type === "error" ? "alert" : "status");

  const icon = type === "success" ? "✓" : type === "warning" ? "⚠️" : type === "error" ? "❌" : "ℹ️";
  toast.innerHTML = `
    <div class="toast-content">
      <span class="toast-icon">${icon}</span>
      <span class="toast-msg">${escapeHtml(message)}</span>
    </div>
    <button class="toast-close-btn" type="button" aria-label="Dismiss">&times;</button>
  `;

  const closeBtn = toast.querySelector(".toast-close-btn");
  let autoTimer = null;

  function dismiss() {
    if (autoTimer) clearTimeout(autoTimer);
    toast.style.opacity = "0";
    toast.style.transform = "translateY(-6px)";
    setTimeout(() => {
      try { toast.remove(); } catch { }
    }, 200);
  }

  if (closeBtn) closeBtn.onclick = dismiss;
  if (durationMs > 0) autoTimer = setTimeout(dismiss, durationMs);

  container.appendChild(toast);
}

function sanitizeInput(str, maxLength = 25000) {
  if (typeof str !== "string") return "";
  return str.replace(/[\x00-\x08\x0B\x0C\x0E-\x1F\x7F]/g, "").trim().slice(0, maxLength);
}

// DOM element cache — populated once on DOMContentLoaded
const el = {};

// =============================================================================
// Initialization & Local Engine Status
// =============================================================================
document.addEventListener("DOMContentLoaded", async () => {
  // Cache frequently-used elements once to avoid repeated DOM lookups
  el.urlInput = document.getElementById("urlInput");
  el.emailInput = document.getElementById("emailInput");
  el.attachmentInput = document.getElementById("attachmentInput");
  el.scanUrlBtn = document.getElementById("scanUrlBtn");
  el.scanEmailBtn = document.getElementById("scanEmailBtn");
  el.scanAttachmentBtn = document.getElementById("scanAttachmentBtn");
  el.tabEmailBtn = document.getElementById("tabEmailBtn");
  el.tabSummaryBtn = document.getElementById("tabSummaryBtn");
  el.tabAttachmentsBtn = document.getElementById("tabAttachmentsBtn");
  el.engineStatusBadge = document.getElementById("engineStatusBadge");
  el.engineStatusText = document.getElementById("engineStatusText");
  el.statusDot = el.engineStatusBadge.querySelector(".status-dot");
  el.loadingOverlay = document.getElementById("loadingOverlay");
  el.resultsContainer = document.getElementById("resultsContainer");
  el.riskScoreValue = document.getElementById("riskScoreValue");
  el.riskLevelBadge = document.getElementById("riskLevelBadge");
  el.latencyBadge = document.getElementById("latencyBadge");
  el.verdictTitle = document.getElementById("verdictTitle");
  el.verdictSummary = document.getElementById("verdictSummary");
  el.gaugeBar = document.getElementById("gaugeBar");
  el.auditReportBox = document.getElementById("auditReportBox");
  el.evidenceList = document.getElementById("evidenceList");
  el.evidenceCount = document.getElementById("evidenceCount");
  el.remediationCard = document.getElementById("remediationCard");
  el.remediationText = document.getElementById("remediationText");
  el.companyIntelCard = document.getElementById("companyIntelCard");
  el.intelClaimedBrand = document.getElementById("intelClaimedBrand");
  el.intelSenderDomain = document.getElementById("intelSenderDomain");
  el.companyStatusBadge = document.getElementById("companyStatusBadge");
  el.intelDomainVerdict = document.getElementById("intelDomainVerdict");
  el.communityIntelCard = document.getElementById("communityIntelCard");
  el.communityStatusBadge = document.getElementById("communityStatusBadge");
  el.communityVerdictMsg = document.getElementById("communityVerdictMsg");
  el.communityThreatCount = document.getElementById("communityThreatCount");
  el.communitySafeCount = document.getElementById("communitySafeCount");
  el.communityIntelCard = document.getElementById("communityIntelCard");
  el.communityStatusBadge = document.getElementById("communityStatusBadge");
  el.communityVerdictMsg = document.getElementById("communityVerdictMsg");
  el.communityThreatCount = document.getElementById("communityThreatCount");
  el.communitySafeCount = document.getElementById("communitySafeCount");
  el.manipulationRadarCard = document.getElementById("manipulationRadarCard");
  el.radarCognitiveBadge = document.getElementById("radarCognitiveBadge");
  el.radarSummaryBox = document.getElementById("radarSummaryBox");
  el.radarUrgencyVal = document.getElementById("radarUrgencyVal");
  el.radarUrgencyFill = document.getElementById("radarUrgencyFill");
  el.radarAuthorityVal = document.getElementById("radarAuthorityVal");
  el.radarAuthorityFill = document.getElementById("radarAuthorityFill");
  el.radarFinancialVal = document.getElementById("radarFinancialVal");
  el.radarFinancialFill = document.getElementById("radarFinancialFill");
  el.radarCredentialVal = document.getElementById("radarCredentialVal");
  el.radarCredentialFill = document.getElementById("radarCredentialFill");
  el.radarTagsRow = document.getElementById("radarTagsRow");
  el.authSpoofingCard = document.getElementById("authSpoofingCard");
  el.authOverallBadge = document.getElementById("authOverallBadge");
  el.authSpfVal = document.getElementById("authSpfVal");
  el.authDkimVal = document.getElementById("authDkimVal");
  el.authDmarcVal = document.getElementById("authDmarcVal");
  el.authSpoofDetail = document.getElementById("authSpoofDetail");
  el.attachmentRiskCard = document.getElementById("attachmentRiskCard");
  el.attachmentOverallBadge = document.getElementById("attachmentOverallBadge");
  el.attachmentSummaryBox = document.getElementById("attachmentSummaryBox");
  el.attachmentsList = document.getElementById("attachmentsList");
  el.quishingCard = document.getElementById("quishingCard");
  el.quishingOverallBadge = document.getElementById("quishingOverallBadge");
  el.quishingSummaryBox = document.getElementById("quishingSummaryBox");
  el.quishingList = document.getElementById("quishingList");
  el.quishingWarningBox = document.getElementById("quishingWarningBox");
  el.directFeedbackCard = document.getElementById("directFeedbackCard");
  el.directFeedbackBtns = document.getElementById("directFeedbackBtns");
  el.directFeedbackMsg = document.getElementById("directFeedbackMsg");
  el.btnFeedbackSafe = document.getElementById("btnFeedbackSafe");
  el.btnFeedbackThreat = document.getElementById("btnFeedbackThreat");
  el.feedbackTargetLabel = document.getElementById("feedbackTargetLabel");
  el.linksCard = document.getElementById("linksCard");
  el.linksList = document.getElementById("linksList");
  el.linksCount = document.getElementById("linksCount");
  el.linksTitle = document.getElementById("linksTitle");
  el.scanProgressContainer = document.getElementById("scanProgressContainer");
  el.scanProgressFill = document.getElementById("scanProgressFill");
  el.scanProgressText = document.getElementById("scanProgressText");
  el.activeEmailNotice = document.getElementById("activeEmailNotice");
  el.summaryTextScore = document.getElementById("summaryTextScore");
  el.summaryUrlScore = document.getElementById("summaryUrlScore");
  el.summaryAttachmentScore = document.getElementById("summaryAttachmentScore");
  el.summaryCombinedScore = document.getElementById("summaryCombinedScore");
  el.summaryAnalysis = document.getElementById("summaryAnalysis");
  el.featuresSummaryCard = document.getElementById("featuresSummaryCard");
  el.featuresSummaryStatusBadge = document.getElementById("featuresSummaryStatusBadge");
  el.featuresSummarySubtext = document.getElementById("featuresSummarySubtext");
  el.featRowEngine = document.getElementById("featRowEngine");
  el.featEngineBadge = document.getElementById("featEngineBadge");
  el.featEngineDetails = document.getElementById("featEngineDetails");
  el.featRowQuishing = document.getElementById("featRowQuishing");
  el.featQuishingBadge = document.getElementById("featQuishingBadge");
  el.featQuishingDetails = document.getElementById("featQuishingDetails");
  el.featRowAuth = document.getElementById("featRowAuth");
  el.featAuthBadge = document.getElementById("featAuthBadge");
  el.featAuthDetails = document.getElementById("featAuthDetails");
  el.featRowRadar = document.getElementById("featRowRadar");
  el.featRadarBadge = document.getElementById("featRadarBadge");
  el.featRadarDetails = document.getElementById("featRadarDetails");
  el.featRowRedirect = document.getElementById("featRowRedirect");
  el.featRedirectBadge = document.getElementById("featRedirectBadge");
  el.featRedirectDetails = document.getElementById("featRedirectDetails");
  el.featRowAttachment = document.getElementById("featRowAttachment");
  el.featAttachmentBadge = document.getElementById("featAttachmentBadge");
  el.featAttachmentDetails = document.getElementById("featAttachmentDetails");
  el.emailUrlAverage = document.getElementById("emailUrlAverage");
  el.contextTextLevel = document.getElementById("contextTextLevel");
  el.contextTextScore = document.getElementById("contextTextScore");
  el.contextTextSummary = document.getElementById("contextTextSummary");
  el.contextSignals = document.getElementById("contextSignals");
  el.contextResultCard = document.getElementById("contextResultCard");
  el.cloudPanel = document.getElementById("cloudPanel");
  el.cloudPanelHeader = document.getElementById("cloudPanelHeader");
  el.cloudPanelBody = document.getElementById("cloudPanelBody");
  el.cloudBadge = document.getElementById("cloudBadge");
  el.cloudBackendUrlInput = document.getElementById("cloudBackendUrlInput");
  el.btnConnectCloud = document.getElementById("btnConnectCloud");
  el.cloudStatusMsg = document.getElementById("cloudStatusMsg");
  el.mailClicksPanel = document.getElementById("mailClicksPanel");
  el.mailClicksHeader = document.getElementById("mailClicksHeader");
  el.mailClicksBody = document.getElementById("mailClicksBody");
  el.mailClicksCountBadge = document.getElementById("mailClicksCountBadge");
  el.mailClicksList = document.getElementById("mailClicksList");
  el.btnClearMailClicks = document.getElementById("btnClearMailClicks");
  el.accountPillBtn = document.getElementById("accountPillBtn");
  el.accountPillLabel = document.getElementById("accountPillLabel");
  el.cloudAccountStatus = document.getElementById("cloudAccountStatus");
  el.btnCloudAccountAction = document.getElementById("btnCloudAccountAction");
  el.authModalBackdrop = document.getElementById("authModalBackdrop");
  el.authModalClose = document.getElementById("authModalClose");
  el.authSignedOutView = document.getElementById("authSignedOutView");
  el.authSignedInView = document.getElementById("authSignedInView");
  el.authTabSignInBtn = document.getElementById("authTabSignInBtn");
  el.authTabSignUpBtn = document.getElementById("authTabSignUpBtn");
  el.authSignInForm = document.getElementById("authSignInForm");
  el.authSignInEmail = document.getElementById("authSignInEmail");
  el.authSignInPassword = document.getElementById("authSignInPassword");
  el.authSignInStatus = document.getElementById("authSignInStatus");
  el.btnSubmitSignIn = document.getElementById("btnSubmitSignIn");
  el.authLinkToSignUp = document.getElementById("authLinkToSignUp");
  el.authSignUpForm = document.getElementById("authSignUpForm");
  el.authSignUpName = document.getElementById("authSignUpName");
  el.authSignUpEmail = document.getElementById("authSignUpEmail");
  el.authSignUpPassword = document.getElementById("authSignUpPassword");
  el.authSignUpConfirmPassword = document.getElementById("authSignUpConfirmPassword");
  el.authSignUpStatus = document.getElementById("authSignUpStatus");
  el.btnSubmitSignUp = document.getElementById("btnSubmitSignUp");
  el.authLinkToSignIn = document.getElementById("authLinkToSignIn");

  // Side Panel Email OTP verification view
  el.authOtpVerificationView = document.getElementById("authOtpVerificationView");
  el.authOtpHeading = document.getElementById("authOtpHeading");
  el.authOtpPromptText = document.getElementById("authOtpPromptText");
  el.authOtpSubmitText = document.getElementById("authOtpSubmitText");
  el.authOtpTargetEmail = document.getElementById("authOtpTargetEmail");
  el.authOtpCodeInput = document.getElementById("authOtpCodeInput");
  el.authOtpCountdown = document.getElementById("authOtpCountdown");
  el.authOtpStatus = document.getElementById("authOtpStatus");
  el.btnSubmitAuthVerifyOtp = document.getElementById("btnSubmitAuthVerifyOtp");
  el.btnAuthResendOtp = document.getElementById("btnAuthResendOtp");
  el.authOtpResendCooldown = document.getElementById("authOtpResendCooldown");
  el.btnAuthBackToSignUp = document.getElementById("btnAuthBackToSignUp");

  el.authProfileName = document.getElementById("authProfileName");
  el.authProfileEmail = document.getElementById("authProfileEmail");
  el.authProfileIndexVal = document.getElementById("authProfileIndexVal");
  el.btnCopyIndexId = document.getElementById("btnCopyIndexId");

  // Brand header button and Auth Gate Banner
  el.brandHeaderBtn = document.getElementById("brandHeaderBtn");
  el.authGateBanner = document.getElementById("authGateBanner");
  el.btnGateSignIn = document.getElementById("btnGateSignIn");
  el.btnGateSignUp = document.getElementById("btnGateSignUp");
  el.btnGateWelcome = document.getElementById("btnGateWelcome");
  el.btnSubmitSignOut = document.getElementById("btnSubmitSignOut");
  el.linkOpenWelcome = document.getElementById("linkOpenWelcome");
  el.authPasswordExpiryNotice = document.getElementById("authPasswordExpiryNotice");
  el.authChangePasswordForm = document.getElementById("authChangePasswordForm");
  el.authCurrentPassword = document.getElementById("authCurrentPassword");
  el.authNewPassword = document.getElementById("authNewPassword");
  el.authConfirmNewPassword = document.getElementById("authConfirmNewPassword");
  el.authChangePasswordStatus = document.getElementById("authChangePasswordStatus");
  el.btnSubmitChangePassword = document.getElementById("btnSubmitChangePassword");

  // 15-Day Security Digest panel elements
  el.digestPanel = document.getElementById("digestPanel");
  el.digestHeader = document.getElementById("digestHeader");
  el.digestBody = document.getElementById("digestBody");
  el.digestStatusBadge = document.getElementById("digestStatusBadge");
  el.digestUserEmail = document.getElementById("digestUserEmail");
  el.digestTimeSlab = document.getElementById("digestTimeSlab");
  el.digestRecordsCount = document.getElementById("digestRecordsCount");
  el.btnSendDigestNow = document.getElementById("btnSendDigestNow");
  el.btnPreviewDigest = document.getElementById("btnPreviewDigest");
  el.digestStatusMsg = document.getElementById("digestStatusMsg");
  el.digestPreviewModal = document.getElementById("digestPreviewModal");
  el.digestPreviewClose = document.getElementById("digestPreviewClose");
  el.digestPreviewIframe = document.getElementById("digestPreviewIframe");

  const summaryTab = document.getElementById("tab-summary");
  const urlTab = document.getElementById("tab-url");
  const contextTab = document.getElementById("tab-context");
  const attachmentsTab = document.getElementById("tab-attachments");
  el.summaryTab = summaryTab;
  el.urlTab = urlTab;
  el.contextTab = contextTab;
  el.attachmentsTab = attachmentsTab;
  if (summaryTab && el.resultsContainer) summaryTab.appendChild(el.resultsContainer);
  if (urlTab && el.linksCard) urlTab.appendChild(el.linksCard);
  if (contextTab) {
    if (el.authSpoofingCard) contextTab.appendChild(el.authSpoofingCard);
    if (el.manipulationRadarCard) contextTab.appendChild(el.manipulationRadarCard);
    if (el.directFeedbackCard) contextTab.appendChild(el.directFeedbackCard);
  }
  if (attachmentsTab) {
    if (el.attachmentRiskCard) attachmentsTab.appendChild(el.attachmentRiskCard);
    if (el.quishingCard) attachmentsTab.appendChild(el.quishingCard);
  }
  const pageLinkCard = document.querySelector("#tab-page .input-card");
  if (pageLinkCard && urlTab) {
    urlTab.appendChild(pageLinkCard);
    const tabPage = document.getElementById("tab-page");
    if (tabPage) tabPage.remove();
  }
  const evidenceCard = document.querySelector(".evidence-card");
  if (evidenceCard) evidenceCard.style.display = "none";

  el.emailInput.addEventListener("input", () => {
    delete el.emailInput.dataset.cleanBody;
    delete el.emailInput.dataset.sender;
    delete el.emailInput.dataset.receiver;
    delete el.emailInput.dataset.cc;
    delete el.emailInput.dataset.bcc;
    delete el.emailInput.dataset.subject;
  });

  // Status badge re-check on click (moved here so el cache is ready)
  el.engineStatusBadge.addEventListener("click", checkBackendStatus);

  initTabs();
  initPresetButtons();
  initActions();
  initFeedbackActions();
  initCloudPanel();
  initMailClicksTracker();
  initDigestPanel();
  initAuthManager();
  checkBackendStatus();
  initializeInferenceWorker();
  initializeEmailModelStatus();
  void initializeEmailScanBridge().catch(showEmailScanError);

  if (typeof chrome !== "undefined" && chrome.storage && chrome.storage.local) {
    chrome.storage.local.get(["pendingScanUrl", "pendingScanEmail"], (items) => {
      if (items && items.pendingScanUrl) {
        el.urlInput.value = items.pendingScanUrl;
        chrome.storage.local.remove("pendingScanUrl");
        el.scanUrlBtn.click();
      } else if (items && items.pendingScanEmail) {
        el.tabEmailBtn.click();
        el.emailInput.value = items.pendingScanEmail;
        chrome.storage.local.remove("pendingScanEmail");
        el.scanEmailBtn.click();
      } else {
        autoFillCurrentTabUrl();
      }
    });
  } else {
    autoFillCurrentTabUrl();
  }
});

async function initializeEmailScanBridge() {
  if (typeof chrome === "undefined" || !chrome.tabs || !chrome.tabs.query) return;
  if (chrome.storage && chrome.storage.session && chrome.storage.onChanged) {
    chrome.storage.onChanged.addListener((changes, areaName) => {
      if (areaName === "session" && changes.activeEmailScan && changes.activeEmailScan.newValue) {
        void loadEmailScanForActiveTab(changes.activeEmailScan.newValue).catch(showEmailScanError);
      }
    });
  }
  if (chrome.tabs.onActivated) {
    chrome.tabs.onActivated.addListener(({ tabId }) => {
      void refreshEmailForTab(tabId).catch(showEmailScanError);
    });
  }
  const [activeTab] = await chrome.tabs.query({ active: true, currentWindow: true });
  if (!activeTab) return;
  if (!isSupportedEmailTab(activeTab.url)) {
    el.activeEmailNotice.textContent = "Open Gmail, Outlook, or Yahoo Mail to scan the current email.";
    return;
  }
  if (chrome.storage && chrome.storage.session) {
    const items = await chrome.storage.session.get("activeEmailScan");
    if (items.activeEmailScan && items.activeEmailScan.tabId === activeTab.id) {
      await loadEmailScanForActiveTab(items.activeEmailScan);
      return;
    }
  }
  const email = await requestEmailFromTab(activeTab.id);
  if (email) {
    email.tabId = activeTab.id;
    email.updatedAt = Date.now();
    await loadEmailScanForActiveTab(email);
  } else if (el.activeEmailNotice) {
    el.activeEmailNotice.textContent = "Open a message in Gmail, Outlook, or Yahoo Mail to scan its text and links.";
  }
}

function requestEmailFromTab(tabId) {
  return new Promise((resolve) => {
    chrome.tabs.sendMessage(tabId, { action: "extract_email_content" }, (response) => {
      if (chrome.runtime.lastError) {
        el.activeEmailNotice.textContent = "Extension updated. Refresh the email page once so its scanner can reconnect, then open the message again.";
        resolve(null);
        return;
      }
      if (!response || response.status !== "ok") {
        el.activeEmailNotice.textContent = response && response.message
          ? response.message
          : "No open email was found in the active tab.";
        resolve(null);
        return;
      }
      resolve(response);
    });
  });
}

async function refreshEmailForTab(tabId) {
  const activeTab = await chrome.tabs.get(tabId);
  if (!activeTab || !isSupportedEmailTab(activeTab.url)) {
    el.activeEmailNotice.textContent = "Open Gmail, Outlook, or Yahoo Mail to scan the current email.";
    return;
  }
  if (chrome.storage && chrome.storage.session) {
    const stored = await chrome.storage.session.get("activeEmailScan");
    if (stored.activeEmailScan && stored.activeEmailScan.tabId === tabId) {
      await loadEmailScanForActiveTab(stored.activeEmailScan);
      return;
    }
  }
  const email = await requestEmailFromTab(tabId);
  if (email) {
    email.tabId = tabId;
    email.updatedAt = Date.now();
    await loadEmailScanForActiveTab(email);
  }
}

function isSupportedEmailTab(url) {
  if (typeof url !== "string") return false;
  try {
    const hostname = new URL(url).hostname.toLowerCase();
    return hostname === "mail.google.com" ||
      hostname === "outlook.live.com" ||
      hostname === "outlook.office.com" ||
      hostname === "mail.yahoo.com";
  } catch {
    return false;
  }
}

function showEmailScanError(error) {
  if (el.activeEmailNotice) {
    el.activeEmailNotice.textContent = `Email scan could not be completed: ${error.message || "Unknown error."}`;
  }
}

async function loadEmailScanForActiveTab(email) {
  if (!isUserAuthenticated()) {
    if (el.activeEmailNotice) {
      el.activeEmailNotice.textContent = "🔒 SafeInbox AI threat protection is locked. Please sign in or create an account to scan emails.";
    }
    updateAuthGateUI(false);
    await clearEmailSessionIfCurrent(email);
    return;
  }
  const [activeTab] = await chrome.tabs.query({ active: true, currentWindow: true });
  if (!activeTab || activeTab.id !== email.tabId) return;
  const scanKey = JSON.stringify([
    email.tabId,
    email.sender,
    email.subject,
    email.text,
    email.urls,
    email.attachments || [],
    email.qr_codes || []
  ]);
  if (scanKey === lastAutoEmailScanKey) {
    await clearEmailSessionIfCurrent(email);
    return;
  }
  lastAutoEmailScanKey = scanKey;
  try {
    await runEmailScan(email.text, email.urls, email);
  } finally {
    await clearEmailSessionIfCurrent(email);
  }
}

async function clearEmailSessionIfCurrent(email) {
  const stored = await chrome.storage.session.get("activeEmailScan");
  if (stored.activeEmailScan &&
    stored.activeEmailScan.tabId === email.tabId &&
    stored.activeEmailScan.updatedAt === email.updatedAt) {
    await chrome.storage.session.remove("activeEmailScan");
  }
}

async function runEmailScan(text, suppliedUrls, metadata = {}) {
  if (!isUserAuthenticated()) {
    requireAuth("Context Scanning");
    return;
  }
  const emailText = (text || "").trim();
  if (!emailText) throw new Error("No email content was available to scan.");
  el.emailInput.value = emailText;
  el.emailInput.dataset.sender = metadata.sender || "";
  el.emailInput.dataset.receiver = metadata.receiver || "";
  el.emailInput.dataset.cc = metadata.cc || "";
  el.emailInput.dataset.bcc = metadata.bcc || "";
  el.emailInput.dataset.subject = metadata.subject || "";
  el.emailInput.dataset.cleanBody = metadata.bodyText || "";
  el.emailInput.dataset.attachments = JSON.stringify(metadata.attachments || []);
  el.emailInput.dataset.qrCodes = JSON.stringify(metadata.qr_codes || []);
  if (el.activeEmailNotice) {
    el.activeEmailNotice.textContent = metadata.subject
      ? `Scanning open email: ${metadata.subject}`
      : "Scanning the email opened in this tab.";
  }

  showLoading(true);
  try {
    const textResult = await executeEmailScan(emailText);
    const urls = EmailThreatUtils.extractUrlsFromEmail(emailText, suppliedUrls || []);
    const attRiskObj = textResult.attachments_analyzed;
    const attRisk = attRiskObj
      ? (typeof attRiskObj.risk_score === "number" ? attRiskObj.risk_score
        : (typeof attRiskObj.max_attachment_risk === "number" ? attRiskObj.max_attachment_risk : null))
      : null;

    if (!urls.length) {
      el.linksTitle.textContent = "Current Email URLs";
      const averages = calculateEmailRiskAverage(textResult.risk_score, [], attRisk);
      const riskScore = averages.combined;
      const finalRiskLevel = riskScore >= 80 ? "CRITICAL" : riskScore >= 60 ? "HIGH" : riskScore >= 35 ? "MEDIUM" : riskScore >= 15 ? "LOW" : "SAFE";
      renderResults({
        ...textResult,
        target_type: "EMAIL",
        risk_score: riskScore,
        risk_level: finalRiskLevel,
        email_text_score: textResult.risk_score,
        email_text_summary: textResult.summary,
        email_text_evidence: textResult.evidence || [],
        email_url_average: null,
        email_url_highest: null
      });
      if (typeof SafeInboxActivityTracker !== "undefined") {
        SafeInboxActivityTracker.trackEmailOpen({
          sender: metadata.sender || "",
          subject: metadata.subject || "",
          riskScore: riskScore,
          riskLevel: finalRiskLevel,
          threatVectors: textResult.threat_vectors || [],
          urlCount: 0,
          attachmentCount: (metadata.attachments || []).length
        }).catch(() => {});
      }
      if (metadata.tabId !== undefined) el.tabSummaryBtn.click();
      return;
    }
    el.linksTitle.textContent = "Current Email URLs";
    const urlResult = await scanBatchLinks(urls);
    const urlScores = urlResult.urls_analyzed.map((item) => Math.round((Number.parseFloat(item.risk_score) || 0) * 100));
    const averages = calculateEmailRiskAverage(textResult.risk_score, urlScores, attRisk);
    const { textScore: textRisk, urlAverage: averageUrlRisk, urlHighest: highestUrlRisk, combined: riskScore } = averages;
    const urlEvidence = urlResult.urls_analyzed.flatMap((item) =>
      (item.evidence || []).map((finding) => ({
        ...finding,
        evidence: `${item.defanged}: ${finding.evidence}`
      }))
    );
    const combined = {
      ...textResult,
      target_type: "EMAIL",
      risk_score: riskScore,
      risk_level: riskScore >= 80 ? "CRITICAL" : riskScore >= 60 ? "HIGH" : riskScore >= 35 ? "MEDIUM" : riskScore >= 15 ? "LOW" : "SAFE",
      summary: `Combined email risk is the arithmetic mean of text risk (${textRisk}/100) and the average of ${urls.length} URL risk score${urls.length === 1 ? "" : "s"} (${averageUrlRisk}/100). Highest individual URL risk: ${highestUrlRisk}/100. ${textResult.summary} ${urlResult.urls_analyzed.some((item) => item.model_available) ? "ONNX inference was available for URL analysis." : "URL assessments used heuristics; no trained model was available."}`,
      recommended_action: riskScore >= 50
        ? "Do not click suspicious links or provide credentials. Verify the sender through a separate trusted channel."
        : textResult.recommended_action,
      urls_analyzed: urlResult.urls_analyzed,
      email_text_score: textRisk,
      email_text_summary: textResult.summary,
      email_text_evidence: textResult.evidence || [],
      email_url_average: averageUrlRisk,
      email_url_highest: highestUrlRisk,
      extracted_urls_count: urls.length,
      evidence: [...(textResult.evidence || []), ...urlEvidence],
      latency_ms: Number(textResult.latency_ms || 0) + Number(urlResult.latency_ms || 0)
    };
    renderResults(combined);
    if (typeof SafeInboxActivityTracker !== "undefined") {
      SafeInboxActivityTracker.trackEmailOpen({
        sender: metadata.sender || "",
        subject: metadata.subject || "",
        riskScore: riskScore,
        riskLevel: combined.risk_level,
        threatVectors: combined.threat_vectors || textResult.threat_vectors || [],
        urlCount: urls.length,
        attachmentCount: (metadata.attachments || []).length
      }).catch(() => {});
    }
    if (typeof chrome !== "undefined" && chrome.runtime && chrome.runtime.sendMessage) {
      chrome.runtime.sendMessage({
        type: "RECORD_EMAIL_AUDIT",
        auditRecord: {
          sender: metadata.sender || "",
          receiver: metadata.receiver || "",
          subject: metadata.subject || "",
          risk_score: riskScore,
          risk_level: combined.risk_level,
          threat_vectors: combined.threat_vectors || []
        }
      }, () => {
        if (chrome.runtime.lastError) { }
      });
    }
    if (metadata.tabId !== undefined) el.tabSummaryBtn.click();
  } finally {
    showLoading(false);
  }
}

function checkBackendStatus() {
  el.statusDot.className = "status-dot online";
  if (!inferenceWorker) el.engineStatusText.textContent = "Browser Heuristics";
  el.engineStatusBadge.title = "Heuristics are always available; ONNX inference is optional.";
}

function initializeInferenceWorker() {
  if (typeof chrome === "undefined" || !chrome.runtime || !chrome.runtime.connect || typeof Worker === "undefined") return;
  try {
    inferencePort = chrome.runtime.connect({ name: "url-analysis-worker" });
    inferenceWorker = new Worker(chrome.runtime.getURL("src/ml/workers/urlInferenceWorker.js"));
    inferenceWorker.onmessage = ({ data }) => {
      if (data.type === "READY") {
        inferencePort.postMessage({ type: "WORKER_STATUS", modelAvailable: data.modelAvailable });
        el.engineStatusText.textContent = data.modelAvailable ? "ONNX + Heuristics" : "Heuristics Ready";
        el.engineStatusBadge.title = data.modelAvailable
          ? "URL risk uses the packaged ONNX model and local threat heuristics."
          : "No trained ONNX model is installed; browser-side threat heuristics remain active.";
        return;
      }
      inferencePort.postMessage({
        type: "INFERENCE_RESULT",
        requestId: data.requestId,
        result: data.result,
        error: data.error
      });
    };
    inferenceWorker.onerror = () => {
      el.engineStatusText.textContent = "Heuristics Ready";
      el.engineStatusBadge.title = "ONNX worker is unavailable; browser-side threat heuristics remain active.";
      inferenceWorker.terminate();
      inferenceWorker = null;
      if (inferencePort) inferencePort.disconnect();
      inferencePort = null;
    };
    inferencePort.onDisconnect.addListener(() => {
      if (inferenceWorker) inferenceWorker.terminate();
      inferenceWorker = null;
      inferencePort = null;
    });
    inferencePort.onMessage.addListener((message) => {
      if (message.type === "INFER_URL" && inferenceWorker) inferenceWorker.postMessage(message);
    });
  } catch (error) {
    el.engineStatusText.textContent = "Heuristics Ready";
    el.engineStatusBadge.title = `ONNX worker could not start: ${error.message}`;
  }
}

function initializeEmailModelStatus() {
  if (typeof chrome === "undefined" || !chrome.runtime || !chrome.runtime.onMessage) return;
  chrome.runtime.onMessage.addListener((message) => {
    if (message.type === "EMAIL_TEXT_MODEL_STATUS" || message.type === "URL_MODEL_STATUS") {
      if (message.modelAvailable) {
        el.engineStatusText.textContent = "URL + Email ONNX";
        el.engineStatusBadge.title = "Threat analysis uses packaged ONNX neural network models and local heuristics.";
      }
    }
  });
}

// =============================================================================
// Tab Switching
// =============================================================================
function switchTab(tabId) {
  const tabBtn = document.querySelector(`.tab-btn[data-tab="${tabId}"]`);
  if (tabBtn) tabBtn.click();
}

function initTabs() {
  const tabButtons = document.querySelectorAll(".tab-btn");
  const tabContents = document.querySelectorAll(".tab-content");
  tabButtons.forEach(btn => {
    btn.addEventListener("click", () => {
      const targetId = btn.dataset.tab;
      tabButtons.forEach(b => b.classList.remove("active"));
      tabContents.forEach(c => c.classList.remove("active"));
      btn.classList.add("active");
      const target = document.getElementById(targetId);
      if (target) target.classList.add("active");
    });
  });

  const featuresSummaryList = document.getElementById("featuresSummaryList");
  if (featuresSummaryList) {
    function handleSummaryActivation(e) {
      const jumpBtn = e.target.closest("[data-switch-tab]");
      if (jumpBtn) {
        e.preventDefault();
        e.stopPropagation();
        switchTab(jumpBtn.getAttribute("data-switch-tab"));
        return;
      }
      const row = e.target.closest("[data-target-tab]");
      if (row) {
        e.preventDefault();
        switchTab(row.getAttribute("data-target-tab"));
      }
    }

    featuresSummaryList.addEventListener("click", handleSummaryActivation);
    featuresSummaryList.addEventListener("keydown", (e) => {
      if (e.key === "Enter" || e.key === " ") {
        handleSummaryActivation(e);
      }
    });
  }
}

// =============================================================================
// Active Tab URL Auto-Fill
// =============================================================================
function autoFillCurrentTabUrl() {
  if (typeof chrome !== "undefined" && chrome.tabs && chrome.tabs.query) {
    chrome.tabs.query({ active: true, currentWindow: true }, tabs => {
      const url = tabs && tabs[0] && tabs[0].url;
      if (url && (url.startsWith("http://") || url.startsWith("https://"))) {
        el.urlInput.value = url;
      } else {
        el.activeEmailNotice.textContent = "The active browser tab does not have a scannable HTTP(S) URL.";
      }
    });
    return;
  }
  el.activeEmailNotice.textContent = "Current Tab requires the extension to run in Chrome.";
}

// =============================================================================
// Preset Samples
// =============================================================================
function clearEmailPageMetadata() {
  delete el.emailInput.dataset.cleanBody;
  delete el.emailInput.dataset.sender;
  delete el.emailInput.dataset.receiver;
  delete el.emailInput.dataset.cc;
  delete el.emailInput.dataset.bcc;
  delete el.emailInput.dataset.subject;
}

function initPresetButtons() {
  document.getElementById("useCurrentTabBtn").addEventListener("click", () => {
    if (!isUserAuthenticated()) {
      requireAuth("Current Tab scanning");
      return;
    }
    autoFillCurrentTabUrl();
  });

  // Quick URL chip buttons
  document.querySelectorAll(".chip-btn[data-sample]").forEach(chip => {
    chip.addEventListener("click", () => {
      if (!isUserAuthenticated()) {
        requireAuth("Quick Sample testing");
        return;
      }
      el.urlInput.value = chip.getAttribute("data-sample");
      el.scanUrlBtn.click();
    });
  });

  // Quick Attachment chip buttons
  document.querySelectorAll(".chip-btn[data-sample-att]").forEach(chip => {
    chip.addEventListener("click", () => {
      if (!isUserAuthenticated()) {
        requireAuth("Attachment Sample testing");
        return;
      }
      if (el.attachmentInput) {
        el.attachmentInput.value = chip.getAttribute("data-sample-att");
      }
      if (el.scanAttachmentBtn) {
        el.scanAttachmentBtn.click();
      }
    });
  });

  // Email presets
  // Static email samples (defined once, not re-allocated per click)
  const NETFLIX_PHISH =
    `From: Netflix Billing Support <billing-notice@netflx-update-alert.xyz>
Subject: URGENT: Your Netflix membership is temporarily suspended!
To: customer@domain.com
Date: Sat, 17 Oct 2026 05:00:00

Dear Member,
We were unable to validate your billing information for the current cycle.
Your account access has been restricted.

To restore your service immediately, please verify your credentials and update your payment method within 24 hours at our secure portal:
http://netflix-billing-update.top/login.php

Failure to update your details will result in permanent cancellation of your membership.

Netflix Customer Security Team`;
  const PAYPAL_PHISH =
    `From: "PayPal Service" <security-alerts@gmail.com>
Reply-To: refund-desk@paypal-dispute-resolve.com
Subject: Unauthorized transaction of $649.99 detected on your PayPal wallet

Dear Customer,
An unauthorized transaction was authorized on your account from an unrecognized IP address (192.168.1.100).
If you did not authorize this payment, you must verify your password and identity immediately:
http://paypal-verification-center.xyz/signin

PayPal Fraud Prevention Department`;
  const BENIGN_EMAIL =
    `From: Sarah Jenkins <s.jenkins@trusted-enterprise.com>
Subject: Finalized Project Roadmap & Discussion Points
To: team@trusted-enterprise.com

Hi Everyone,
Following up on our sprint review, please find the updated project milestones documented on our internal wiki:
https://wiki.trusted-enterprise.com/projects/q4-roadmap

Let me know if you'd like to schedule any 1-on-1 walk-throughs before Thursday.
Best regards,
Sarah`;

  document.getElementById("loadNetflixPhishBtn").addEventListener("click", () => {
    if (!isUserAuthenticated()) {
      requireAuth("Sample Email testing");
      return;
    }
    clearEmailPageMetadata();
    el.emailInput.value = NETFLIX_PHISH;
    el.scanEmailBtn.click();
  });
  document.getElementById("loadPayPalPhishBtn").addEventListener("click", () => {
    if (!isUserAuthenticated()) {
      requireAuth("Sample Email testing");
      return;
    }
    clearEmailPageMetadata();
    el.emailInput.value = PAYPAL_PHISH;
    el.scanEmailBtn.click();
  });
  document.getElementById("loadBenignEmailBtn").addEventListener("click", () => {
    if (!isUserAuthenticated()) {
      requireAuth("Sample Email testing");
      return;
    }
    clearEmailPageMetadata();
    el.emailInput.value = BENIGN_EMAIL;
    el.scanEmailBtn.click();
  });

  // Extract from current page — captures sender, receiver, subject, clean body separately
  document.getElementById("extractFromPageBtn").addEventListener("click", () => {
    if (!isUserAuthenticated()) {
      requireAuth("Email Extraction");
      return;
    }
    if (typeof chrome !== "undefined" && chrome.tabs && chrome.tabs.query) {
      chrome.tabs.query({ active: true, currentWindow: true }, tabs => {
        if (!tabs || !tabs[0]) {
          el.activeEmailNotice.textContent = "No active tab is available to read.";
          return;
        }

        chrome.tabs.sendMessage(tabs[0].id, { action: "extract_email_content" }, response => {
          if (chrome.runtime.lastError || !response || !response.text) {
            el.activeEmailNotice.textContent = "No email could be extracted. Open a supported webmail message and refresh the tab if the extension was just reloaded.";
            return;
          }
          const preview = [
            `From:    ${response.sender || "(unknown)"}`,
            `To:      ${response.receiver || "(unknown)"}`,
            `Subject: ${response.subject || "(no subject)"}`,
            ``,
            `--- Body (URLs stripped) ---`,
            response.clean_body || response.text || "(empty)"
          ].join("\n");

          el.emailInput.value = preview;
          el.emailInput.dataset.sender = response.sender || "";
          el.emailInput.dataset.receiver = response.receiver || "";
          el.emailInput.dataset.cc = response.cc || "";
          el.emailInput.dataset.bcc = response.bcc || "";
          el.emailInput.dataset.subject = response.subject || "";
          el.emailInput.dataset.cleanBody = response.clean_body || "";
          el.scanEmailBtn.click();
        });
      });
    } else {
      el.activeEmailNotice.textContent = "Grab from Page requires the extension and a supported webmail tab.";
    }
  });

  // Page links scan
  document.getElementById("scanPageLinksBtn").addEventListener("click", async () => {
    if (!isUserAuthenticated()) {
      requireAuth("Active Webpage Inspector");
      return;
    }
    // 1. Live Chrome / Edge Extension Mode
    if (typeof chrome !== "undefined" && chrome.tabs && chrome.tabs.query) {
      chrome.tabs.query({ active: true, currentWindow: true }, tabs => {
        if (!tabs || !tabs[0]) {
          runSandboxPageLinksScan();
          return;
        }

        const activeTab = tabs[0];
        const tabUrl = activeTab.url || "";

        // Check for browser-restricted system pages (chrome://, edge://, about:)
        if (tabUrl.startsWith("chrome://") || tabUrl.startsWith("edge://") || tabUrl.startsWith("about:") || tabUrl.startsWith("chrome-extension://")) {
          showLoading(false);
          showToast("Browser security restricts reading internal browser pages (" + tabUrl.split("/")[0] + "//). Please navigate to a standard website or webmail.", "warning", 6000);
          return;
        }

        showLoading(true);

        // Ask the page-link scanner for links before using the scripting fallback.
        chrome.tabs.sendMessage(activeTab.id, { action: "extract_page_links" }, async response => {
          if (chrome.runtime.lastError || !response || !response.links) {
            // The extension may have been installed after this tab was loaded.
            if (chrome.scripting && chrome.scripting.executeScript) {
              chrome.scripting.executeScript({
                target: { tabId: activeTab.id },
                func: () => Array.from(document.querySelectorAll("a[href]"))
                  .map(a => a.href)
                  .filter(h => h.startsWith("http://") || h.startsWith("https://"))
              }, async results => {
                showLoading(false);
                if (results && results[0] && results[0].result && results[0].result.length > 0) {
                  const uniqueLinks = [...new Set(results[0].result)].slice(0, 20);
                  showLoading(true);
                  await scanBatchLinks(uniqueLinks);
                } else {
                  showToast("No HTTP(S) links detected on the active webpage: " + tabUrl, "info");
                }
              });
            } else {
              showLoading(false);
              showToast("Unable to inspect links on this tab. Please refresh the web page once and click scan again.", "warning");
            }
            return;
          }

          if (response.links && response.links.length > 0) {
            const uniqueLinks = [...new Set(response.links)].slice(0, 20);
            await scanBatchLinks(uniqueLinks);
          } else {
            showLoading(false);
            showToast("No external links found on the active page.", "info");
          }
        });
      });
    } else {
      showLoading(false);
      showToast("This action requires the SafeInbox browser extension.", "warning");
    }
  });
}

// =============================================================================
// Action Button Listeners
// =============================================================================
function initActions() {
  el.scanUrlBtn.addEventListener("click", async () => {
    if (!isUserAuthenticated()) {
      requireAuth("the URL Scanner");
      return;
    }
    const rawUrl = sanitizeInput(el.urlInput.value);
    if (!rawUrl) { showToast("Please enter or paste a valid URL to analyze.", "warning"); return; }
    const thisScanId = ++currentScanSequenceId;
    showLoading(true);
    try {
      const res = await executeUrlScan(rawUrl);
      if (thisScanId === currentScanSequenceId) {
        renderResults(res);
        if (typeof SafeInboxActivityTracker !== "undefined") {
          let host = "";
          try { host = new URL(rawUrl.startsWith("http") ? rawUrl : "http://" + rawUrl).hostname; } catch { }
          SafeInboxActivityTracker.trackUrlClick({
            url: rawUrl,
            domain: host,
            riskScore: res ? (res.risk_score || 0) : 0,
            context: "sidepanel_url_scanner"
          }).catch(() => { });
        }
      }
    }
    catch (err) { showToast("Scan failed: " + err.message, "error"); }
    finally { if (thisScanId === currentScanSequenceId) showLoading(false); }
  });

  el.scanEmailBtn.addEventListener("click", async () => {
    if (!isUserAuthenticated()) {
      requireAuth("Context Scanning");
      return;
    }
    const emailText = sanitizeInput(el.emailInput.value, 100000);
    if (!emailText) { showToast("Please paste the email content or message text to analyze.", "warning"); return; }
    const urls = EmailThreatUtils.extractUrlsFromEmail(emailText);
    try {
      await runEmailScan(emailText, urls, {
        sender: el.emailInput.dataset.sender || "",
        receiver: el.emailInput.dataset.receiver || "",
        subject: el.emailInput.dataset.subject || "",
        bodyText: el.emailInput.dataset.cleanBody || ""
      });
    }
    catch (err) { showToast("Scan failed: " + err.message, "error"); }
  });

  if (el.scanAttachmentBtn) {
    el.scanAttachmentBtn.addEventListener("click", async () => {
      if (!isUserAuthenticated()) {
        requireAuth("Attachment Scanning");
        return;
      }
      const rawInput = sanitizeInput(el.attachmentInput ? el.attachmentInput.value : "");
      if (!rawInput) {
        showToast("Please enter or paste an attachment filename or QR target to analyze.", "warning");
        return;
      }
      const thisScanId = ++currentScanSequenceId;
      showLoading(true);
      try {
        if (/^https?:\/\//i.test(rawInput) || (typeof RedirectUnroller !== "undefined" && RedirectUnroller.isShortlinkDomain(rawInput))) {
          const uRes = await executeUrlScan(rawInput);
          if (thisScanId !== currentScanSequenceId) return;
          const qrObj = [{ url: rawInput, isUrl: true, rawData: rawInput, risk_score: uRes.risk_score || 0, is_threat: (uRes.risk_score || 0) >= 50 }];
          renderResults({
            target: rawInput,
            target_type: "EMAIL",
            risk_score: uRes.risk_score || 0,
            risk_level: uRes.risk_level || "MEDIUM",
            summary: `Analyzed QR target destination: ${defangUrl(rawInput)}.`,
            recommended_action: (uRes.risk_score || 0) >= 50 ? "Do not visit or scan this QR destination." : "Target verified.",
            qr_codes_analyzed: qrObj,
            urls_analyzed: [uRes]
          });
          if (el.tabAttachmentsBtn) el.tabAttachmentsBtn.click();
        } else {
          let attSummary = null;
          if (typeof AttachmentAnalyzer !== "undefined" && typeof AttachmentAnalyzer.analyzeEmailAttachments === "function") {
            attSummary = AttachmentAnalyzer.analyzeEmailAttachments([rawInput]);
          } else {
            attSummary = {
              total_attachments: 1,
              threat_count: 0,
              has_dangerous_attachment: false,
              risk_score: 0,
              attachments: [{ filename: rawInput, defanged_name: rawInput, risk_score: 0, is_threat: false, details: "Client heuristics analyzed filename." }]
            };
          }
          if (thisScanId !== currentScanSequenceId) return;
          const attScore = attSummary.risk_score ?? attSummary.max_attachment_risk ?? 0;
          const attLevel = attScore >= 80 ? "CRITICAL" : attScore >= 50 ? "HIGH" : attScore >= 25 ? "MEDIUM" : "SAFE";
          renderResults({
            target: rawInput,
            target_type: "EMAIL",
            risk_score: attScore,
            risk_level: attLevel,
            email_text_score: null,
            email_url_average: null,
            summary: attSummary.has_dangerous_attachment
              ? `Attachment trap detected in '${rawInput}'. Disguised or executable payload.`
              : attScore >= 25
              ? `Attachment '${rawInput}' is an archive container. Inspect contents before opening.`
              : `Attachment '${rawInput}' analyzed. No double-extension traps detected.`,
            recommended_action: attSummary.has_dangerous_attachment
              ? "Do not open, extract, or execute this attachment."
              : "Standard caution applies.",
            attachments_analyzed: attSummary
          });
          if (typeof SafeInboxActivityTracker !== "undefined") {
            SafeInboxActivityTracker.trackAttachmentAction({
              filename: rawInput,
              fileExtension: rawInput.includes(".") ? rawInput.split(".").pop().toLowerCase() : "",
              actionType: "inspect",
              riskScore: attSummary.risk_score || 0,
              threatVectors: attSummary.has_dangerous_attachment ? ["executable_or_trap"] : []
            }).catch(() => { });
          }
          if (el.tabAttachmentsBtn) el.tabAttachmentsBtn.click();
        }
      } catch (err) {
        showToast("Attachment scan failed: " + err.message, "error");
      } finally {
        if (thisScanId === currentScanSequenceId) showLoading(false);
      }
    });
  }
}

// =============================================================================
// Browser-Local Feedback Operations
// =============================================================================
function escapeHtml(str) {
  return String(str ?? "").replace(/[&<>"']/g, m => ({
    "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;"
  }[m]));
}

function initFeedbackActions() {
  const btnSafe = document.getElementById("btnFeedbackSafe");
  const btnThreat = document.getElementById("btnFeedbackThreat");

  if (btnSafe) {
    btnSafe.addEventListener("click", async () => {
      if (!isUserAuthenticated()) {
        requireAuth("Safety Feedback");
        return;
      }
      if (!lastScanResult) return;
      const targetType = lastScanResult.target_type || "URL";
      const target = targetType === "EMAIL"
        ? getEmailTrainingSample()
        : (lastScanResult.target || lastScanResult.target_raw || el.urlInput.value.trim());

      el.directFeedbackBtns.style.display = "none";
      el.directFeedbackMsg.style.display = "flex";
      el.directFeedbackMsg.className = "feedback-status-msg safe";
      el.directFeedbackMsg.textContent = "Saving and synchronizing with SafeInbox Community Defense...";
      if (el.communityIntelCard && el.communitySafeCount) {
        const cur = parseInt(el.communitySafeCount.textContent || "0", 10) || 0;
        el.communitySafeCount.textContent = cur + 1;
        el.communityIntelCard.style.display = "flex";
      }
      const result = await submitTargetFeedback(target, true, "popup_direct", targetType);
      el.directFeedbackMsg.textContent = feedbackResultMessage(result, true);
    });
  }

  if (btnThreat) {
    btnThreat.addEventListener("click", async () => {
      if (!isUserAuthenticated()) {
        requireAuth("Threat Feedback");
        return;
      }
      if (!lastScanResult) return;
      const targetType = lastScanResult.target_type || "URL";
      const target = targetType === "EMAIL"
        ? getEmailTrainingSample()
        : (lastScanResult.target || lastScanResult.target_raw || el.urlInput.value.trim());

      el.directFeedbackBtns.style.display = "none";
      el.directFeedbackMsg.style.display = "flex";
      el.directFeedbackMsg.className = "feedback-status-msg threat";
      el.directFeedbackMsg.textContent = "Saving and synchronizing with SafeInbox Community Defense...";
      if (el.communityIntelCard && el.communityThreatCount) {
        const cur = parseInt(el.communityThreatCount.textContent || "0", 10) || 0;
        el.communityThreatCount.textContent = cur + 1;
        el.communityIntelCard.style.display = "flex";
      }
      const result = await submitTargetFeedback(target, false, "popup_direct", targetType);
      el.directFeedbackMsg.textContent = feedbackResultMessage(result, false);
    });
  }
}

function submitTargetFeedback(target, isSafe, source, targetType = "URL") {
  if (typeof chrome !== "undefined" && chrome.storage && chrome.storage.local && typeof target === "string" && target.trim()) {
    const storageKey = targetType === "EMAIL" ? "offline_text_feedback" : "offline_url_feedback";
    return new Promise((resolve) => {
      try {
        chrome.storage.local.get([storageKey], (data) => {
          if (chrome.runtime.lastError) {
            resolve({ status: "error", message: chrome.runtime.lastError.message });
            return;
          }
          const list = Array.isArray(data[storageKey]) ? data[storageKey] : [];
          const maxTargetLength = targetType === "EMAIL" ? 20000 : 4096;
          list.push({
            target: target.trim().slice(0, maxTargetLength),
            target_truncated: target.trim().length > maxTargetLength,
            target_type: targetType === "EMAIL" ? "TEXT" : "URL",
            is_safe: isSafe,
            source,
            timestamp: Date.now()
          });
          chrome.storage.local.set({ [storageKey]: list.slice(-100) }, () => {
            if (chrome.runtime.lastError) {
              resolve({ status: "error", message: chrome.runtime.lastError.message });
              return;
            }
            // Asynchronously sync feedback to Cloud API if configured
            try {
              chrome.storage.local.get(["cloudBackendUrl", "cloudBackendEnabled", "safeinbox_auth"], (cloudSettings) => {
                if (cloudSettings && cloudSettings.cloudBackendEnabled && cloudSettings.cloudBackendUrl && typeof fetch === "function") {
                  const cloudUrl = String(cloudSettings.cloudBackendUrl).trim().replace(/\/+$/, "");
                  const isLocalhost = /^https?:\/\/(localhost|127\.0\.0\.1)(:\d+)?$/i.test(cloudUrl);
                  if (!cloudUrl.startsWith("https://") && !isLocalhost) return;
                  const reqHeaders = { "Content-Type": "application/json" };
                  if (cloudSettings.safeinbox_auth && cloudSettings.safeinbox_auth.token) {
                    reqHeaders["Authorization"] = `Bearer ${cloudSettings.safeinbox_auth.token}`;
                  }
                  fetch(`${cloudUrl}/api/v1/feedback`, {
                    method: "POST",
                    headers: reqHeaders,
                    body: JSON.stringify({
                      target: target.trim().slice(0, maxTargetLength),
                      target_type: targetType === "EMAIL" ? "TEXT" : "URL",
                      is_safe: isSafe,
                      source: source || "sidepanel"
                    })
                  }).then(async (resp) => {
                    if (resp && resp.ok) {
                      const fbData = await resp.json().catch(() => null);
                      if (fbData && fbData.community_intel) {
                        updateCommunityIntelDisplay(fbData.community_intel);
                        if (lastScanResult) {
                          lastScanResult.community_intel = fbData.community_intel;
                        }
                      }
                    }
                  }).catch(() => { });
                }
              });
            } catch {
              // Non-blocking
            }
            resolve({ status: "saved_locally", is_safe: isSafe });
          });
        });
      } catch (error) {
        resolve({ status: "error", message: error.message || "Browser storage is unavailable." });
      }
    });
  }
  return Promise.resolve({
    status: "error",
    message: typeof target !== "string" || !target.trim()
      ? "No feedback sample was available to save."
      : "Browser storage is unavailable; feedback could not be saved."
  });
}

function feedbackResultMessage(result, isSafe) {
  const label = isSafe ? "Confirmed Safe" : "Flagged as Threat";
  if (result.status === "saved_locally") {
    return `✓ ${label} (Saved in this browser for future training; the current model was not retrained)`;
  }
  return `Feedback not saved: ${result.message || "Unknown error."}`;
}

function initCloudPanel() {
  if (!el.cloudPanelHeader || !el.cloudPanelBody) return;

  el.cloudPanelHeader.addEventListener("click", () => {
    const isHidden = el.cloudPanelBody.style.display === "none";
    el.cloudPanelBody.style.display = isHidden ? "block" : "none";
    el.cloudPanelHeader.setAttribute("aria-expanded", isHidden ? "true" : "false");
  });

  if (typeof chrome !== "undefined" && chrome.storage && chrome.storage.local) {
    chrome.storage.local.get(["cloudBackendUrl", "cloudBackendEnabled"], (data) => {
      const activeUrl = (data && data.cloudBackendUrl) || "https://safeinbox-ai.onrender.com";
      if (el.cloudBackendUrlInput) el.cloudBackendUrlInput.value = activeUrl;
      const isEnabled = data && data.cloudBackendEnabled !== false;
      if (isEnabled) {
        if (el.cloudBadge) {
          el.cloudBadge.textContent = "Cloud Active";
          el.cloudBadge.className = "cloud-badge online";
        }
        if (el.cloudStatusMsg) {
          el.cloudStatusMsg.textContent = "Global IOC sync active with " + activeUrl;
        }
      }
    });
  }

  if (el.btnConnectCloud && el.cloudBackendUrlInput) {
    el.btnConnectCloud.addEventListener("click", async () => {
      const url = el.cloudBackendUrlInput.value.trim();
      if (!url) {
        if (typeof chrome !== "undefined" && chrome.storage && chrome.storage.local) {
          chrome.storage.local.set({ cloudBackendEnabled: false, cloudBackendUrl: "" });
        }
        if (el.cloudBadge) {
          el.cloudBadge.textContent = "Local Only";
          el.cloudBadge.className = "cloud-badge";
        }
        if (el.cloudStatusMsg) {
          el.cloudStatusMsg.textContent = "Operating in local heuristics mode.";
        }
        return;
      }

      if (!/^https?:\/\//i.test(url)) {
        if (el.cloudStatusMsg) el.cloudStatusMsg.textContent = "URL must start with http:// or https://";
        return;
      }

      const isLocalhost = /^https?:\/\/(localhost|127\.0\.0\.1)(:\d+)?(\/|$)/i.test(url);
      if (!url.startsWith("https://") && !isLocalhost) {
        if (el.cloudStatusMsg) el.cloudStatusMsg.textContent = "Security violation: Remote backend must use HTTPS over TCP. Unencrypted HTTP is blocked.";
        if (el.cloudBadge) {
          el.cloudBadge.textContent = "HTTPS Required";
          el.cloudBadge.className = "cloud-badge error";
        }
        return;
      }

      if (el.cloudStatusMsg) el.cloudStatusMsg.textContent = "Connecting to backend...";
      try {
        let status = null;
        if (typeof chrome !== "undefined" && chrome.runtime && chrome.runtime.sendMessage) {
          const resp = await chrome.runtime.sendMessage({ type: "TEST_CLOUD_BACKEND", url });
          if (!resp || !resp.ok) throw new Error(resp && resp.error ? resp.error : "Failed to connect.");
          status = resp.status;
        } else if (typeof fetch === "function") {
          const resp = await fetch(`${url.replace(/\/+$/, "")}/health`);
          if (!resp.ok) throw new Error("Server returned HTTP " + resp.status);
          const data = await resp.json();
          status = { online: true, latencyMs: 50, version: data.version, project: data.project };
        } else {
          throw new Error("Network capability unavailable.");
        }

        if (typeof chrome !== "undefined" && chrome.storage && chrome.storage.local) {
          chrome.storage.local.set({ cloudBackendEnabled: true, cloudBackendUrl: url });
        }
        if (el.cloudBadge) {
          el.cloudBadge.textContent = `Online (${status.latencyMs}ms)`;
          el.cloudBadge.className = "cloud-badge online";
        }
        if (el.cloudStatusMsg) {
          el.cloudStatusMsg.textContent = `✓ Connected to ${status.project || "SafeInbox API"} (v${status.version || "1.0.0"}). Global IOC intelligence enabled.`;
        }
      } catch (err) {
        if (el.cloudBadge) {
          el.cloudBadge.textContent = "Offline";
          el.cloudBadge.className = "cloud-badge error";
        }
        if (el.cloudStatusMsg) {
          el.cloudStatusMsg.textContent = `Connection failed: ${err.message}. Local heuristics remain active.`;
        }
      }
    });
  }
}

function initMailClicksTracker() {
  if (!el.mailClicksPanel || !el.mailClicksHeader || !el.mailClicksBody) return;

  el.mailClicksHeader.addEventListener("click", () => {
    const isHidden = el.mailClicksBody.style.display === "none";
    el.mailClicksBody.style.display = isHidden ? "block" : "none";
    el.mailClicksHeader.setAttribute("aria-expanded", String(isHidden));
    if (isHidden) refreshMailClicks();
  });

  if (el.btnClearMailClicks) {
    el.btnClearMailClicks.addEventListener("click", () => {
      if (!isUserAuthenticated()) {
        requireAuth("Mail URL Click History");
        return;
      }
      if (typeof chrome !== "undefined" && chrome.storage && chrome.storage.local) {
        chrome.storage.local.set({ webmail_url_clicks: [] }, () => {
          renderMailClicks([]);
        });
      }
    });
  }

  if (typeof chrome !== "undefined" && chrome.storage && chrome.storage.onChanged) {
    chrome.storage.onChanged.addListener((changes, area) => {
      if (area === "local" && changes.webmail_url_clicks) {
        renderMailClicks(changes.webmail_url_clicks.newValue || []);
      }
    });
  }

  refreshMailClicks();
}

function refreshMailClicks() {
  if (typeof chrome === "undefined" || !chrome.storage || !chrome.storage.local) {
    renderMailClicks([]);
    return;
  }
  try {
    chrome.storage.local.get(["webmail_url_clicks"], (res) => {
      const list = Array.isArray(res && res.webmail_url_clicks) ? res.webmail_url_clicks : [];
      renderMailClicks(list);
    });
  } catch {
    renderMailClicks([]);
  }
}

async function resolveClicksForDisplay(clicks) {
  if (!Array.isArray(clicks) || clicks.length === 0) return clicks;
  const hasEncrypted = clicks.some(c => c && c.is_encrypted && c.encrypted_payload);
  if (!hasEncrypted || typeof SafeInboxCrypto === "undefined") return clicks;

  let authState = null;
  try {
    const res = await new Promise(r => chrome.storage.local.get(["safeinbox_auth", "safeinbox_user_session"], r));
    authState = (res && res.safeinbox_auth) || (res && res.safeinbox_user_session) || null;
  } catch { }

  const secret = (authState && authState.token) || (authState && authState.user && authState.user.email) || (authState && authState.email);
  const salt = (authState && authState.user && authState.user.index_id) || (authState && authState.index_id) || (authState && authState.user && authState.user.email) || (authState && authState.email);
  if (!secret) return clicks;

  try {
    const zkKey = await SafeInboxCrypto.deriveZeroKnowledgeKey(secret, salt);
    return await Promise.all(clicks.map(async (c) => {
      if (!c || !c.is_encrypted || !c.encrypted_payload) return c;
      try {
        const decrypted = await SafeInboxCrypto.decryptZeroKnowledge(c.encrypted_payload, zkKey);
        if (decrypted && typeof decrypted === "object") {
          return {
            ...c,
            url: decrypted.url || c.url,
            defanged: decrypted.defanged_url || decrypted.defanged || c.defanged,
            email_subject: decrypted.email_subject || c.email_subject,
            sender: decrypted.sender || c.sender
          };
        }
      } catch (decErr) {
        console.warn("Could not decrypt click entry for display:", decErr);
      }
      return c;
    }));
  } catch (err) {
    console.warn("Could not derive key for display decryption:", err);
    return clicks;
  }
}

async function renderMailClicks(clicks) {
  if (!el.mailClicksCountBadge || !el.mailClicksList) return;
  const rawList = Array.isArray(clicks) ? clicks : [];
  const list = await resolveClicksForDisplay(rawList);
  const count = list.length;
  el.mailClicksCountBadge.textContent = `${count} Click${count === 1 ? "" : "s"}`;

  if (count === 0) {
    el.mailClicksList.innerHTML = `<div class="mail-clicks-empty">No email link clicks recorded yet.</div>`;
    return;
  }

  const fragment = document.createDocumentFragment();
  const reversed = list.slice().reverse();
  reversed.forEach(c => {
    const item = document.createElement("div");
    const isThreat = (c.risk_score >= 50) || c.risk_level === "CRITICAL" || c.risk_level === "HIGH";
    item.className = `mail-click-item ${isThreat ? "threat" : "safe"}`;

    const dateStr = c.timestamp ? new Date(c.timestamp).toLocaleString() : (c.date_iso || "--");
    const badgeText = `${c.risk_level || "AUDITED"} • ${c.risk_score || 0}/100`;
    const actionStatus = c.proceeded ? "Navigated" : "Blocked / Aborted";
    const srcTag = c.source === "url_security_banner" ? "Banner Link" : c.source === "flagged_email_link" ? "Flagged Link" : "Email Link";

    item.innerHTML = `
      <div class="mail-click-top">
        <span class="mail-click-url" title="${escapeHtml(c.url)}">${escapeHtml(c.defanged || c.url)}</span>
        <span class="mail-click-badge ${isThreat ? "threat" : "safe"}">${escapeHtml(badgeText)}</span>
      </div>
      <div class="mail-click-meta">
        <span>${escapeHtml(srcTag)} • ${escapeHtml(actionStatus)}</span>
        <span>${escapeHtml(dateStr)}</span>
      </div>
      ${c.email_subject ? `<div class="mail-click-meta" style="margin-top:3px;font-style:italic;"><span>Subject: ${escapeHtml(c.email_subject.slice(0, 60))}</span></div>` : ""}
    `;
    fragment.appendChild(item);
  });

  el.mailClicksList.innerHTML = "";
  el.mailClicksList.appendChild(fragment);
}

// =============================================================================
// 15-Day Security Digest Panel Controller
// =============================================================================
function initDigestPanel() {
  if (!el.digestPanel || !el.digestHeader || !el.digestBody) return;

  const seniorInput = document.getElementById("digestSeniorEmailInput");
  if (seniorInput && typeof chrome !== "undefined" && chrome.storage && chrome.storage.local) {
    chrome.storage.local.get(["safeinbox_senior_email"], (res) => {
      if (res && typeof res.safeinbox_senior_email === "string") {
        seniorInput.value = res.safeinbox_senior_email;
      }
    });
    seniorInput.addEventListener("change", () => {
      const val = seniorInput.value.trim().toLowerCase();
      chrome.storage.local.set({ safeinbox_senior_email: val });
    });
  }

  el.digestHeader.addEventListener("click", () => {
    const isHidden = el.digestBody.style.display === "none";
    el.digestBody.style.display = isHidden ? "block" : "none";
    el.digestHeader.setAttribute("aria-expanded", String(isHidden));
    if (isHidden) refreshDigestPanel();
  });

  if (el.btnSendDigestNow) {
    el.btnSendDigestNow.addEventListener("click", () => {
      if (!isUserAuthenticated()) {
        requireAuth("15-Day Security Digest");
        return;
      }
      const seniorEmail = seniorInput ? seniorInput.value.trim().toLowerCase() : "";
      if (seniorEmail && !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(seniorEmail)) {
        if (el.digestStatusMsg) {
          el.digestStatusMsg.style.display = "block";
          el.digestStatusMsg.className = "digest-status-msg error";
          el.digestStatusMsg.textContent = "❌ Please enter a valid senior email address or leave it blank.";
        }
        return;
      }
      if (typeof chrome !== "undefined" && chrome.storage && chrome.storage.local) {
        chrome.storage.local.set({ safeinbox_senior_email: seniorEmail });
      }
      if (el.digestStatusMsg) {
        el.digestStatusMsg.style.display = "block";
        el.digestStatusMsg.className = "digest-status-msg";
        el.digestStatusMsg.textContent = seniorEmail
          ? `Compiling 15-day records and forwarding report to you & ${seniorEmail}...`
          : "Compiling 15-day records and dispatching digest...";
      }
      if (typeof chrome !== "undefined" && chrome.runtime && chrome.runtime.sendMessage) {
        chrome.runtime.sendMessage({ type: "DISPATCH_15DAY_DIGEST_NOW", seniorEmail: seniorEmail || null }, (resp) => {
          if (chrome.runtime.lastError || !resp || !resp.ok) {
            const err = (resp && resp.error) || (chrome.runtime.lastError && chrome.runtime.lastError.message) || "Dispatch failed";
            if (el.digestStatusMsg) {
              el.digestStatusMsg.className = "digest-status-msg error";
              el.digestStatusMsg.textContent = `❌ ${err}`;
            }
            return;
          }
          const res = resp.result || {};
          if (el.digestStatusMsg) {
            el.digestStatusMsg.className = "digest-status-msg success";
            const mode = res.dispatch_mode === "apps_script" ? "Sent to your email via Google Apps Script" :
              res.dispatch_mode === "smtp" ? "Sent to your email via SMTP" :
                "Autonomous Digest Compiled";
            const seniorNote = res.senior_email ? ` & forwarded to ${res.senior_email}` : "";
            const purgeNote = res.purged_records ? ` (Purged ${res.purged_records} expired >30d records)` : "";
            el.digestStatusMsg.textContent = `✓ ${mode}${seniorNote} (${res.total_emails || 0} emails, ${res.total_clicks || 0} URL clicks, ${res.total_attachments || 0} attachments)${purgeNote}. Next dispatch in 15 days.`;
          }
          refreshDigestPanel();
        });
      }
    });
  }

  if (el.btnPreviewDigest) {
    el.btnPreviewDigest.addEventListener("click", () => {
      if (!isUserAuthenticated()) {
        requireAuth("15-Day Security Digest Preview");
        return;
      }
      if (typeof chrome !== "undefined" && chrome.runtime && chrome.runtime.sendMessage) {
        chrome.runtime.sendMessage({ type: "PREVIEW_15DAY_DIGEST" }, (resp) => {
          if (resp && resp.ok && resp.result && resp.result.html) {
            if (el.digestPreviewIframe) {
              el.digestPreviewIframe.srcdoc = resp.result.html;
            }
            if (el.digestPreviewModal) {
              el.digestPreviewModal.style.display = "flex";
            }
          }
        });
      }
    });
  }

  if (el.digestPreviewClose) {
    el.digestPreviewClose.addEventListener("click", () => {
      if (el.digestPreviewModal) el.digestPreviewModal.style.display = "none";
    });
  }

  if (el.digestPreviewModal) {
    el.digestPreviewModal.addEventListener("click", (evt) => {
      if (evt.target === el.digestPreviewModal) {
        el.digestPreviewModal.style.display = "none";
      }
    });
  }

  document.addEventListener("keydown", (e) => {
    if (e.key === "Escape" && el.digestPreviewModal && el.digestPreviewModal.style.display === "flex") {
      el.digestPreviewModal.style.display = "none";
    }
  });

  if (typeof chrome !== "undefined" && chrome.storage && chrome.storage.onChanged) {
    chrome.storage.onChanged.addListener((changes, area) => {
      if (area === "local" && (changes.safeinbox_15day_email_records || changes.safeinbox_auth || changes.safeinbox_user_session)) {
        refreshDigestPanel();
      }
    });
  }

  refreshDigestPanel();
}

function refreshDigestPanel() {
  if (typeof chrome === "undefined" || !chrome.runtime || !chrome.runtime.sendMessage) return;
  chrome.runtime.sendMessage({ type: "GET_15DAY_DIGEST_DATA" }, (resp) => {
    if (!resp || !resp.ok || !resp.data) return;
    const d = resp.data;
    if (el.digestUserEmail) el.digestUserEmail.textContent = d.userEmail || "guest@safeinbox.local";
    if (el.digestTimeSlab) el.digestTimeSlab.textContent = `${d.periodStart} to ${d.periodEnd}`;
    if (el.digestRecordsCount) {
      el.digestRecordsCount.textContent = `${d.totalEmails || 0} email${d.totalEmails === 1 ? '' : 's'}, ${d.clickCount || 0} link click${d.clickCount === 1 ? '' : 's'}, ${d.totalAttachments || 0} attachment${d.totalAttachments === 1 ? '' : 's'}`;
    }
    if (el.digestStatusBadge) {
      el.digestStatusBadge.textContent = `${d.totalEmails || 0} in 15d Slab`;
    }
  });
}

// =============================================================================
// User Account & Authentication Manager (Sign In / Sign Up) - Hardened Security
// =============================================================================
const AUTH_EMAIL_REGEX = /^(?!\.)[a-zA-Z0-9_.+-]+(?<!\.)@(?!-)[a-zA-Z0-9-]+(?:\.[a-zA-Z0-9-]+)*\.[a-zA-Z]{2,24}$/;

let signInFailures = 0;
let signInLockoutUntil = 0;
let pendingSidePanelSignUp = null;
let pendingSidePanelOtp = null;
let spOtpCountdownInterval = null;
let spOtpCooldownInterval = null;

function stopSidePanelOtpTimers() {
  if (spOtpCountdownInterval) clearInterval(spOtpCountdownInterval);
  if (spOtpCooldownInterval) clearInterval(spOtpCooldownInterval);
  spOtpCountdownInterval = null;
  spOtpCooldownInterval = null;
}

function validateClientEmail(email) {
  const clean = String(email || "").trim().toLowerCase();
  if (!clean || clean.length > 255 || clean.includes("..") || !AUTH_EMAIL_REGEX.test(clean)) {
    return "Please enter a valid email address (e.g. analyst@example.com).";
  }
  // Neutralize SQL injection characters and null bytes
  if (["'", '"', ';', '--', '/*', '*/', '\x00'].some(c => clean.includes(c))) {
    return "Email contains disallowed characters.";
  }
  return null;
}

const COMMON_CLIENT_PASSWORDS = [
  "password", "password123", "password1234", "password12345",
  "12345678", "123456789", "1234567890", "qwerty123",
  "admin123", "letmein1", "welcome1", "safeinbox", "safeinbox123"
];

const SEQUENTIAL_RUNS = ["12345", "23456", "34567", "qwerty", "asdfgh", "zxcvbn", "abcdef"];

function validateClientPassword(password, email, fullName) {
  if (typeof password !== "string" || password.length < 10) {
    return "Password must be at least 10 characters long.";
  }
  if (password.length > 128) {
    return "Password must not exceed 128 characters.";
  }
  const lowered = password.toLowerCase();
  if (COMMON_CLIENT_PASSWORDS.includes(lowered)) {
    return "Password is too common. Please choose a stronger, unique password.";
  }
  if (!/[A-Z]/.test(password)) {
    return "Password must contain at least one uppercase letter (A-Z).";
  }
  if (!/[a-z]/.test(password)) {
    return "Password must contain at least one lowercase letter (a-z).";
  }
  if (!/[0-9]/.test(password)) {
    return "Password must contain at least one number (0-9).";
  }
  if (!/[!@#$%^&*()_+\-=\[\]{};':"\\|,.<>\/?~` ]/.test(password)) {
    return "Password must contain at least one special character or symbol.";
  }
  if (/(.)\1{3,}/.test(password)) {
    return "Password cannot contain 4 or more consecutive identical characters.";
  }
  for (const seq of SEQUENTIAL_RUNS) {
    if (lowered.includes(seq)) {
      return `Password contains a predictable sequential pattern ('${seq}').`;
    }
  }
  if (email) {
    const local = email.split("@")[0].toLowerCase();
    const tokens = local.split(/[._\-+]/).filter(t => t.length >= 3);
    for (const t of tokens) {
      if (lowered.includes(t)) {
        return `Password cannot contain parts of your email address ('${t}').`;
      }
    }
  }
  if (fullName) {
    const tokens = fullName.toLowerCase().split(/\s+/).filter(t => t.length >= 3);
    for (const t of tokens) {
      if (lowered.includes(t)) {
        return `Password cannot contain parts of your name ('${t}').`;
      }
    }
  }
  return null;
}

function calculatePasswordSimilarity(s1, s2) {
  s1 = String(s1 || "").toLowerCase();
  s2 = String(s2 || "").toLowerCase();
  if (s1 === s2) return { ratio: 1.0, dist: 0 };
  let costs = [];
  for (let i = 0; i <= s1.length; i++) {
    let lastValue = i;
    for (let j = 0; j <= s2.length; j++) {
      if (i === 0) costs[j] = j;
      else if (j > 0) {
        let newValue = costs[j - 1];
        if (s1.charAt(i - 1) !== s2.charAt(j - 1)) {
          newValue = Math.min(Math.min(newValue, lastValue), costs[j]) + 1;
        }
        costs[j - 1] = lastValue;
        lastValue = newValue;
      }
    }
    if (i > 0) costs[s2.length] = lastValue;
  }
  const maxLen = Math.max(s1.length, s2.length) || 1;
  const dist = costs[s2.length];
  return {
    ratio: (maxLen - dist) / maxLen,
    dist
  };
}

function checkClientSignInRateLimit() {
  const now = Date.now();
  if (now < signInLockoutUntil) {
    const rem = Math.ceil((signInLockoutUntil - now) / 1000);
    return `Too many failed attempts. Please wait ${rem}s before retrying.`;
  }
  return null;
}

function registerSignInFailure() {
  signInFailures++;
  if (signInFailures >= 5) {
    signInLockoutUntil = Date.now() + 30000; // 30-second security cooldown
    signInFailures = 0;
  }
}

function resetSignInFailures() {
  signInFailures = 0;
  signInLockoutUntil = 0;
}

async function hashPasswordPBKDF2(password, salt) {
  if (typeof crypto !== "undefined" && crypto.subtle) {
    const enc = new TextEncoder();
    const keyMaterial = await crypto.subtle.importKey(
      "raw",
      enc.encode(password),
      { name: "PBKDF2" },
      false,
      ["deriveBits"]
    );
    const saltBuffer = enc.encode(salt);
    const derivedBits = await crypto.subtle.deriveBits(
      {
        name: "PBKDF2",
        salt: saltBuffer,
        iterations: 100000,
        hash: "SHA-256"
      },
      keyMaterial,
      256
    );
    return Array.from(new Uint8Array(derivedBits))
      .map(b => b.toString(16).padStart(2, "0"))
      .join("");
  }
  throw new Error("WebCrypto API is required for secure authentication.");
}

function generateCryptoSalt() {
  if (typeof crypto !== "undefined" && crypto.getRandomValues) {
    const arr = new Uint8Array(16);
    crypto.getRandomValues(arr);
    return Array.from(arr).map(b => b.toString(16).padStart(2, "0")).join("");
  }
  return Date.now().toString(36) + Math.random().toString(36).slice(2, 10);
}

function getRegisteredUsersLocal() {
  return new Promise((resolve) => {
    if (typeof chrome !== "undefined" && chrome.storage && chrome.storage.local) {
      chrome.storage.local.get(["safeinbox_registered_users"], (res) => {
        resolve((res && res.safeinbox_registered_users) || {});
      });
    } else {
      try {
        const raw = localStorage.getItem("safeinbox_registered_users");
        resolve(raw ? JSON.parse(raw) : {});
      } catch {
        resolve({});
      }
    }
  });
}

function saveRegisteredUserLocal(email, fullName, passwordHash, salt) {
  return new Promise(async (resolve, reject) => {
    const users = await getRegisteredUsersLocal();
    const cleanEmail = email.toLowerCase().trim();
    if (users[cleanEmail]) {
      // 1 email ID -> 1 account only
      reject(new Error("An account with this email address already exists. Only 1 account per email is allowed."));
      return;
    }
    users[cleanEmail] = {
      email: cleanEmail,
      full_name: fullName || cleanEmail.split("@")[0],
      salt,
      password_hash: passwordHash,
      password_changed_at: new Date().toISOString(),
      password_history: [],
      created_at: new Date().toISOString()
    };
    if (typeof chrome !== "undefined" && chrome.storage && chrome.storage.local) {
      chrome.storage.local.set({ safeinbox_registered_users: users }, resolve);
    } else {
      try {
        localStorage.setItem("safeinbox_registered_users", JSON.stringify(users));
      } catch { }
      resolve();
    }
  });
}

let storedCloudBackendUrl = "";
if (typeof chrome !== "undefined" && chrome.storage && chrome.storage.local) {
  chrome.storage.local.get(["cloudBackendUrl"], (res) => {
    if (res && res.cloudBackendUrl) storedCloudBackendUrl = res.cloudBackendUrl;
  });
}

function getBackendBaseUrl() {
  const fromInput = el.cloudBackendUrlInput && el.cloudBackendUrlInput.value ? el.cloudBackendUrlInput.value.trim() : "";
  const target = fromInput || storedCloudBackendUrl || "https://safeinbox-ai.onrender.com";
  const clean = target.replace(/\/+$/, "");
  const isLocalhost = /^https?:\/\/(localhost|127\.0\.0\.1)(:\d+)?$/i.test(clean);
  if (!clean.startsWith("https://") && !isLocalhost) {
    throw new Error("Protocol violation: Remote backend must use HTTPS over TCP. Unencrypted HTTP is blocked.");
  }
  return clean;
}

async function fetchWithTimeout(url, options = {}, timeoutMs = 8000) {
  if (typeof AbortController === "undefined") {
    return fetch(url, options);
  }
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    return await fetch(url, { ...options, signal: controller.signal });
  } finally {
    clearTimeout(timer);
  }
}

async function refreshCurrentActiveEmail() {
  if (typeof chrome === "undefined" || !chrome.tabs || !chrome.tabs.query) return;
  try {
    const [activeTab] = await chrome.tabs.query({ active: true, currentWindow: true });
    if (activeTab && activeTab.id) {
      await refreshEmailForTab(activeTab.id);
    }
  } catch { }
}

function showAuthModal(initialTab) {
  if (!el.authModalBackdrop) return;
  el.authModalBackdrop.style.display = "flex";
  if (el.authOtpVerificationView) el.authOtpVerificationView.style.display = "none";
  stopSidePanelOtpTimers();
  pendingSidePanelOtp = null;
  if (initialTab === "signup") {
    switchAuthTab("signup");
  } else {
    switchAuthTab("signin");
  }
}

function closeAuthModal() {
  if (!el.authModalBackdrop) return;
  el.authModalBackdrop.style.display = "none";
  if (el.authOtpVerificationView) el.authOtpVerificationView.style.display = "none";
  stopSidePanelOtpTimers();
  pendingSidePanelOtp = null;
  if (el.authSignInStatus) {
    el.authSignInStatus.style.display = "none";
    el.authSignInStatus.textContent = "";
  }
  if (el.authSignUpStatus) {
    el.authSignUpStatus.style.display = "none";
    el.authSignUpStatus.textContent = "";
  }
  if (el.authOtpStatus) {
    el.authOtpStatus.style.display = "none";
    el.authOtpStatus.textContent = "";
  }
}

function switchAuthTab(tab) {
  if (el.authOtpVerificationView) el.authOtpVerificationView.style.display = "none";
  stopSidePanelOtpTimers();
  pendingSidePanelOtp = null;
  if (tab === "signup") {
    if (el.authTabSignUpBtn) el.authTabSignUpBtn.classList.add("active");
    if (el.authTabSignInBtn) el.authTabSignInBtn.classList.remove("active");
    if (el.authSignUpForm) el.authSignUpForm.style.display = "flex";
    if (el.authSignInForm) el.authSignInForm.style.display = "none";
  } else {
    if (el.authTabSignInBtn) el.authTabSignInBtn.classList.add("active");
    if (el.authTabSignUpBtn) el.authTabSignUpBtn.classList.remove("active");
    if (el.authSignInForm) el.authSignInForm.style.display = "flex";
    if (el.authSignUpForm) el.authSignUpForm.style.display = "none";
  }
}

function setAuthStatus(targetEl, msg, type) {
  if (!targetEl) return;
  targetEl.textContent = msg;
  targetEl.className = `auth-status-msg ${type}`;
  targetEl.style.display = "block";
}

async function saveAuthSession(token, user, refreshToken = null, preserveSavedAt = false) {
  const existing = await new Promise(r => {
    if (typeof chrome !== "undefined" && chrome.storage && chrome.storage.local) {
      chrome.storage.local.get(["safeinbox_auth"], r);
    } else {
      r({});
    }
  });
  const prevRefresh = existing && existing.safeinbox_auth && existing.safeinbox_auth.refresh_token;

  const sessionObj = {
    token,
    refresh_token: refreshToken || prevRefresh || null,
    user,
    token_saved_at: Date.now(),
    saved_at: (preserveSavedAt && existing && existing.safeinbox_auth && existing.safeinbox_auth.saved_at) || Date.now(),
    expires_at: Date.now() + 15 * 24 * 60 * 60 * 1000 // 15-day session lifetime (re-login required)
  };
  if (typeof chrome !== "undefined" && chrome.storage && chrome.storage.local) {
    await chrome.storage.local.set({
      safeinbox_auth: sessionObj,
      safeinbox_user_session: { email: user.email, name: user.full_name || user.email.split("@")[0] },
      cloudBackendEnabled: true
    });
    // Direct runtime message broadcast for instantaneous multi-tab sync
    try {
      if (chrome.runtime && chrome.runtime.sendMessage) {
        chrome.runtime.sendMessage({ type: "AUTH_STATE_CHANGED", isAuthenticated: true }).catch(() => {});
      }
    } catch {}
  } else {
    try {
      localStorage.setItem("safeinbox_auth", JSON.stringify(sessionObj));
    } catch { }
  }
  refreshAuthState();
  await refreshCurrentActiveEmail();
}

async function refreshAccessToken() {
  const authData = await new Promise(r => {
    if (typeof chrome !== "undefined" && chrome.storage && chrome.storage.local) {
      chrome.storage.local.get(["safeinbox_auth"], r);
    } else {
      r({});
    }
  });
  const auth = authData && authData.safeinbox_auth;
  if (!auth || !auth.refresh_token) return null;

  try {
    const baseUrl = getBackendBaseUrl();
    const resp = await fetchWithTimeout(`${baseUrl}/api/v1/auth/refresh`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ refresh_token: auth.refresh_token })
    }, 6000);
    if (resp.ok) {
      const data = await resp.json();
      await saveAuthSession(data.access_token, auth.user, data.refresh_token, true);
      return data.access_token;
    } else if (resp.status === 401) {
      await clearAuthSession();
      if (el.authSignInStatus) {
        setAuthStatus(el.authSignInStatus, "Session expired. Please sign in again.", "warning");
      }
    }
  } catch (e) {
    console.warn("Could not refresh access token:", e);
  }
  return null;
}

async function clearAuthSession() {
  // 1. Explicitly notify backend to revoke Bearer token (JWT invalidation)
  try {
    const authData = await new Promise(r => {
      if (typeof chrome !== "undefined" && chrome.storage && chrome.storage.local) {
        chrome.storage.local.get(["safeinbox_auth"], r);
      } else {
        r({});
      }
    });
    const token = authData && authData.safeinbox_auth && authData.safeinbox_auth.token;
    if (token && !token.startsWith("local_token_")) {
      const baseUrl = getBackendBaseUrl();
      await fetchWithTimeout(`${baseUrl}/api/v1/auth/signout`, {
        method: "POST",
        headers: {
          "Authorization": `Bearer ${token}`,
          "Content-Type": "application/json"
        }
      }, 4000).catch(() => { });
    }
  } catch { }

  // 2. Completely remove all user session and auth credentials from storage
  if (typeof chrome !== "undefined" && chrome.storage && chrome.storage.local) {
    await chrome.storage.local.remove(["safeinbox_auth", "safeinbox_user_session"]);
  }
  if (typeof chrome !== "undefined" && chrome.storage && chrome.storage.session) {
    await chrome.storage.session.remove(["activeEmailScan"]).catch(() => { });
  }
  if (typeof localStorage !== "undefined") {
    try {
      localStorage.removeItem("safeinbox_auth");
      localStorage.removeItem("safeinbox_user_session");
    } catch { }
  }

  // Clear client-side Zero-Knowledge crypto key cache
  if (typeof SafeInboxCrypto !== "undefined" && typeof SafeInboxCrypto.clearKeyCache === "function") {
    SafeInboxCrypto.clearKeyCache();
  }
  if (typeof chrome !== "undefined" && chrome.runtime && chrome.runtime.sendMessage) {
    chrome.runtime.sendMessage({ type: "CLEAR_AUTH_CACHE" }, () => { });
    chrome.runtime.sendMessage({ type: "AUTH_STATE_CHANGED", isAuthenticated: false }, () => { });
  }

  // 3. Clear all form inputs and reset rate limit failure counter
  if (el.authSignInForm) el.authSignInForm.reset();
  if (el.authSignUpForm) el.authSignUpForm.reset();
  if (el.authSignInEmail) el.authSignInEmail.value = "";
  if (el.authSignInPassword) el.authSignInPassword.value = "";
  if (el.authSignUpName) el.authSignUpName.value = "";
  if (el.authSignUpEmail) el.authSignUpEmail.value = "";
  if (el.authSignUpPassword) el.authSignUpPassword.value = "";
  if (el.authSignUpConfirmPassword) el.authSignUpConfirmPassword.value = "";
  if (el.authSignInStatus) el.authSignInStatus.style.display = "none";
  if (el.authSignUpStatus) el.authSignUpStatus.style.display = "none";

  // 4. Confidentiality & Zero-PII sanitization: Purge active scan data, email text, datasets, and card states
  if (el.emailInput) {
    el.emailInput.value = "";
    delete el.emailInput.dataset.cleanBody;
    delete el.emailInput.dataset.sender;
    delete el.emailInput.dataset.receiver;
    delete el.emailInput.dataset.cc;
    delete el.emailInput.dataset.bcc;
    delete el.emailInput.dataset.subject;
    delete el.emailInput.dataset.attachments;
    delete el.emailInput.dataset.qrCodes;
  }
  if (el.urlInput) el.urlInput.value = "";
  if (el.attachmentInput) el.attachmentInput.value = "";
  if (el.resultsContainer) el.resultsContainer.style.display = "none";
  if (el.featuresSummaryCard) el.featuresSummaryCard.style.display = "none";
  if (el.companyIntelCard) el.companyIntelCard.style.display = "none";
  if (el.communityIntelCard) el.communityIntelCard.style.display = "none";
  if (el.manipulationRadarCard) el.manipulationRadarCard.style.display = "none";
  if (el.authSpoofingCard) el.authSpoofingCard.style.display = "none";
  if (el.attachmentRiskCard) el.attachmentRiskCard.style.display = "none";
  if (el.quishingCard) el.quishingCard.style.display = "none";
  if (el.directFeedbackCard) el.directFeedbackCard.style.display = "none";
  if (el.linksCard) el.linksCard.style.display = "none";
  lastScanResult = null;
  lastAutoEmailScanKey = "";
  if (el.summaryTextScore) el.summaryTextScore.textContent = "--";
  if (el.summaryUrlScore) el.summaryUrlScore.textContent = "--";
  if (el.summaryAttachmentScore) el.summaryAttachmentScore.textContent = "--";
  if (el.summaryCombinedScore) el.summaryCombinedScore.textContent = "--";
  if (el.summaryAnalysis) el.summaryAnalysis.textContent = "Open an email in Gmail, Outlook, or Yahoo Mail to see its analysis here.";
  if (el.activeEmailNotice) el.activeEmailNotice.textContent = "Click the extension icon to open the panel. It updates automatically as you switch emails.";

  resetSignInFailures();
  refreshAuthState();
}

function refreshAuthState() {
  const FIFTEEN_DAYS_MS = 15 * 24 * 60 * 60 * 1000;
  if (typeof chrome === "undefined" || !chrome.storage || !chrome.storage.local) {
    try {
      const raw = localStorage.getItem("safeinbox_auth");
      const auth = raw ? JSON.parse(raw) : null;
      if (auth && auth.saved_at && (Date.now() - auth.saved_at > FIFTEEN_DAYS_MS)) {
        localStorage.removeItem("safeinbox_auth");
        renderAuthUI(null);
        return;
      }
      renderAuthUI(auth);
    } catch {
      renderAuthUI(null);
    }
    return;
  }
  try {
    chrome.storage.local.get(["safeinbox_auth"], async (res) => {
      const auth = res && res.safeinbox_auth;
      if (auth && auth.saved_at && (Date.now() - auth.saved_at > FIFTEEN_DAYS_MS)) {
        // 15-day session expired: automatically purge device credentials and require re-login
        await clearAuthSession();
        renderAuthUI(null);
        if (el.authSignInStatus) {
          setAuthStatus(el.authSignInStatus, "Your 15-day login session has expired for your security. Please sign in again.", "info");
        }
        return;
      }
      renderAuthUI(auth);
    });
  } catch {
    renderAuthUI(null);
  }
}

let currentAuthSession = null;

function isUserAuthenticated() {
  if (typeof window === "undefined" && typeof chrome === "undefined" && typeof localStorage === "undefined") {
    return true;
  }
  const FIFTEEN_DAYS_MS = 15 * 24 * 60 * 60 * 1000;
  if (!currentAuthSession || !currentAuthSession.token || !currentAuthSession.user) {
    return false;
  }
  if (currentAuthSession.saved_at && (Date.now() - currentAuthSession.saved_at > FIFTEEN_DAYS_MS)) {
    return false;
  }
  return true;
}

function requireAuth(featureName = "this feature") {
  showAuthModal("signin");
  if (el.authSignInStatus) {
    setAuthStatus(el.authSignInStatus, `🔒 Please sign in or create an account to use ${featureName}.`, "warning");
  }
}

function updateAuthGateUI(isSignedIn) {
  if (el.authGateBanner) {
    el.authGateBanner.style.display = isSignedIn ? "none" : "block";
  }

  const appContainer = document.querySelector(".app-container");
  if (appContainer) {
    if (isSignedIn) {
      appContainer.classList.remove("auth-locked");
    } else {
      appContainer.classList.add("auth-locked");
    }
  }

  if (!isSignedIn) {
    if (el.summaryAnalysis && !el.summaryAnalysis.querySelector(".auth-gate-inline")) {
      el.summaryAnalysis.innerHTML = `
        <div class="auth-gate-inline">
          <div class="auth-gate-inline-icon">🔒</div>
          <div class="auth-gate-inline-title">Account Required</div>
          <div class="auth-gate-inline-desc">All threat scanning, URL checks, and security digests require an active user account. Sign in or register to get started.</div>
          <button class="primary-btn btn-inline-auth" id="btnInlineAuthSignIn" type="button">Sign In / Sign Up</button>
        </div>
      `;
      const inlineBtn = document.getElementById("btnInlineAuthSignIn");
      if (inlineBtn) {
        inlineBtn.addEventListener("click", () => showAuthModal("signin"));
      }
    }
    if (el.summaryTextScore) el.summaryTextScore.textContent = "--";
    if (el.summaryUrlScore) el.summaryUrlScore.textContent = "--";
    if (el.summaryAttachmentScore) el.summaryAttachmentScore.textContent = "--";
    if (el.summaryCombinedScore) el.summaryCombinedScore.textContent = "--";
    if (el.activeEmailNotice) {
      el.activeEmailNotice.textContent = "🔒 SafeInbox AI threat protection is locked. Sign in to enable email and link scanning.";
    }
  } else {
    if (el.summaryAnalysis && el.summaryAnalysis.querySelector(".auth-gate-inline")) {
      el.summaryAnalysis.innerHTML = "Open an email in Gmail, Outlook, or Yahoo Mail to see its analysis here.";
    }
    if (el.activeEmailNotice && el.activeEmailNotice.textContent.includes("locked")) {
      el.activeEmailNotice.textContent = "Click the extension icon to open the panel. It updates automatically as you switch emails.";
    }
  }
}

function renderAuthUI(auth) {
  const isSignedIn = Boolean(auth && auth.token && auth.user);
  currentAuthSession = isSignedIn ? auth : null;
  updateAuthGateUI(isSignedIn);
  const user = isSignedIn ? auth.user : null;

  if (isSignedIn && user) {
    const displayName = user.full_name || (user.email ? user.email.split("@")[0] : "Analyst");
    if (el.accountPillLabel) el.accountPillLabel.textContent = displayName;
    if (el.accountPillBtn) {
      el.accountPillBtn.classList.add("signed-in");
      el.accountPillBtn.title = `Signed in as ${user.email}`;
    }
    if (el.cloudAccountStatus) el.cloudAccountStatus.textContent = `Signed in: ${user.email}`;
    if (el.btnCloudAccountAction) el.btnCloudAccountAction.textContent = "Account Profile";

    if (el.authSignedOutView) el.authSignedOutView.style.display = "none";
    if (el.authSignedInView) el.authSignedInView.style.display = "block";
    if (el.authProfileName) el.authProfileName.textContent = user.full_name || "Analyst";
    if (el.authProfileEmail) el.authProfileEmail.textContent = user.email;
    const resolvedIndexId = user.index_id || generateClientUserIndexId(user.email);
    if (el.authProfileIndexVal) el.authProfileIndexVal.textContent = resolvedIndexId;

    // 30-day password rotation check
    const now = Date.now();
    const pwdChanged = user.password_changed_at ? new Date(user.password_changed_at).getTime() : (auth.saved_at || now);
    const THIRTY_DAYS_MS = 30 * 24 * 60 * 60 * 1000;
    const isPwdExpired = user.password_expired || (now - pwdChanged >= THIRTY_DAYS_MS);
    if (el.authPasswordExpiryNotice) {
      if (isPwdExpired) {
        el.authPasswordExpiryNotice.style.display = "block";
        el.authPasswordExpiryNotice.textContent = "⚠️ Monthly Password Rotation: Your password is over 30 days old. Please change your password to keep your account secure.";
      } else {
        el.authPasswordExpiryNotice.style.display = "none";
      }
    }
  } else {
    if (el.accountPillLabel) el.accountPillLabel.textContent = "Sign In";
    if (el.accountPillBtn) {
      el.accountPillBtn.classList.remove("signed-in");
      el.accountPillBtn.title = "Sign In or Sign Up";
    }
    if (el.cloudAccountStatus) el.cloudAccountStatus.textContent = "Guest Mode (Local Only)";
    if (el.btnCloudAccountAction) el.btnCloudAccountAction.textContent = "Sign In / Sign Up";

    if (el.authSignedOutView) el.authSignedOutView.style.display = "block";
    if (el.authSignedInView) el.authSignedInView.style.display = "none";
  }
}

function generateClientUserIndexId(email) {
  if (!email) return "SAFE-IDX-ANONYMOUS";
  let hash = 0;
  const str = email.trim().toLowerCase();
  for (let i = 0; i < str.length; i++) {
    hash = ((hash << 5) - hash) + str.charCodeAt(i);
    hash |= 0;
  }
  const hex = Math.abs(hash).toString(16).padStart(8, "0").toUpperCase();
  return `SAFE-IDX-${hex}${hex.slice(0, 4)}`;
}

function initAuthManager() {
  // Brand header button navigates to Welcome & Guide page
  const brandBtn = el.brandHeaderBtn || document.getElementById("brandHeaderBtn") || document.querySelector(".brand");
  if (brandBtn) {
    const openWelcome = () => {
      const welcomeUrl = (typeof chrome !== "undefined" && chrome.runtime && chrome.runtime.getURL)
        ? chrome.runtime.getURL("welcome.html")
        : "welcome.html";
      if (typeof chrome !== "undefined" && chrome.tabs && chrome.tabs.create) {
        chrome.tabs.create({ url: welcomeUrl });
      } else if (typeof window !== "undefined") {
        window.open(welcomeUrl, "_blank");
      }
    };
    brandBtn.addEventListener("click", openWelcome);
    brandBtn.addEventListener("keydown", (e) => {
      if (e.key === "Enter" || e.key === " ") {
        e.preventDefault();
        openWelcome();
      }
    });
  }

  // Auth gate buttons
  if (el.btnGateSignIn) {
    el.btnGateSignIn.addEventListener("click", () => showAuthModal("signin"));
  }
  if (el.btnGateSignUp) {
    el.btnGateSignUp.addEventListener("click", () => showAuthModal("signup"));
  }
  if (el.btnGateWelcome) {
    el.btnGateWelcome.addEventListener("click", () => {
      const welcomeUrl = (typeof chrome !== "undefined" && chrome.runtime && chrome.runtime.getURL)
        ? chrome.runtime.getURL("welcome.html")
        : "welcome.html";
      if (typeof chrome !== "undefined" && chrome.tabs && chrome.tabs.create) {
        chrome.tabs.create({ url: welcomeUrl });
      } else if (typeof window !== "undefined") {
        window.open(welcomeUrl, "_blank");
      }
    });
  }

  if (!el.authModalBackdrop) return;

  // Copy Index ID button
  if (el.btnCopyIndexId && el.authProfileIndexVal) {
    el.btnCopyIndexId.addEventListener("click", () => {
      const idx = el.authProfileIndexVal.textContent || "";
      if (!idx || idx === "--") return;
      if (navigator.clipboard && navigator.clipboard.writeText) {
        navigator.clipboard.writeText(idx).then(() => {
          const original = el.btnCopyIndexId.textContent;
          el.btnCopyIndexId.textContent = "✓";
          setTimeout(() => { el.btnCopyIndexId.textContent = original; }, 1500);
        }).catch(() => { });
      }
    });
  }

  // Header pill opens modal
  if (el.accountPillBtn) {
    el.accountPillBtn.addEventListener("click", () => showAuthModal("signin"));
  }

  // Cloud panel button opens modal
  if (el.btnCloudAccountAction) {
    el.btnCloudAccountAction.addEventListener("click", () => showAuthModal("signin"));
  }

  // Modal close button
  if (el.authModalClose) {
    el.authModalClose.addEventListener("click", closeAuthModal);
  }

  // Open Welcome & Guide page
  if (el.linkOpenWelcome) {
    el.linkOpenWelcome.addEventListener("click", (e) => {
      e.preventDefault();
      if (typeof chrome !== "undefined" && chrome.tabs && chrome.tabs.create) {
        chrome.tabs.create({ url: chrome.runtime.getURL("welcome.html") });
      } else {
        window.open("welcome.html", "_blank");
      }
    });
  }

  // Close on clicking backdrop
  el.authModalBackdrop.addEventListener("click", (e) => {
    if (e.target === el.authModalBackdrop) closeAuthModal();
  });

  // Tab buttons
  if (el.authTabSignInBtn) {
    el.authTabSignInBtn.addEventListener("click", () => switchAuthTab("signin"));
  }
  if (el.authTabSignUpBtn) {
    el.authTabSignUpBtn.addEventListener("click", () => switchAuthTab("signup"));
  }
  if (el.authLinkToSignUp) {
    el.authLinkToSignUp.addEventListener("click", (e) => {
      e.preventDefault();
      switchAuthTab("signup");
    });
  }
  if (el.authLinkToSignIn) {
    el.authLinkToSignIn.addEventListener("click", (e) => {
      e.preventDefault();
      switchAuthTab("signin");
    });
  }

  // Sign In Form submission with rate limiting and offline fallback
  if (el.authSignInForm) {
    el.authSignInForm.addEventListener("submit", async (e) => {
      e.preventDefault();

      // Check client-side rate limit lockout first
      const lockoutMsg = checkClientSignInRateLimit();
      if (lockoutMsg) {
        setAuthStatus(el.authSignInStatus, `⏳ ${lockoutMsg}`, "error");
        return;
      }

      const email = el.authSignInEmail ? el.authSignInEmail.value.trim().toLowerCase() : "";
      const password = el.authSignInPassword ? el.authSignInPassword.value : "";

      const emailErr = validateClientEmail(email);
      if (emailErr) {
        setAuthStatus(el.authSignInStatus, emailErr, "error");
        return;
      }
      if (!password) {
        setAuthStatus(el.authSignInStatus, "Please enter your password.", "error");
        return;
      }

      setAuthStatus(el.authSignInStatus, "Signing in...", "info");
      if (el.btnSubmitSignIn) el.btnSubmitSignIn.disabled = true;

      let authenticated = false;
      let token = null;
      let user = null;
      let refreshToken = null;

      // 1. Attempt Backend API authentication with 2FA OTP verification
      try {
        const baseUrl = getBackendBaseUrl();
        let resp;
        try {
          resp = await fetchWithTimeout(`${baseUrl}/api/v1/auth/signin/request-otp`, {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ email, password })
          }, 8000);
        } catch (reqErr) {
          if (reqErr && reqErr.name === "AbortError") throw reqErr;
          resp = await fetchWithTimeout(`${baseUrl}/api/v1/auth/signin`, {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ email, password })
          }, 6000);
        }

        const data = await resp.json().catch(() => ({}));
        if (!resp.ok) {
          registerSignInFailure();
          setAuthStatus(el.authSignInStatus, data.detail || "Invalid email or password.", "error");
          if (el.btnSubmitSignIn) el.btnSubmitSignIn.disabled = false;
          return;
        }

        if (data.requires_otp) {
          pendingSidePanelOtp = { flow: "signin", email, password };
          pendingSidePanelSignUp = null;

          if (el.authSignInForm) el.authSignInForm.style.display = "none";
          if (el.authSignUpForm) el.authSignUpForm.style.display = "none";
          if (el.authOtpVerificationView) el.authOtpVerificationView.style.display = "block";
          if (el.authOtpHeading) el.authOtpHeading.textContent = "🔐 Authorize Sign In";
          if (el.authOtpPromptText) {
            el.authOtpPromptText.innerHTML = `Enter the 6-digit verification code sent to <strong id="authOtpTargetEmail" style="color: #60a5fa;">${escapeHtml(email)}</strong> to securely complete Sign In.`;
          }
          if (el.authOtpSubmitText) el.authOtpSubmitText.textContent = "Verify & Sign In";
          if (el.btnAuthBackToSignUp) el.btnAuthBackToSignUp.textContent = "← Back to Sign In";
          if (el.authOtpCodeInput) {
            el.authOtpCodeInput.value = "";
            setTimeout(() => el.authOtpCodeInput.focus(), 100);
          }
          setAuthStatus(el.authOtpStatus, "", "info");
          startSidePanelOtpTimers(data.expires_in_seconds || 600, data.resend_cooldown_seconds || 60);
          if (el.btnSubmitSignIn) el.btnSubmitSignIn.disabled = false;
          return;
        }

        token = data.access_token;
        refreshToken = data.refresh_token || null;
        user = data.user;
        authenticated = true;
      } catch (networkErr) {
        // Backend offline or unreachable: attempt autonomous local PBKDF2 credential verification
      }

      // 2. If backend is unreachable, verify against locally registered accounts
      if (!authenticated) {
        try {
          const registeredUsers = await getRegisteredUsersLocal();
          const existing = registeredUsers[email];
          if (!existing) {
            registerSignInFailure();
            setAuthStatus(el.authSignInStatus, "Account not found on this device and unable to reach server. If you registered on another device, please ensure the server is running to sign in.", "error");
            if (el.btnSubmitSignIn) el.btnSubmitSignIn.disabled = false;
            return;
          }

          const computedHash = await hashPasswordPBKDF2(password, existing.salt);
          if (computedHash !== existing.password_hash) {
            registerSignInFailure();
            setAuthStatus(el.authSignInStatus, "Invalid email or password.", "error");
            if (el.btnSubmitSignIn) el.btnSubmitSignIn.disabled = false;
            return;
          }

          token = "local_token_" + Date.now();
          user = {
            email: existing.email,
            full_name: existing.full_name,
            is_active: true,
            created_at: existing.created_at
          };
          authenticated = true;
        } catch (localErr) {
          setAuthStatus(el.authSignInStatus, `Authentication error: ${localErr.message || "Failed"}`, "error");
          if (el.btnSubmitSignIn) el.btnSubmitSignIn.disabled = false;
          return;
        }
      }

      if (authenticated && user && token) {
        resetSignInFailures();
        await saveAuthSession(token, user, refreshToken);

        // Cache user credentials locally so offline authentication works subsequently on this device
        try {
          const existingUsers = await getRegisteredUsersLocal();
          if (!existingUsers[email]) {
            const salt = generateCryptoSalt();
            const passwordHash = await hashPasswordPBKDF2(password, salt);
            existingUsers[email] = {
              email,
              full_name: user.full_name || email.split("@")[0],
              salt,
              password_hash: passwordHash,
              password_changed_at: user.password_changed_at || new Date().toISOString(),
              password_history: [],
              created_at: user.created_at || new Date().toISOString()
            };
            if (typeof chrome !== "undefined" && chrome.storage && chrome.storage.local) {
              await new Promise(r => chrome.storage.local.set({ safeinbox_registered_users: existingUsers }, r));
            } else if (typeof localStorage !== "undefined") {
              localStorage.setItem("safeinbox_registered_users", JSON.stringify(existingUsers));
            }
          }
        } catch { }

        // Wipe inputs immediately so no credentials linger in DOM
        el.authSignInForm.reset();
        if (el.authSignInEmail) el.authSignInEmail.value = "";
        if (el.authSignInPassword) el.authSignInPassword.value = "";

        setAuthStatus(el.authSignInStatus, "✓ Signed in successfully!", "success");
        setTimeout(closeAuthModal, 600);
      }

      if (el.btnSubmitSignIn) el.btnSubmitSignIn.disabled = false;
    });
  }

  // Sign Up Form submission with strict password complexity policy
  if (el.authSignUpForm) {
    el.authSignUpForm.addEventListener("submit", async (e) => {
      e.preventDefault();
      const fullName = el.authSignUpName ? el.authSignUpName.value.trim() : "";
      const email = el.authSignUpEmail ? el.authSignUpEmail.value.trim().toLowerCase() : "";
      const password = el.authSignUpPassword ? el.authSignUpPassword.value : "";
      const confirmPassword = el.authSignUpConfirmPassword ? el.authSignUpConfirmPassword.value : "";

      const emailErr = validateClientEmail(email);
      if (emailErr) {
        setAuthStatus(el.authSignUpStatus, emailErr, "error");
        return;
      }

      const pwErr = validateClientPassword(password, email, fullName);
      if (pwErr) {
        setAuthStatus(el.authSignUpStatus, pwErr, "error");
        return;
      }

      if (password !== confirmPassword) {
        setAuthStatus(el.authSignUpStatus, "Passwords do not match.", "error");
        return;
      }

      // Pre-check if email is already registered locally on this device
      const registeredUsers = await getRegisteredUsersLocal();
      if (registeredUsers[email]) {
        setAuthStatus(el.authSignUpStatus, "An account with this email address already exists. Only 1 account per email is allowed. Please sign in instead.", "error");
        return;
      }

      setAuthStatus(el.authSignUpStatus, "Dispatching verification code...", "info");
      if (el.btnSubmitSignUp) el.btnSubmitSignUp.disabled = true;

      // Compute PBKDF2 local cryptographic salt & hash for autonomous storage
      const salt = generateCryptoSalt();
      let passwordHash = null;
      try {
        passwordHash = await hashPasswordPBKDF2(password, salt);
      } catch (hErr) {
        setAuthStatus(el.authSignUpStatus, `Cryptographic error: ${hErr.message}`, "error");
        if (el.btnSubmitSignUp) el.btnSubmitSignUp.disabled = false;
        return;
      }

      // Request 6-digit Email OTP from backend
      try {
        const baseUrl = getBackendBaseUrl();
        const resp = await fetchWithTimeout(`${baseUrl}/api/v1/auth/signup/request-otp`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            email,
            password,
            full_name: fullName || null,
            terms_agreed: true,
            terms_version: "1.0.0"
          })
        }, 8000);

        const data = await resp.json().catch(() => ({}));
        if (!resp.ok) {
          setAuthStatus(el.authSignUpStatus, data.detail || `Could not request verification code (HTTP ${resp.status})`, "error");
          if (el.btnSubmitSignUp) el.btnSubmitSignUp.disabled = false;
          return;
        }

        // Store pending signup data
        pendingSidePanelSignUp = { fullName, email, password, salt, passwordHash };
        pendingSidePanelOtp = { flow: "signup", ...pendingSidePanelSignUp };

        // Transition to OTP verification view in side panel
        if (el.authSignUpForm) el.authSignUpForm.style.display = "none";
        if (el.authSignInForm) el.authSignInForm.style.display = "none";
        if (el.authOtpVerificationView) el.authOtpVerificationView.style.display = "block";
        if (el.authOtpHeading) el.authOtpHeading.textContent = "✉️ Verify Your Email";
        if (el.authOtpPromptText) {
          el.authOtpPromptText.innerHTML = `Enter the 6-digit code sent to <strong id="authOtpTargetEmail" style="color: #60a5fa;">${escapeHtml(email)}</strong> to complete registration.`;
        }
        if (el.authOtpSubmitText) el.authOtpSubmitText.textContent = "Verify & Create Account";
        if (el.btnAuthBackToSignUp) el.btnAuthBackToSignUp.textContent = "← Back to Sign Up";
        if (el.authOtpTargetEmail) el.authOtpTargetEmail.textContent = email;
        if (el.authOtpCodeInput) {
          el.authOtpCodeInput.value = "";
          setTimeout(() => el.authOtpCodeInput.focus(), 100);
        }
        setAuthStatus(el.authOtpStatus, "", "info");
        startSidePanelOtpTimers(data.expires_in_seconds || 600, data.resend_cooldown_seconds || 60);
      } catch (networkErr) {
        setAuthStatus(
          el.authSignUpStatus,
          "❌ Unable to connect to server. Account registration requires a server connection to verify email uniqueness across devices. If you already registered on another device, please switch to Sign In.",
          "error"
        );
      } finally {
        if (el.btnSubmitSignUp) el.btnSubmitSignUp.disabled = false;
      }
    });
  }

  // Side panel OTP Timer Handlers (shared across SignUp, SignIn, and Password Update)
  function startSidePanelOtpTimers(expiresInSec = 600, resendCooldownSec = 60) {
    stopSidePanelOtpTimers();
    if (el.btnSubmitAuthVerifyOtp) el.btnSubmitAuthVerifyOtp.disabled = false;

    let expireLeft = expiresInSec;
    function updateExpireDisplay() {
      if (!el.authOtpCountdown) return;
      const mins = Math.floor(expireLeft / 60);
      const secs = expireLeft % 60;
      el.authOtpCountdown.textContent = `${String(mins).padStart(2, "0")}:${String(secs).padStart(2, "0")}`;
      if (expireLeft <= 0) {
        clearInterval(spOtpCountdownInterval);
        if (pendingSidePanelOtp && pendingSidePanelOtp.flow === "google_auth" && el.btnSubmitAuthVerifyOtp) {
          el.btnSubmitAuthVerifyOtp.disabled = true;
          setAuthStatus(el.authOtpStatus, "2-minute OTP expired. Google sign-in/sign-up rejected. Request a new code.", "error");
        } else {
          setAuthStatus(el.authOtpStatus, "Verification code has expired. Please request a new code.", "error");
        }
      }
      expireLeft--;
    }
    updateExpireDisplay();
    spOtpCountdownInterval = setInterval(updateExpireDisplay, 1000);

    let cooldownLeft = resendCooldownSec;
    function updateCooldownDisplay() {
      if (!el.btnAuthResendOtp || !el.authOtpResendCooldown) return;
      if (cooldownLeft <= 0) {
        clearInterval(spOtpCooldownInterval);
        el.btnAuthResendOtp.disabled = false;
        el.btnAuthResendOtp.style.opacity = "1";
        el.authOtpResendCooldown.textContent = "Ready";
      } else {
        el.btnAuthResendOtp.disabled = true;
        el.btnAuthResendOtp.style.opacity = "0.5";
        el.authOtpResendCooldown.textContent = `${cooldownLeft}s`;
        cooldownLeft--;
      }
    }
    updateCooldownDisplay();
    spOtpCooldownInterval = setInterval(updateCooldownDisplay, 1000);
  }

  // Keyboard shortcut: Pressing Enter or typing 6 digits in OTP input
  if (el.authOtpCodeInput) {
    el.authOtpCodeInput.addEventListener("keydown", (e) => {
      if (e.key === "Enter") {
        e.preventDefault();
        if (el.btnSubmitAuthVerifyOtp && !el.btnSubmitAuthVerifyOtp.disabled) {
          el.btnSubmitAuthVerifyOtp.click();
        }
      }
    });
    el.authOtpCodeInput.addEventListener("input", () => {
      const val = el.authOtpCodeInput.value.trim();
      if (/^\d{6}$/.test(val)) {
        if (el.btnSubmitAuthVerifyOtp && !el.btnSubmitAuthVerifyOtp.disabled) {
          el.btnSubmitAuthVerifyOtp.click();
        }
      }
    });
  }

  // Submit OTP in Side Panel (supports SignUp, SignIn 2FA, and Password Update)
  if (el.btnSubmitAuthVerifyOtp) {
    el.btnSubmitAuthVerifyOtp.addEventListener("click", async () => {
      const targetEmailEl = document.getElementById("authOtpTargetEmail");
      const fallbackEmail = (targetEmailEl ? targetEmailEl.textContent.trim().toLowerCase() : "") ||
        (el.authSignInEmail ? el.authSignInEmail.value.trim().toLowerCase() : "");

      const currentOtp = pendingSidePanelOtp || pendingSidePanelSignUp || (fallbackEmail ? { flow: "signin", email: fallbackEmail } : null);
      if (!currentOtp || !currentOtp.email) {
        setAuthStatus(el.authOtpStatus, "Authentication session context missing. Please try signing in again.", "error");
        return;
      }

      const flow = currentOtp.flow || "signin";
      const email = currentOtp.email;
      const otp = (el.authOtpCodeInput ? el.authOtpCodeInput.value : "").trim();

      if (!/^\d{6}$/.test(otp)) {
        setAuthStatus(el.authOtpStatus, "Please enter the complete 6-digit numeric verification code.", "error");
        return;
      }

      setAuthStatus(el.authOtpStatus, "Verifying code...", "info");
      el.btnSubmitAuthVerifyOtp.disabled = true;

      const baseUrl = getBackendBaseUrl();

      // 0. GOOGLE AUTH 2-MIN OTP FLOW
      if (flow === "google_auth") {
        try {
          const resp = await fetchWithTimeout(`${baseUrl}/api/v1/auth/google/verify-otp`, {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({
              email,
              otp,
              intent: currentOtp.intent || "auto",
              terms_agreed: currentOtp.intent === "signup",
              terms_version: "1.0.0"
            })
          }, 8000);
          const data = await resp.json().catch(() => ({}));
          if (!resp.ok) {
            setAuthStatus(el.authOtpStatus, data.detail || `Google verification rejected (HTTP ${resp.status})`, "error");
            el.btnSubmitAuthVerifyOtp.disabled = false;
            return;
          }
          await saveAuthSession(data.access_token, data.user, data.refresh_token || null, false);
          stopSidePanelOtpTimers();
          pendingSidePanelOtp = null;
          pendingSidePanelSignUp = null;
          if (el.authOtpCodeInput) el.authOtpCodeInput.value = "";
          setAuthStatus(el.authOtpStatus, "✓ Google account verified! Signed in.", "success");
          setTimeout(() => {
            if (el.authOtpVerificationView) el.authOtpVerificationView.style.display = "none";
            if (el.authSignInForm) el.authSignInForm.style.display = "flex";
            closeAuthModal();
            el.btnSubmitAuthVerifyOtp.disabled = false;
          }, 600);
          return;
        } catch (err) {
          setAuthStatus(el.authOtpStatus, "Could not connect to server to verify Google OTP.", "error");
          el.btnSubmitAuthVerifyOtp.disabled = false;
          return;
        }
      }

      // 1. SIGN IN OTP FLOW
      if (flow === "signin") {
        let token = null;
        let user = null;
        let refreshToken = null;
        try {
          const resp = await fetchWithTimeout(`${baseUrl}/api/v1/auth/signin/verify-otp`, {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ email, otp })
          }, 8000);
          const data = await resp.json().catch(() => ({}));
          if (!resp.ok) {
            setAuthStatus(el.authOtpStatus, data.detail || `Sign in verification failed (HTTP ${resp.status})`, "error");
            el.btnSubmitAuthVerifyOtp.disabled = false;
            return;
          }
          token = data.access_token;
          refreshToken = data.refresh_token || null;
          user = data.user;
        } catch (err) {
          setAuthStatus(el.authOtpStatus, "❌ Unable to connect to server to verify code.", "error");
          el.btnSubmitAuthVerifyOtp.disabled = false;
          return;
        }

        // Cache credentials locally so offline local fallback works reliably
        if (currentOtp.password) {
          try {
            const existingUsers = await getRegisteredUsersLocal();
            if (!existingUsers[email]) {
              const salt = generateCryptoSalt();
              const passwordHash = await hashPasswordPBKDF2(currentOtp.password, salt);
              existingUsers[email] = {
                email,
                full_name: user.full_name || email.split("@")[0],
                salt,
                password_hash: passwordHash,
                password_changed_at: user.password_changed_at || new Date().toISOString(),
                password_history: [],
                created_at: user.created_at || new Date().toISOString()
              };
              if (typeof chrome !== "undefined" && chrome.storage && chrome.storage.local) {
                await new Promise(r => chrome.storage.local.set({ safeinbox_registered_users: existingUsers }, r));
              } else if (typeof localStorage !== "undefined") {
                localStorage.setItem("safeinbox_registered_users", JSON.stringify(existingUsers));
              }
            }
          } catch { }
        }

        resetSignInFailures();
        await saveAuthSession(token, user, refreshToken, false);
        stopSidePanelOtpTimers();
        pendingSidePanelOtp = null;
        pendingSidePanelSignUp = null;
        if (el.authSignInForm) el.authSignInForm.reset();
        if (el.authOtpCodeInput) el.authOtpCodeInput.value = "";
        setAuthStatus(el.authOtpStatus, "✓ Signed in successfully!", "success");
        setTimeout(() => {
          closeAuthModal();
          if (el.btnSubmitAuthVerifyOtp) el.btnSubmitAuthVerifyOtp.disabled = false;
        }, 600);
        return;
      }

      // 2. PASSWORD UPDATE OTP FLOW
      if (flow === "change_password") {
        try {
          const resp = await fetchWithTimeout(`${baseUrl}/api/v1/auth/password/verify-otp`, {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ email, otp })
          }, 8000);
          const data = await resp.json().catch(() => ({}));
          if (!resp.ok) {
            setAuthStatus(el.authOtpStatus, data.detail || `Password update failed (HTTP ${resp.status})`, "error");
            el.btnSubmitAuthVerifyOtp.disabled = false;
            return;
          }
        } catch (err) {
          setAuthStatus(el.authOtpStatus, "❌ Unable to connect to server to verify password update.", "error");
          el.btnSubmitAuthVerifyOtp.disabled = false;
          return;
        }

        // Update local session
        const authData = await new Promise(r => {
          if (typeof chrome !== "undefined" && chrome.storage && chrome.storage.local) {
            chrome.storage.local.get(["safeinbox_auth"], r);
          } else {
            r({});
          }
        });
        if (authData && authData.safeinbox_auth && authData.safeinbox_auth.user) {
          authData.safeinbox_auth.user.password_changed_at = new Date().toISOString();
          authData.safeinbox_auth.user.password_expired = false;
          await saveAuthSession(authData.safeinbox_auth.token, authData.safeinbox_auth.user);
        }

        stopSidePanelOtpTimers();
        pendingSidePanelOtp = null;
        if (el.authChangePasswordForm) el.authChangePasswordForm.reset();
        if (el.authOtpCodeInput) el.authOtpCodeInput.value = "";
        setAuthStatus(el.authOtpStatus, "✓ Password updated successfully!", "success");
        setTimeout(() => {
          if (el.authOtpVerificationView) el.authOtpVerificationView.style.display = "none";
          if (el.authSignedInView) el.authSignedInView.style.display = "block";
          if (el.authPasswordExpiryNotice) el.authPasswordExpiryNotice.style.display = "none";
          if (el.btnSubmitAuthVerifyOtp) el.btnSubmitAuthVerifyOtp.disabled = false;
        }, 800);
        return;
      }

      // 3. SIGN UP OTP FLOW
      const { fullName, salt, passwordHash } = currentOtp;
      let token = null;
      let user = null;
      let refreshToken = null;

      try {
        const resp = await fetchWithTimeout(`${baseUrl}/api/v1/auth/signup/verify-otp`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ email, otp })
        }, 8000);

        const data = await resp.json().catch(() => ({}));
        if (!resp.ok) {
          setAuthStatus(el.authOtpStatus, data.detail || `Verification failed (HTTP ${resp.status})`, "error");
          el.btnSubmitAuthVerifyOtp.disabled = false;
          return;
        }

        token = data.access_token;
        refreshToken = data.refresh_token || null;
        user = data.user;
      } catch (err) {
        setAuthStatus(el.authOtpStatus, "❌ Unable to connect to server to verify OTP.", "error");
        el.btnSubmitAuthVerifyOtp.disabled = false;
        return;
      }

      // Save to registered users store enforcing 1-email-1-account
      try {
        await saveRegisteredUserLocal(email, fullName, passwordHash, salt);
      } catch (dupErr) {
        setAuthStatus(el.authOtpStatus, dupErr.message, "error");
        el.btnSubmitAuthVerifyOtp.disabled = false;
        return;
      }
      await saveAuthSession(token, user, refreshToken);

      stopSidePanelOtpTimers();
      pendingSidePanelOtp = null;
      pendingSidePanelSignUp = null;
      if (el.authSignUpForm) el.authSignUpForm.reset();
      if (el.authOtpCodeInput) el.authOtpCodeInput.value = "";

      setAuthStatus(el.authOtpStatus, "✓ Account created successfully!", "success");
      setTimeout(() => {
        closeAuthModal();
        if (el.btnSubmitAuthVerifyOtp) el.btnSubmitAuthVerifyOtp.disabled = false;
      }, 600);
    });
  }

  // Resend OTP in Side Panel
  if (el.btnAuthResendOtp) {
    el.btnAuthResendOtp.addEventListener("click", async () => {
      const targetEmailEl = document.getElementById("authOtpTargetEmail");
      const fallbackEmail = (targetEmailEl ? targetEmailEl.textContent.trim().toLowerCase() : "") ||
        (el.authSignInEmail ? el.authSignInEmail.value.trim().toLowerCase() : "");
      const currentOtp = pendingSidePanelOtp || pendingSidePanelSignUp || (fallbackEmail ? { flow: "signin", email: fallbackEmail } : null);
      if (!currentOtp || !currentOtp.email) return;
      const email = currentOtp.email;
      const flow = currentOtp.flow || "signin";

      setAuthStatus(el.authOtpStatus, "Requesting fresh verification code...", "info");
      el.btnAuthResendOtp.disabled = true;

      try {
        const baseUrl = getBackendBaseUrl();
        let endpoint = `${baseUrl}/api/v1/auth/signup/resend-otp`;
        let body = JSON.stringify({ email });
        let headers = { "Content-Type": "application/json" };

        if (flow === "google_auth") {
          endpoint = `${baseUrl}/api/v1/auth/google/resend-otp`;
          body = JSON.stringify({ email, intent: currentOtp.intent || "auto" });
        } else if (flow === "signin") {
          endpoint = `${baseUrl}/api/v1/auth/signin/resend-otp`;
        } else if (flow === "change_password") {
          endpoint = `${baseUrl}/api/v1/auth/password/request-otp`;
          body = JSON.stringify({
            current_password: currentOtp.currentPassword,
            new_password: currentOtp.newPassword
          });
          const authData = await new Promise(r => chrome.storage.local.get(["safeinbox_auth"], r));
          if (authData && authData.safeinbox_auth && authData.safeinbox_auth.token) {
            headers["Authorization"] = `Bearer ${authData.safeinbox_auth.token}`;
          }
        }

        const resp = await fetchWithTimeout(endpoint, { method: "POST", headers, body }, 8000);
        const data = await resp.json().catch(() => ({}));
        if (!resp.ok) {
          setAuthStatus(el.authOtpStatus, data.detail || `Could not resend code (HTTP ${resp.status})`, "error");
          if (resp.status !== 429) el.btnAuthResendOtp.disabled = false;
          return;
        }

        if (el.authOtpCodeInput) {
          el.authOtpCodeInput.value = "";
          el.authOtpCodeInput.focus();
        }
        setAuthStatus(el.authOtpStatus, "✓ Fresh verification code dispatched to your email.", "success");
        startSidePanelOtpTimers(data.expires_in_seconds || 600, data.resend_cooldown_seconds || 60);
      } catch (err) {
        setAuthStatus(el.authOtpStatus, "Could not contact server to resend code.", "error");
        el.btnAuthResendOtp.disabled = false;
      }
    });
  }

  // Back button in Side Panel OTP View
  if (el.btnAuthBackToSignUp) {
    el.btnAuthBackToSignUp.addEventListener("click", () => {
      stopSidePanelOtpTimers();
      const flow = pendingSidePanelOtp ? pendingSidePanelOtp.flow : "signup";
      const intent = pendingSidePanelOtp ? pendingSidePanelOtp.intent : null;
      pendingSidePanelOtp = null;
      pendingSidePanelSignUp = null;
      if (el.authOtpVerificationView) el.authOtpVerificationView.style.display = "none";
      if ((flow === "signin" || intent === "signin") && el.authSignInForm) {
        el.authSignInForm.style.display = "flex";
      } else if (flow === "change_password") {
        if (el.authSignedInView) el.authSignedInView.style.display = "block";
      } else if (el.authSignUpForm) {
        el.authSignUpForm.style.display = "flex";
      }
      setAuthStatus(el.authOtpStatus, "", "info");
    });
  }

  async function startSidePanelGoogleAuth(intent) {
    const statusEl = intent === "signup" ? el.authSignUpStatus : el.authSignInStatus;
    const emailInput = intent === "signup" ? el.authSignUpEmail : el.authSignInEmail;
    const nameInput = intent === "signup" ? el.authSignUpName : null;

    let accessToken = null;
    if (typeof chrome !== "undefined" && chrome.identity && typeof chrome.identity.getAuthToken === "function") {
      try {
        accessToken = await new Promise((resolve) => {
          chrome.identity.getAuthToken({ interactive: true }, (tok) => {
            if (chrome.runtime && chrome.runtime.lastError) resolve(null);
            else resolve(tok || null);
          });
        });
      } catch {
        accessToken = null;
      }
    }

    const typedEmail = emailInput ? emailInput.value.trim().toLowerCase() : "";
    if (!accessToken && !typedEmail) {
      setAuthStatus(statusEl, "Enter your Google email above, then click Continue with Google to receive a 2-minute OTP.", "warning");
      if (emailInput) emailInput.focus();
      return;
    }

    setAuthStatus(statusEl, "Connecting Google account & sending 2-minute OTP...", "info");
    try {
      const baseUrl = getBackendBaseUrl();
      const resp = await fetchWithTimeout(`${baseUrl}/api/v1/auth/google/request-otp`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          email: typedEmail || null,
          access_token: accessToken,
          full_name: nameInput ? (nameInput.value.trim() || null) : null,
          intent,
          terms_agreed: intent === "signup",
          terms_version: "1.0.0"
        })
      }, 8000);
      const data = await resp.json().catch(() => ({}));
      if (!resp.ok) {
        setAuthStatus(statusEl, data.detail || `Google authentication failed (HTTP ${resp.status})`, "error");
        return;
      }
      const resolvedEmail = data.email || typedEmail;
      pendingSidePanelOtp = { flow: "google_auth", intent, email: resolvedEmail };
      pendingSidePanelSignUp = pendingSidePanelOtp;

      if (el.authSignInForm) el.authSignInForm.style.display = "none";
      if (el.authSignUpForm) el.authSignUpForm.style.display = "none";
      if (el.authOtpVerificationView) el.authOtpVerificationView.style.display = "block";
      const heading = document.getElementById("authOtpHeading");
      const promptTxt = document.getElementById("authOtpPromptText");
      const submitTxt = document.getElementById("authOtpSubmitText");
      if (heading) heading.textContent = "🔵 Google 2-Minute Verification";
      if (promptTxt) {
        promptTxt.innerHTML = `Enter the 6-digit code sent to <strong id="authOtpTargetEmail" style="color: #60a5fa;">${escapeHtml(resolvedEmail)}</strong> within <strong>2 minutes</strong>.`;
      }
      if (submitTxt) submitTxt.textContent = intent === "signup" ? "Verify & Complete Google Sign-Up" : "Verify & Sign In with Google";
      if (el.authOtpCodeInput) { el.authOtpCodeInput.value = ""; el.authOtpCodeInput.focus(); }
      setAuthStatus(el.authOtpStatus, "", "info");
      startSidePanelOtpTimers(data.expires_in_seconds || 120, data.resend_cooldown_seconds || 60);
    } catch {
      setAuthStatus(statusEl, "Could not connect to server for Google OTP.", "error");
    }
  }

  const btnGoogleSignInSp = document.getElementById("btnGoogleSignIn");
  const btnGoogleSignUpSp = document.getElementById("btnGoogleSignUp");
  if (btnGoogleSignInSp) btnGoogleSignInSp.addEventListener("click", () => startSidePanelGoogleAuth("signin"));
  if (btnGoogleSignUpSp) btnGoogleSignUpSp.addEventListener("click", () => startSidePanelGoogleAuth("signup"));

  // Change Password Form submission enforcing monthly rotation & novelty with OTP authorization
  if (el.authChangePasswordForm) {
    el.authChangePasswordForm.addEventListener("submit", async (e) => {
      e.preventDefault();
      const currentPassword = el.authCurrentPassword ? el.authCurrentPassword.value : "";
      const newPassword = el.authNewPassword ? el.authNewPassword.value : "";
      const confirmNewPassword = el.authConfirmNewPassword ? el.authConfirmNewPassword.value : "";

      if (!currentPassword) {
        setAuthStatus(el.authChangePasswordStatus, "Please enter your current password.", "error");
        return;
      }
      const pwErr = validateClientPassword(newPassword);
      if (pwErr) {
        setAuthStatus(el.authChangePasswordStatus, pwErr, "error");
        return;
      }
      if (newPassword !== confirmNewPassword) {
        setAuthStatus(el.authChangePasswordStatus, "New passwords do not match.", "error");
        return;
      }
      if (currentPassword === newPassword) {
        setAuthStatus(el.authChangePasswordStatus, "New password must be different from your current password.", "error");
        return;
      }

      // Check similarity: reject minor mutations
      const sim = calculatePasswordSimilarity(currentPassword, newPassword);
      if (sim.ratio > 0.60 || sim.dist < 4) {
        setAuthStatus(el.authChangePasswordStatus, "New password is too similar to your current password. Please choose a substantially different password.", "error");
        return;
      }

      setAuthStatus(el.authChangePasswordStatus, "Dispatching verification code...", "info");
      if (el.btnSubmitChangePassword) el.btnSubmitChangePassword.disabled = true;

      try {
        const authData = await new Promise(r => {
          if (typeof chrome !== "undefined" && chrome.storage && chrome.storage.local) {
            chrome.storage.local.get(["safeinbox_auth"], r);
          } else {
            r({});
          }
        });
        const token = authData && authData.safeinbox_auth && authData.safeinbox_auth.token;
        const userEmail = (authData && authData.safeinbox_auth && authData.safeinbox_auth.user && authData.safeinbox_auth.user.email) || "";
        if (!token) throw new Error("Authentication required.");

        if (!token.startsWith("local_token_")) {
          const baseUrl = getBackendBaseUrl();
          let resp;
          try {
            resp = await fetchWithTimeout(`${baseUrl}/api/v1/auth/password/request-otp`, {
              method: "POST",
              headers: {
                "Content-Type": "application/json",
                "Authorization": `Bearer ${token}`
              },
              body: JSON.stringify({
                current_password: currentPassword,
                new_password: newPassword
              })
            }, 8000);
          } catch (pwErr) {
            if (pwErr && pwErr.name === "AbortError") throw pwErr;
            resp = await fetchWithTimeout(`${baseUrl}/api/v1/auth/change-password`, {
              method: "POST",
              headers: {
                "Content-Type": "application/json",
                "Authorization": `Bearer ${token}`
              },
              body: JSON.stringify({
                current_password: currentPassword,
                new_password: newPassword
              })
            }, 8000);
          }

          const data = await resp.json().catch(() => ({}));
          if (!resp.ok) {
            setAuthStatus(el.authChangePasswordStatus, data.detail || `Password change failed (HTTP ${resp.status})`, "error");
            if (el.btnSubmitChangePassword) el.btnSubmitChangePassword.disabled = false;
            return;
          }

          if (data.requires_otp) {
            pendingSidePanelOtp = { flow: "change_password", email: userEmail, currentPassword, newPassword };
            if (el.authSignedInView) el.authSignedInView.style.display = "none";
            if (el.authOtpVerificationView) el.authOtpVerificationView.style.display = "block";
            if (el.authOtpHeading) el.authOtpHeading.textContent = "🔑 Authorize Password Update";
            if (el.authOtpPromptText) {
              el.authOtpPromptText.innerHTML = `Enter the 6-digit verification code sent to <strong id="authOtpTargetEmail" style="color: #60a5fa;">${escapeHtml(userEmail)}</strong> to authorize updating your password.`;
            }
            if (el.authOtpSubmitText) el.authOtpSubmitText.textContent = "Verify & Update Password";
            if (el.btnAuthBackToSignUp) el.btnAuthBackToSignUp.textContent = "← Cancel";
            if (el.authOtpCodeInput) {
              el.authOtpCodeInput.value = "";
              setTimeout(() => el.authOtpCodeInput.focus(), 100);
            }
            setAuthStatus(el.authOtpStatus, "", "info");
            startSidePanelOtpTimers(data.expires_in_seconds || 600, data.resend_cooldown_seconds || 60);
            if (el.btnSubmitChangePassword) el.btnSubmitChangePassword.disabled = false;
            return;
          }
        }

        // Update local session
        if (authData.safeinbox_auth && authData.safeinbox_auth.user) {
          authData.safeinbox_auth.user.password_changed_at = new Date().toISOString();
          authData.safeinbox_auth.user.password_expired = false;
          await saveAuthSession(authData.safeinbox_auth.token, authData.safeinbox_auth.user);
        }

        el.authChangePasswordForm.reset();
        if (el.authCurrentPassword) el.authCurrentPassword.value = "";
        if (el.authNewPassword) el.authNewPassword.value = "";
        if (el.authConfirmNewPassword) el.authConfirmNewPassword.value = "";
        setAuthStatus(el.authChangePasswordStatus, "✓ Password updated successfully!", "success");
        if (el.authPasswordExpiryNotice) el.authPasswordExpiryNotice.style.display = "none";
      } catch (err) {
        setAuthStatus(el.authChangePasswordStatus, `Error: ${err.message}`, "error");
      } finally {
        if (el.btnSubmitChangePassword) el.btnSubmitChangePassword.disabled = false;
      }
    });
  }

  // Sign Out button with server revocation and session wipe
  if (el.btnSubmitSignOut) {
    el.btnSubmitSignOut.addEventListener("click", async () => {
      await clearAuthSession();
      closeAuthModal();
    });
  }

  // Sync across tabs and listen for auth updates from Welcome Page / Service Worker
  if (typeof chrome !== "undefined" && chrome.storage && chrome.storage.onChanged) {
    chrome.storage.onChanged.addListener((changes, area) => {
      if (area === "local" && (changes.safeinbox_auth || changes.safeinbox_user_session)) {
        refreshAuthState();
        chrome.storage.local.get(["safeinbox_auth"], (res) => {
          if (res && res.safeinbox_auth && res.safeinbox_auth.token) {
            void refreshCurrentActiveEmail();
          }
        });
      }
    });
  }

  if (typeof chrome !== "undefined" && chrome.runtime && chrome.runtime.onMessage) {
    chrome.runtime.onMessage.addListener((request) => {
      if (request.type === "AUTH_STATE_CHANGED") {
        refreshAuthState();
        void refreshCurrentActiveEmail();
      }
    });
  }

  // Password visibility toggle buttons
  document.querySelectorAll(".auth-pw-toggle").forEach((btn) => {
    btn.addEventListener("click", () => {
      const targetId = btn.getAttribute("data-target");
      const input = targetId ? document.getElementById(targetId) : null;
      if (!input) return;
      if (input.type === "password") {
        input.type = "text";
        btn.textContent = "🙈";
      } else {
        input.type = "password";
        btn.textContent = "👁️";
      }
    });
  });

  // Initial load
  refreshAuthState();
}

function calculateEmailRiskAverage(textRisk, urlScores, attachmentRisk = null) {
  const textScore = Math.max(0, Math.min(100, Math.round(Number(textRisk) || 0)));
  const scores = (Array.isArray(urlScores) ? urlScores : [])
    .map((score) => Math.max(0, Math.min(100, Math.round(Number(score) || 0))))
    .filter(Number.isFinite);
  const attScore = (attachmentRisk !== null && attachmentRisk !== undefined && !Number.isNaN(Number(attachmentRisk)))
    ? Math.max(0, Math.min(100, Math.round(Number(attachmentRisk))))
    : null;

  if (!scores.length) {
    if (attScore !== null) {
      return { textScore, urlAverage: null, urlHighest: null, combined: Math.round((textScore + attScore) / 2) };
    }
    return { textScore, urlAverage: null, urlHighest: null, combined: textScore };
  }
  const urlAverage = Math.round(scores.reduce((sum, score) => sum + score, 0) / scores.length);
  const combined = attScore !== null
    ? Math.round((textScore + urlAverage + attScore) / 3)
    : Math.round((textScore + urlAverage) / 2);
  return {
    textScore,
    urlAverage,
    urlHighest: Math.max(...scores),
    combined
  };
}

function getEmailTrainingSample() {
  const emailInput = el.emailInput;
  const cleanBody = emailInput.dataset.cleanBody;
  if (cleanBody) return cleanBody.trim();

  const rawText = emailInput.value.trim();
  const headerBlock = rawText.match(/^(?:(?:from|to|subject|date|reply-to|cc|delivered-to|mime-[^:]+):[^\r\n]*[\r\n]+)+/i);
  const body = headerBlock ? rawText.slice(headerBlock[0].length).trim() : rawText;
  return body
    .replace(/https?:\/\/[^\s"'<>]+/gi, " ")
    .replace(/www\.[^\s"'<>]{3,}/gi, " ")
    .replace(/[ \t]{2,}/g, " ")
    .trim();
}


// =============================================================================
// Client-Side Scan Execution
// =============================================================================
async function executeUrlScan(url) {
  if (typeof chrome !== "undefined" && chrome.runtime && chrome.runtime.sendMessage) {
    try {
      const response = await chrome.runtime.sendMessage({ type: "ANALYZE_URL", url });
      if (!response || !response.ok) {
        throw new Error(response && response.error ? response.error : "URL analysis failed.");
      }
      return adaptUrlThreatResult(response.result);
    } catch (error) {
      if (/Only HTTP and HTTPS|Enter a URL|could not be parsed/.test(error.message)) throw error;
      el.engineStatusText.textContent = "Local Heuristic Fallback";
      el.engineStatusBadge.title = `Background scan unavailable; using local heuristics: ${error.message}`;
      const localResult = clientScanUrl(url);
      localResult.summary += " The background worker was unavailable; local heuristic scanning was used.";
      return localResult;
    }
  }
  return clientScanUrl(url);
}

function adaptUrlThreatResult(result) {
  const score = Math.round(result.riskScore * 100);
  return {
    target_type: "URL",
    target: result.inputUrl,
    defanged_target: defangUrl(result.inputUrl),
    hostname: result.hostname,
    risk_level: score >= 80 ? "CRITICAL" : score >= 60 ? "HIGH" : score >= 35 ? "MEDIUM" : score >= 15 ? "LOW" : "SAFE",
    risk_score: score,
    summary: result.attackTypes.length
      ? `Detected indicators: ${result.attackTypes.join(", ")}.`
      : "No configured URL threat indicators were detected.",
    analysis_note: result.modelAvailable
      ? "ONNX inference and heuristic signals were used."
      : result.analysisWarning || result.modelError || "Heuristic-only result; no trained ONNX model was available.",
    recommended_action: score >= 60
      ? "Do not open this URL or enter credentials unless you can independently verify its destination."
      : "Treat this heuristic assessment as one signal, not a guarantee of safety.",
    claimed_brand: result.matchedBrand,
    model_available: result.modelAvailable,
    attack_types: result.attackTypes,
    evidence: result.findings.map((finding) => ({
      rule_id: finding.attackType,
      severity: finding.penalty >= 0.5 ? "CRITICAL" : finding.penalty >= 0.3 ? "HIGH" : "MEDIUM",
      evidence: `${finding.title}: ${finding.detail}`,
      remediation: "Verify the destination independently before continuing."
    })),
    latency_ms: 0
  };
}

async function executeEmailScan(text) {
  const inp = el.emailInput;
  let sender = inp ? (inp.dataset.sender || "") : "";
  let receiver = inp ? (inp.dataset.receiver || "") : "";
  let cc = inp ? (inp.dataset.cc || "") : "";
  let bcc = inp ? (inp.dataset.bcc || "") : "";
  let subject = inp ? (inp.dataset.subject || "") : "";
  const cleanBody = inp ? (inp.dataset.cleanBody || "") : "";

  // Automatically extract From/To/Subject if headers are in raw text
  if (!sender) {
    const fromMatch = text.match(/From:\s*([^\n\r]+)/i);
    if (fromMatch) sender = fromMatch[1].trim();
  }
  if (!receiver) {
    const toMatch = text.match(/To:\s*([^\n\r]+)/i);
    if (toMatch) receiver = toMatch[1].trim();
  }
  if (!subject) {
    const subMatch = text.match(/Subject:\s*([^\n\r]+)/i);
    if (subMatch) subject = subMatch[1].trim();
  }
  if (!bcc) {
    const bccMatch = text.match(/Bcc:\s*([^\n\r]+)/i);
    if (bccMatch) bcc = bccMatch[1].trim();
  }
  if (!cc) {
    const ccMatch = text.match(/^Cc:\s*([^\n\r]+)/im);
    if (ccMatch) cc = ccMatch[1].trim();
  }

  // Strip URLs from manually pasted text before analyzing the message body.
  const cleanedText = (cleanBody || text)
    .replace(/https?:\/\/[^\s"'>]+/gi, "")
    .replace(/www\.[^\s"'>]{3,}/gi, "")
    .replace(/[ \t]{2,}/g, " ")
    .replace(/\n{3,}/g, "\n\n")
    .trim();

  const analysisInput = {
    text: text || cleanedText,
    body: cleanBody || text,
    sender,
    receiver,
    cc,
    bcc,
    subject,
    urls: inp && inp.dataset.urls ? (() => { try { return JSON.parse(inp.dataset.urls); } catch { return []; } })() : [],
    qr_codes: inp && inp.dataset.qrCodes ? (() => { try { return JSON.parse(inp.dataset.qrCodes); } catch { return []; } })() : [],
    attachments: inp && inp.dataset.attachments ? (() => { try { return JSON.parse(inp.dataset.attachments); } catch { return []; } })() : []
  };
  let result;
  try {
    const response = await chrome.runtime.sendMessage({ type: "ANALYZE_EMAIL_TEXT", email: analysisInput });
    if (!response || !response.ok) throw new Error(response && response.error ? response.error : "Email analysis service did not respond.");
    result = response.result;
  } catch (error) {
    console.warn("SafeInbox AI email analysis used local heuristics:", error.message);
    result = clientScanEmail([sender, receiver, subject, cleanedText || text].filter(Boolean).join("\n"));
    result.analysis_note = `Background text inference was unavailable; local heuristics were used: ${error.message}`;
  }
  return result;
}

// =============================================================================
// Batch Page-Link Scanner (sequential with live progress)
// =============================================================================
async function scanBatchLinks(links) {
  showLoading(false);
  el.linksTitle.textContent = "Current Page URLs";
  el.resultsContainer.style.display = "flex";

  el.linksCard.style.display = "flex";
  el.linksList.innerHTML = "";
  el.linksCount.textContent = links.length;

  el.directFeedbackCard.style.display = "none";
  el.companyIntelCard.style.display = "none";
  if (el.communityIntelCard) el.communityIntelCard.style.display = "none";
  if (el.manipulationRadarCard) el.manipulationRadarCard.style.display = "none";
  if (el.authSpoofingCard) el.authSpoofingCard.style.display = "none";
  if (el.attachmentRiskCard) el.attachmentRiskCard.style.display = "none";
  if (el.quishingCard) el.quishingCard.style.display = "none";

  el.scanProgressContainer.style.display = "flex";
  el.scanProgressFill.style.width = "0%";

  el.riskScoreValue.textContent = "–";
  el.riskLevelBadge.textContent = "SCANNING";
  el.riskLevelBadge.className = "risk-badge medium";
  el.verdictTitle.textContent = `Scanning ${links.length} Link${links.length !== 1 ? "s" : ""}…`;
  el.verdictSummary.textContent = "Inspecting every destination URL one by one; ONNX inference is used when a trained model is available…";
  el.latencyBadge.textContent = `0 / ${links.length}`;

  const CIRCUMFERENCE = GAUGE_CIRCUMFERENCE;

  let maxScore = 0;
  let totalScore = 0;
  const linkCards = [];

  for (let i = 0; i < links.length; i++) {
    const url = links[i];

    const pct = Math.round((i / links.length) * 100);
    el.scanProgressFill.style.width = `${pct}%`;
    el.scanProgressText.textContent = `Scanning URL ${i + 1} of ${links.length} …`;
    el.latencyBadge.textContent = `${i} / ${links.length}`;

    const placeholder = document.createElement("div");
    placeholder.className = "link-item scanning";
    placeholder.id = `linkCard_${i}`;
    const shortUrl = defangUrl(url).substring(0, 65) + (url.length > 65 ? "…" : "");
    placeholder.innerHTML = `
      <div class="link-item-top">
        <span class="link-defanged" style="color:var(--text-muted);">
          <span class="link-spinner-dot"></span>${escapeHtml(shortUrl)}
        </span>
        <span class="link-score-badge" style="background:rgba(6,182,212,0.12);color:#06b6d4;">Scanning…</span>
      </div>`;
    el.linksList.appendChild(placeholder);
    placeholder.scrollIntoView({ behavior: "smooth", block: "nearest" });

    // ── (C) Perform the actual scan (awaited) ────────────────────────────
    const res = await executeUrlScan(url);
    const riskScore = res.risk_score || 0;
    totalScore += riskScore;
    if (riskScore > maxScore) maxScore = riskScore;
    const avgScoreSoFar = Math.round(totalScore / (i + 1));

    const defanged = defangUrl(url);
    const evidences = res.evidence || [];
    const isHigh = riskScore >= 50;
    const isMedium = riskScore >= 25 && riskScore < 50;
    const hasSignals = evidences.length > 0;
    const badgeClass = isHigh ? "high" : (isMedium || hasSignals ? "warning" : "safe");
    const badgeLabel = isHigh ? "THREAT" : (isMedium ? "SUSPICIOUS" : (hasSignals ? "SIGNAL" : "NO SIGNALS"));

    const localUnroll = (typeof RedirectUnroller !== "undefined") ? RedirectUnroller.unrollUrlLocally(url) : null;
    const finalUrl = (res.final_url && res.final_url !== url) ? res.final_url : (localUnroll && localUnroll.finalUrl !== url ? localUnroll.finalUrl : null);
    const redirectHops = Array.isArray(res.redirect_chain) ? res.redirect_chain : (localUnroll ? localUnroll.hops : [url]);
    const isShortlink = Boolean(res.is_shortlink || (localUnroll && localUnroll.isShortlink));
    const hasRedirect = redirectHops.length > 1 || Boolean(finalUrl || isShortlink);

    linkCards.push({
      url, defanged,
      final_url: finalUrl,
      redirect_chain: redirectHops,
      is_shortlink: isShortlink,
      risk_score: (riskScore / 100).toFixed(2),
      risk_level: res.risk_level,
      rule_triggers: evidences.length,
      evidence: evidences,
      community_intel: res.community_intel || null,
      model_available: Boolean(res.model_available),
      analysis_note: res.analysis_note || ""
    });

    // ── (D) Replace placeholder with full result + feedback card ─────────
    const card = document.getElementById(`linkCard_${i}`);
    if (card) {
      card.className = `link-item ${badgeClass}`;
      card.style.animation = "none";               // stop the pulse
      const topEvidence = evidences[0];
      const redirectBadge = hasRedirect
        ? `<span class="badge redirect-badge" style="background:#0284c7; color:#ffffff; font-size:10px; font-weight:700; padding:2px 6px; border-radius:4px; margin-right:6px; flex-shrink:0;">🔗 UNROLLED (${redirectHops.length} hops)</span>`
        : "";
      const landingHtml = finalUrl
        ? `<div class="link-evidence-text" style="color:#38bdf8; font-weight:600; margin-top:2px;">Landing: ${escapeHtml(defangUrl(finalUrl))}</div>`
        : "";

      card.innerHTML = `
        <div class="link-item-top">
          <div style="display:flex; align-items:center; min-width:0; flex:1 1 auto; flex-wrap:wrap; gap:4px;">
            ${redirectBadge}
            <span class="link-defanged" title="${escapeHtml(url)}">${escapeHtml(defanged)}</span>
          </div>
          <span class="link-score-badge ${badgeClass}">${badgeLabel} · ${riskScore}/100</span>
        </div>
        ${landingHtml}
        <div class="link-evidence-text">${res.model_available ? "ONNX + heuristic analysis" : "Heuristic-only analysis; no trained model available"}</div>
        ${topEvidence
          ? `<div class="link-evidence-text">⚠ ${escapeHtml(topEvidence.evidence || "Threat indicators detected")}</div>`
          : `<div class="link-evidence-text safe-ev">✓ No threat indicators found</div>`}
        ${res.community_intel && (res.community_intel.flagged || res.community_intel.threat_count > 0)
          ? `<div class="link-evidence-text" style="color:#ff6b7d;font-weight:600;">👥 Community Alert: ${res.community_intel.threat_count} users flagged this URL as a threat</div>`
          : ""}
        <div class="link-feedback-row">
          <span class="link-fb-prompt">Was this URL safe?</span>
          <div class="link-fb-buttons" id="popupLinkFb_${i}">
            <button class="link-fb-btn safe"
              data-url="${escapeHtml(url)}" data-safe="true" data-idx="${i}">✅ Safe</button>
            <button class="link-fb-btn threat"
              data-url="${escapeHtml(url)}" data-safe="false" data-idx="${i}">❌ Threat</button>
          </div>
        </div>`;

      // Wire up feedback buttons immediately for this card
      card.querySelectorAll(".link-fb-btn").forEach(btn => {
        btn.addEventListener("click", async (e) => {
          e.preventDefault();
          const u = btn.getAttribute("data-url");
          const isSafe = btn.getAttribute("data-safe") === "true";
          const idx = btn.getAttribute("data-idx");
          const box = document.getElementById(`popupLinkFb_${idx}`);
          if (box) box.innerHTML = `<span style="font-size:9.5px;color:var(--text-muted);">Saving locally…</span>`;
          const feedback = await submitTargetFeedback(u, isSafe, "popup_batch_links");
          if (box) box.innerHTML = `<span class="link-fb-confirmed ${isSafe ? "safe" : "threat"}">${escapeHtml(feedbackResultMessage(feedback, isSafe))}</span>`;
        });
      });
    }

    const curLevel = avgScoreSoFar >= 80 ? "CRITICAL" : (avgScoreSoFar >= 50 ? "HIGH" : (avgScoreSoFar >= 25 ? "MEDIUM" : "SAFE"));
    el.riskScoreValue.textContent = avgScoreSoFar;
    el.riskLevelBadge.textContent = curLevel;
    el.riskLevelBadge.className = `risk-badge ${curLevel.toLowerCase()}`;
    el.latencyBadge.textContent = `${i + 1} / ${links.length}`;
    el.verdictTitle.textContent = `Scanned ${i + 1} of ${links.length} links…`;
    el.gaugeBar.style.strokeDashoffset = CIRCUMFERENCE - (avgScoreSoFar / 100) * CIRCUMFERENCE;
    el.gaugeBar.style.stroke = avgScoreSoFar >= 80 ? "var(--danger-crimson)"
      : avgScoreSoFar >= 50 ? "#ea580c"
        : avgScoreSoFar >= 25 ? "var(--warning-amber)"
          : "var(--safe-green)";
  }

  el.scanProgressFill.style.width = "100%";
  el.scanProgressText.textContent = `✓ All ${links.length} links scanned`;
  setTimeout(() => { el.scanProgressContainer.style.display = "none"; }, 2800);

  // ── Build composite result for the audit log with AVERAGE score ────────
  const avgScore = links.length > 0 ? Math.round(totalScore / links.length) : 0;
  const flagged = linkCards.filter(l => parseFloat(l.risk_score) >= 0.5);
  const compositeResult = {
    target_type: "WEBPAGE_LINKS",
    risk_level: avgScore >= 80 ? "CRITICAL" : (avgScore >= 50 ? "HIGH" : (avgScore >= 25 ? "MEDIUM" : "SAFE")),
    risk_score: avgScore,
    summary: `${links.length} links scanned one-by-one. Average risk score: ${avgScore}/100. ${flagged.length} suspicious.`,
    recommended_action: avgScore >= 50 || flagged.length > 0
      ? "Suspicious links detected — do NOT click highlighted destinations."
      : `No configured indicators were detected in ${links.length} scanned link${links.length === 1 ? "" : "s"}. Heuristic checks do not verify a destination as safe.`,
    urls_analyzed: linkCards,
    extracted_urls_count: links.length,
    evidence: flagged.map(l => ({
      rule_id: "PAGE_LINK_ALERT", severity: "HIGH",
      indicator: "suspicious_destination",
      evidence: `'${l.defanged}' flagged at score ${(parseFloat(l.risk_score) * 100).toFixed(0)}/100`
    })),
    latency_ms: (links.length * 12).toFixed(1)
  };
  lastScanResult = compositeResult;

  const finalLevel = compositeResult.risk_level;
  el.verdictTitle.textContent = finalLevel === "CRITICAL" ? "Severe Threat Detected"
    : finalLevel === "HIGH" ? "High Risk Detected"
      : finalLevel === "MEDIUM" ? "Suspicious Signals"
        : `All ${links.length} Links Verified Safe`;
  el.verdictSummary.textContent = compositeResult.summary;
  el.latencyBadge.textContent = `${links.length} links`;
  el.remediationText.textContent = compositeResult.recommended_action;
  el.remediationCard.className = avgScore >= 50 ? "remediation-card critical" : "remediation-card";

  const evs = compositeResult.evidence || [];
  el.evidenceCount.textContent = evs.length;
  el.evidenceList.innerHTML = "";
  if (evs.length === 0) {
    el.evidenceList.innerHTML = `<div class="evidence-item" style="border-left-color:var(--safe-green);">
      <div class="evidence-text">No threat patterns triggered across all ${links.length} scanned links.</div></div>`;
  } else {
    const frag = document.createDocumentFragment();
    evs.forEach(f => {
      const div = document.createElement("div");
      div.className = "evidence-item high";
      div.innerHTML = `
        <div class="evidence-item-top">
          <span class="evidence-rule-id">${f.rule_id}</span>
          <span class="evidence-severity high">HIGH</span>
        </div>
        <div class="evidence-text">${escapeHtml(f.evidence)}</div>`;
      frag.appendChild(div);
    });
    el.evidenceList.appendChild(frag);
  }

  if (el.auditReportBox) el.auditReportBox.textContent = JSON.stringify(compositeResult, null, 2);
  return compositeResult;
}


// =============================================================================
// Pre-compiled RegExps & constants (module-level — compiled once, reused on every scan)
// =============================================================================
const GAUGE_CIRCUMFERENCE = 2 * Math.PI * 42; // 263.89 — computed once

// =============================================================================
// Client-Side Fallback Engine
// =============================================================================
function defangUrl(url) {
  return url.replace(/\./g, "[.]").replace(/http:\/\//gi, "hxxp://").replace(/https:\/\//gi, "hxxps://");
}

function clientScanUrl(rawUrl) {
  const t0 = performance.now();
  const parsed = UrlThreatParser.analyzeUrl(rawUrl);
  const result = adaptUrlThreatResult({
    ...parsed,
    riskScore: parsed.heuristicRisk,
    modelAvailable: false
  });
  result.latency_ms = Math.round(performance.now() - t0);
  return result;
}

function clientScanEmail(text) {
  const t0 = performance.now();
  const result = EmailTextAnalyzer.analyzeEmailText({ text });
  result.latency_ms = Math.round(performance.now() - t0);
  return result;
}

// =============================================================================
// UI Rendering Functions
// =============================================================================
function showLoading(show) {
  el.loadingOverlay.style.display = show ? "flex" : "none";
  if (show) el.resultsContainer.style.display = "none";
}

function renderResults(res) {
  lastScanResult = res;
  el.resultsContainer.style.display = "flex";

  const score = res.risk_score || 0;
  const level = (res.risk_level || "SAFE").toLowerCase();
  const CIRCUMFERENCE = GAUGE_CIRCUMFERENCE;
  const isEmailResult = res.target_type === "EMAIL";
  const modelAvailable = Boolean(res.model_available) ||
    (Array.isArray(res.urls_analyzed) && res.urls_analyzed.some((item) => item.model_available));
  const hasFindings = Array.isArray(res.evidence) && res.evidence.length > 0;
  const noSignalsOnly = score === 0 && !hasFindings && !modelAvailable;
  el.summaryTextScore.textContent = isEmailResult ? `${res.email_text_score ?? score}/100` : "--";
  el.summaryUrlScore.textContent = isEmailResult
    ? (res.email_url_average === null ? "No URLs" : `${res.email_url_average}/100`)
    : "--";
  if (el.summaryAttachmentScore) {
    const attScoreVal = res.attachments_analyzed
      ? (res.attachments_analyzed.risk_score ?? res.attachments_analyzed.max_attachment_risk ?? 0)
      : 0;
    if (!isEmailResult) {
      el.summaryAttachmentScore.textContent = "--";
    } else {
      el.summaryAttachmentScore.textContent = `${attScoreVal}/100`;
    }
  }
  el.summaryCombinedScore.textContent = `${score}/100`;
  el.summaryAnalysis.textContent = noSignalsOnly
    ? `${res.summary || "No configured threat indicators were detected."} No trained model is installed; this heuristic-only result does not verify the message or URL as safe.`
    : res.summary || "Scan complete.";
  if (isEmailResult) el.linksTitle.textContent = "Current Email URLs";
  el.emailUrlAverage.textContent = isEmailResult
    ? (res.email_url_average === null ? "No URLs found" : `Average: ${res.email_url_average}/100`)
    : "Average: --";
  el.contextResultCard.style.display = isEmailResult ? "flex" : "none";
  if (isEmailResult) {
    const textScore = Number(res.email_text_score ?? score);
    el.contextTextScore.textContent = textScore;
    const textHasSignals = Array.isArray(res.email_text_evidence) && res.email_text_evidence.length > 0;
    el.contextTextLevel.textContent = textScore === 0 && !textHasSignals && !res.model_available ? "NO SIGNALS"
      : textScore >= 80 ? "CRITICAL"
        : textScore >= 60 ? "HIGH"
          : textScore >= 35 ? "MEDIUM"
            : textScore >= 15 ? "LOW"
              : "LOW";
    el.contextTextLevel.className = `intel-badge ${textScore >= 60 ? "mismatch" : textScore === 0 && !textHasSignals && !res.model_available ? "unverified" : textScore < 15 ? "verified" : ""}`;
    el.contextTextSummary.textContent = res.email_text_summary || res.summary || "Email text assessment complete.";
    if (textScore === 0 && !textHasSignals && !res.model_available) {
      el.contextTextSummary.textContent += " No trained model is installed; this is not a safety verdict.";
    }
    el.contextSignals.replaceChildren();
    const signals = res.email_text_evidence || res.evidence || [];
    if (!signals.length) {
      el.contextSignals.textContent = "No configured email text indicators were detected.";
    } else {
      signals.slice(0, 8).forEach((finding) => {
        const signal = document.createElement("div");
        signal.className = "context-signal";
        signal.textContent = finding.evidence || finding.rule_id || "Email indicator detected.";
        el.contextSignals.appendChild(signal);
      });
    }
  }

  el.riskScoreValue.textContent = score;
  el.riskLevelBadge.textContent = noSignalsOnly ? "NO SIGNALS" : (res.risk_level || "SAFE");
  el.riskLevelBadge.className = `risk-badge ${noSignalsOnly ? "unverified" : level}`;
  el.latencyBadge.textContent = res.cached ? `⚡ ${res.latency_ms || 0.5} ms (Cached)` : `${res.latency_ms || 1.2} ms`;
  el.verdictTitle.textContent = noSignalsOnly ? "No Configured Indicators Found"
    : level === "critical" ? "Severe Security Threat"
      : level === "high" ? "High Risk Detected"
        : level === "medium" ? "Suspicious Signals" : "Low Risk Content";
  el.verdictSummary.textContent = res.summary || "Scan complete.";

  el.gaugeBar.style.strokeDashoffset = CIRCUMFERENCE - (score / 100) * CIRCUMFERENCE;
  el.gaugeBar.style.stroke = score >= 80 ? "var(--danger-crimson)"
    : score >= 60 ? "#ea580c"
      : score >= 35 ? "var(--warning-amber)"
        : "var(--safe-green)";

  if (isEmailResult) {
    el.contextTab.insertBefore(el.directFeedbackCard, el.contextResultCard);
    el.directFeedbackCard.style.display = "flex";
    el.directFeedbackBtns.style.display = "flex";
    el.directFeedbackMsg.style.display = "none";
    el.feedbackTargetLabel.textContent = `Subject: "${res.subject || "Email Message"}". Saved locally as a future training label; the current model is not retrained.`;
    const btnSafeText = el.btnFeedbackSafe.querySelector("span") || el.btnFeedbackSafe;
    const btnThreatText = el.btnFeedbackThreat.querySelector("span") || el.btnFeedbackThreat;
    btnSafeText.textContent = "✅ Safe Email";
    btnThreatText.textContent = "❌ Threat / Phishing";
  } else if (res.target_type === "URL" && res.target) {
    el.urlTab.insertBefore(el.directFeedbackCard, el.linksCard);
    el.directFeedbackCard.style.display = "flex";
    el.directFeedbackBtns.style.display = "flex";
    el.directFeedbackMsg.style.display = "none";
    el.feedbackTargetLabel.textContent = `Target: ${res.defanged_target || defangUrl(res.target)}. Saved locally as a future training label; the current model is not retrained.`;
    const btnSafeText = el.btnFeedbackSafe.querySelector("span") || el.btnFeedbackSafe;
    const btnThreatText = el.btnFeedbackThreat.querySelector("span") || el.btnFeedbackThreat;
    btnSafeText.textContent = "✅ Safe URL";
    btnThreatText.textContent = "❌ Threat / Malicious";
  } else {
    el.directFeedbackCard.style.display = "none";
  }

  // Company Intel Card
  const brandName = res.claimed_company || (res.company_intelligence ? res.company_intelligence.claimed_brand : null) || res.claimed_brand;
  const intelStatus = res.company_intelligence ? res.company_intelligence.status : (brandName ? "ANALYZED" : "NONE_DETECTED");

  const fallbackSenderDomain = el.emailInput && el.emailInput.dataset && el.emailInput.dataset.sender
    ? (el.emailInput.dataset.sender.match(/@([\w.-]+)/)?.[1] || "")
    : "";
  const displaySenderDomain = res.sender_domain || fallbackSenderDomain;

  if (brandName || displaySenderDomain) {
    el.companyIntelCard.style.display = "flex";
    el.intelClaimedBrand.textContent = brandName || "None Detected";
    el.intelSenderDomain.textContent = displaySenderDomain ? `@${displaySenderDomain}` : (res.hostname || "N/A");
    if (intelStatus === "IMPERSONATION_MISMATCH") {
      el.companyStatusBadge.textContent = "IMPERSONATION MISMATCH";
      el.companyStatusBadge.className = "intel-badge mismatch";
      el.intelDomainVerdict.textContent = `ALERT: Sender domain does not match official ${brandName} infrastructure!`;
      el.intelDomainVerdict.style.color = "#ff6b7d";
    } else if (intelStatus === "VERIFIED_DOMAIN_MATCH") {
      el.companyStatusBadge.textContent = "VERIFIED DOMAIN";
      el.companyStatusBadge.className = "intel-badge verified";
      el.intelDomainVerdict.textContent = `Sender domain matches recognized official domains for ${brandName}.`;
      el.intelDomainVerdict.style.color = "var(--safe-green)";
    } else {
      el.companyStatusBadge.textContent = "GENERIC";
      el.companyStatusBadge.className = "intel-badge";
      el.intelDomainVerdict.textContent = "No specific corporate brand claims identified.";
      el.intelDomainVerdict.style.color = "var(--text-muted)";
    }
  } else {
    el.companyIntelCard.style.display = "none";
  }

  function updateCommunityIntelDisplay(community) {
    if (!el.communityIntelCard) return;
    if (community && (community.flagged || community.threat_count > 0 || community.safe_count > 0)) {
      el.communityIntelCard.style.display = "flex";
      if (community.flagged || community.consensus === "THREAT") {
        el.communityIntelCard.style.borderLeft = "3px solid #ff6b7d";
        if (el.communityStatusBadge) {
          el.communityStatusBadge.textContent = "CROWD THREAT";
          el.communityStatusBadge.className = "intel-badge mismatch";
        }
        if (el.communityVerdictMsg) el.communityVerdictMsg.style.color = "#ff6b7d";
      } else if (community.consensus === "SAFE") {
        el.communityIntelCard.style.borderLeft = "3px solid var(--safe-green)";
        if (el.communityStatusBadge) {
          el.communityStatusBadge.textContent = "COMMUNITY SAFE";
          el.communityStatusBadge.className = "intel-badge verified";
        }
        if (el.communityVerdictMsg) el.communityVerdictMsg.style.color = "var(--safe-green)";
      } else {
        el.communityIntelCard.style.borderLeft = "3px solid var(--warning-amber)";
        if (el.communityStatusBadge) {
          el.communityStatusBadge.textContent = "MIXED FEEDBACK";
          el.communityStatusBadge.className = "intel-badge";
        }
        if (el.communityVerdictMsg) el.communityVerdictMsg.style.color = "var(--warning-amber)";
      }
      if (el.communityVerdictMsg) {
        el.communityVerdictMsg.textContent = community.message || `${community.threat_count} users reported this pattern as a threat.`;
      }
      if (el.communityThreatCount) el.communityThreatCount.textContent = community.threat_count ?? 0;
      if (el.communitySafeCount) el.communitySafeCount.textContent = community.safe_count ?? 0;

      // Smooth subtle highlight pulse to confirm live synchronization
      try {
        el.communityIntelCard.style.transition = "transform 0.2s ease, box-shadow 0.2s ease";
        el.communityIntelCard.style.transform = "scale(1.015)";
        setTimeout(() => {
          if (el.communityIntelCard) el.communityIntelCard.style.transform = "scale(1.0)";
        }, 200);
      } catch { }
    } else {
      el.communityIntelCard.style.display = "none";
    }
  }

  // Community Threat Intelligence Card (Zero-PII aggregate consensus)
  updateCommunityIntelDisplay(res.community_intel);

  // Psychological Coercion & Manipulation Radar Card (Feature 4)
  function updateManipulationRadarDisplay(radar) {
    if (!el.manipulationRadarCard) return;
    const isEmail = res && (res.target_type === "EMAIL" || Boolean(res.manipulation_radar || radar));
    if (!isEmail || !radar) {
      el.manipulationRadarCard.style.display = "none";
      return;
    }

    el.manipulationRadarCard.style.display = "flex";
    const cognitiveLevel = radar.cognitive_load_level || "LOW";
    if (el.radarCognitiveBadge) {
      el.radarCognitiveBadge.textContent = cognitiveLevel;
      if (cognitiveLevel === "SEVERE") {
        el.radarCognitiveBadge.className = "intel-badge mismatch";
        el.radarCognitiveBadge.style.background = "rgba(239, 68, 68, 0.2)";
        el.radarCognitiveBadge.style.color = "#fca5a5";
        el.radarCognitiveBadge.style.borderColor = "rgba(239, 68, 68, 0.5)";
        el.manipulationRadarCard.style.borderLeftColor = "#ef4444";
      } else if (cognitiveLevel === "HIGH") {
        el.radarCognitiveBadge.className = "intel-badge mismatch";
        el.radarCognitiveBadge.style.background = "rgba(168, 85, 247, 0.2)";
        el.radarCognitiveBadge.style.color = "#d8b4fe";
        el.radarCognitiveBadge.style.borderColor = "rgba(168, 85, 247, 0.5)";
        el.manipulationRadarCard.style.borderLeftColor = "#a855f7";
      } else if (cognitiveLevel === "MODERATE") {
        el.radarCognitiveBadge.className = "intel-badge";
        el.radarCognitiveBadge.style.background = "rgba(245, 158, 11, 0.2)";
        el.radarCognitiveBadge.style.color = "#fcd34d";
        el.radarCognitiveBadge.style.borderColor = "rgba(245, 158, 11, 0.5)";
        el.manipulationRadarCard.style.borderLeftColor = "#f59e0b";
      } else {
        el.radarCognitiveBadge.className = "intel-badge verified";
        el.radarCognitiveBadge.style.background = "rgba(16, 185, 129, 0.15)";
        el.radarCognitiveBadge.style.color = "#6ee7b7";
        el.radarCognitiveBadge.style.borderColor = "rgba(16, 185, 129, 0.4)";
        el.manipulationRadarCard.style.borderLeftColor = "#10b981";
      }
    }

    if (el.radarSummaryBox) {
      el.radarSummaryBox.textContent = radar.radar_summary || "Visual breakdown of psychological pressure tactics.";
    }

    const uScore = Math.min(100, Math.max(0, radar.urgency_score || 0));
    const aScore = Math.min(100, Math.max(0, radar.authority_score || 0));
    const fScore = Math.min(100, Math.max(0, radar.financial_score || 0));
    const cScore = Math.min(100, Math.max(0, radar.credential_score || 0));

    if (el.radarUrgencyVal) el.radarUrgencyVal.textContent = `${uScore}%`;
    if (el.radarUrgencyFill) el.radarUrgencyFill.style.width = `${uScore}%`;

    if (el.radarAuthorityVal) el.radarAuthorityVal.textContent = `${aScore}%`;
    if (el.radarAuthorityFill) el.radarAuthorityFill.style.width = `${aScore}%`;

    if (el.radarFinancialVal) el.radarFinancialVal.textContent = `${fScore}%`;
    if (el.radarFinancialFill) el.radarFinancialFill.style.width = `${fScore}%`;

    if (el.radarCredentialVal) el.radarCredentialVal.textContent = `${cScore}%`;
    if (el.radarCredentialFill) el.radarCredentialFill.style.width = `${cScore}%`;

    if (el.radarTagsRow) {
      el.radarTagsRow.innerHTML = "";
      const tactics = Array.isArray(radar.detected_tactics) ? radar.detected_tactics : [];
      if (tactics.length > 0) {
        for (const tac of tactics) {
          const pill = document.createElement("span");
          pill.className = `radar-tag-pill ${cognitiveLevel === "SEVERE" ? "severe" : ""}`;
          pill.textContent = tac;
          el.radarTagsRow.appendChild(pill);
        }
      } else {
        const pill = document.createElement("span");
        pill.className = "radar-tag-pill";
        pill.textContent = "✓ Low Cognitive Coercion";
        el.radarTagsRow.appendChild(pill);
      }
    }
  }

  const radarPayload = res.manipulation_radar || (typeof EmailTextParser !== "undefined" && typeof EmailTextParser.computeManipulationRadar === "function" ? EmailTextParser.computeManipulationRadar(res.subject || "", res.body_text || res.text || "", res.sender_email || "", res.threat_vectors || []) : null);
  updateManipulationRadarDisplay(radarPayload);

  // Sender Authentication & Spoofing Radar Card (Feature 3)
  function updateAuthSpoofingDisplay(auth) {
    if (!el.authSpoofingCard) return;
    const isEmail = res && (res.target_type === "EMAIL" || Boolean(res.auth_intelligence || auth));
    if (!isEmail || !auth) {
      el.authSpoofingCard.style.display = "none";
      return;
    }

    el.authSpoofingCard.style.display = "flex";
    const spf = (auth.spf_status || "NONE").toUpperCase();
    const dkim = (auth.dkim_status || "NONE").toUpperCase();
    const dmarc = (auth.dmarc_status || "NONE").toUpperCase();

    if (el.authSpfVal) {
      el.authSpfVal.textContent = spf;
      el.authSpfVal.style.color = spf === "PASS" ? "var(--safe-green)" : spf === "FAIL" ? "#ff6b7d" : "#fbbf24";
    }
    if (el.authDkimVal) {
      el.authDkimVal.textContent = dkim;
      el.authDkimVal.style.color = dkim === "PASS" ? "var(--safe-green)" : dkim === "FAIL" ? "#ff6b7d" : "#fbbf24";
    }
    if (el.authDmarcVal) {
      el.authDmarcVal.textContent = dmarc;
      el.authDmarcVal.style.color = dmarc === "PASS" ? "var(--safe-green)" : dmarc === "FAIL" ? "#ff6b7d" : "#fbbf24";
    }

    if (el.authOverallBadge) {
      if (auth.spoof_detected || dmarc === "FAIL") {
        el.authOverallBadge.textContent = auth.spoof_type === "EMBEDDED_EMAIL_TRAP" ? "CLOAKED SPOOF"
          : auth.spoof_type === "COUSIN_DOMAIN" ? "LOOKALIKE DOMAIN"
            : auth.spoof_type === "ROLE_IMPERSONATION" ? "ROLE SPOOF"
              : auth.spoof_type === "REPLY_TO_MISMATCH" ? "REPLY-TO DIVERGENCE"
                : "AUTH FAILED";
        el.authOverallBadge.className = "intel-badge mismatch";
        el.authOverallBadge.style.background = "rgba(239, 68, 68, 0.2)";
        el.authOverallBadge.style.color = "#fca5a5";
        el.authOverallBadge.style.borderColor = "rgba(239, 68, 68, 0.5)";
        el.authSpoofingCard.style.borderLeftColor = "#ef4444";
      } else if (dmarc === "PASS" && spf === "PASS" && dkim === "PASS") {
        el.authOverallBadge.textContent = "AUTHENTICATED";
        el.authOverallBadge.className = "intel-badge verified";
        el.authOverallBadge.style.background = "rgba(16, 185, 129, 0.15)";
        el.authOverallBadge.style.color = "#6ee7b7";
        el.authOverallBadge.style.borderColor = "rgba(16, 185, 129, 0.4)";
        el.authSpoofingCard.style.borderLeftColor = "#10b981";
      } else if (auth.alignment_status === "MISMATCH") {
        el.authOverallBadge.textContent = "ALIGNMENT MISMATCH";
        el.authOverallBadge.className = "intel-badge";
        el.authOverallBadge.style.background = "rgba(245, 158, 11, 0.2)";
        el.authOverallBadge.style.color = "#fcd34d";
        el.authOverallBadge.style.borderColor = "rgba(245, 158, 11, 0.5)";
        el.authSpoofingCard.style.borderLeftColor = "#f59e0b";
      } else {
        el.authOverallBadge.textContent = "UNVERIFIED";
        el.authOverallBadge.className = "intel-badge";
        el.authOverallBadge.style.background = "rgba(148, 163, 184, 0.15)";
        el.authOverallBadge.style.color = "#cbd5e1";
        el.authOverallBadge.style.borderColor = "rgba(148, 163, 184, 0.3)";
        el.authSpoofingCard.style.borderLeftColor = "#38bdf8";
      }
    }

    if (el.authSpoofDetail) {
      if (auth.spoof_detected && auth.details) {
        el.authSpoofDetail.textContent = `🚨 ${auth.details}`;
        el.authSpoofDetail.style.color = "#ff6b7d";
      } else if (dmarc === "PASS") {
        el.authSpoofDetail.textContent = `✓ Sender domain successfully passed DMARC, SPF, and DKIM verification (Alignment: ${auth.alignment_status}).`;
        el.authSpoofDetail.style.color = "var(--safe-green)";
      } else if (auth.alignment_status === "MISMATCH") {
        el.authSpoofDetail.textContent = `⚠️ Header From domain does not align with envelope MailFrom or DKIM signing domain.`;
        el.authSpoofDetail.style.color = "var(--warning-amber)";
      } else {
        el.authSpoofDetail.textContent = "Sender domain has no strict authentication records published in headers; scrutiny advised.";
        el.authSpoofDetail.style.color = "#cbd5e1";
      }
    }
  }

  const authPayload = res.auth_intelligence || (typeof EmailTextParser !== "undefined" && typeof EmailTextParser.computeEmailAuthAndSpoofing === "function" ? EmailTextParser.computeEmailAuthAndSpoofing(res.raw_headers || "", res.sender || res.sender_email || "", res.reply_to || "", res.return_path || "", res.body_text || res.text || "") : null);
  updateAuthSpoofingDisplay(authPayload);

  // Attachment Risk Inspector Card (Feature 6)
  function updateAttachmentRiskDisplay(attachmentData) {
    if (!el.attachmentRiskCard) return;
    const isEmail = res && (res.target_type === "EMAIL" || Boolean(res.attachments_analyzed || (attachmentData && attachmentData.total_attachments > 0)));
    if (!isEmail) {
      el.attachmentRiskCard.style.display = "none";
      return;
    }

    el.attachmentRiskCard.style.display = "flex";
    const totalFiles = attachmentData ? (attachmentData.total_attachments || 0) : 0;
    if (!attachmentData || totalFiles === 0) {
      if (el.attachmentOverallBadge) {
        el.attachmentOverallBadge.textContent = "NO ATTACHMENTS";
        el.attachmentOverallBadge.className = "intel-badge verified";
        el.attachmentOverallBadge.style.background = "rgba(16, 185, 129, 0.15)";
        el.attachmentOverallBadge.style.color = "#6ee7b7";
        el.attachmentOverallBadge.style.borderColor = "rgba(16, 185, 129, 0.4)";
        el.attachmentRiskCard.style.borderLeftColor = "#10b981";
      }
      if (el.attachmentSummaryBox) {
        el.attachmentSummaryBox.textContent = "✓ No attached or referenced files detected in this message.";
        el.attachmentSummaryBox.style.color = "var(--safe-green)";
      }
      if (el.attachmentsList) el.attachmentsList.innerHTML = "";
      return;
    }

    const hasDanger = attachmentData.has_dangerous_attachment;

    if (el.attachmentOverallBadge) {
      if (hasDanger) {
        const topThreat = (attachmentData.attachments || []).find(a => a.risk_score >= 50);
        el.attachmentOverallBadge.textContent = topThreat ? topThreat.threat_type : "THREAT DETECTED";
        el.attachmentOverallBadge.className = "intel-badge mismatch";
        el.attachmentOverallBadge.style.background = "rgba(239, 68, 68, 0.2)";
        el.attachmentOverallBadge.style.color = "#fca5a5";
        el.attachmentOverallBadge.style.borderColor = "rgba(239, 68, 68, 0.5)";
        el.attachmentRiskCard.style.borderLeftColor = "#ef4444";
      } else {
        el.attachmentOverallBadge.textContent = "CLEAN ATTACHMENTS";
        el.attachmentOverallBadge.className = "intel-badge verified";
        el.attachmentOverallBadge.style.background = "rgba(16, 185, 129, 0.15)";
        el.attachmentOverallBadge.style.color = "#6ee7b7";
        el.attachmentOverallBadge.style.borderColor = "rgba(16, 185, 129, 0.4)";
        el.attachmentRiskCard.style.borderLeftColor = "#10b981";
      }
    }

    if (el.attachmentSummaryBox) {
      if (hasDanger) {
        el.attachmentSummaryBox.textContent = `🚨 ${attachmentData.threat_count} of ${attachmentData.total_attachments} attachment(s) contain dangerous extensions, scripts, or cloaking traps.`;
        el.attachmentSummaryBox.style.color = "#ff6b7d";
      } else {
        el.attachmentSummaryBox.textContent = `✓ Audited ${attachmentData.total_attachments} attachment(s). No double extensions or dangerous scripts detected.`;
        el.attachmentSummaryBox.style.color = "var(--safe-green)";
      }
    }

    if (el.attachmentsList) {
      el.attachmentsList.innerHTML = "";
      const attFrag = document.createDocumentFragment();
      (attachmentData.attachments || []).forEach(att => {
        const isBad = att.risk_score >= 50;
        const item = document.createElement("div");
        item.style.cssText = `display: flex; flex-direction: column; gap: 4px; padding: 7px 10px; border-radius: 6px; background: ${isBad ? "rgba(239, 68, 68, 0.12)" : "rgba(30, 41, 59, 0.6)"}; border: 1px solid ${isBad ? "rgba(239, 68, 68, 0.35)" : "#334155"}; cursor: pointer; transition: background 0.15s ease;`;
        item.title = "Click to inspect or log this attachment";
        item.innerHTML = `
          <div style="display: flex; justify-content: space-between; align-items: center;">
            <span style="font-size: 11.5px; font-weight: 700; color: ${isBad ? "#fca5a5" : "#f8fafc"}; font-family: monospace;">📎 ${escapeHtml(att.defanged_name || att.filename)}</span>
            <span style="font-size: 10px; font-weight: 700; padding: 2px 6px; border-radius: 4px; background: ${isBad ? "#ef4444" : "rgba(16, 185, 129, 0.2)"}; color: ${isBad ? "#ffffff" : "#6ee7b7"};">${escapeHtml(att.threat_type)} (${att.risk_score}%)</span>
          </div>
          <div style="font-size: 11px; color: #cbd5e1; line-height: 1.35;">${escapeHtml(att.details)}</div>
        `;
        item.addEventListener("click", () => {
          if (typeof SafeInboxActivityTracker !== "undefined") {
            const fname = att.filename || att.defanged_name || "";
            SafeInboxActivityTracker.trackAttachmentAction({
              filename: fname,
              fileExtension: fname.includes(".") ? fname.split(".").pop().toLowerCase() : "",
              actionType: "inspect",
              riskScore: att.risk_score || 0,
              threatVectors: att.is_threat ? [att.threat_type || "suspicious_attachment"] : []
            }).catch(() => { });
          }
        });
        attFrag.appendChild(item);
      });
      el.attachmentsList.appendChild(attFrag);
    }
  }

  const parsedDatasetAttachments = (el.emailInput && el.emailInput.dataset.attachments)
    ? (() => { try { return JSON.parse(el.emailInput.dataset.attachments); } catch { return []; } })()
    : [];
  const rawAttList = (Array.isArray(res.attachments) && res.attachments.length > 0) ? res.attachments : parsedDatasetAttachments;
  const hasEmptyCloudAtt = res.attachments_analyzed && !res.attachments_analyzed.total_attachments && rawAttList.length > 0;
  const attachmentPayload = (!hasEmptyCloudAtt && res.attachments_analyzed)
    ? res.attachments_analyzed
    : (typeof AttachmentAnalyzer !== "undefined" && typeof AttachmentAnalyzer.analyzeEmailAttachments === "function"
      ? AttachmentAnalyzer.analyzeEmailAttachments(rawAttList, res.body_text || res.text || "")
      : res.attachments_analyzed || null);
  updateAttachmentRiskDisplay(attachmentPayload);

  // Inline QR Code & Quishing Defense Card (Feature 2)
  function updateQuishingDisplay(qrData) {
    if (!el.quishingCard) return;
    const isEmail = res && (res.target_type === "EMAIL" || Boolean(res.qr_codes_analyzed || (qrData && qrData.length > 0)));
    const qrs = Array.isArray(qrData) ? qrData : [];
    if (!isEmail || qrs.length === 0) {
      el.quishingCard.style.display = "none";
      return;
    }

    el.quishingCard.style.display = "flex";
    const hasQuishingThreat = qrs.some(q => (q.risk_score && q.risk_score >= 50) || q.is_threat);

    if (el.quishingOverallBadge) {
      if (hasQuishingThreat) {
        el.quishingOverallBadge.textContent = "QUISHING THREAT";
        el.quishingOverallBadge.className = "intel-badge mismatch";
        el.quishingOverallBadge.style.background = "rgba(239, 68, 68, 0.2)";
        el.quishingOverallBadge.style.color = "#fca5a5";
        el.quishingOverallBadge.style.borderColor = "rgba(239, 68, 68, 0.5)";
        el.quishingCard.style.borderLeftColor = "#ef4444";
      } else {
        el.quishingOverallBadge.textContent = `${qrs.length} QR CODE${qrs.length === 1 ? "" : "S"}`;
        el.quishingOverallBadge.className = "intel-badge verified";
        el.quishingOverallBadge.style.background = "rgba(124, 58, 237, 0.2)";
        el.quishingOverallBadge.style.color = "#c4b5fd";
        el.quishingOverallBadge.style.borderColor = "rgba(124, 58, 237, 0.4)";
        el.quishingCard.style.borderLeftColor = "#7c3aed";
      }
    }

    if (el.quishingSummaryBox) {
      el.quishingSummaryBox.textContent = `SafeInbox AI intercepted ${qrs.length} inline QR code(s) and analyzed destinations directly in browser without requiring mobile scan.`;
      el.quishingSummaryBox.style.color = hasQuishingThreat ? "#ff6b7d" : "#c4b5fd";
    }

    if (el.quishingWarningBox) {
      el.quishingWarningBox.style.display = "block";
    }

    if (el.quishingList) {
      el.quishingList.innerHTML = "";
      const qrFrag = document.createDocumentFragment();
      qrs.forEach((q, idx) => {
        const targetUrl = q.url || q.rawData || (typeof q === "string" ? q : "");
        const defanged = defangUrl(targetUrl);
        const item = document.createElement("div");
        item.style.cssText = "display: flex; flex-direction: column; gap: 4px; padding: 7px 10px; border-radius: 6px; background: rgba(30, 41, 59, 0.6); border: 1px solid rgba(124, 58, 237, 0.35);";
        item.innerHTML = `
          <div style="display: flex; justify-content: space-between; align-items: center;">
            <span style="font-size: 11.5px; font-weight: 700; color: #c4b5fd; font-family: monospace;">📱 QR #${idx + 1}: ${escapeHtml(defanged)}</span>
            <span style="font-size: 10px; font-weight: 700; padding: 2px 6px; border-radius: 4px; background: rgba(124, 58, 237, 0.3); color: #e9d5ff;">INTERCEPTED</span>
          </div>
          <div style="font-size: 11px; color: #cbd5e1; line-height: 1.35;">Decoded directly in browser. Protects against mobile gateway evasion.</div>
        `;
        qrFrag.appendChild(item);
      });
      el.quishingList.appendChild(qrFrag);
    }
  }

  const qrPayload = res.qr_codes_analyzed || (res.qr_codes && Array.isArray(res.qr_codes) ? res.qr_codes.map(q => ({ url: q, isUrl: true })) : (el.emailInput && el.emailInput.dataset.qrCodes ? (() => { try { return JSON.parse(el.emailInput.dataset.qrCodes).map(q => ({ url: q, isUrl: true })); } catch { return []; } })() : []));
  updateQuishingDisplay(qrPayload);

  // All Features Security Breakdown (In Summary Tab)
  function updateAllFeaturesSummary(scanRes, authData, radarData, qrData, attData) {
    if (!el.featuresSummaryCard) return;
    el.featuresSummaryCard.style.display = "flex";

    const isEmail = scanRes.target_type === "EMAIL";
    const overallScore = scanRes.risk_score || 0;
    let threatCount = 0;
    let warningCount = 0;

    // --- Feature 1: Core AI Threat Engine ---
    if (el.featEngineBadge && el.featEngineDetails) {
      if (isEmail) {
        const textScore = scanRes.email_text_score ?? overallScore;
        const urlAvg = scanRes.email_url_average;
        const attRisk = scanRes.attachments_analyzed
          ? (scanRes.attachments_analyzed.risk_score ?? scanRes.attachments_analyzed.max_attachment_risk ?? 0) : 0;

        if (overallScore >= 60) {
          threatCount++;
          el.featEngineBadge.textContent = `THREAT (${overallScore}/100)`;
          el.featEngineBadge.className = "feat-badge mismatch";
        } else if (overallScore >= 35) {
          warningCount++;
          el.featEngineBadge.textContent = `SUSPICIOUS (${overallScore}/100)`;
          el.featEngineBadge.className = "feat-badge warning";
        } else {
          el.featEngineBadge.textContent = `SAFE (${overallScore}/100)`;
          el.featEngineBadge.className = "feat-badge verified";
        }
        const modelNote = scanRes.model_available ? "ONNX Active" : "Heuristics Ready";
        el.featEngineDetails.textContent = `Text: ${textScore}/100 · URLs: ${urlAvg !== null ? `${urlAvg}/100` : "None"} · Att: ${attRisk}/100 · Engine: ${modelNote}`;
      } else {
        // Standalone URL
        if (overallScore >= 60) {
          threatCount++;
          el.featEngineBadge.textContent = `THREAT (${overallScore}/100)`;
          el.featEngineBadge.className = "feat-badge mismatch";
        } else if (overallScore >= 35) {
          warningCount++;
          el.featEngineBadge.textContent = `SUSPICIOUS (${overallScore}/100)`;
          el.featEngineBadge.className = "feat-badge warning";
        } else {
          el.featEngineBadge.textContent = `SAFE (${overallScore}/100)`;
          el.featEngineBadge.className = "feat-badge verified";
        }
        el.featEngineDetails.textContent = `URL Risk: ${overallScore}/100 · Latency: ${scanRes.latency_ms || 1.2}ms · Engine: ${scanRes.model_available ? "ONNX + Heuristics" : "Heuristics Ready"}`;
      }
    }

    // --- Feature 2: Inline QR & Quishing Defense ---
    if (el.featQuishingBadge && el.featQuishingDetails) {
      const qrs = Array.isArray(qrData) ? qrData : [];
      if (qrs.length > 0) {
        const hasQuishThreat = qrs.some(q => (q.risk_score && q.risk_score >= 50) || q.is_threat);
        if (hasQuishThreat) {
          threatCount++;
          el.featQuishingBadge.textContent = `🚨 QUISHING THREAT`;
          el.featQuishingBadge.className = "feat-badge mismatch";
          el.featQuishingDetails.textContent = `Intercepted ${qrs.length} QR code(s). Malicious destination target flagged. Mobile bypass alert active.`;
        } else {
          el.featQuishingBadge.textContent = `✓ ${qrs.length} QR DECODED`;
          el.featQuishingBadge.className = "feat-badge quishing-safe";
          el.featQuishingDetails.textContent = `Decoded ${qrs.length} inline QR target(s) directly in browser without requiring mobile scan.`;
        }
      } else if (isEmail) {
        el.featQuishingBadge.textContent = `NO QR DETECTED`;
        el.featQuishingBadge.className = "feat-badge verified";
        el.featQuishingDetails.textContent = `No inline or embedded QR codes detected in this message.`;
      } else {
        el.featQuishingBadge.textContent = `N/A (URL SCAN)`;
        el.featQuishingBadge.className = "feat-badge neutral";
        el.featQuishingDetails.textContent = `Inline QR code defense is active for email messages and image attachments.`;
      }
    }

    // --- Feature 3: Sender Authentication & Spoofing Radar ---
    if (el.featAuthBadge && el.featAuthDetails) {
      if (authData && isEmail) {
        const dmarc = (authData.dmarc_status || "NONE").toUpperCase();
        const spf = (authData.spf_status || "NONE").toUpperCase();
        const dkim = (authData.dkim_status || "NONE").toUpperCase();
        const isSpoof = Boolean(authData.spoof_detected || dmarc === "FAIL");

        if (isSpoof) {
          threatCount++;
          const spoofTypeLabel = authData.spoof_type === "EMBEDDED_EMAIL_TRAP" ? "CLOAKED SPOOF"
            : authData.spoof_type === "COUSIN_DOMAIN" ? "LOOKALIKE DOMAIN"
              : authData.spoof_type === "ROLE_IMPERSONATION" ? "ROLE SPOOF"
                : authData.spoof_type === "REPLY_TO_MISMATCH" ? "REPLY DIVERGENCE"
                  : "AUTH FAILED";
          el.featAuthBadge.textContent = `🚨 ${spoofTypeLabel}`;
          el.featAuthBadge.className = "feat-badge mismatch";
          el.featAuthDetails.textContent = authData.details || `Sender failed authentication (DMARC: ${dmarc}, SPF: ${spf}, DKIM: ${dkim}).`;
        } else if (dmarc === "PASS" && spf === "PASS" && dkim === "PASS") {
          el.featAuthBadge.textContent = `✓ AUTHENTICATED`;
          el.featAuthBadge.className = "feat-badge verified";
          el.featAuthDetails.textContent = `DMARC: PASS · SPF: PASS · DKIM: PASS (Alignment: ${authData.alignment_status || "MATCH"}).`;
        } else if (authData.alignment_status === "MISMATCH") {
          warningCount++;
          el.featAuthBadge.textContent = `⚠️ ALIGNMENT MISMATCH`;
          el.featAuthBadge.className = "feat-badge warning";
          el.featAuthDetails.textContent = `Header From domain does not align with MailFrom or DKIM signing identity.`;
        } else {
          el.featAuthBadge.textContent = `UNVERIFIED`;
          el.featAuthBadge.className = "feat-badge neutral";
          el.featAuthDetails.textContent = `SPF: ${spf} · DKIM: ${dkim} · DMARC: ${dmarc}. No strict authentication records published.`;
        }
      } else if (isEmail) {
        el.featAuthBadge.textContent = `UNVERIFIED`;
        el.featAuthBadge.className = "feat-badge neutral";
        el.featAuthDetails.textContent = `Sender domain headers not provided or unverified.`;
      } else {
        el.featAuthBadge.textContent = `N/A (URL SCAN)`;
        el.featAuthBadge.className = "feat-badge neutral";
        el.featAuthDetails.textContent = `Sender authentication verification applies to email messages.`;
      }
    }

    // --- Feature 4: Psychological Coercion & Urgency Radar ---
    if (el.featRadarBadge && el.featRadarDetails) {
      if (radarData && isEmail) {
        const cogLevel = radarData.cognitive_load_level || "LOW";
        const uScore = radarData.urgency_score || 0;
        const aScore = radarData.authority_score || 0;
        const fScore = radarData.financial_score || 0;
        const cScore = radarData.credential_score || 0;

        if (cogLevel === "SEVERE") {
          threatCount++;
          el.featRadarBadge.textContent = `🚨 SEVERE COERCION`;
          el.featRadarBadge.className = "feat-badge mismatch";
        } else if (cogLevel === "HIGH") {
          threatCount++;
          el.featRadarBadge.textContent = `HIGH COERCION`;
          el.featRadarBadge.className = "feat-badge mismatch";
        } else if (cogLevel === "MODERATE") {
          warningCount++;
          el.featRadarBadge.textContent = `MODERATE PRESSURE`;
          el.featRadarBadge.className = "feat-badge warning";
        } else {
          el.featRadarBadge.textContent = `✓ LOW COERCION`;
          el.featRadarBadge.className = "feat-badge verified";
        }
        const tactics = Array.isArray(radarData.detected_tactics) && radarData.detected_tactics.length > 0
          ? `Tactics: ${radarData.detected_tactics.slice(0, 2).join(", ")}`
          : `Pressure: Urg ${uScore}% · Auth ${aScore}% · Fin ${fScore}% · Cred ${cScore}%`;
        el.featRadarDetails.textContent = tactics;
      } else if (isEmail) {
        el.featRadarBadge.textContent = `✓ LOW COERCION`;
        el.featRadarBadge.className = "feat-badge verified";
        el.featRadarDetails.textContent = `No psychological manipulation triggers or urgency traps detected.`;
      } else {
        el.featRadarBadge.textContent = `N/A (URL SCAN)`;
        el.featRadarBadge.className = "feat-badge neutral";
        el.featRadarDetails.textContent = `Psychological pressure radar applies to email text context.`;
      }
    }

    // --- Feature 5: Shortlink & Redirect Chain Unroller ---
    if (el.featRedirectBadge && el.featRedirectDetails) {
      const urls = scanRes.urls_analyzed || [];
      if (urls.length > 0) {
        const redirectedUrls = urls.filter(l => (Array.isArray(l.redirect_chain) && l.redirect_chain.length > 1) || l.is_shortlink || l.is_redirect || (l.final_url && l.final_url !== l.url));
        const hasShortlinks = redirectedUrls.length > 0;
        const hasBadUrl = urls.some(l => (parseFloat(l.risk_score) || 0) >= 0.5);

        if (hasBadUrl) {
          threatCount++;
          el.featRedirectBadge.textContent = `🚨 SUSPICIOUS URLS`;
          el.featRedirectBadge.className = "feat-badge mismatch";
          el.featRedirectDetails.textContent = `${urls.length} link(s) audited. Malicious or deceptive destination detected.`;
        } else if (hasShortlinks) {
          const totalHops = redirectedUrls.reduce((acc, l) => acc + (Array.isArray(l.redirect_chain) ? l.redirect_chain.length : 2), 0);
          el.featRedirectBadge.textContent = `🔗 UNROLLED (${totalHops} HOPS)`;
          el.featRedirectBadge.className = "feat-badge unrolled";
          el.featRedirectDetails.textContent = `Unrolled ${redirectedUrls.length} shortlink/redirect(s) across ${totalHops} hops. SSRF defense active.`;
        } else {
          el.featRedirectBadge.textContent = `✓ CLEAN (${urls.length} LINKS)`;
          el.featRedirectBadge.className = "feat-badge verified";
          el.featRedirectDetails.textContent = `Audited ${urls.length} link(s). Direct destinations verified without evasive redirects.`;
        }
      } else if (isEmail) {
        el.featRedirectBadge.textContent = `NO HYPERLINKS`;
        el.featRedirectBadge.className = "feat-badge verified";
        el.featRedirectDetails.textContent = `No hyperlinks found in this message body.`;
      } else {
        // Standalone URL scan
        const hasRedirects = (Array.isArray(scanRes.redirect_chain) && scanRes.redirect_chain.length > 1) || Boolean(scanRes.is_shortlink || (scanRes.final_url && scanRes.final_url !== scanRes.target));
        if (hasRedirects) {
          const hops = Array.isArray(scanRes.redirect_chain) ? scanRes.redirect_chain.length : 2;
          el.featRedirectBadge.textContent = `🔗 UNROLLED (${hops} HOPS)`;
          el.featRedirectBadge.className = "feat-badge unrolled";
          el.featRedirectDetails.textContent = `Unrolled redirect chain: Landing at ${defangUrl(scanRes.final_url || scanRes.target)}.`;
        } else {
          el.featRedirectBadge.textContent = `✓ DIRECT DESTINATION`;
          el.featRedirectBadge.className = "feat-badge verified";
          el.featRedirectDetails.textContent = `Direct URL destination verified without intermediate redirect cloaking.`;
        }
      }
    }

    // --- Feature 6: Attachment Threat & Double-Extension Inspector ---
    if (el.featAttachmentBadge && el.featAttachmentDetails) {
      const attInfo = attData || scanRes.attachments_analyzed;
      if (attInfo && attInfo.total_attachments > 0) {
        if (attInfo.has_dangerous_attachment) {
          threatCount++;
          const topThreat = (attInfo.attachments || []).find(a => a.risk_score >= 50);
          const threatName = topThreat ? topThreat.threat_type : "THREAT DETECTED";
          el.featAttachmentBadge.textContent = `🚨 ${threatName}`;
          el.featAttachmentBadge.className = "feat-badge mismatch";
          el.featAttachmentDetails.textContent = `🚨 ${attInfo.threat_count} of ${attInfo.total_attachments} file(s) contain double extensions, scripts, or cloaked traps.`;
        } else {
          el.featAttachmentBadge.textContent = `✓ CLEAN (${attInfo.total_attachments} FILES)`;
          el.featAttachmentBadge.className = "feat-badge verified";
          el.featAttachmentDetails.textContent = `Audited ${attInfo.total_attachments} file(s). No double-extension traps, RTLO, or macro payloads.`;
        }
      } else if (isEmail) {
        el.featAttachmentBadge.textContent = `NO ATTACHMENTS`;
        el.featAttachmentBadge.className = "feat-badge verified";
        el.featAttachmentDetails.textContent = `No attached or referenced files detected in this message.`;
      } else {
        el.featAttachmentBadge.textContent = `N/A (URL SCAN)`;
        el.featAttachmentBadge.className = "feat-badge neutral";
        el.featAttachmentDetails.textContent = `Attachment security inspector applies to email attachments and files.`;
      }
    }

    // --- Overall Features Breakdown Status Badge ---
    if (el.featuresSummaryStatusBadge) {
      if (threatCount > 0) {
        el.featuresSummaryStatusBadge.textContent = `🚨 ${threatCount} THREAT${threatCount === 1 ? "" : "S"} FLAGGED`;
        el.featuresSummaryStatusBadge.className = "intel-badge mismatch";
      } else if (warningCount > 0) {
        el.featuresSummaryStatusBadge.textContent = `⚠️ ${warningCount} SUSPICIOUS SIGNAL${warningCount === 1 ? "" : "S"}`;
        el.featuresSummaryStatusBadge.className = "intel-badge warning";
      } else {
        el.featuresSummaryStatusBadge.textContent = `✓ ALL ENGINES CLEAN`;
        el.featuresSummaryStatusBadge.className = "intel-badge verified";
      }
    }
  }

  updateAllFeaturesSummary(res, authPayload, radarPayload, qrPayload, attachmentPayload);

  // Remediation Card
  el.remediationText.textContent = res.recommended_action || "Standard security scrutiny applies.";
  el.remediationCard.className = (level === "critical" || level === "high") ? "remediation-card critical" : "remediation-card";

  // Evidence Findings — use DocumentFragment to minimise reflows
  const findings = res.evidence || [];
  el.evidenceCount.textContent = findings.length;
  el.evidenceList.innerHTML = "";
  if (findings.length === 0) {
    el.evidenceList.innerHTML = `<div class="evidence-item" style="border-left-color:var(--safe-green);"><div class="evidence-text">No threat rules or malicious heuristics triggered.</div></div>`;
  } else {
    const evFrag = document.createDocumentFragment();
    findings.forEach(f => {
      const sev = (f.severity || "MEDIUM").toLowerCase();
      const div = document.createElement("div");
      div.className = `evidence-item ${sev}`;
      div.innerHTML = `
        <div class="evidence-item-top">
          <span class="evidence-rule-id">${f.rule_id || "THREAT_RULE"}</span>
          <span class="evidence-severity ${sev}">${f.severity || "INFO"}</span>
        </div>
        <div class="evidence-text">${escapeHtml(f.evidence || "")}</div>
        ${f.remediation ? `<div class="evidence-remediation">${escapeHtml(f.remediation)}</div>` : ""}`;
      evFrag.appendChild(div);
    });
    el.evidenceList.appendChild(evFrag);
  }

  // Embedded Links Card (Strictly omitted for pure Email Text Inspection per contract)
  const links = res.urls_analyzed || [];
  el.linksCount.textContent = links.length;

  if (links.length > 0) {
    el.linksCard.style.display = "flex";
    el.linksList.innerHTML = "";
    const linkFrag = document.createDocumentFragment();
    links.forEach((l, idx) => {
      const riskScore = parseFloat(l.risk_score) || 0;
      const hasSignals = (l.evidence || []).length > 0;
      const isHigh = riskScore >= 0.5;
      const isMedium = riskScore >= 0.25 && riskScore < 0.5;
      const badgeClass = isHigh ? 'high' : (isMedium || hasSignals ? 'warning' : 'safe');
      const badgeText = isHigh ? `THREAT • ${(riskScore * 100).toFixed(0)}/100`
        : isMedium ? `SUSPICIOUS • ${(riskScore * 100).toFixed(0)}/100`
          : hasSignals ? `SIGNAL • ${(riskScore * 100).toFixed(0)}/100`
            : `SAFE • ${(riskScore * 100).toFixed(0)}/100`;
      const evidenceSummary = hasSignals
        ? l.evidence.slice(0, 3).map((finding) => escapeHtml(finding.evidence || finding.rule_id || "Indicator detected")).join(" · ")
        : "No configured URL threat indicators detected.";

      const isQr = Boolean(l.isFromQrCode || l.is_qr);
      const qrBadgeHtml = isQr
        ? `<span class="badge qr-badge" style="background:#7c3aed; color:#ffffff; font-size:10px; font-weight:700; padding:2px 6px; border-radius:4px; margin-right:6px; flex-shrink:0;">📱 QR</span>`
        : "";

      const hasRedirects = (Array.isArray(l.redirect_chain) && l.redirect_chain.length > 1) || Boolean(l.is_shortlink || l.is_redirect || (l.final_url && l.final_url !== l.url));
      const hopCount = Array.isArray(l.redirect_chain) ? l.redirect_chain.length : (hasRedirects ? 2 : 1);
      const redirectBadgeHtml = hasRedirects
        ? `<span class="badge redirect-badge" style="background:#0284c7; color:#ffffff; font-size:10px; font-weight:700; padding:2px 6px; border-radius:4px; margin-right:6px; flex-shrink:0;">🔗 UNROLLED (${hopCount} hops)</span>`
        : "";
      const landingDestinationHtml = (hasRedirects && l.final_url && l.final_url !== l.url)
        ? `<div class="link-evidence-text" style="color:#38bdf8; font-weight:600; margin-top:2px;">Landing: ${escapeHtml(defangUrl(l.final_url))}</div>`
        : "";

      const div = document.createElement("div");
      div.className = `link-item ${badgeClass}`;
      div.innerHTML = `
        <div class="link-item-top">
          <div style="display:flex; align-items:center; min-width:0; flex:1 1 auto; flex-wrap:wrap; gap:4px;">
            ${qrBadgeHtml}
            ${redirectBadgeHtml}
            <span class="link-defanged" title="${escapeHtml(l.url)}">${escapeHtml(l.defanged || defangUrl(l.url))}</span>
          </div>
          <span class="link-score-badge ${badgeClass}">${badgeText}</span>
        </div>
        ${landingDestinationHtml}
        <div class="link-evidence-text">${l.model_available ? "ONNX + heuristic analysis" : "Heuristic-only analysis; no trained model available"}</div>
        <div class="link-evidence-text">${evidenceSummary}</div>
        <div class="link-feedback-row">
          <span class="link-fb-prompt">Was this URL safe?</span>
          <div class="link-fb-buttons" id="popupLinkFb_${idx}">
            <button class="link-fb-btn safe" data-url="${escapeHtml(l.url)}" data-safe="true" data-idx="${idx}" title="Save this assessment in browser storage">✅ Safe</button>
            <button class="link-fb-btn threat" data-url="${escapeHtml(l.url)}" data-safe="false" data-idx="${idx}" title="Save this assessment in browser storage">❌ Threat</button>
          </div>
        </div>
      `;
      linkFrag.appendChild(div);
    });
    el.linksList.appendChild(linkFrag);

    // Event delegation — one listener on the container instead of N per button
    el.linksList.onclick = async (e) => {
      const btn = e.target.closest(".link-fb-btn");
      if (!btn) return;
      e.preventDefault();
      const url = btn.getAttribute("data-url");
      const isSafe = btn.getAttribute("data-safe") === "true";
      const idx = btn.getAttribute("data-idx");
      const btnBox = el.linksList.querySelector(`#popupLinkFb_${idx}`);
      if (btnBox) btnBox.innerHTML = `<span style="font-size:9.5px;color:var(--text-muted);">Saving locally...</span>`;
      const feedback = await submitTargetFeedback(url, isSafe, "popup_batch_links");
      if (btnBox) btnBox.innerHTML = `<span class="link-fb-confirmed ${isSafe ? "safe" : "threat"}">${escapeHtml(feedbackResultMessage(feedback, isSafe))}</span>`;
    };
  } else {
    el.linksCard.style.display = "none";
  }

  if (el.auditReportBox) el.auditReportBox.textContent = JSON.stringify(res, null, 2);
}

function generateTextReport(res) {
  return `================================================================================
SAFEINBOX AI THREAT INTELLIGENCE ANALYSIS REPORT
Target: ${res.target || res.target_type}
Date: ${new Date().toISOString()}
================================================================================
RISK LEVEL:        ${res.risk_level} (${res.risk_score}/100)
CLAIMED COMPANY:   ${res.claimed_company || res.claimed_brand || "None"}
SUMMARY:           ${res.summary}
RECOMMENDED ACTION: ${res.recommended_action}

FINDINGS & EVIDENCE (${(res.evidence || []).length}):
${(res.evidence || []).map(e => `[${e.severity}] ${e.rule_id}: ${e.evidence}`).join("\n")}

LINKS ANALYZED (${(res.urls_analyzed || []).length}):
${(res.urls_analyzed || []).map(l => ` - ${l.defanged}`).join("\n")}

SafeInbox AI v1.0.0 - Intelligent Email Protection
================================================================================`;
}
