"use strict";

const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const vm = require("node:vm");

const contentScriptPath = path.resolve("extension/src/content/contentScript.js");
const contentScriptSource = fs.readFileSync(contentScriptPath, "utf8");
const sidepanelHtmlPath = path.resolve("extension/sidepanel.html");
const sidepanelHtml = fs.readFileSync(sidepanelHtmlPath, "utf8");

test("15-Day Security Digest: sidepanel HTML contains panel, actions, and preview modal", () => {
  assert.ok(sidepanelHtml.includes('id="digestPanel"'), "Must contain #digestPanel");
  assert.ok(sidepanelHtml.includes('id="digestHeader"'), "Must contain #digestHeader");
  assert.ok(sidepanelHtml.includes('id="digestBody"'), "Must contain #digestBody");
  assert.ok(sidepanelHtml.includes('id="digestUserEmail"'), "Must contain #digestUserEmail");
  assert.ok(sidepanelHtml.includes('id="digestTimeSlab"'), "Must contain #digestTimeSlab");
  assert.ok(sidepanelHtml.includes('id="digestRecordsCount"'), "Must contain #digestRecordsCount");
  assert.ok(sidepanelHtml.includes('id="btnSendDigestNow"'), "Must contain #btnSendDigestNow");
  assert.ok(sidepanelHtml.includes('id="btnPreviewDigest"'), "Must contain #btnPreviewDigest");
  assert.ok(sidepanelHtml.includes('id="digestPreviewModal"'), "Must contain #digestPreviewModal");
  assert.ok(sidepanelHtml.includes('id="digestPreviewIframe"'), "Must contain #digestPreviewIframe");
});

test("15-Day Security Digest: contentScript records sender, receiver, time-slab, and ML score", async () => {
  const stored = {};
  const context = {
    document: { readyState: "loading", addEventListener() { } },
    window: { location: { hostname: "mail.google.com" } },
    MutationObserver: class { observe() { } },
    chrome: {
      runtime: { onMessage: { addListener() { } } },
      storage: {
        local: {
          get(keys, cb) {
            cb(Object.fromEntries(keys.filter(k => Object.hasOwn(stored, k)).map(k => [k, stored[k]])));
          },
          set(items, cb) {
            Object.assign(stored, items);
            if (cb) cb();
          }
        }
      }
    },
    URL, Map, Set, Math, Date, console
  };

  vm.createContext(context);
  vm.runInContext(contentScriptSource, context);

  // 1. Record an email audit
  const emailData = {
    senderName: "Security Desk",
    senderEmail: "alerts@corp-bank.com",
    receiverEmail: "employee@company.com",
    subject: "Action Required: Verify Account"
  };
  const emailVerdict = {
    risk_score: 85,
    threat_vectors: ["ARTIFICIAL_URGENCY", "CREDENTIAL_HARVESTING"]
  };
  const avgUrlRisk = 90;
  const compositeRisk = 88;
  const compLevel = "CRITICAL";

  await context.record15DayEmailAudit(emailData, emailVerdict, avgUrlRisk, compositeRisk, compLevel);

  const records = stored.safeinbox_15day_email_records;
  assert.ok(Array.isArray(records), "Records should be an array");
  assert.equal(records.length, 1);
  assert.equal(records[0].sender, "Security Desk <alerts@corp-bank.com>");
  assert.equal(records[0].receiver, "employee@company.com");
  assert.equal(records[0].subject, "Action Required: Verify Account");
  assert.equal(records[0].composite_risk, 88);
  assert.equal(records[0].risk_level, "CRITICAL");
  assert.equal(records[0].text_threat_score, 85);
  assert.equal(records[0].url_threat_score, 90);
  assert.deepEqual(records[0].threat_vectors, ["ARTIFICIAL_URGENCY", "CREDENTIAL_HARVESTING"]);
  assert.ok(records[0].time_slab.includes(" to "));
  assert.equal(records[0].clicked_urls.length, 0);

  // 2. Click a link in that email
  await context.recordWebmailUrlClick({
    url: "https://corp-bank.com.scam-verify.net/login",
    emailSubject: "Action Required: Verify Account",
    sender: "Security Desk <alerts@corp-bank.com>",
    riskScore: 95,
    riskLevel: "CRITICAL",
    proceeded: false,
    source: "flagged_email_link"
  });

  // Verify the clicked URL is appended directly to the matching email record
  const updatedRecords = stored.safeinbox_15day_email_records;
  assert.equal(updatedRecords.length, 1);
  assert.equal(updatedRecords[0].clicked_urls.length, 1);
  assert.equal(updatedRecords[0].clicked_urls[0].url, "https://corp-bank.com.scam-verify.net/login");
  assert.equal(updatedRecords[0].clicked_urls[0].defanged, "hxxps://corp-bank[.]com[.]scam-verify[.]net/login");
  assert.equal(updatedRecords[0].clicked_urls[0].risk_score, 95);
  assert.equal(updatedRecords[0].clicked_urls[0].risk_level, "CRITICAL");
  assert.ok(updatedRecords[0].clicked_urls[0].timestamp);

  // 3. FIFO bounding to 500 items
  for (let i = 0; i < 510; i++) {
    await context.record15DayEmailAudit(
      {
        senderName: `Sender ${i}`,
        senderEmail: `sender${i}@example.com`,
        receiverEmail: "employee@company.com",
        subject: `Distinct Subject ${i}`
      },
      { risk_score: 10, threat_vectors: [] },
      0, 5, "SAFE"
    );
  }
  assert.equal(stored.safeinbox_15day_email_records.length, 500, "Must be bounded to 500 records max");
});

test("15-Day Security Digest: HTML generator produces all required fields", () => {
  const swPath = path.resolve("extension/src/background/serviceWorker.js");
  const swSource = fs.readFileSync(swPath, "utf8");

  function createEvent() {
    return { addListener() { }, dispatch() { } };
  }

  const context = {
    self: {},
    importScripts() { },
    chrome: {
      sidePanel: { setPanelBehavior() { return Promise.resolve(); } },
      alarms: { get(name, cb) { if (cb) cb(null); }, create() { }, onAlarm: createEvent() },
      runtime: {
        onInstalled: createEvent(),
        onMessage: createEvent(),
        onConnect: createEvent()
      },
      contextMenus: { removeAll(cb) { cb(); }, create() { }, onClicked: createEvent() },
      storage: {
        local: { get() { }, set() { } },
        session: { get() { return Promise.resolve({}); }, set() { return Promise.resolve(); } }
      }
    },
    Map, Set, URL, Math, Date, console
  };

  vm.createContext(context);
  vm.runInContext(swSource, context);

  const sampleRecords = [
    {
      id: "rec_1",
      sender: "Financial Dept <billing@fake-bank.org>",
      receiver: "target.user@domain.com",
      subject: "Overdue Invoice Notice",
      timestamp: 1730500000000,
      date_iso: "2026-11-01T10:00:00Z",
      time_slab: "2026-10-18 to 2026-11-02",
      composite_risk: 82,
      risk_level: "HIGH",
      text_threat_score: 85,
      url_threat_score: 79,
      threat_vectors: ["FINANCIAL_SCAM"],
      clicked_urls: [
        {
          url: "http://fake-bank.org/pay.php",
          defanged: "hxxp://fake-bank[.]org/pay[.]php",
          risk_score: 90,
          risk_level: "HIGH",
          timestamp: "2026-11-01T10:05:00Z"
        }
      ]
    }
  ];

  const sampleAttachments = [
    {
      filename: "invoice[.]pdf[.]exe",
      action_type: "scanned",
      risk_score: 95,
      risk_level: "CRITICAL",
      threat_vectors: ["DOUBLE_EXTENSION_TRAP"],
      clicked_at: "2026-11-01T10:05:00Z"
    },
    {
      filename: "report[.]pdf",
      action_type: "downloaded",
      risk_score: 5,
      risk_level: "SAFE",
      threat_vectors: [],
      clicked_at: "2026-11-01T10:06:00Z"
    }
  ];

  const html = context.generateLocalDigestHtml(
    "target.user@domain.com",
    "Target User",
    "2026-10-18",
    "2026-11-02",
    sampleRecords,
    [],
    null,
    sampleAttachments
  );

  assert.ok(html.includes("target.user@domain.com"), "Must contain user email");
  assert.ok(html.includes("Target User"), "Must contain user name");
  assert.ok(html.includes("billing@fake-bank.org"), "Must contain sender");
  assert.ok(html.includes("target.user@domain.com"), "Must contain receiver");
  assert.ok(html.includes("2026-10-18"), "Must contain period start");
  assert.ok(html.includes("2026-11-02"), "Must contain period end");
  assert.ok(html.includes("ML Score: 82/100 (HIGH)"), "Must contain ML composite score");
  assert.ok(html.includes("Text Threat: <strong style=\"color:#f8fafc;\">85%</strong>"), "Must contain text score");
  assert.ok(html.includes("URL Threat: <strong style=\"color:#f8fafc;\">79%</strong>"), "Must contain url score");
  assert.ok(html.includes("hxxp://fake-bank[.]org/pay[.]php"), "Must contain defanged clicked URL");
  assert.ok(html.includes("Risk: 90/100"), "Must contain click risk score");
  assert.ok(html.includes("FINANCIAL_SCAM"), "Must contain threat vector");
  assert.ok(html.includes("Index ID:"), "Must contain Index ID in user info bar");
  assert.ok(html.includes("SAFE-IDX-"), "Must contain SAFE-IDX- prefix in user info bar");
  assert.ok(html.includes("15-Day Attachment Scans, Opens &amp; Downloads (2)"), "Must render attachment audit section");
  assert.ok(html.includes("invoice[.]pdf[.]exe"), "Must render scanned attachment filename");
  assert.ok(html.includes("SCANNED &bull; Safety: 5/100 (Risk: 95/100)"), "Must render attachment action, safety score, and risk score");
  assert.ok(html.includes("DOWNLOADED &bull; Safety: 95/100 (Risk: 5/100)"), "Must render downloaded attachment action and safety score");
});

test("Mail URL Click History: records ALL URLs (safe or threat) and unwraps redirects", async () => {
  const stored = {};
  const context = {
    document: { readyState: "loading", addEventListener() { } },
    window: { location: { hostname: "mail.google.com" } },
    MutationObserver: class { observe() { } },
    chrome: {
      runtime: { onMessage: { addListener() { } } },
      storage: {
        local: {
          get(keys, cb) {
            cb(Object.fromEntries(keys.filter(k => Object.hasOwn(stored, k)).map(k => [k, stored[k]])));
          },
          set(items, cb) {
            Object.assign(stored, items);
            if (cb) cb();
          }
        }
      }
    },
    URL, Map, Set, Math, Date, console
  };

  vm.createContext(context);
  vm.runInContext(contentScriptSource, context);

  // 1. Verify unwrapWebmailRedirectUrl helper
  const googleWrapped = "https://www.google.com/url?q=https%3A%2F%2Fgithub.com%2Ftrending&sa=D&source=docs";
  const outlookWrapped = "https://nam12.safelinks.protection.outlook.com/?url=https%3A%2F%2Fwikipedia.org%2Fwiki%2FMain_Page&data=05";
  const directUrl = "https://safe-domain.org/docs";

  assert.equal(context.unwrapWebmailRedirectUrl(googleWrapped), "https://github.com/trending");
  assert.equal(context.unwrapWebmailRedirectUrl(outlookWrapped), "https://wikipedia.org/wiki/Main_Page");
  assert.equal(context.unwrapWebmailRedirectUrl(directUrl), "https://safe-domain.org/docs");

  // 2. Record a SAFE URL click
  await context.recordWebmailUrlClick({
    url: context.unwrapWebmailRedirectUrl(googleWrapped),
    emailSubject: "Weekly GitHub Digest",
    sender: "notifications@github.com",
    riskScore: 0,
    riskLevel: "SAFE",
    proceeded: true,
    source: "email_body_link"
  });

  // 3. Record a THREAT URL click
  await context.recordWebmailUrlClick({
    url: "https://evil-phish.biz/steal-creds",
    emailSubject: "Urgent: Password Expiring",
    sender: "admin@evil-phish.biz",
    riskScore: 92,
    riskLevel: "HIGH",
    proceeded: false,
    source: "flagged_email_link"
  });

  // 4. Verify webmail_url_clicks store has BOTH entries
  const clicks = stored.webmail_url_clicks;
  assert.ok(Array.isArray(clicks), "webmail_url_clicks should be an array");
  assert.equal(clicks.length, 2, "Both safe and threat clicks must be recorded");

  // First click (Safe)
  assert.equal(clicks[0].url, "https://github.com/trending");
  assert.equal(clicks[0].defanged, "hxxps://github[.]com/trending");
  assert.equal(clicks[0].risk_score, 0);
  assert.equal(clicks[0].risk_level, "SAFE");
  assert.equal(clicks[0].proceeded, true);

  // Second click (Threat)
  assert.equal(clicks[1].url, "https://evil-phish.biz/steal-creds");
  assert.equal(clicks[1].defanged, "hxxps://evil-phish[.]biz/steal-creds");
  assert.equal(clicks[1].risk_score, 92);
  assert.equal(clicks[1].risk_level, "HIGH");
  assert.equal(clicks[1].proceeded, false);
});

test("recordBrowserDownload saves safety_score, timestamp, and transfers 15-day emails, URLs, and attachments", async () => {
  const swPath = path.join(__dirname, "../src/background/serviceWorker.js");
  const swSource = fs.readFileSync(swPath, "utf8");
  const SafeInboxAttachmentAnalyzer = require("../src/utils/attachmentAnalyzer.js");

  const now = Date.now();
  const stored = {
    safeinbox_auth: { user: { email: "analyst@example.com", name: "Analyst", index_id: "idx-1" }, token: "tok-1" },
    safeinbox_backend_url: "https://api.example.com",
    safeinbox_15day_email_records: [
      { sender: "billing@example.com", subject: "Monthly Invoice", composite_risk: 10, risk_level: "SAFE", timestamp: now - 1000 }
    ],
    webmail_url_clicks: [
      { url: "https://example.com/invoice", defanged: "hxxps://example[.]com/invoice", risk_score: 5, risk_level: "SAFE", timestamp: new Date(now - 1000).toISOString(), proceeded: true }
    ]
  };

  let downloadListener = null;
  let capturedDigestBody = null;

  const context = {
    importScripts: () => { },
    SafeInboxAttachmentAnalyzer,
    URL, Map, Set, Math, Date, console, Promise,
    setTimeout, clearTimeout,
    fetch: async (url, opts) => {
      if (String(url).includes("/api/v1/digest/send")) {
        capturedDigestBody = JSON.parse(opts.body);
        return { ok: true, json: async () => ({ status: "sent", html: "<html/>", purged_records: 0 }) };
      }
      return { ok: true, json: async () => ({}) };
    },
    chrome: {
      runtime: {
        onInstalled: { addListener() { } },
        onConnect: { addListener() { } },
        onMessage: { addListener() { } },
        getURL: (p) => `chrome-extension://test/${p}`
      },
      contextMenus: { removeAll() { }, create() { }, onClicked: { addListener() { } } },
      tabs: { onRemoved: { addListener() { } }, onUpdated: { addListener() { } }, query(_, cb) { cb([]); } },
      alarms: { get(_, cb) { cb(null); }, create() { }, onAlarm: { addListener() { } } },
      sidePanel: { setPanelBehavior: async () => { } },
      downloads: {
        onCreated: {
          addListener(fn) {
            downloadListener = fn;
          }
        }
      },
      storage: {
        local: {
          get(keys, cb) {
            const out = {};
            const arr = Array.isArray(keys) ? keys : [keys];
            arr.forEach((k) => {
              if (Object.hasOwn(stored, k)) out[k] = stored[k];
            });
            if (cb) cb(out);
            return Promise.resolve(out);
          },
          set(items, cb) {
            Object.assign(stored, items);
            if (cb) cb();
            return Promise.resolve();
          }
        }
      }
    }
  };

  vm.createContext(context);
  vm.runInContext(swSource, context);

  assert.equal(typeof downloadListener, "function", "chrome.downloads.onCreated listener must be registered");

  const entry = await context.recordBrowserDownload({
    filename: "C:\\Users\\Test\\Downloads\\invoice.pdf.exe",
    url: "https://files.example.com/invoice.pdf.exe",
    fileSize: 4096,
    mime: "application/octet-stream",
    startTime: new Date(now).toISOString()
  });

  assert.ok(entry, "recordBrowserDownload must return saved entry");
  assert.equal(entry.action_type, "downloaded");
  assert.ok(entry.risk_score >= 80, "double-extension .pdf.exe must have high risk score");
  assert.equal(entry.safety_score, 100 - entry.risk_score);
  assert.equal(typeof entry.timestamp, "number");
  assert.ok(Array.isArray(stored.safeinbox_attachment_actions) && stored.safeinbox_attachment_actions.length === 1);

  const res = await context.dispatch15DayDigestNow({ force: true, targetEmail: "analyst@example.com", seniorEmail: "senior@example.com" });
  assert.equal(res.success, true);
  assert.equal(res.senior_email, "senior@example.com");
  assert.ok(capturedDigestBody, "15-day digest transfer must POST collected payload");
  assert.equal(capturedDigestBody.senior_email, "senior@example.com");
  assert.equal(capturedDigestBody.records.length, 1, "15-day email records transferred");
  assert.equal(capturedDigestBody.url_clicks.length, 1, "15-day URL clicks transferred");
  assert.equal(capturedDigestBody.attachment_actions.length, 1, "15-day attachment downloads transferred");
  assert.equal(capturedDigestBody.attachment_actions[0].safety_score, entry.safety_score);
  assert.equal(capturedDigestBody.attachment_actions[0].timestamp, entry.timestamp);
});

