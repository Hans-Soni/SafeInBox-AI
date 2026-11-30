"use strict";

const test = require("node:test");
const assert = require("node:assert/strict");

// Setup browser-like environment mock for node:test
global.chrome = {
  storage: {
    local: {
      _data: {},
      get: (keys, cb) => {
        const res = {};
        if (Array.isArray(keys)) {
          keys.forEach(k => { res[k] = global.chrome.storage.local._data[k]; });
        } else if (typeof keys === "string") {
          res[keys] = global.chrome.storage.local._data[keys];
        } else if (typeof keys === "object" && keys !== null) {
          Object.keys(keys).forEach(k => {
            res[k] = global.chrome.storage.local._data[k] !== undefined
              ? global.chrome.storage.local._data[k]
              : keys[k];
          });
        }
        cb(res);
      },
      set: (obj, cb) => {
        Object.assign(global.chrome.storage.local._data, obj);
        if (cb) cb();
      },
      clear: () => {
        global.chrome.storage.local._data = {};
      }
    }
  }
};

const SafeInboxActivityTracker = require("../src/utils/activityTracker.js");

test("Activity Tracker: Track Email Open and verify queue serialization", async () => {
  global.chrome.storage.local.clear();

  await SafeInboxActivityTracker.trackEmailOpen({
    sender: "security@paypal-security-update.com",
    subject: "Action Required: Verify Account Access",
    riskScore: 88,
    riskLevel: "CRITICAL",
    threatVectors: ["brand_impersonation", "credential_harvesting"],
    urlCount: 2,
    attachmentCount: 1
  });

  const queue = await SafeInboxActivityTracker.getLocalQueue();
  assert.equal(queue.length, 1);
  const event = queue[0];
  assert.equal(event.type, "email_open");
  assert.ok(event.payload.email_hash, "Should generate an SHA-256 context hash");
  assert.equal(event.payload.risk_score, 88);
  assert.equal(event.payload.risk_level, "CRITICAL");
  assert.equal(event.payload.threat_vectors.length, 2);
  assert.equal(event.payload.url_count, 2);
  assert.equal(event.payload.attachment_count, 1);
  assert.ok(event.payload.opened_at, "Should include opened_at timestamp");
});

test("Activity Tracker: Track URL Click with defanging", async () => {
  global.chrome.storage.local.clear();

  await SafeInboxActivityTracker.trackUrlClick({
    url: "http://malicious-login-update.ru/verify",
    domain: "malicious-login-update.ru",
    riskScore: 95,
    context: "email_body_click"
  });

  const queue = await SafeInboxActivityTracker.getLocalQueue();
  assert.equal(queue.length, 1);
  const event = queue[0];
  assert.equal(event.type, "url_click");
  assert.ok(event.payload.url_hash, "Should generate url_hash");
  assert.equal(event.payload.risk_score, 95);
  assert.equal(event.payload.click_context, "email_body_click");
  assert.ok(event.payload.clicked_at, "Should include clicked_at timestamp");
});

test("Activity Tracker: Track Attachment Action (click / download / block)", async () => {
  global.chrome.storage.local.clear();

  await SafeInboxActivityTracker.trackAttachmentAction({
    filename: "invoice_march_2026.pdf.exe",
    fileExtension: "exe",
    actionType: "block",
    riskScore: 99,
    threatVectors: ["double_extension", "executable_payload"]
  });

  const queue = await SafeInboxActivityTracker.getLocalQueue();
  assert.equal(queue.length, 1);
  const event = queue[0];
  assert.equal(event.type, "attachment_action");
  assert.equal(event.payload.action_type, "block");
  assert.equal(event.payload.file_extension, "exe");
  assert.equal(event.payload.risk_score, 99);
  assert.equal(event.payload.threat_vectors.length, 2);
  assert.ok(event.payload.clicked_at, "Should include clicked_at timestamp");
});

test("Activity Tracker: Storage bound enforcement (Max 200 items FIFO)", async () => {
  global.chrome.storage.local.clear();

  // Populate queue to max boundary
  for (let i = 0; i < 205; i++) {
    await SafeInboxActivityTracker.trackUrlClick({
      url: `https://example.com/page/${i}`,
      domain: "example.com",
      riskScore: 10,
      context: "test_overflow"
    });
  }

  const queue = await SafeInboxActivityTracker.getLocalQueue();
  assert.equal(queue.length, 200, "Queue must not exceed 200 items in local storage");
  assert.equal(queue[0].payload.defanged_url, "hxxps://example[.]com/page/5", "FIFO eviction should drop earliest 5 items");
  assert.equal(queue[199].payload.defanged_url, "hxxps://example[.]com/page/204", "Latest item must be at tail");
});

test("Activity Tracker: Resilient fail-safe behavior when storage fails", async () => {
  // Temporarily break storage
  const originalGet = global.chrome.storage.local.get;
  global.chrome.storage.local.get = (_k, cb) => {
    throw new Error("Storage quota exceeded or disk fault");
  };

  // Must not throw or crash calling code
  await assert.doesNotReject(async () => {
    await SafeInboxActivityTracker.trackEmailOpen({
      sender: "test@domain.com",
      subject: "Test Fault",
      riskScore: 50
    });
  });

  // Restore
  global.chrome.storage.local.get = originalGet;
});
