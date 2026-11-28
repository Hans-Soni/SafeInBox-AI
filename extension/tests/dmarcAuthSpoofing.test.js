"use strict";

const test = require("node:test");
const assert = require("node:assert/strict");
const { analyzeEmailText, computeEmailAuthAndSpoofing } = require("../src/utils/textParser.js");

test("Feature 3: DMARC, SPF, and DKIM header parsing and verdict extraction", () => {
  const headers = `
Authentication-Results: mx.google.com;
  dkim=pass header.i=@paypal.com header.s=s1;
  spf=pass (google.com: domain of service@paypal.com designates 173.0.84.1 as permitted sender) smtp.mailfrom=service@paypal.com;
  dmarc=pass (p=REJECT sp=REJECT dis=none) header.from=paypal.com
`;
  const auth = computeEmailAuthAndSpoofing(headers, "PayPal <service@paypal.com>");
  assert.equal(auth.spf_status, "PASS");
  assert.equal(auth.dkim_status, "PASS");
  assert.equal(auth.dmarc_status, "PASS");
  assert.equal(auth.dmarc_policy, "REJECT");
  assert.equal(auth.alignment_status, "ALIGNED");
  assert.equal(auth.spoof_detected, false);
});

test("Feature 3: DMARC failure detection and evidence escalation", () => {
  const headers = `
Authentication-Results: mx.google.com;
  dkim=fail (bad signature) header.i=@chase.com;
  spf=fail (google.com: domain of alert@chase.com does not designate sender IP) smtp.mailfrom=alert@chase.com;
  dmarc=fail (p=REJECT dis=reject) header.from=chase.com
`;
  const result = analyzeEmailText({
    sender: "Chase Alerts <alert@chase.com>",
    subject: "Security Notification",
    raw_headers: headers,
    text: "Please verify your account login."
  });

  assert.equal(result.auth_intelligence.dmarc_status, "FAIL");
  assert.equal(result.auth_intelligence.spf_status, "FAIL");
  assert.equal(result.auth_intelligence.dkim_status, "FAIL");
  assert.ok(result.evidence.some(e => e.rule_id === "RULE_DMARC_AUTHENTICATION_FAILED"));
  assert.ok(result.threat_vectors.includes("SENDER_SPOOFING"));
  assert.ok(result.risk_score >= 60);
});

test("Feature 3: Embedded Email Trap (Display Name Cloaking) detection", () => {
  const senderWithCloakedEmail = '"service@paypal.com" <spammer99@attacker-server.ru>';
  const auth = computeEmailAuthAndSpoofing("", senderWithCloakedEmail);

  assert.equal(auth.spoof_detected, true);
  assert.equal(auth.spoof_type, "EMBEDDED_EMAIL_TRAP");
  assert.ok(auth.details.includes("service@paypal.com"));
  assert.ok(auth.details.includes("attacker-server.ru"));

  const result = analyzeEmailText({
    sender: senderWithCloakedEmail,
    subject: "Account Notice",
    text: "Your account has been restricted."
  });

  assert.ok(result.evidence.some(e => e.rule_id === "RULE_SENDER_EMBEDDED_EMAIL_TRAP"));
  assert.ok(result.threat_vectors.includes("SENDER_SPOOFING"));
  assert.ok(result.risk_score >= 70);
});

test("Feature 3: Brand Cousin Domain and Typosquatting lookalike detection", () => {
  // 1. Typosquatting
  const typoAuth = computeEmailAuthAndSpoofing("", "PayPal Billing <billing@paypa1.com>");
  assert.equal(typoAuth.spoof_detected, true);
  assert.equal(typoAuth.spoof_type, "COUSIN_DOMAIN");
  assert.ok(typoAuth.details.includes("paypa1.com"));

  // 2. Hyphenated lookalike
  const lookalikeAuth = computeEmailAuthAndSpoofing("", "PayPal Support <support@paypal-security-center.com>");
  assert.equal(lookalikeAuth.spoof_detected, true);
  assert.equal(lookalikeAuth.spoof_type, "COUSIN_DOMAIN");

  // 3. Subdomain deception trick
  const subdomAuth = computeEmailAuthAndSpoofing("", "Apple Support <security@apple.com.phishingsite.net>");
  assert.equal(subdomAuth.spoof_detected, true);
  assert.equal(subdomAuth.spoof_type, "COUSIN_DOMAIN");

  const scanResult = analyzeEmailText({
    sender: "PayPal Security <alert@paypal-security-center.com>",
    subject: "Action Required",
    text: "Verify your identity immediately."
  });
  assert.ok(scanResult.evidence.some(e => e.rule_id === "RULE_SENDER_COUSIN_DOMAIN_LOOKALIKE"));
  assert.ok(scanResult.threat_vectors.includes("SENDER_SPOOFING"));
});

test("Feature 3: Executive/Role Impersonation on public freemail", () => {
  const roleAuth = computeEmailAuthAndSpoofing("", "Chief Executive Officer <ceo.internal@gmail.com>");
  assert.equal(roleAuth.spoof_detected, true);
  assert.equal(roleAuth.spoof_type, "ROLE_IMPERSONATION");
  assert.ok(roleAuth.details.includes("Chief Executive Officer"));

  const result = analyzeEmailText({
    sender: "IT Helpdesk Support <helpdesk.staff@gmail.com>",
    subject: "Urgent Password Reset",
    text: "Please send your current credentials."
  });
  assert.ok(result.evidence.some(e => e.rule_id === "RULE_SENDER_ROLE_IMPERSONATION"));
  assert.ok(result.threat_vectors.includes("SENDER_SPOOFING"));
});

test("Feature 3: Reply-To Domain Divergence Mismatch", () => {
  const replyMismatchAuth = computeEmailAuthAndSpoofing(
    "",
    "Netflix Billing <billing@netflix.com>",
    "phisher.redirect@gmail.com"
  );
  assert.equal(replyMismatchAuth.spoof_detected, true);
  assert.equal(replyMismatchAuth.spoof_type, "REPLY_TO_MISMATCH");
  assert.ok(replyMismatchAuth.details.includes("netflix.com"));
  assert.ok(replyMismatchAuth.details.includes("gmail.com"));

  const result = analyzeEmailText({
    sender: "Netflix Support <support@netflix.com>",
    reply_to: "scam.target@yahoo.com",
    subject: "Membership update",
    text: "Please update your billing information."
  });
  assert.ok(result.evidence.some(e => e.rule_id === "RULE_REPLY_TO_DOMAIN_MISMATCH"));
  assert.ok(result.threat_vectors.includes("SENDER_SPOOFING"));
});

test("Feature 3: Benign authentic email produces verified authentication and zero spoof findings", () => {
  const headers = `
Authentication-Results: mx.google.com;
  dkim=pass header.i=@google.com;
  spf=pass smtp.mailfrom=notifications@google.com;
  dmarc=pass (p=REJECT) header.from=google.com
`;
  const result = analyzeEmailText({
    sender: "Google Calendar <calendar-notification@google.com>",
    subject: "Upcoming Team Sync",
    raw_headers: headers,
    text: "Your meeting begins at 10:00 AM."
  });

  assert.equal(result.auth_intelligence.dmarc_status, "PASS");
  assert.equal(result.auth_intelligence.spf_status, "PASS");
  assert.equal(result.auth_intelligence.dkim_status, "PASS");
  assert.equal(result.auth_intelligence.alignment_status, "ALIGNED");
  assert.equal(result.auth_intelligence.spoof_detected, false);
  assert.equal(result.threat_vectors.includes("SENDER_SPOOFING"), false);
  assert.ok(result.risk_score <= 15);
});
