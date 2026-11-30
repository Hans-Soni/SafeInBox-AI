const test = require("node:test");
const assert = require("node:assert/strict");

const {
  analyzeAttachmentFilename,
  analyzeEmailAttachments,
  defangFilename,
  extractAttachmentMentionsFromBody
} = require("../src/utils/attachmentAnalyzer.js");

test("Feature 6: Double-extension traps are flagged as critical threats", () => {
  const samples = [
    "Invoice_2026.pdf.exe",
    "Payroll_Slip.docx.vbs",
    "Scan_Document.jpg.scr",
    "Monthly_Report.xlsx.js",
    "Receipt.txt.bat",
    "Statement.pdf          .exe"  // whitespace padding trap
  ];

  for (const filename of samples) {
    const res = analyzeAttachmentFilename(filename);
    assert.equal(res.threat_type, "DOUBLE_EXTENSION", `Expected DOUBLE_EXTENSION for ${filename}`);
    assert.equal(res.risk_level, "CRITICAL");
    assert.ok(res.risk_score >= 90, `Expected risk_score >= 90, got ${res.risk_score}`);
    assert.ok(res.details.includes("Double-extension trap detected"));
  }
});

test("Feature 6: Direct executable and script payloads are flagged with high severity", () => {
  const executables = ["malware.exe", "screen.scr", "installer.msi", "cmd.bat"];
  for (const f of executables) {
    const res = analyzeAttachmentFilename(f);
    assert.equal(res.threat_type, "EXECUTABLE_PAYLOAD");
    assert.equal(res.risk_level, "CRITICAL");
    assert.ok(res.risk_score >= 88);
  }

  const scripts = ["launcher.vbs", "exploit.ps1", "loader.js", "agent.hta"];
  for (const f of scripts) {
    const res = analyzeAttachmentFilename(f);
    assert.equal(res.threat_type, "SCRIPT_PAYLOAD");
    assert.equal(res.risk_level, "CRITICAL");
    assert.ok(res.risk_score >= 85);
  }
});

test("Feature 6: Right-to-Left Override (RTLO) Unicode cloaking is caught and defanged", () => {
  // RTLO character: \u202E visually flips fdp.exe into exe.pdf
  const cloaked = "Financial_Report\u202Efdp.exe";
  const res = analyzeAttachmentFilename(cloaked);
  assert.equal(res.threat_type, "RTLO_CLOAKING");
  assert.equal(res.risk_level, "CRITICAL");
  assert.equal(res.risk_score, 95);
  assert.ok(res.defanged_name.includes("[RTLO]"));
  assert.ok(res.details.includes("Right-to-Left Override"));
});

test("Feature 6: Zero-width space tampering is detected", () => {
  const zeroWidthName = "Urgent_Invoice\u200B.exe";
  const res = analyzeAttachmentFilename(zeroWidthName);
  assert.ok(res.risk_score >= 85);
  assert.ok(["ZERO_WIDTH_CLOAKING", "EXECUTABLE_PAYLOAD"].includes(res.threat_type));
  assert.ok(res.defanged_name.includes("[ZW]") || res.defanged_name.includes("[.]exe"));
});

test("Feature 6: Container disk images and macro-enabled documents are flagged", () => {
  const containers = ["firmware.iso", "drive.img", "virtual.vhd"];
  for (const f of containers) {
    const res = analyzeAttachmentFilename(f);
    assert.equal(res.threat_type, "CONTAINER_DISK_IMAGE");
    assert.equal(res.risk_level, "HIGH");
    assert.equal(res.risk_score, 78);
  }

  const macros = ["Invoice.docm", "Financials.xlsm", "Presentation.pptm"];
  for (const f of macros) {
    const res = analyzeAttachmentFilename(f);
    assert.equal(res.threat_type, "MACRO_ENABLED");
    assert.equal(res.risk_level, "HIGH");
    assert.equal(res.risk_score, 75);
  }
});

test("Feature 6: Evasive password-protected archives vs benign archives", () => {
  const emailWithPass = "Please find the confidential archive. Password: secret123# to unzip.";
  const resWithPass = analyzeAttachmentFilename("confidential_data.zip", emailWithPass);
  assert.equal(resWithPass.threat_type, "PASSWORD_PROTECTED_ARCHIVE");
  assert.equal(resWithPass.risk_level, "HIGH");
  assert.equal(resWithPass.risk_score, 68);

  const emailWithoutPass = "Here is the project archive we created yesterday.";
  const resNoPass = analyzeAttachmentFilename("project_files.zip", emailWithoutPass);
  assert.equal(resNoPass.threat_type, "ARCHIVE_CONTAINER");
  assert.equal(resNoPass.risk_level, "LOW");
  assert.equal(resNoPass.risk_score, 25);
});

test("Feature 6: Aggregated email attachment auditing and body mention fallback", () => {
  // Explicit attachments list
  const summary = analyzeEmailAttachments(["Contract.pdf", "Invoice.pdf.exe"], "Thank you.");
  assert.equal(summary.total_attachments, 2);
  assert.equal(summary.threat_count, 1);
  assert.equal(summary.has_dangerous_attachment, true);
  assert.equal(summary.max_attachment_risk, 92);

  // Body mention extraction fallback
  const bodyText = "Hello team, please see attached: Urgent_Wire_Transfer.docm and confirm receipt.";
  const summaryFromText = analyzeEmailAttachments([], bodyText);
  assert.equal(summaryFromText.total_attachments, 1);
  assert.equal(summaryFromText.has_dangerous_attachment, true);
  assert.equal(summaryFromText.attachments[0].filename, "Urgent_Wire_Transfer.docm");
  assert.equal(summaryFromText.attachments[0].threat_type, "MACRO_ENABLED");
});
