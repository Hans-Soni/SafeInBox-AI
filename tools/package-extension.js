"use strict";

/**
 * Validates extension/manifest.json and packages the Chrome / Edge / Brave
 * browser extension into dist/safeinbox-ai-extension-v<version>.zip,
 * excluding test suites and OS metadata.
 */

const fs = require("node:fs");
const path = require("node:path");
const { execFileSync } = require("node:child_process");

const root = path.resolve(__dirname, "..");
const extDir = path.join(root, "extension");
const manifestPath = path.join(extDir, "manifest.json");
const distDir = path.join(root, "dist");

if (!fs.existsSync(manifestPath)) {
  throw new Error("extension/manifest.json not found.");
}

const manifest = JSON.parse(fs.readFileSync(manifestPath, "utf8"));
if (manifest.manifest_version !== 3) {
  throw new Error(`Expected manifest_version 3, got ${manifest.manifest_version}`);
}

// Validate declared runtime file paths exist
const requiredPaths = [];
if (manifest.background && manifest.background.service_worker) {
  requiredPaths.push(manifest.background.service_worker);
}
if (manifest.side_panel && manifest.side_panel.default_path) {
  requiredPaths.push(manifest.side_panel.default_path);
}
if (manifest.icons) {
  requiredPaths.push(...Object.values(manifest.icons));
}
for (const cs of manifest.content_scripts || []) {
  if (cs.js) requiredPaths.push(...cs.js);
  if (cs.css) requiredPaths.push(...cs.css);
}

for (const rel of requiredPaths) {
  const full = path.join(extDir, rel);
  if (!fs.existsSync(full)) {
    throw new Error(`Missing file referenced in manifest.json: ${rel}`);
  }
}

fs.mkdirSync(distDir, { recursive: true });
const outZip = path.join(distDir, `safeinbox-ai-extension-v${manifest.version || "1.0.0"}.zip`);
if (fs.existsSync(outZip)) {
  fs.unlinkSync(outZip);
}

// Stage clean copy without tests/ or OS junk, then zip
const stageDir = path.join(distDir, "_stage");
fs.rmSync(stageDir, { recursive: true, force: true });
fs.mkdirSync(stageDir, { recursive: true });

function copyClean(src, dst) {
  const entries = fs.readdirSync(src, { withFileTypes: true });
  for (const entry of entries) {
    if (
      entry.name === "tests" ||
      entry.name === ".DS_Store" ||
      entry.name === "Thumbs.db" ||
      entry.name.endsWith(".zip") ||
      entry.name.endsWith(".md")
    ) {
      continue;
    }
    const s = path.join(src, entry.name);
    const d = path.join(dst, entry.name);
    if (entry.isDirectory()) {
      fs.mkdirSync(d, { recursive: true });
      copyClean(s, d);
    } else {
      fs.copyFileSync(s, d);
    }
  }
}

copyClean(extDir, stageDir);

if (process.platform === "win32") {
  execFileSync(
    "powershell",
    [
      "-NoProfile",
      "-Command",
      `Add-Type -AssemblyName System.IO.Compression.FileSystem; [System.IO.Compression.ZipFile]::CreateFromDirectory('${stageDir.replace(/'/g, "''")}', '${outZip.replace(/'/g, "''")}', [System.IO.Compression.CompressionLevel]::Optimal, $false)`
    ],
    { stdio: "inherit" }
  );
} else {
  execFileSync("zip", ["-r", "-9", outZip, "."], { cwd: stageDir, stdio: "inherit" });
}

fs.rmSync(stageDir, { recursive: true, force: true });

const bytes = fs.statSync(outZip).size;
const mb = (bytes / (1024 * 1024)).toFixed(2);
console.log(`\nBuilt store package: ${outZip}`);
console.log(`Compressed size: ${mb} MB (${bytes} bytes)`);
console.log(`- Chrome Web Store / Brave limit (128 MB): ${bytes <= 128 * 1024 * 1024 ? "OK" : "EXCEEDS"}`);
console.log(`- Microsoft Edge Add-ons limit (50 MB):    ${bytes <= 50 * 1024 * 1024 ? "OK" : "EXCEEDS (trim unused .wasm files in vendor/)"}`);
