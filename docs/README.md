# 🌐 `docs/` — Public Website, Manual Setup, SEO & Technical Docs

Serves the public GitHub Pages site at **[hans-soni.github.io/SafeInBox-AI](https://hans-soni.github.io/SafeInBox-AI/)**, including the manual installation guide, direct `.zip` download, Microsoft Edge Add-ons store link, privacy policy, crawler/LLM discovery files, and architecture documentation.

## 📄 Files & Subfolders
| File / Folder | Purpose |
| :--- | :--- |
| `index.html` | Public Welcome, Feature Overview, Microsoft Edge Add-ons CTA, Manual Chrome/Edge/Brave Setup Guide, and Schema.org `SoftwareApplication` metadata. |
| `privacy.html` | Public Zero-Leak Privacy Policy page (referenced by Chrome Web Store & Edge Add-ons listings). |
| `404.html` | Custom dark-themed 404 Not Found page for GitHub Pages. |
| `robots.txt` | Crawler policy explicitly welcoming search engines (`Googlebot`, `Bingbot`) and AI/LLM crawlers (`GPTBot`, `ClaudeBot`, `Google-Extended`, `PerplexityBot`, etc.). |
| `llms.txt` / `llm.txt` | `llmstxt.org`-formatted Markdown summary documenting ONNX model architectures, holdout metrics, features, and links for AI/ML models. |
| `sitemap.xml` | XML sitemap indexing all public HTML pages, `llms.txt`, and technical Markdown guides. |
| `extension-guide.md` | Deep-dive guide to the Manifest V3 extension architecture and permissions. |
| `url-threat-engine.md` | Technical specification of the URL Character Inception CNN and heuristic parser. |
| `email-text-engine.md` | Technical specification of the Email Multi-Scale n-gram CNN, WordPiece tokenizer, and Manipulation Radar. |
| `TEST_VERIFICATION_REPORT.md` | Formal test verification report covering frontend & backend test runs. |
| `assets/` | Website stylesheet (`site.css`), icons (`icon48.png`, `icon128.png`), and `screenshots/` (store promo banners & feature screenshots). |
| `downloads/` | Direct downloadable packaged extension (`safeinbox-ai-extension-v1.0.2.zip`). |
