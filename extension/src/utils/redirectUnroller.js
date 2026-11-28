(function (root) {
  "use strict";

  const SHORTENER_DOMAINS = new Set([
    "bit.ly", "tinyurl.com", "t.co", "is.gd", "cutt.ly", "rb.gy", "ow.ly",
    "buff.ly", "goo.gl", "rebrand.ly", "shorturl.at", "t.ly", "tiny.cc",
    "bl.ink", "v.gd", "snip.ly", "s.id", "clck.ru", "rotf.lol", "soo.gd",
    "q.gs", "bc.vc", "linktr.ee", "qr.ae", "adf.ly", "bit.do"
  ]);

  const REDIRECT_KEYS = new Set([
    "url", "q", "u", "target", "dest", "destination", "redirect",
    "redirect_uri", "next", "goto", "link", "r", "return", "returnto"
  ]);

  function getHostname(rawUrl) {
    try {
      const parsed = new URL(String(rawUrl).trim());
      return parsed.hostname.toLowerCase();
    } catch {
      const match = String(rawUrl || "").match(/^https?:\/\/([^/?#:]+)/i);
      return match ? match[1].toLowerCase() : "";
    }
  }

  function isShortlinkDomain(hostnameOrUrl) {
    const host = hostnameOrUrl && hostnameOrUrl.includes("://") ? getHostname(hostnameOrUrl) : String(hostnameOrUrl || "").toLowerCase();
    if (!host) return false;
    return SHORTENER_DOMAINS.has(host) || Array.from(SHORTENER_DOMAINS).some((d) => host.endsWith(`.${d}`));
  }

  function extractRedirectTarget(rawUrl) {
    if (!rawUrl || typeof rawUrl !== "string") return null;
    try {
      const parsed = new URL(rawUrl);
      for (const [key, val] of parsed.searchParams.entries()) {
        if (REDIRECT_KEYS.has(key.toLowerCase())) {
          const decoded = decodeURIComponent(val).trim();
          if (/^https?:\/\//i.test(decoded)) {
            return decoded;
          }
        }
      }
    } catch {
      // Regex fallback if URL constructor fails
      const paramMatch = rawUrl.match(/[?&](?:url|q|u|target|dest|destination|redirect|redirect_uri|next|goto|link|r)=(https?%3A%2F%2F[^\s&"'>]+|https?:\/\/[^\s&"'>]+)/i);
      if (paramMatch) {
        try {
          return decodeURIComponent(paramMatch[1]);
        } catch {
          return paramMatch[1];
        }
      }
    }
    return null;
  }

  function unrollUrlLocally(rawUrl, maxHops = 5) {
    const hops = [rawUrl];
    let currentUrl = rawUrl;
    let isShortlink = isShortlinkDomain(rawUrl);

    for (let i = 0; i < maxHops; i++) {
      const target = extractRedirectTarget(currentUrl);
      if (!target || target === currentUrl || hops.includes(target)) {
        break;
      }
      hops.push(target);
      currentUrl = target;
      if (isShortlinkDomain(currentUrl)) {
        isShortlink = true;
      }
    }

    return {
      initialUrl: rawUrl,
      finalUrl: currentUrl,
      isShortlink: isShortlink || isShortlinkDomain(currentUrl),
      isRedirect: hops.length > 1,
      hops,
      hopCount: hops.length
    };
  }

  const api = {
    SHORTENER_DOMAINS,
    REDIRECT_KEYS,
    getHostname,
    isShortlinkDomain,
    extractRedirectTarget,
    unrollUrlLocally
  };

  root.RedirectUnroller = api;
  if (typeof module !== "undefined" && module.exports) module.exports = api;
})(typeof globalThis !== "undefined" ? globalThis : self);
