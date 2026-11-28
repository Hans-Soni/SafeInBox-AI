"use strict";

const test = require("node:test");
const assert = require("node:assert/strict");
const {
  isShortlinkDomain,
  extractRedirectTarget,
  unrollUrlLocally,
  getHostname
} = require("../src/utils/redirectUnroller.js");

test("Feature 5: Shortlink domain recognition", () => {
  assert.equal(isShortlinkDomain("bit.ly"), true);
  assert.equal(isShortlinkDomain("tinyurl.com"), true);
  assert.equal(isShortlinkDomain("t.co"), true);
  assert.equal(isShortlinkDomain("is.gd"), true);
  assert.equal(isShortlinkDomain("cutt.ly"), true);
  assert.equal(isShortlinkDomain("https://bit.ly/3XYZ123"), true);
  assert.equal(isShortlinkDomain("https://sub.tinyurl.com/preview"), true);

  assert.equal(isShortlinkDomain("google.com"), false);
  assert.equal(isShortlinkDomain("https://paypal.com/signin"), false);
  assert.equal(isShortlinkDomain("github.com"), false);
});

test("Feature 5: Parameter redirect extraction without network calls", () => {
  const googleWrap = "https://www.google.com/url?q=https://malicious-phish.com/login&sa=D";
  assert.equal(extractRedirectTarget(googleWrap), "https://malicious-phish.com/login");

  const fbWrap = "https://l.facebook.com/l.php?u=https%3A%2F%2Ffake-bank.org%2Faccount&h=AT123";
  assert.equal(extractRedirectTarget(fbWrap), "https://fake-bank.org/account");

  const genericWrap = "https://redirector.net/jump?target=https://phish.xyz/landing";
  assert.equal(extractRedirectTarget(genericWrap), "https://phish.xyz/landing");

  const cleanUrl = "https://chase.com/personal/banking";
  assert.equal(extractRedirectTarget(cleanUrl), null);
});

test("Feature 5: Multi-hop parameter unrolling offline", () => {
  const chainedRedirect = "https://www.google.com/url?q=https%3A%2F%2Freferral.org%2Fnext%3Fdest%3Dhttps%253A%252F%252Ftarget-login.com%252Fauth";
  const unrolled = unrollUrlLocally(chainedRedirect);

  assert.equal(unrolled.isRedirect, true);
  assert.equal(unrolled.hopCount >= 2, true);
  assert.equal(unrolled.hops[0], chainedRedirect);
  assert.ok(unrolled.finalUrl.includes("target-login.com"));
});

test("Feature 5: Circular redirect protection", () => {
  const circular = "https://loop.com/redirect?url=https://loop.com/redirect?url=https://loop.com/redirect";
  const unrolled = unrollUrlLocally(circular, 5);

  assert.equal(unrolled.isRedirect, true);
  assert.ok(unrolled.hopCount <= 5);
});

test("Feature 5: Benign direct URL remains unmodified", () => {
  const directUrl = "https://docs.github.com/en/rest";
  const unrolled = unrollUrlLocally(directUrl);

  assert.equal(unrolled.isRedirect, false);
  assert.equal(unrolled.isShortlink, false);
  assert.equal(unrolled.finalUrl, directUrl);
  assert.equal(unrolled.hopCount, 1);
});
