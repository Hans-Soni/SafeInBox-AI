"""Generate crisp, pixel-exact Chrome Web Store & Edge Add-ons promotional tiles and screenshots."""

import os
from PIL import Image, ImageDraw, ImageFont

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
OUT_DIR = os.path.join(ROOT, "dist", "store-assets")
ICON_PATH = os.path.join(ROOT, "extension", "icons", "icon128.png")

os.makedirs(OUT_DIR, exist_ok=True)

# Palette matching SafeInbox AI UI
BG_DARK = (9, 13, 22)         # #090d16
BG_CARD = (15, 23, 42)        # #0f172a
BG_ELEV = (26, 35, 56)        # #1a2338
BORDER = (56, 67, 88)         # #384358
PEACH = (255, 165, 134)       # #FFA586
CRIMSON = (181, 26, 43)       # #B51A2B
RED_SOFT = (239, 68, 68)      # #ef4444
GREEN = (16, 185, 129)        # #10b981
CYAN = (56, 189, 248)         # #38bdf8
PURPLE = (168, 85, 247)       # #a855f7
AMBER = (245, 158, 11)        # #f59e0b
WHITE = (248, 250, 252)       # #f8fafc
MUTED = (148, 163, 184)       # #94a3b8
SLATE = (203, 213, 225)       # #cbd5e1

FONT_BOLD = "C:\\Windows\\Fonts\\segoeuib.ttf"
FONT_REG = "C:\\Windows\\Fonts\\segoeui.ttf"
FONT_MONO = "C:\\Windows\\Fonts\\consola.ttf"


def f_bold(size: int):
    return ImageFont.truetype(FONT_BOLD, size)


def f_reg(size: int):
    return ImageFont.truetype(FONT_REG, size)


def f_mono(size: int):
    return ImageFont.truetype(FONT_MONO, size)


def draw_gradient_bg(w: int, h: int) -> Image.Image:
    img = Image.new("RGB", (w, h), BG_DARK)
    draw = ImageDraw.Draw(img)
    for y in range(h):
        t = y / max(1, h - 1)
        r = int(9 + t * 11)
        g = int(13 + t * 14)
        b = int(22 + t * 26)
        draw.line([(0, y), (w, y)], fill=(r, g, b))
    return img


def paste_icon(img: Image.Image, x: int, y: int, size: int):
    if os.path.exists(ICON_PATH):
        icon = Image.open(ICON_PATH).convert("RGBA").resize((size, size), Image.Resampling.LANCZOS)
        img.paste(icon, (x, y), icon)


def draw_pill(draw: ImageDraw.ImageDraw, x: int, y: int, text: str, bg, fg, border=None, font=None, px=12, py=5):
    font = font or f_bold(13)
    bbox = draw.textbbox((0, 0), text, font=font)
    tw, th = bbox[2] - bbox[0], bbox[3] - bbox[1]
    w, h = tw + px * 2, th + py * 2 + 2
    draw.rounded_rectangle([x, y, x + w, y + h], radius=8, fill=bg, outline=border or bg, width=1)
    draw.text((x + px, y + py - 1), text, font=font, fill=fg)
    return w, h


def draw_card(draw: ImageDraw.ImageDraw, x: int, y: int, w: int, h: int, fill=BG_CARD, border=BORDER, radius=14, left_accent=None):
    draw.rounded_rectangle([x, y, x + w, y + h], radius=radius, fill=fill, outline=border, width=2)
    if left_accent:
        draw.rounded_rectangle([x, y + 4, x + 6, y + h - 4], radius=3, fill=left_accent)


def draw_header_bar(img: Image.Image, draw: ImageDraw.ImageDraw, w: int, title: str, subtitle: str):
    draw.rectangle([0, 0, w, 76], fill=(12, 18, 32))
    draw.line([(0, 76), (w, 76)], fill=BORDER, width=2)
    paste_icon(img, 28, 18, 40)
    draw.text((80, 14), "SAFEINBOX AI", font=f_bold(20), fill=WHITE)
    draw.text((228, 17), "|  " + title, font=f_bold(18), fill=PEACH)
    draw.text((80, 42), subtitle, font=f_reg(14), fill=MUTED)
    draw_pill(draw, w - 250, 22, "ONNX LOCAL + ZERO-PII", (20, 45, 42), GREEN, border=GREEN, font=f_bold(12))


# ---------------------------------------------------------------------------
# 1. Small Promotional Image (440 x 280)
# ---------------------------------------------------------------------------
def make_small_promo():
    w, h = 440, 280
    img = draw_gradient_bg(w, h)
    draw = ImageDraw.Draw(img)
    draw.rounded_rectangle([8, 8, w - 8, h - 8], radius=16, outline=BORDER, width=2)
    paste_icon(img, 24, 24, 52)
    draw.text((88, 24), "SAFEINBOX AI", font=f_bold(24), fill=WHITE)
    draw.text((88, 54), "Email & Link Threat Defense", font=f_reg(14), fill=PEACH)

    draw.text((24, 96), "Real-Time Phishing, Spoofing,", font=f_bold(19), fill=WHITE)
    draw.text((24, 122), "Attachment & QR Protection", font=f_bold(19), fill=WHITE)

    draw_pill(draw, 24, 166, "Local ONNX AI", BG_ELEV, CYAN, border=CYAN, font=f_bold(12), px=10, py=5)
    draw_pill(draw, 146, 166, "Zero-PII Privacy", BG_ELEV, GREEN, border=GREEN, font=f_bold(12), px=10, py=5)
    draw_pill(draw, 284, 166, "6 Threat Engines", BG_ELEV, PEACH, border=PEACH, font=f_bold(12), px=10, py=5)

    draw.rounded_rectangle([24, 212, w - 24, 254], radius=10, fill=(24, 34, 56), outline=BORDER, width=1)
    draw.text((38, 224), "Chrome  •  Edge  •  Brave  |  Gmail, Outlook & Yahoo", font=f_reg(13), fill=SLATE)

    out = os.path.join(OUT_DIR, "promo-small-440x280.png")
    img.save(out, "PNG")
    return out


# ---------------------------------------------------------------------------
# 2. Large Promotional Tile (1400 x 560)
# ---------------------------------------------------------------------------
def make_large_promo():
    w, h = 1400, 560
    img = draw_gradient_bg(w, h)
    draw = ImageDraw.Draw(img)
    draw.rounded_rectangle([12, 12, w - 12, h - 12], radius=22, outline=BORDER, width=2)

    # Left hero block
    paste_icon(img, 56, 52, 84)
    draw.text((158, 54), "SAFEINBOX AI", font=f_bold(42), fill=WHITE)
    draw.text((158, 104), "Autonomous Local AI Threat Inspector for Webmail & Browsing", font=f_reg(20), fill=PEACH)

    draw.text((56, 172), "Stop Phishing, Spoofing, Quishing", font=f_bold(36), fill=WHITE)
    draw.text((56, 218), "& Malicious Attachments in Real Time", font=f_bold(36), fill=WHITE)

    draw.text((56, 284), "Runs local ONNX neural networks inside your browser with Zero-PII privacy.", font=f_reg(19), fill=SLATE)
    draw.text((56, 312), "Built for Gmail, Outlook, Yahoo Mail, and everyday link safety.", font=f_reg(19), fill=SLATE)

    badges = [
        ("Local ONNX Neural Nets", CYAN),
        ("DMARC / SPF Spoof Shield", GREEN),
        ("Redirect Chain Unroller", PEACH),
        ("Attachment & QR Defense", PURPLE),
    ]
    bx = 56
    for label, col in badges:
        bw, _ = draw_pill(draw, bx, 370, label, BG_ELEV, col, border=col, font=f_bold(15), px=14, py=8)
        bx += bw + 12

    draw.rounded_rectangle([56, 444, 790, 504], radius=12, fill=BG_CARD, outline=BORDER, width=1)
    draw.text((76, 462), "Works 100% Offline  •  Zero-Knowledge AES-256-GCM Sync  •  15-Day Security Digest", font=f_bold(16), fill=WHITE)

    # Right preview card (Tri-Banner summary)
    rx, ry, rw, rh = 840, 52, 504, 452
    draw_card(draw, rx, ry, rw, rh, fill=(13, 20, 36), border=PEACH, radius=18)
    draw.text((rx + 24, ry + 20), "LIVE TRI-BANNER EMAIL PROTECTION", font=f_bold(16), fill=PEACH)

    banners = [
        ("BANNER 1: URL & Redirect Scanner", "Score: 85/100  •  Unrolled 3 hops (bit.ly -> phishing)", RED_SOFT),
        ("BANNER 2: Content, DMARC & Radar", "SPF/DMARC FAIL  •  Urgency Coercion Detected", AMBER),
        ("BANNER 3: Attachments & QR Codes", "CRITICAL: Invoice.pdf.exe (Double Extension Trap)", CRIMSON),
        ("SIDE PANEL: 6-Engine Summary", "Composite Risk: 88/100  •  Local ONNX + Heuristics", CYAN),
    ]
    by = ry + 62
    for btitle, bsub, bcol in banners:
        draw_card(draw, rx + 22, by, rw - 44, 82, fill=BG_CARD, border=BORDER, radius=10, left_accent=bcol)
        draw.text((rx + 40, by + 14), btitle, font=f_bold(15), fill=WHITE)
        draw.text((rx + 40, by + 42), bsub, font=f_reg(13), fill=SLATE)
        by += 94

    out = os.path.join(OUT_DIR, "promo-large-1400x560.png")
    img.save(out, "PNG")
    return out


# ---------------------------------------------------------------------------
# 3. Screenshots (1280 x 800)
# ---------------------------------------------------------------------------
def make_screenshot_1():
    w, h = 1280, 800
    img = draw_gradient_bg(w, h)
    draw = ImageDraw.Draw(img)
    draw_header_bar(img, draw, w, "Webmail Tri-Banner Threat Defense", "Automatic in-page inspection inside Gmail, Outlook & Yahoo Mail")

    # Mock email header
    draw_card(draw, 36, 102, w - 72, 90, fill=BG_CARD, border=BORDER, radius=12)
    draw.text((58, 116), "Subject: Urgent: Verify Payroll Direct Deposit Before 5:00 PM", font=f_bold(18), fill=WHITE)
    draw.text((58, 148), "From: Payroll Dept <alerts@company-payroll-verify.xyz>   |   To: employee@company.com", font=f_reg(14), fill=MUTED)
    draw_pill(draw, w - 220, 126, "RISK: 89/100 CRITICAL", (69, 10, 10), RED_SOFT, border=RED_SOFT, font=f_bold(14))

    # Banner 1
    draw_card(draw, 36, 212, w - 72, 160, fill=BG_CARD, border=RED_SOFT, radius=12, left_accent=RED_SOFT)
    draw.text((58, 226), "BANNER 1 — URL & HYPERLINK SECURITY SCAN (FEATURE 5 REDIRECT UNROLLER)", font=f_bold(16), fill=RED_SOFT)
    draw_pill(draw, w - 230, 222, "Score: 86/100 (Avg)", (69, 10, 10), RED_SOFT, border=RED_SOFT, font=f_bold(13))
    draw_card(draw, 58, 266, w - 116, 88, fill=(10, 16, 30), border=BORDER, radius=10)
    draw_pill(draw, 74, 278, "UNROLLED (3 hops)", (2, 132, 199), WHITE, font=f_bold(12), px=10, py=4)
    draw.text((230, 281), "hxxps://bit[.]ly/payroll-update  ->  Landing: hxxps://company-payroll-verify[.]xyz/login", font=f_mono(13), fill=PEACH)
    draw.text((74, 316), "Warning: Shortlink cloaks lookalike credential-harvesting domain. Click intercepted with confirmation.", font=f_reg(13), fill=SLATE)

    # Banner 2
    draw_card(draw, 36, 390, w - 72, 185, fill=BG_CARD, border=AMBER, radius=12, left_accent=AMBER)
    draw.text((58, 404), "BANNER 2 — EMAIL CONTENT, SPOOFING (FEATURE 3) & MANIPULATION RADAR (FEATURE 4)", font=f_bold(16), fill=AMBER)
    draw_pill(draw, w - 250, 400, "Score: 82/100 · ONNX NLP", (69, 26, 3), AMBER, border=AMBER, font=f_bold(13))
    draw_card(draw, 58, 444, 560, 112, fill=(38, 18, 24), border=RED_SOFT, radius=10)
    draw.text((74, 456), "Feature 3: Sender Spoofing & Auth Alert", font=f_bold(14), fill=(252, 165, 165))
    draw.text((74, 482), "DMARC: FAIL  |  SPF: FAIL  |  Lookalike Domain Trap", font=f_mono(13), fill=WHITE)
    draw.text((74, 510), "Sender domain fails authentication and mimics internal payroll.", font=f_reg(13), fill=SLATE)

    draw_card(draw, 634, 444, w - 692, 112, fill=(34, 22, 52), border=PURPLE, radius=10)
    draw.text((650, 456), "Feature 4: Manipulation & Coercion Radar", font=f_bold(14), fill=(216, 180, 254))
    draw.text((650, 482), "SEVERE COERCION  |  Dominant: ARTIFICIAL_URGENCY", font=f_mono(13), fill=WHITE)
    draw.text((650, 510), "Detected tactics: Deadline Pressure, Credential Harvest Cue.", font=f_reg(13), fill=SLATE)

    # Banner 3
    draw_card(draw, 36, 594, w - 72, 174, fill=BG_CARD, border=CRIMSON, radius=12, left_accent=CRIMSON)
    draw.text((58, 608), "BANNER 3 — ATTACHMENTS (FEATURE 6) & QR QUISHING DEFENSE (FEATURE 2)", font=f_bold(16), fill=(255, 107, 125))
    draw_pill(draw, w - 250, 604, "Threat: 95/100 · Critical", (69, 10, 10), RED_SOFT, border=RED_SOFT, font=f_bold(13))
    draw_card(draw, 58, 648, 560, 102, fill=(10, 16, 30), border=RED_SOFT, radius=10)
    draw.text((74, 660), "Feature 6: Invoice_Q4[.]pdf[.]exe   [DOUBLE_EXTENSION_TRAP]", font=f_mono(13), fill=(252, 165, 165))
    draw.text((74, 690), "Executable (.exe) disguised behind decoy .pdf extension. Do not open.", font=f_reg(13), fill=SLATE)

    draw_card(draw, 634, 648, w - 692, 102, fill=(28, 18, 48), border=PURPLE, radius=10)
    draw.text((650, 660), "Feature 2: Inline QR Code Intercepted (1 QR)", font=f_bold(14), fill=(196, 181, 253))
    draw.text((650, 690), "Decoded target: hxxps://company-payroll-verify[.]xyz/qr-auth", font=f_mono(13), fill=WHITE)
    draw.text((650, 716), "Mobile Scan Warning: QR codes bypass desktop email gateways.", font=f_reg(12), fill=MUTED)

    out = os.path.join(OUT_DIR, "screenshot-1-tri-banner-1280x800.png")
    img.save(out, "PNG")
    return out


def make_screenshot_2():
    w, h = 1280, 800
    img = draw_gradient_bg(w, h)
    draw = ImageDraw.Draw(img)
    draw_header_bar(img, draw, w, "4-Tab Side Panel & 6-Engine Security Summary", "Instant combined score breakdown with keyboard-accessible drill-down")

    # Tabs bar
    tabs = [("Summary", True), ("URL Scanner", False), ("Context Scanning", False), ("Attachment Scanning", False)]
    tx = 36
    for tname, active in tabs:
        bg = PEACH if active else BG_CARD
        fg = (16, 21, 47) if active else SLATE
        tw, _ = draw_pill(draw, tx, 100, tname, bg, fg, border=PEACH if active else BORDER, font=f_bold(15), px=22, py=10)
        tx += tw + 12

    # Score cards
    cards = [
        ("TEXT RISK", "78/100", AMBER),
        ("URL RISK (AVG)", "86/100", RED_SOFT),
        ("ATTACHMENT RISK", "92/100", CRIMSON),
        ("COMBINED SCORE", "85/100", RED_SOFT),
    ]
    cx = 36
    cw = (w - 72 - 36) // 4
    for cname, cval, ccol in cards:
        draw_card(draw, cx, 166, cw, 110, fill=BG_CARD, border=BORDER, radius=12, left_accent=ccol)
        draw.text((cx + 22, 184), cname, font=f_bold(13), fill=MUTED)
        draw.text((cx + 22, 214), cval, font=f_bold(32), fill=ccol)
        cx += cw + 12

    # 6 Signature Engines list
    draw_card(draw, 36, 298, w - 72, 466, fill=BG_CARD, border=BORDER, radius=14)
    draw.text((60, 318), "ALL-FEATURES SECURITY BREAKDOWN (6 SIGNATURE DEFENSE ENGINES)", font=f_bold(17), fill=WHITE)
    draw_pill(draw, w - 250, 314, "4 THREATS FLAGGED", (69, 10, 10), RED_SOFT, border=RED_SOFT, font=f_bold(13))

    rows = [
        ("Feature 1: Core AI Threat Engine (ONNX + Heuristics)", "THREAT (85/100)", "Multi-scale Char-CNN + WordPiece NLP detected phishing intent in 1.2ms.", RED_SOFT),
        ("Feature 2: Inline QR Code Quishing Defense", "1 QR INTERCEPTED", "Decoded embedded QR destination offline via jsQR without mobile scanning.", PURPLE),
        ("Feature 3: Sender Spoofing & DMARC/SPF Auth", "SPOOF DETECTED", "DMARC/SPF validation failed; lookalike brand domain mismatch flagged.", RED_SOFT),
        ("Feature 4: Manipulation & Coercion Radar", "SEVERE COERCION", "High cognitive pressure: Artificial Urgency + Credential Harvest cues.", AMBER),
        ("Feature 5: Shortlink & Redirect Chain Unroller", "UNROLLED (3 HOPS)", "SSRF-safe chain resolution exposed hidden phishing landing destination.", CYAN),
        ("Feature 6: Attachment & Double-Extension Inspector", "DOUBLE_EXTENSION", "Intercepted disguised executable (.pdf.exe) before download/execution.", CRIMSON),
    ]
    ry = 364
    for rtitle, rbadge, rdesc, rcol in rows:
        draw_card(draw, 58, ry, w - 116, 58, fill=(10, 16, 30), border=BORDER, radius=10, left_accent=rcol)
        draw.text((78, ry + 10), rtitle, font=f_bold(14), fill=WHITE)
        draw.text((78, ry + 32), rdesc, font=f_reg(13), fill=MUTED)
        draw_pill(draw, w - 260, ry + 13, rbadge, BG_ELEV, rcol, border=rcol, font=f_bold(12), px=12, py=5)
        ry += 66

    out = os.path.join(OUT_DIR, "screenshot-2-sidepanel-summary-1280x800.png")
    img.save(out, "PNG")
    return out


def make_screenshot_3():
    w, h = 1280, 800
    img = draw_gradient_bg(w, h)
    draw = ImageDraw.Draw(img)
    draw_header_bar(img, draw, w, "URL Scanner & Feature 5 Redirect Chain Unroller", "Inspect suspicious URLs, IDN homographs, and multi-hop shortlinks")

    draw_card(draw, 36, 104, w - 72, 110, fill=BG_CARD, border=BORDER, radius=14)
    draw.text((60, 120), "INSPECT ANY URL OR SHORTLINK", font=f_bold(14), fill=PEACH)
    draw.rounded_rectangle([60, 150, w - 250, 194], radius=10, fill=(9, 13, 22), outline=BORDER, width=2)
    draw.text((78, 162), "https://bit.ly/3xVerifyPaypa1Account", font=f_mono(15), fill=WHITE)
    draw_pill(draw, w - 228, 150, "Analyze URL", PEACH, (16, 21, 47), font=f_bold(15), px=28, py=10)

    # Left: Redirect chain
    draw_card(draw, 36, 236, 600, 524, fill=BG_CARD, border=CYAN, radius=14, left_accent=CYAN)
    draw.text((62, 258), "FEATURE 5: SSRF-SAFE REDIRECT CHAIN", font=f_bold(17), fill=CYAN)
    hops = [
        ("HOP 1 (Input Shortlink)", "hxxps://bit[.]ly/3xVerifyPaypa1Account", AMBER),
        ("HOP 2 (Open Redirect Wrapper)", "hxxps://tracker[.]example[.]net/?url=...", CYAN),
        ("HOP 3 (Final Landing Destination)", "hxxps://paypa1-security-login[.]xyz/auth", RED_SOFT),
    ]
    hy = 310
    for hlabel, hurl, hcol in hops:
        draw_card(draw, 62, hy, 548, 92, fill=(10, 16, 30), border=hcol, radius=10)
        draw.text((80, hy + 14), hlabel, font=f_bold(13), fill=hcol)
        draw.text((80, hy + 44), hurl, font=f_mono(14), fill=WHITE)
        hy += 116
    draw.text((62, 676), "SSRF Guard: Private, loopback & link-local IPs blocked before resolution.", font=f_reg(13), fill=GREEN)
    draw.text((62, 704), "Offline Fallback: Parameter unrolling works with zero network calls.", font=f_reg(13), fill=MUTED)

    # Right: ONNX Model Verdict & Evidence
    draw_card(draw, 656, 236, w - 692, 524, fill=BG_CARD, border=RED_SOFT, radius=14, left_accent=RED_SOFT)
    draw.text((682, 258), "URL THREAT ENGINE VERDICT", font=f_bold(17), fill=WHITE)
    draw_pill(draw, 682, 298, "CRITICAL  •  94/100", (69, 10, 10), RED_SOFT, border=RED_SOFT, font=f_bold(16), px=16, py=8)
    draw.text((900, 308), "Inference: 0.78 ms (ONNX)", font=f_mono(14), fill=CYAN)

    findings = [
        ("TYPOSQUATTING / BRAND IMPERSONATION", "Landing domain 'paypa1-security-login.xyz' mimics PayPal."),
        ("REDIRECT CLOAKING", "Shortlink masked 3-hop redirect to unverified .xyz TLD."),
        ("CREDENTIAL HARVESTING PATH", "Destination path '/auth' requests account verification."),
        ("COMMUNITY DEFENSE CONSENSUS", "14 SafeInbox users flagged this canonical URL skeleton."),
    ]
    fy = 364
    for ftitle, fdesc in findings:
        draw_card(draw, 682, fy, w - 744, 78, fill=(10, 16, 30), border=BORDER, radius=10)
        draw.text((700, fy + 12), ftitle, font=f_bold(13), fill=PEACH)
        draw.text((700, fy + 38), fdesc, font=f_reg(13), fill=SLATE)
        fy += 92

    out = os.path.join(OUT_DIR, "screenshot-3-url-redirect-1280x800.png")
    img.save(out, "PNG")
    return out


def make_screenshot_4():
    w, h = 1280, 800
    img = draw_gradient_bg(w, h)
    draw = ImageDraw.Draw(img)
    draw_header_bar(img, draw, w, "Attachment Scanning & QR Quishing Defense", "Detect double extensions, RTLO spoofing, macro payloads, and hidden QR traps")

    # Left: Feature 6 Attachment Inspector
    draw_card(draw, 36, 104, 600, 660, fill=BG_CARD, border=CRIMSON, radius=14, left_accent=CRIMSON)
    draw.text((62, 126), "FEATURE 6: ATTACHMENT THREAT INSPECTOR", font=f_bold(17), fill=PEACH)
    draw.text((62, 154), "Audits Gmail, Outlook & Yahoo attachment chips + manual filenames", font=f_reg(14), fill=MUTED)

    atts = [
        ("Invoice_2026[.]pdf[.]exe", "DOUBLE_EXTENSION_TRAP  •  92/100", "Executable (.exe) hidden behind decoy .pdf extension.", RED_SOFT),
        ("Report_[RTLO]gpj[.]scr", "RTLO_CLOAKING  •  95/100", "Unicode Right-to-Left Override reverses filename characters.", CRIMSON),
        ("Payroll_Macro[.]xlsm", "MACRO_ENABLED  •  75/100", "Macro-enabled Office file can execute VBA payloads.", AMBER),
        ("Q4_Statement[.]pdf", "VERIFIED_EXTENSION  •  0/100", "Standard document format; no trap patterns found.", GREEN),
    ]
    ay = 198
    for aname, abadge, adesc, acol in atts:
        draw_card(draw, 62, ay, 548, 120, fill=(10, 16, 30), border=acol, radius=10)
        draw.text((80, ay + 14), aname, font=f_mono(15), fill=WHITE)
        draw_pill(draw, 80, ay + 46, abadge, BG_ELEV, acol, border=acol, font=f_bold(12), px=10, py=4)
        draw.text((80, ay + 84), adesc, font=f_reg(13), fill=SLATE)
        ay += 136

    # Right: Feature 2 Quishing Defense
    draw_card(draw, 656, 104, w - 692, 660, fill=BG_CARD, border=PURPLE, radius=14, left_accent=PURPLE)
    draw.text((682, 126), "FEATURE 2: INLINE QR QUISHING DEFENSE", font=f_bold(17), fill=(216, 180, 254))
    draw.text((682, 154), "Extracts & scans QR codes from email images without mobile camera risk", font=f_reg(14), fill=MUTED)

    # Stylized QR preview box
    draw_card(draw, 682, 200, 180, 180, fill=WHITE, border=PURPLE, radius=12)
    qrx, qry = 702, 220
    for r in range(7):
        for c in range(7):
            if (r in (0, 6) or c in (0, 6)) or (2 <= r <= 4 and 2 <= c <= 4) or ((r + c) % 2 == 0 and r > 1 and c > 1):
                draw.rectangle([qrx + c * 20, qry + r * 20, qrx + c * 20 + 16, qry + r * 20 + 16], fill=BG_DARK)

    draw.text((886, 212), "QR #1 INTERCEPTED", font=f_bold(16), fill=RED_SOFT)
    draw.text((886, 244), "Decoded Target URL:", font=f_bold(13), fill=MUTED)
    draw.text((886, 268), "hxxps://mfa-reset-portal[.]xyz", font=f_mono(14), fill=PEACH)
    draw.text((886, 302), "URL Risk Score: 91/100", font=f_bold(15), fill=RED_SOFT)
    draw.text((886, 332), "Decoded locally via jsQR", font=f_reg(13), fill=GREEN)

    draw_card(draw, 682, 412, w - 744, 150, fill=(28, 18, 48), border=PURPLE, radius=12)
    draw.text((702, 428), "Why Quishing Defense Matters", font=f_bold(15), fill=WHITE)
    draw.text((702, 458), "Attackers embed QR codes in emails so victims scan them with", font=f_reg(14), fill=SLATE)
    draw.text((702, 482), "personal phones, bypassing desktop security gateways. SafeInbox AI", font=f_reg(14), fill=SLATE)
    draw.text((702, 506), "decodes and audits the QR destination right on your screen.", font=f_reg(14), fill=SLATE)

    draw_card(draw, 682, 586, w - 744, 150, fill=(10, 16, 30), border=BORDER, radius=12)
    draw.text((702, 604), "Zero-Knowledge Activity Audit", font=f_bold(15), fill=CYAN)
    draw.text((702, 634), "• Every attachment interaction (download / open / block) is logged.", font=f_reg(14), fill=SLATE)
    draw.text((702, 660), "• Filenames are client-encrypted (AES-256-GCM) before sync.", font=f_reg(14), fill=SLATE)
    draw.text((702, 686), "• Automatically included in your 15-Day Security Audit Digest.", font=f_reg(14), fill=SLATE)

    out = os.path.join(OUT_DIR, "screenshot-4-attachment-quishing-1280x800.png")
    img.save(out, "PNG")
    return out


def make_screenshot_5():
    w, h = 1280, 800
    img = draw_gradient_bg(w, h)
    draw = ImageDraw.Draw(img)
    draw_header_bar(img, draw, w, "15-Day Security Digest & Zero-Knowledge Privacy", "Automated 15-day audit reports with 15-day rolling database auto-purge")

    # Top stats
    stats = [
        ("EMAILS VIEWED (15D)", "42", WHITE),
        ("URLS CLICKED (15D)", "19", CYAN),
        ("ATTACHMENTS (15D)", "11", PEACH),
        ("RETENTION POLICY", "15-Day Auto-Purge", GREEN),
    ]
    sx = 36
    sw = (w - 72 - 36) // 4
    for slabel, sval, scol in stats:
        draw_card(draw, sx, 104, sw, 102, fill=BG_CARD, border=BORDER, radius=12, left_accent=scol)
        draw.text((sx + 20, 120), slabel, font=f_bold(12), fill=MUTED)
        draw.text((sx + 20, 150), sval, font=f_bold(24), fill=scol)
        sx += sw + 12

    # Digest Preview Panel
    draw_card(draw, 36, 228, 760, 536, fill=BG_CARD, border=BORDER, radius=14)
    draw.text((60, 248), "15-DAY SECURITY & THREAT AUDIT EMAIL REPORT", font=f_bold(16), fill=PEACH)
    draw.text((60, 276), "Automatically compiled from Emails Viewed, URLs Clicked & Attachments Opened", font=f_reg(13), fill=MUTED)

    sections = [
        ("1. Emails Viewed & ML Scores", "42 emails audited  •  3 flagged (DMARC fail, Urgency Coercion)", AMBER),
        ("2. Webmail URL Click Audit Trail", "19 links audited  •  2 high-risk clicks blocked before navigation", CYAN),
        ("3. Attachment Downloads & Opens", "11 files audited  •  1 double-extension trap (.pdf.exe) quarantined", CRIMSON),
        ("4. Automated 15-Day Database Purge", "Records older than 15 days permanently deleted after digest dispatch", GREEN),
    ]
    sy = 318
    for stitle, sdesc, scol in sections:
        draw_card(draw, 60, sy, 712, 92, fill=(10, 16, 30), border=BORDER, radius=10, left_accent=scol)
        draw.text((80, sy + 16), stitle, font=f_bold(15), fill=WHITE)
        draw.text((80, sy + 46), sdesc, font=f_reg(14), fill=SLATE)
        sy += 108

    # Right Privacy & Security Architecture card
    draw_card(draw, 816, 228, w - 852, 536, fill=BG_CARD, border=GREEN, radius=14, left_accent=GREEN)
    draw.text((840, 248), "CIA & ZERO-KNOWLEDGE PRIVACY", font=f_bold(16), fill=GREEN)

    pillars = [
        ("Confidentiality (AES-256-GCM)", "Sensitive subjects, senders & filenames are encrypted client-side before leaving your browser."),
        ("Integrity (HMAC-SHA256)", "Every activity log carries a SHA-256 integrity checksum and strict per-user IDOR isolation."),
        ("Availability (100% Autonomous)", "Extension works fully offline with local ONNX models and FIFO sync queues."),
        ("Ephemeral OTP & 15-Day TTL", "6-digit OTPs purge immediately on verification; activity logs purge automatically after 15 days."),
    ]
    py = 296
    for ptitle, pdesc in pillars:
        draw_card(draw, 840, py, w - 898, 102, fill=(10, 16, 30), border=BORDER, radius=10)
        draw.text((858, py + 12), ptitle, font=f_bold(14), fill=PEACH)
        # simple wrap
        words = pdesc.split()
        line1, line2 = [], []
        for wd in words:
            if len(" ".join(line1 + [wd])) <= 46:
                line1.append(wd)
            else:
                line2.append(wd)
        draw.text((858, py + 40), " ".join(line1), font=f_reg(13), fill=SLATE)
        draw.text((858, py + 62), " ".join(line2), font=f_reg(13), fill=SLATE)
        py += 116

    out = os.path.join(OUT_DIR, "screenshot-5-15day-digest-1280x800.png")
    img.save(out, "PNG")
    return out


if __name__ == "__main__":
    generated = [
        make_small_promo(),
        make_large_promo(),
        make_screenshot_1(),
        make_screenshot_2(),
        make_screenshot_3(),
        make_screenshot_4(),
        make_screenshot_5(),
    ]
    for path in generated:
        with Image.open(path) as im:
            print(f"{os.path.basename(path)}: {im.size[0]}x{im.size[1]} px ({os.path.getsize(path)} bytes)")
