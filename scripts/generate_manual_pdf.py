"""Generate the SecureVault System Architecture & User Manual PDF.

Usage:
    backend\\.venv\\Scripts\\python.exe scripts\\generate_manual_pdf.py

Output:
    docs/guides/SecureVault_System_and_User_Manual.pdf
"""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path
from typing import List

from reportlab.graphics.shapes import (
    Drawing,
    Line,
    Polygon,
    Rect,
    String,
)
from reportlab.lib import colors
from reportlab.lib.enums import TA_CENTER, TA_JUSTIFY, TA_LEFT, TA_RIGHT
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import mm
from reportlab.pdfgen import canvas
from reportlab.platypus import (
    KeepTogether,
    ListFlowable,
    ListItem,
    PageBreak,
    Paragraph,
    SimpleDocTemplate,
    Spacer,
    Table,
    TableStyle,
)

# ---------------------------------------------------------------------------
# Brand & Layout Constants
# ---------------------------------------------------------------------------
ROOT_DIR = Path(__file__).resolve().parent.parent
OUTPUT_PDF = ROOT_DIR / "docs" / "guides" / "SecureVault_System_and_User_Manual.pdf"

NAVY = colors.HexColor("#0B132B")
SLATE_DARK = colors.HexColor("#1E293B")
SLATE_MID = colors.HexColor("#334155")
SLATE_MUTED = colors.HexColor("#64748B")
EMERALD = colors.HexColor("#059669")
EMERALD_BRIGHT = colors.HexColor("#10B981")
EMERALD_LIGHT = colors.HexColor("#ECFDF5")
CYAN = colors.HexColor("#0284C7")
CYAN_LIGHT = colors.HexColor("#F0F9FF")
AMBER = colors.HexColor("#B45309")
AMBER_LIGHT = colors.HexColor("#FFFBEB")
RED = colors.HexColor("#991B1B")
RED_LIGHT = colors.HexColor("#FEF2F2")
SURFACE = colors.HexColor("#F8FAFC")
BORDER = colors.HexColor("#CBD5E1")
CODE_BG = colors.HexColor("#0F172A")
CODE_FG = colors.HexColor("#E2E8F0")

PAGE_W, PAGE_H = A4
MARGIN_L = 46
MARGIN_R = 46
MARGIN_T = 56
MARGIN_B = 50
CONTENT_W = PAGE_W - MARGIN_L - MARGIN_R  # ~503 pt


# ---------------------------------------------------------------------------
# Two-Pass Numbered Canvas with Cover Page Artwork & Running Header/Footer
# ---------------------------------------------------------------------------
class SecureVaultCanvas(canvas.Canvas):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self._saved_page_states: List[dict] = []

    def showPage(self):
        self._saved_page_states.append(dict(self.__dict__))
        self._startPage()

    def save(self):
        total_pages = len(self._saved_page_states)
        for idx, state in enumerate(self._saved_page_states, start=1):
            self.__dict__.update(state)
            if idx == 1:
                self._draw_cover_decorations()
            else:
                self._draw_header_footer(idx, total_pages)
            super().showPage()
        super().save()

    def _draw_cover_decorations(self):
        # Subtle footer line on cover page
        self.saveState()
        self.setStrokeColor(BORDER)
        self.setLineWidth(0.6)
        self.line(MARGIN_L, 42, PAGE_W - MARGIN_R, 42)
        self.setFont("Helvetica", 8)
        self.setFillColor(SLATE_MUTED)
        self.drawString(
            MARGIN_L,
            28,
            "SecureVault v1.0.0  |  Zero-Knowledge Cloud Backup, Cybersecurity & Disaster Recovery",
        )
        self.drawRightString(
            PAGE_W - MARGIN_R,
            28,
            "Repository: github.com/Nkemal26/securevalt",
        )
        self.restoreState()

    def _draw_header_footer(self, page_num: int, total_pages: int):
        self.saveState()
        # Running header
        self.setFillColor(EMERALD)
        self.rect(MARGIN_L, PAGE_H - 34, 4, 11, fill=1, stroke=0)
        self.setFont("Helvetica-Bold", 8)
        self.setFillColor(NAVY)
        self.drawString(MARGIN_L + 9, PAGE_H - 31, "SECUREVAULT v1.0.0")
        self.setFont("Helvetica", 8)
        self.setFillColor(SLATE_MUTED)
        self.drawRightString(
            PAGE_W - MARGIN_R,
            PAGE_H - 31,
            "System Architecture & Complete User Manual",
        )
        self.setStrokeColor(BORDER)
        self.setLineWidth(0.5)
        self.line(MARGIN_L, PAGE_H - 40, PAGE_W - MARGIN_R, PAGE_H - 40)

        # Running footer
        self.line(MARGIN_L, 38, PAGE_W - MARGIN_R, 38)
        self.setFont("Helvetica", 8)
        self.setFillColor(SLATE_MUTED)
        self.drawString(
            MARGIN_L,
            25,
            "Zero-Knowledge Cloud Backup, Cybersecurity & Disaster Recovery Platform",
        )
        self.setFont("Helvetica-Bold", 8)
        self.setFillColor(SLATE_MID)
        self.drawRightString(
            PAGE_W - MARGIN_R, 25, f"Page {page_num} of {total_pages}"
        )
        self.restoreState()


# ---------------------------------------------------------------------------
# Typography & Reusable Flowable Builders
# ---------------------------------------------------------------------------
def build_styles():
    base = getSampleStyleSheet()
    styles = {}

    styles["H1"] = ParagraphStyle(
        "SV_H1",
        parent=base["Heading1"],
        fontName="Helvetica-Bold",
        fontSize=17,
        leading=22,
        textColor=NAVY,
        spaceBefore=14,
        spaceAfter=6,
        keepWithNext=True,
    )
    styles["H2"] = ParagraphStyle(
        "SV_H2",
        parent=base["Heading2"],
        fontName="Helvetica-Bold",
        fontSize=12.5,
        leading=16.5,
        textColor=EMERALD,
        spaceBefore=12,
        spaceAfter=4,
        keepWithNext=True,
    )
    styles["H3"] = ParagraphStyle(
        "SV_H3",
        parent=base["Heading3"],
        fontName="Helvetica-Bold",
        fontSize=10.5,
        leading=14,
        textColor=SLATE_DARK,
        spaceBefore=8,
        spaceAfter=3,
        keepWithNext=True,
    )
    styles["Body"] = ParagraphStyle(
        "SV_Body",
        parent=base["BodyText"],
        fontName="Helvetica",
        fontSize=9.4,
        leading=14,
        textColor=SLATE_DARK,
        alignment=TA_JUSTIFY,
        spaceBefore=0,
        spaceAfter=6,
    )
    styles["BodyLeft"] = ParagraphStyle(
        "SV_BodyLeft",
        parent=styles["Body"],
        alignment=TA_LEFT,
    )
    styles["Bullet"] = ParagraphStyle(
        "SV_Bullet",
        parent=styles["Body"],
        alignment=TA_LEFT,
        leftIndent=12,
        spaceAfter=3,
    )
    styles["Small"] = ParagraphStyle(
        "SV_Small",
        parent=styles["Body"],
        fontSize=8.3,
        leading=11.5,
        textColor=SLATE_MUTED,
        alignment=TA_LEFT,
    )
    styles["Code"] = ParagraphStyle(
        "SV_Code",
        fontName="Courier",
        fontSize=8.1,
        leading=11.4,
        textColor=CODE_FG,
        alignment=TA_LEFT,
    )
    styles["TableHeader"] = ParagraphStyle(
        "SV_TH",
        fontName="Helvetica-Bold",
        fontSize=8.4,
        leading=11,
        textColor=colors.white,
        alignment=TA_LEFT,
    )
    styles["TableCell"] = ParagraphStyle(
        "SV_TD",
        fontName="Helvetica",
        fontSize=8.3,
        leading=11.4,
        textColor=SLATE_DARK,
        alignment=TA_LEFT,
    )
    styles["TableCellBold"] = ParagraphStyle(
        "SV_TDB",
        parent=styles["TableCell"],
        fontName="Helvetica-Bold",
        textColor=NAVY,
    )
    styles["CalloutTitle"] = ParagraphStyle(
        "SV_CalloutTitle",
        fontName="Helvetica-Bold",
        fontSize=9.2,
        leading=12.5,
        textColor=NAVY,
        spaceAfter=2,
    )
    styles["CalloutBody"] = ParagraphStyle(
        "SV_CalloutBody",
        fontName="Helvetica",
        fontSize=8.7,
        leading=12.5,
        textColor=SLATE_DARK,
        alignment=TA_LEFT,
    )
    styles["SectionBadge"] = ParagraphStyle(
        "SV_Badge",
        fontName="Helvetica-Bold",
        fontSize=8,
        leading=10,
        textColor=EMERALD,
        spaceBefore=6,
        spaceAfter=1,
        keepWithNext=True,
    )
    return styles


def section_header(num: str, title: str, styles: dict):
    badge = Paragraph(f"SECTION {num}", styles["SectionBadge"])
    heading = Paragraph(title, styles["H1"])
    rule = Table([[""]], colWidths=[CONTENT_W], rowHeights=[1.5])
    rule.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, -1), EMERALD),
                ("LEFTPADDING", (0, 0), (-1, -1), 0),
                ("RIGHTPADDING", (0, 0), (-1, -1), 0),
                ("TOPPADDING", (0, 0), (-1, -1), 0),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 0),
            ]
        )
    )
    return KeepTogether([badge, heading, rule, Spacer(1, 7)])


def callout(title: str, body_html: str, styles: dict, kind: str = "info"):
    palette = {
        "info": (CYAN, CYAN_LIGHT),
        "security": (EMERALD, EMERALD_LIGHT),
        "warning": (AMBER, AMBER_LIGHT),
        "danger": (RED, RED_LIGHT),
    }
    accent, bg = palette.get(kind, (CYAN, CYAN_LIGHT))
    title_style = ParagraphStyle(
        f"CO_T_{kind}", parent=styles["CalloutTitle"], textColor=accent
    )
    inner = [
        Paragraph(title, title_style),
        Paragraph(body_html, styles["CalloutBody"]),
    ]
    tbl = Table([[inner]], colWidths=[CONTENT_W])
    tbl.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, -1), bg),
                ("LINEBEFORE", (0, 0), (0, -1), 3.5, accent),
                ("BOX", (0, 0), (-1, -1), 0.5, BORDER),
                ("LEFTPADDING", (0, 0), (-1, -1), 10),
                ("RIGHTPADDING", (0, 0), (-1, -1), 10),
                ("TOPPADDING", (0, 0), (-1, -1), 7),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 7),
            ]
        )
    )
    return KeepTogether([Spacer(1, 3), tbl, Spacer(1, 7)])


def code_block(lines: List[str], styles: dict, caption: str | None = None):
    escaped = "<br/>".join(
        line.replace("&", "&amp;")
        .replace("<", "&lt;")
        .replace(">", "&gt;")
        .replace(" ", "&nbsp;")
        for line in lines
    )
    elements = []
    if caption:
        cap_style = ParagraphStyle(
            "CodeCap",
            parent=styles["Small"],
            fontName="Helvetica-Bold",
            textColor=SLATE_MID,
            spaceAfter=2,
        )
        elements.append(Paragraph(caption, cap_style))
    tbl = Table([[Paragraph(escaped, styles["Code"])]], colWidths=[CONTENT_W])
    tbl.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, -1), CODE_BG),
                ("LINEBEFORE", (0, 0), (0, -1), 3, EMERALD_BRIGHT),
                ("LEFTPADDING", (0, 0), (-1, -1), 9),
                ("RIGHTPADDING", (0, 0), (-1, -1), 9),
                ("TOPPADDING", (0, 0), (-1, -1), 7),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 7),
            ]
        )
    )
    elements.append(tbl)
    elements.append(Spacer(1, 7))
    return KeepTogether(elements)


def styled_table(
    headers: List[str],
    rows: List[List[str]],
    col_widths: List[float],
    styles: dict,
    bold_first_col: bool = True,
):
    data = [[Paragraph(h, styles["TableHeader"]) for h in headers]]
    for row in rows:
        rendered = []
        for idx, cell in enumerate(row):
            st = styles["TableCellBold"] if (idx == 0 and bold_first_col) else styles["TableCell"]
            rendered.append(Paragraph(cell, st))
        data.append(rendered)

    tbl = Table(data, colWidths=col_widths, repeatRows=1)
    tbl.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, 0), NAVY),
                ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, SURFACE]),
                ("GRID", (0, 0), (-1, -1), 0.45, BORDER),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ("LEFTPADDING", (0, 0), (-1, -1), 6),
                ("RIGHTPADDING", (0, 0), (-1, -1), 6),
                ("TOPPADDING", (0, 0), (-1, -1), 5),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
            ]
        )
    )
    return tbl


def bullet_list(items: List[str], styles: dict):
    flow_items = [
        ListItem(Paragraph(item, styles["Bullet"]), leftIndent=12, bulletColor=EMERALD)
        for item in items
    ]
    return ListFlowable(
        flow_items,
        bulletType="bullet",
        bulletFontName="Helvetica-Bold",
        bulletFontSize=8,
        leftIndent=6,
        spaceAfter=6,
    )


# ---------------------------------------------------------------------------
# Vector Diagrams (reportlab.graphics.shapes)
# ---------------------------------------------------------------------------
def _draw_box(
    d: Drawing,
    x: float,
    y: float,
    w: float,
    h: float,
    title: str,
    subtitle: str,
    fill,
    stroke,
    title_color=colors.white,
    sub_color=colors.HexColor("#CBD5E1"),
    title_size: float = 8.2,
    sub_size: float = 6.9,
):
    d.add(Rect(x, y, w, h, rx=5, ry=5, fillColor=fill, strokeColor=stroke, strokeWidth=1.1))
    d.add(
        String(
            x + w / 2,
            y + h - 14,
            title,
            textAnchor="middle",
            fontName="Helvetica-Bold",
            fontSize=title_size,
            fillColor=title_color,
        )
    )
    lines = subtitle.split("\n")
    start_y = y + h - 25
    for idx, line in enumerate(lines):
        d.add(
            String(
                x + w / 2,
                start_y - idx * 9.5,
                line,
                textAnchor="middle",
                fontName="Helvetica",
                fontSize=sub_size,
                fillColor=sub_color,
            )
        )


def _draw_arrow(d: Drawing, x1: float, y1: float, x2: float, y2: float, color=SLATE_MID):
    d.add(Line(x1, y1, x2, y2, strokeColor=color, strokeWidth=1.2))
    # Simple arrowhead along axis
    if abs(y2 - y1) > abs(x2 - x1):
        # vertical
        sgn = 1 if y2 > y1 else -1
        d.add(
            Polygon(
                [x2, y2, x2 - 3.5, y2 - 6 * sgn, x2 + 3.5, y2 - 6 * sgn],
                fillColor=color,
                strokeColor=color,
            )
        )
    else:
        # horizontal
        sgn = 1 if x2 > x1 else -1
        d.add(
            Polygon(
                [x2, y2, x2 - 6 * sgn, y2 - 3.5, x2 - 6 * sgn, y2 + 3.5],
                fillColor=color,
                strokeColor=color,
            )
        )


def build_architecture_diagram() -> Drawing:
    w, h = CONTENT_W, 252
    d = Drawing(w, h)

    # Outer backdrop
    d.add(Rect(0, 0, w, h, rx=6, ry=6, fillColor=SURFACE, strokeColor=BORDER, strokeWidth=0.7))

    # Zone 1: Client Zero-Knowledge Trust Zone (Top)
    d.add(
        Rect(
            10,
            174,
            w - 20,
            68,
            rx=5,
            ry=5,
            fillColor=EMERALD_LIGHT,
            strokeColor=EMERALD,
            strokeWidth=1.2,
            strokeDashArray=[4, 3],
        )
    )
    d.add(
        String(
            18,
            230,
            "ZERO-KNOWLEDGE CLIENT TRUST BOUNDARY  (Plaintext & Keys NEVER Leave This Zone)",
            fontName="Helvetica-Bold",
            fontSize=7.4,
            fillColor=EMERALD,
        )
    )
    _draw_box(
        d,
        20,
        182,
        220,
        42,
        "React 18 + TypeScript Web App (:5173)",
        "Web Crypto AES-256-GCM  |  Argon2id / PBKDF2\nDashboard, Files, Backups, SOC, Sharing, Reports",
        NAVY,
        EMERALD,
    )
    _draw_box(
        d,
        262,
        182,
        220,
        42,
        "Windows Desktop Agent (Tauri 2 + Rust)",
        "Explicit Folder Allowlist  |  Zstd + AES-256-GCM\nSHA-256 Merkle  |  Offline Queue  |  Telemetry",
        NAVY,
        EMERALD,
    )

    # Trust Boundary label & arrows down
    _draw_arrow(d, 72, 182, 72, 152, EMERALD)
    _draw_arrow(d, w - 72, 182, w - 72, 152, EMERALD)
    d.add(
        Rect(
            98,
            156,
            w - 196,
            14,
            rx=4,
            ry=4,
            fillColor=colors.white,
            strokeColor=EMERALD,
            strokeWidth=0.6,
        )
    )
    d.add(
        String(
            w / 2,
            160.5,
            "TLS 1.3  |  Ciphertext Chunks + Wrapped Key Envelopes + Metadata Only",
            textAnchor="middle",
            fontName="Helvetica-Bold",
            fontSize=6.9,
            fillColor=NAVY,
        )
    )

    # Zone 2: FastAPI Control Plane (Middle)
    _draw_box(
        d,
        18,
        96,
        w - 36,
        56,
        "FastAPI Control Plane & Security Engine (:8000) — Untrusted With Plaintext",
        "JWT + Rotating Refresh Tokens  |  TOTP & WebAuthn  |  Sliding-Window Rate Limiter  |  RBAC + Tenant Context\n"
        "AI Threat Detector (sv-threat-v1.0: Isolation Forest + Random Forest + Rules)  |  Ed25519 Hash-Chained Audit",
        SLATE_DARK,
        CYAN,
        title_size=8.4,
        sub_size=7.0,
    )

    # Arrows down to Data & Storage Layer
    _draw_arrow(d, 95, 96, 95, 68, SLATE_MID)
    _draw_arrow(d, 251, 96, 251, 68, SLATE_MID)
    _draw_arrow(d, 408, 96, 408, 68, SLATE_MID)

    # Zone 3: Data, Queue & Object Storage Layer (Bottom)
    _draw_box(
        d,
        18,
        14,
        152,
        54,
        "PostgreSQL 18 (FORCE RLS)",
        "35+ Normalized Tables\nMetadata, Envelopes, Audit,\nPolicies, Incidents (No Files)",
        colors.white,
        NAVY,
        title_color=NAVY,
        sub_color=SLATE_MID,
        title_size=7.8,
        sub_size=6.8,
    )
    _draw_box(
        d,
        178,
        14,
        146,
        54,
        "Redis + Celery Workers",
        "Rate Limits & Async Jobs\n(Graceful In-Memory Fallback\nWhen Offline Locally)",
        colors.white,
        AMBER,
        title_color=AMBER,
        sub_color=SLATE_MID,
        title_size=7.8,
        sub_size=6.8,
    )
    _draw_box(
        d,
        332,
        14,
        153,
        54,
        "AWS S3 / Local Encrypted Vault",
        "Ciphertext Chunks Only\nS3 Versioning + Object Lock\nCross-Region DR Replication",
        colors.white,
        EMERALD,
        title_color=EMERALD,
        sub_color=SLATE_MID,
        title_size=7.8,
        sub_size=6.8,
    )
    return d


def build_key_hierarchy_diagram() -> Drawing:
    w, h = CONTENT_W, 198
    d = Drawing(w, h)
    d.add(Rect(0, 0, w, h, rx=6, ry=6, fillColor=SURFACE, strokeColor=BORDER, strokeWidth=0.7))

    d.add(
        String(
            w / 2,
            184,
            "ZERO-KNOWLEDGE CRYPTOGRAPHIC KEY HIERARCHY (SV-CHUNK-V1)",
            textAnchor="middle",
            fontName="Helvetica-Bold",
            fontSize=8.0,
            fillColor=NAVY,
        )
    )

    # Row 1: User Secret / Recovery Key
    _draw_box(
        d,
        24,
        136,
        208,
        38,
        "1. Account Password + Unique Salt",
        "Argon2id (t=3, m=64 MiB, p=4)\nDerives 256-bit Master Key Locally",
        NAVY,
        EMERALD,
        title_size=7.8,
    )
    _draw_box(
        d,
        270,
        136,
        208,
        38,
        "Offline 256-bit Recovery Key",
        "Client-Generated  |  SHA-256 Commitment\nUnwraps Vault KEK If Password Lost",
        SLATE_DARK,
        AMBER,
        title_size=7.8,
    )

    _draw_arrow(d, 128, 136, 128, 114, EMERALD)
    _draw_arrow(d, 374, 136, 374, 114, AMBER)

    # Row 2: HKDF Subkeys & Asymmetric Identity
    _draw_box(
        d,
        24,
        74,
        208,
        40,
        "2. HKDF-SHA-256 Subkey Separation",
        "Vault KEK (AES-256-GCM Wrapping)\nTenant Dedup HMAC Key (Isolated)",
        colors.white,
        EMERALD,
        title_color=EMERALD,
        sub_color=SLATE_MID,
        title_size=7.7,
    )
    _draw_box(
        d,
        270,
        74,
        208,
        40,
        "3. Device & User Asymmetric Keys",
        "X25519 (Key-Envelope Sharing)\nEd25519 (Integrity & Device Signatures)",
        colors.white,
        CYAN,
        title_color=CYAN,
        sub_color=SLATE_MID,
        title_size=7.7,
    )

    _draw_arrow(d, 128, 74, 175, 54, EMERALD)
    _draw_arrow(d, 374, 74, 325, 54, CYAN)

    # Row 3: Per-File DEK -> Chunks
    _draw_box(
        d,
        48,
        12,
        406,
        42,
        "4. Random 256-bit File DEK -> Wrapped Envelope -> Chunked AES-256-GCM",
        "Plaintext -> Zstd Compress -> Split Chunks -> Unique 96-bit Nonce + Canonical AAD\n"
        "(tenant_id | file_id | version | chunk_idx | key_ver) -> Ciphertext + 128-bit GCM Tag + Merkle Root",
        NAVY,
        EMERALD_BRIGHT,
        title_size=7.9,
        sub_size=6.8,
    )
    return d


# ---------------------------------------------------------------------------
# Cover Page Builder
# ---------------------------------------------------------------------------
def build_cover_page(styles: dict) -> List:
    elements = []

    # Top Hero Banner Table
    hero_title = ParagraphStyle(
        "HeroTitle",
        fontName="Helvetica-Bold",
        fontSize=27,
        leading=32,
        textColor=colors.white,
        spaceAfter=6,
    )
    hero_sub = ParagraphStyle(
        "HeroSub",
        fontName="Helvetica",
        fontSize=12.5,
        leading=17.5,
        textColor=colors.HexColor("#A7F3D0"),
        spaceAfter=10,
    )
    hero_tag = ParagraphStyle(
        "HeroTag",
        fontName="Helvetica-Bold",
        fontSize=8.5,
        leading=11,
        textColor=EMERALD_BRIGHT,
        spaceAfter=8,
    )
    hero_desc = ParagraphStyle(
        "HeroDesc",
        fontName="Helvetica",
        fontSize=9.6,
        leading=14,
        textColor=colors.HexColor("#E2E8F0"),
    )

    hero_content = [
        Paragraph("SYSTEM ARCHITECTURE &amp; COMPLETE USER MANUAL", hero_tag),
        Paragraph("SECUREVAULT", hero_title),
        Paragraph(
            "Intelligent Zero-Knowledge Cloud Backup, Cybersecurity &amp; Disaster Recovery Platform",
            hero_sub,
        ),
        Paragraph(
            "End-to-end engineering reference and operational handbook explaining how every "
            "cryptographic, storage, backup, AI threat-detection, SOC, and multi-tenant module "
            "functions — and step-by-step instructions to launch, operate, administer, and test the platform.",
            hero_desc,
        ),
    ]
    hero = Table([[hero_content]], colWidths=[CONTENT_W])
    hero.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, -1), NAVY),
                ("LINEABOVE", (0, 0), (-1, 0), 5, EMERALD_BRIGHT),
                ("LINEBELOW", (0, 0), (-1, -1), 3, EMERALD),
                ("LEFTPADDING", (0, 0), (-1, -1), 20),
                ("RIGHTPADDING", (0, 0), (-1, -1), 20),
                ("TOPPADDING", (0, 0), (-1, -1), 18),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 16),
            ]
        )
    )
    elements.append(Spacer(1, 6))
    elements.append(hero)
    elements.append(Spacer(1, 12))

    # Pillar Highlights (4-column summary strip)
    pillar_title = ParagraphStyle(
        "PillarT",
        fontName="Helvetica-Bold",
        fontSize=8.8,
        leading=11.5,
        textColor=NAVY,
        spaceAfter=2,
    )
    pillar_body = ParagraphStyle(
        "PillarB",
        fontName="Helvetica",
        fontSize=8.0,
        leading=11,
        textColor=SLATE_MID,
    )
    pillars = [
        [
            [
                Paragraph("Zero-Knowledge Crypto", pillar_title),
                Paragraph(
                    "Client-side AES-256-GCM, Argon2id, HKDF, X25519, Ed25519 &amp; offline Recovery Keys.",
                    pillar_body,
                ),
            ],
            [
                Paragraph("Multi-Tenant Isolation", pillar_title),
                Paragraph(
                    "Organizations, departments, 7 RBAC roles &amp; PostgreSQL FORCE ROW LEVEL SECURITY.",
                    pillar_body,
                ),
            ],
            [
                Paragraph("AI Threat Resilience", pillar_title),
                Paragraph(
                    "sv-threat-v1.0 Isolation Forest + Random Forest + safe containment &amp; clean snapshots.",
                    pillar_body,
                ),
            ],
            [
                Paragraph("Verified Cloud DR", pillar_title),
                Paragraph(
                    "AWS S3 SigV4, Versioning, Object Lock, DR replication &amp; SHA-256 chunk verification.",
                    pillar_body,
                ),
            ],
        ]
    ]
    cw = CONTENT_W / 4.0
    pillar_tbl = Table(pillars, colWidths=[cw, cw, cw, cw])
    pillar_tbl.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, -1), SURFACE),
                ("BOX", (0, 0), (-1, -1), 0.7, BORDER),
                ("INNERGRID", (0, 0), (-1, -1), 0.6, BORDER),
                ("LINEABOVE", (0, 0), (-1, 0), 2.5, EMERALD),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ("LEFTPADDING", (0, 0), (-1, -1), 8),
                ("RIGHTPADDING", (0, 0), (-1, -1), 8),
                ("TOPPADDING", (0, 0), (-1, -1), 7),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 7),
            ]
        )
    )
    elements.append(pillar_tbl)
    elements.append(Spacer(1, 12))

    # Document Metadata Table
    today_str = datetime.now(timezone.utc).strftime("%Y-%m-%d")
    meta_rows = [
        ["Platform Version", "SecureVault v1.0.0 (Phases 1–15 Implemented &amp; Verified)"],
        ["Schema Revision", "Alembic 0009_secure_file_sharing (PostgreSQL 18 + FORCE RLS)"],
        ["AI Detection Model", "sv-threat-v1.0 (Scikit-learn Isolation Forest + Random Forest + Rules)"],
        ["Primary Stack", "React 18 / TypeScript / Vite  |  FastAPI / SQLAlchemy  |  Tauri 2 / Rust"],
        ["Cloud Infrastructure", "AWS S3 (Primary + DR CRR + Object Lock), ECS Fargate, RDS, Terraform IaC"],
        ["Automated Verification", "26 / 26 Pytest Security &amp; Integration Suites Passed  |  Vite Production Build Passed"],
        ["Repository", "https://github.com/Nkemal26/securevalt.git (branch: main)"],
        ["Document Generated", f"{today_str} (UTC) — Reflects Verified Codebase Only (No Mocked Claims)"],
    ]
    elements.append(
        styled_table(
            ["Document Control Attribute", "Verified Value"],
            meta_rows,
            [150, CONTENT_W - 150],
            styles,
        )
    )
    elements.append(PageBreak())

    # Manual Contents Roadmap (Top of Page 2, flows directly into Section 1)
    elements.append(Paragraph("Manual Roadmap", styles["H2"]))
    toc_rows = [
        ["Section 1", "Executive Overview &amp; Zero-Knowledge Trust Model", "Core objectives, trust boundaries &amp; what the server can never see."],
        ["Section 2", "End-to-End Architecture &amp; Request Pipeline", "Visual architecture diagram, tech stack &amp; 7-stage security pipeline."],
        ["Section 3", "How Every Core Module Functions (Modules 1–15)", "Deep dive into IAM, RLS, Cryptography, Storage, Agent, Backups, AI, SOC, Audit &amp; Sharing."],
        ["Section 4", "Starting &amp; Testing SecureVault Locally", "Windows PowerShell native launch, Docker Compose launch &amp; 26-suite verification."],
        ["Section 5", "Step-by-Step User Walkthrough (Every Screen)", "Hands-on guide from registration &amp; vault keys through backup, restore, SOC &amp; reports."],
        ["Section 6", "Administrator Operations &amp; AWS Deployment", "Org governance, incident containment, audit anchoring &amp; Terraform cloud rollout."],
        ["Section 7", "Troubleshooting &amp; Production Readiness", "Practical fixes for common errors &amp; honest production prerequisites."],
    ]
    elements.append(
        styled_table(
            ["Section", "Chapter Title", "Summary"],
            toc_rows,
            [62, 205, CONTENT_W - 267],
            styles,
        )
    )
    elements.append(Spacer(1, 14))
    return elements


# ---------------------------------------------------------------------------
# Main Document Sections
# ---------------------------------------------------------------------------
def build_section_1(styles: dict) -> List:
    el = []
    el.append(section_header("01", "Executive Overview & Zero-Knowledge Trust Model", styles))
    el.append(
        Paragraph(
            "<b>SecureVault</b> is a standalone, multi-tenant, <b>zero-knowledge</b> cloud backup, "
            "cybersecurity monitoring, and disaster recovery platform engineered for both "
            "<b>individual users</b> and <b>multi-department organizations</b>. Every file is "
            "compressed and encrypted locally on the user's browser or Windows desktop agent "
            "using authenticated <b>AES-256-GCM</b> encryption before a single byte is transmitted "
            "over the network.",
            styles["Body"],
        )
    )
    el.append(
        Paragraph(
            "Unlike conventional cloud backup tools where the backend server holds decryption keys "
            "or relies on cloud KMS to decrypt customer data on demand, SecureVault enforces a strict "
            "cryptographic separation between the <b>Client Trust Zone</b> and the <b>Server / Cloud "
            "Infrastructure</b>. Even if a cloud storage bucket is exposed or a Platform Super Admin "
            "inspects PostgreSQL tables, customer file contents remain mathematically unreadable.",
            styles["Body"],
        )
    )

    el.append(Paragraph("Zero-Knowledge Trust Boundary Matrix", styles["H2"]))
    trust_rows = [
        [
            "Client Device\n(Browser / Rust Agent)",
            "Plaintext files, Master Key (derived in memory), Vault KEK, unwrapped File DEKs, Recovery Key",
            "Performs Zstd compression, chunked AES-256-GCM encryption, SHA-256 Merkle hashing, and local decryption.",
        ],
        [
            "FastAPI Control Plane\n(:8000)",
            "Account metadata, Argon2id password hashes, encrypted key envelopes, SHA-256 chunk hashes, behavioral telemetry",
            "NEVER receives plaintext passwords stored at rest, plaintext files, or unwrapped user DEKs.",
        ],
        [
            "PostgreSQL 18\n(FORCE RLS)",
            "35+ normalized tables: users, orgs, policies, job state, encrypted envelopes, audit ledger",
            "NEVER stores raw file blobs or plaintext encryption keys; enforces cross-tenant isolation via FORCE RLS.",
        ],
        [
            "AWS S3 / Local\nEncrypted Vault",
            "Opaque AES-256-GCM ciphertext chunks, S3 version IDs, Object Lock metadata",
            "Cannot decrypt chunks without client-held keys; protects durability via Versioning, Object Lock &amp; DR CRR.",
        ],
        [
            "AWS KMS\n(Infrastructure Only)",
            "Infrastructure secrets (RDS storage encryption, Secrets Manager, CloudWatch logs)",
            "PROHIBITED from wrapping, storing, or decrypting customer Data Encryption Keys (DEKs).",
        ],
        [
            "Platform Super Admin",
            "Global platform health, account suspension, infrastructure diagnostics, audit verification",
            "Does NOT automatically gain cryptographic access to any individual or organizational files.",
        ],
    ]
    el.append(
        styled_table(
            ["System Component", "What It Holds / Sees", "Strict Security Guarantee"],
            trust_rows,
            [115, 192, CONTENT_W - 307],
            styles,
        )
    )
    el.append(Spacer(1, 6))
    el.append(
        callout(
            "Honest Engineering Principle (Zero Mocked Operations)",
            "Every screen in SecureVault queries live FastAPI endpoints, live PostgreSQL 18 records, "
            "real encrypted chunk storage, and a genuinely trained scikit-learn AI model (<b>sv-threat-v1.0</b>). "
            "When optional external services such as AWS S3 credentials or Redis are not configured locally, "
            "the platform explicitly reports <b>NOT CONFIGURED</b> or <b>UNAVAILABLE</b> on <code>/status</code> "
            "and returns honest HTTP <code>503</code> responses on live AWS endpoints rather than simulating success.",
            styles,
            kind="security",
        )
    )
    el.append(PageBreak())
    return el


def build_section_2(styles: dict) -> List:
    el = []
    el.append(section_header("02", "End-to-End Architecture & Request Pipeline", styles))
    el.append(
        Paragraph(
            "SecureVault separates presentation, cryptographic processing, control-plane orchestration, "
            "relational metadata persistence, asynchronous task queues, and immutable ciphertext object storage "
            "into clearly isolated tiers.",
            styles["Body"],
        )
    )
    el.append(Spacer(1, 4))
    el.append(KeepTogether([build_architecture_diagram(), Spacer(1, 8)]))

    el.append(Paragraph("Technology Stack Summary", styles["H2"]))
    stack_rows = [
        ["Web Frontend", "React 18, TypeScript, Vite 6, Tailwind CSS, React Router, TanStack Query, Zustand, Recharts, Web Crypto API"],
        ["Backend API", "Python 3.12, FastAPI, SQLAlchemy 2.0, Pydantic v2, Alembic (9 migrations), ReportLab (PDF), WebSockets"],
        ["Database &amp; Cache", "PostgreSQL 18 (UUIDs, UTC timestamps, FORCE ROW LEVEL SECURITY), Redis 7, Celery Workers"],
        ["Windows Desktop", "Tauri 2 shell + restricted Rust backup agent core (aes-gcm, zstd, sha2, notify, rusqlite/offline queue)"],
        ["Cryptography", "AES-256-GCM, Argon2id (argon2-cffi), HKDF-SHA-256, SHA-256, X25519, Ed25519, TLS 1.3"],
        ["AI / ML Engine", "Scikit-learn 1.10 (Isolation Forest + Random Forest), NumPy, Pandas, Joblib (sv-threat-v1.0)"],
        ["Cloud &amp; IaC", "AWS S3 (Versioning, Object Lock, CRR), RDS, ECS Fargate, ECR, SQS, SNS, KMS (infra), WAFv2, Terraform"],
    ]
    el.append(
        styled_table(
            ["Layer", "Implemented Technologies"],
            stack_rows,
            [110, CONTENT_W - 110],
            styles,
        )
    )
    el.append(Spacer(1, 8))

    el.append(Paragraph("7-Stage API Security Request Lifecycle", styles["H2"]))
    el.append(
        Paragraph(
            "Every protected API request traversing <code>/api/v1/*</code> passes through seven deterministic "
            "defense-in-depth stages before touching any tenant record:",
            styles["Body"],
        )
    )
    el.append(
        bullet_list(
            [
                "<b>1. Transport &amp; Security Headers:</b> Strict CORS allowlist, HSTS, CSP, X-Frame-Options, X-Content-Type-Options, and request correlation IDs.",
                "<b>2. Sliding-Window Rate Limiting:</b> Per-IP and per-route rate limits backed by Redis (with automatic in-memory fallback when Redis is offline locally).",
                "<b>3. Cryptographic Token Authentication:</b> Short-lived JWT access tokens (HS256/RS256 verified) tied to an active, non-revoked <code>user_sessions</code> record and non-suspended account.",
                "<b>4. RBAC &amp; Policy Authorization:</b> Role-based and attribute-based permission checks across the 7 canonical roles and 14 granular permissions, including org-level mandatory MFA enforcement.",
                "<b>5. PostgreSQL Tenant Context &amp; FORCE RLS:</b> Database session executes <code>SET LOCAL app.current_tenant_id</code> so PostgreSQL enforces tenant isolation even at the SQL engine layer.",
                "<b>6. Strict Schema Validation &amp; Business Logic:</b> Pydantic v2 validates every field, enforces cryptographic anti-downgrade rules, verifies SHA-256 hashes, and never exposes internal tracebacks.",
                "<b>7. Tamper-Evident Audit Recording:</b> Sensitive actions append a canonical SHA-256 hash-chained, Ed25519-signed entry into <code>audit_logs</code>.",
            ],
            styles,
        )
    )
    el.append(Spacer(1, 8))
    return el


def build_section_3(styles: dict) -> List:
    el = []
    el.append(section_header("03", "How Every Core Module Functions (Modules 1–15)", styles))

    # 3.1 IAM
    el.append(Paragraph("3.1 Identity &amp; Access Management (Module 1)", styles["H2"]))
    el.append(
        Paragraph(
            "SecureVault implements a single unified authentication subsystem with zero plaintext secrets stored "
            "anywhere in PostgreSQL:",
            styles["Body"],
        )
    )
    el.append(
        bullet_list(
            [
                "<b>Password Storage:</b> Hashed with <b>Argon2id</b> (memory-hard KDF) via <code>argon2-cffi</code>; email verification and password reset tokens are stored only as SHA-256 digests with short expirations.",
                "<b>Session &amp; Refresh-Token Rotation:</b> Every refresh issues a brand-new refresh token and invalidates the previous one. Reusing a previously rotated token triggers automatic <b>token-family revocation</b> to neutralize stolen sessions.",
                "<b>Multi-Factor Authentication (MFA):</b> Supports TOTP authenticator apps (secret encrypted at rest via AES-256-GCM), <b>10 single-use Argon2id-hashed recovery codes</b>, and cryptographic <b>WebAuthn/Passkey</b> assertions (ECDSA P-256 / Ed25519 signature verification plus monotonic <code>signCount</code> replay detection).",
                "<b>Brute-Force &amp; Suspicious Login Defense:</b> Tracks failed attempts per account/IP, enforces temporary lockouts, computes login risk scores (new IP, user-agent anomaly, failed bursts), logs every login attempt, and supports Platform Super Admin account suspension.",
            ],
            styles,
        )
    )

    # 3.2 Organizations & Multi-Tenancy
    el.append(Paragraph("3.2 Individual &amp; Organizational Multi-Tenancy (Module 2)", styles["H2"]))
    el.append(
        Paragraph(
            "SecureVault natively supports both <b>Individual Personal Vaults</b> and <b>Enterprise Organizations</b> "
            "with departments, hashed email invitations, storage quotas, mandatory MFA enforcement, and "
            "seven canonical RBAC roles: <i>Individual User, Organization Owner, Organization Admin, "
            "Backup Admin, Security Admin, Auditor,</i> and <i>Platform Super Admin</i>.",
            styles["Body"],
        )
    )
    el.append(
        Paragraph(
            "Beyond application-layer checks, SecureVault enables <b>PostgreSQL FORCE ROW LEVEL SECURITY</b> "
            "on tenant-scoped tables. Every query executes inside a tenant-bound transaction so Organization A "
            "can never query, modify, or enumerate Organization B's metadata, devices, backups, or incidents.",
            styles["Body"],
        )
    )

    # 3.3 Encryption & Key Management
    el.append(Paragraph("3.3 Zero-Knowledge Encryption &amp; Key Management (Module 3)", styles["H2"]))
    el.append(
        Paragraph(
            "Every file protected by SecureVault follows the versioned <b>SV-CHUNK-V1</b> cryptographic protocol:",
            styles["Body"],
        )
    )
    el.append(KeepTogether([build_key_hierarchy_diagram(), Spacer(1, 7)]))
    el.append(
        bullet_list(
            [
                "<b>Compression Before Encryption:</b> Data is compressed with Zstandard (<code>zstd</code>) <i>prior</i> to encryption so storage savings work without attempting to compress high-entropy ciphertext.",
                "<b>Chunked AES-256-GCM:</b> Files are split into chunks; each chunk receives a freshly generated random <b>96-bit nonce</b> (never reused with the same DEK) and a 128-bit authentication tag.",
                "<b>Canonical AAD Binding:</b> Authenticated Associated Data cryptographically binds <code>tenant_id</code>, <code>file_id</code>, <code>version_number</code>, <code>chunk_index</code>, and <code>key_version</code> into every GCM tag — stopping chunk swapping, reordering, or cross-tenant transplantation.",
                "<b>Key Rotation &amp; Anti-Downgrade:</b> Rotating a vault key increments <code>key_version</code> monotonically; the API rejects older or weaker algorithm parameters to prevent downgrade attacks.",
                "<b>Offline Recovery Key:</b> Users generate a high-entropy Recovery Key locally. Only a SHA-256 commitment and an encrypted KEK recovery envelope are stored on the server, allowing password-loss recovery without ever exposing plaintext keys.",
            ],
            styles,
        )
    )
    el.append(
        callout(
            "Critical Cryptographic Responsibility (Key Loss Consequence)",
            "Because SecureVault is genuinely zero-knowledge, <b>no administrator or support engineer can recover "
            "your files if you lose BOTH your vault password AND your offline Recovery Key</b>. Immediately "
            "generate and store your Recovery Key in a secure offline location on the <code>/vault-keys</code> page.",
            styles,
            kind="warning",
        )
    )

    # 3.4 File Management, Deduplication & AWS Storage
    el.append(Paragraph("3.4 File Management, Deduplication &amp; Distributed Storage (Modules 4, 6 &amp; 7)", styles["H2"]))
    el.append(
        bullet_list(
            [
                "<b>Complete Encrypted File Operations:</b> Nested folder hierarchies, search, filtering, renaming, immutable version history, soft-delete Trash &amp; Restore, and cryptographic integrity verification before accepting restored bytes.",
                "<b>Tenant-Isolated Keyed Deduplication:</b> Instead of unsafe global plaintext hashing (which leaks whether another customer owns a file), SecureVault computes tenant-keyed <code>HMAC-SHA-256</code> chunk identifiers. Duplicate chunks within the same tenant are skipped cleanly, and organizations can disable deduplication per policy for ultra-sensitive workloads.",
                "<b>Dual Real Storage Backends:</b> Configured via <code>STORAGE_BACKEND</code> in <code>.env</code>. In <code>local_encrypted_vault</code> mode, actual AES-256-GCM ciphertext chunks are persisted on local disk (<code>backend/local_encrypted_vault/</code>) with SHA-256 verification. In <code>aws_s3</code> mode, the backend uses genuine <code>boto3</code> SigV4 presigned PUT/GET URLs, multipart uploads, <code>HeadObject</code> verification, S3 Versioning, S3 Object Lock, and Cross-Region Replication (CRR).",
            ],
            styles,
        )
    )

    # 3.5 Windows Desktop Agent & Devices
    el.append(Paragraph("3.5 Windows Desktop Backup Agent &amp; Device Management (Modules 8 &amp; 10)", styles["H2"]))
    el.append(
        Paragraph(
            "Authorized endpoints register via <code>/api/v1/devices/register</code> with device-specific "
            "<b>Ed25519</b> and <b>X25519</b> public keys, OS metadata, agent version, and an explicit "
            "<b>authorized folder allowlist</b>. The desktop client (<code>desktop/src-tauri/</code> + "
            "<code>desktop/backup-agent/</code>) is written in <b>Tauri 2 + Rust</b> and strictly monitors "
            "only user-selected folders — never keylogging or scanning unauthorized personal paths.",
            styles["Body"],
        )
    )
    el.append(
        bullet_list(
            [
                "<b>Rust Agent Modules:</b> <code>crypto.rs</code> (AES-256-GCM + Zstd + SHA-256), <code>watcher.rs</code> (real-time filesystem change monitoring &amp; ransomware telemetry), and <code>offline_queue.rs</code> (persistent retry queue when offline).",
                "<b>Endpoint Governance:</b> Live heartbeats report disk capacity and agent health. Administrators can isolate a compromised device (pausing uploads) or permanently revoke its registration.",
            ],
            styles,
        )
    )

    # 3.6 Backup Engine & Recovery
    el.append(Paragraph("3.6 Automated Backup Engine &amp; Verified Disaster Recovery (Modules 5 &amp; 9-DR)", styles["H2"]))
    el.append(
        Paragraph(
            "Backup policies bind protected folder lists, exclusion globs, schedule cron/frequency, "
            "backup mode (<b>full</b>, <b>incremental</b>, or <b>differential</b>), bandwidth caps, "
            "and retention policies (including optional S3 Object Lock governance/compliance modes).",
            styles["Body"],
        )
    )
    el.append(
        bullet_list(
            [
                "<b>Clean Recovery Points:</b> Every completed backup emits a chunk-verified <code>RecoveryPoint</code> snapshot referencing exact immutable file versions and Merkle roots.",
                "<b>Interrupted-Transfer &amp; Job Retry:</b> Failed or interrupted backup jobs can be retried cleanly without re-uploading already verified chunks.",
                "<b>Cryptographically Verified Restore:</b> Recovery jobs record every restore request in PostgreSQL and verify chunk SHA-256 hashes and AES-256-GCM authentication tags before writing restored data to disk.",
            ],
            styles,
        )
    )

    # 3.7 AI Threat Detection
    el.append(Paragraph("3.7 AI-Powered Threat Detection &amp; Safe Containment (Module 9)", styles["H2"]))
    el.append(
        Paragraph(
            "SecureVault's AI engine (<code>sv-threat-v1.0</code>, trained via <code>ai-models/train_ransomware_models.py</code>) "
            "evaluates <b>9 privacy-preserving behavioral telemetry features</b> — never inspecting private file contents:",
            styles["Body"],
        )
    )
    el.append(
        Paragraph(
            "<i>Features:</i> <code>files_modified_per_min</code>, <code>files_deleted_per_min</code>, "
            "<code>files_renamed_per_min</code>, <code>suspicious_ext_ratio</code>, <code>entropy_delta_hint</code>, "
            "<code>failed_auth_attempts</code>, <code>backup_frequency_zscore</code>, "
            "<code>storage_growth_ratio</code>, and <code>config_change_flags</code>.",
            styles["Body"],
        )
    )
    ai_rows = [
        ["Isolation Forest\n(Unsupervised Anomaly)", "0.8503", "1.0000", "0.9191", "0.0587", "TN=353, FP=22, FN=0, TP=125"],
        ["Random Forest\n(Supervised Classifier)", "1.0000", "0.9840", "0.9919", "0.0000", "TN=375, FP=0, FN=2, TP=123"],
    ]
    el.append(
        styled_table(
            ["Model (sv-threat-v1.0, N=500 Test Split)", "Precision", "Recall", "F1-Score", "FPR", "Confusion Matrix"],
            ai_rows,
            [140, 52, 48, 52, 46, CONTENT_W - 338],
            styles,
        )
    )
    el.append(Spacer(1, 5))
    el.append(
        Paragraph(
            "<i>Evaluation Transparency:</i> The benchmark includes overlapping heavy-benign workloads "
            "(such as software builds/archives) and stealthy slow-encryption ransomware scenarios. "
            "SecureVault explicitly reports false-positive and false-negative rates and never claims 100% detection.",
            styles["Small"],
        )
    )
    el.append(
        callout(
            "Safe Automated Containment (Zero Destructive Actions)",
            "When high-confidence ransomware or mass-deletion behavior is detected, SecureVault combines "
            "Isolation Forest, Random Forest, and deterministic rules to: (1) create a <b>Security Event</b> &amp; "
            "<b>Incident</b>, (2) place a <b>Preservation Hold</b> on all existing clean Recovery Points so encrypted "
            "garbage cannot overwrite clean backups, (3) <b>pause active backup jobs</b> for the suspect device, and "
            "(4) notify authorized admins. <b>High-impact device isolation requires explicit analyst approval</b>, "
            "and the system NEVER automatically deletes files or destroys recovery points.",
            styles,
            kind="security",
        )
    )

    # 3.8 SOC, Audit & Notifications
    el.append(Paragraph("3.8 Security Operations Center, Tamper-Evident Audit &amp; Notifications (Modules 11, 13 &amp; 14)", styles["H2"]))
    el.append(
        bullet_list(
            [
                "<b>SOC Incident Management:</b> Analysts filter security events, inspect contributing AI behavioral indicators, distinguish anomalies from confirmed incidents, record investigation notes, mark false positives, and trigger approved containment actions.",
                "<b>Tamper-Evident Audit Ledger:</b> Every sensitive record in <code>audit_logs</code> stores <code>prev_hash</code>, canonical payload SHA-256 <code>record_hash</code>, and an <b>Ed25519 digital signature</b>. Running <code>GET /api/v1/audit/verify</code> detects any tampered, deleted, or reordered rows.",
                "<b>External Checkpoints:</b> Because a database hash chain alone is not absolutely immutable if an attacker compromises the DB and signing key simultaneously, SecureVault supports exporting signed <b>audit checkpoints</b> to independently protected S3 Object Lock storage.",
                "<b>Notification Center:</b> Persists real-time in-app alerts (backup failures, security alerts, storage warnings, recovery completions, suspicious logins) with user-configurable notification preferences.",
            ],
            styles,
        )
    )

    # 3.9 Sharing & Analytics
    el.append(Paragraph("3.9 End-to-End Encrypted Sharing &amp; Analytics Reporting (Modules 12 &amp; 15)", styles["H2"]))
    el.append(
        bullet_list(
            [
                "<b>Zero-Knowledge File Sharing:</b> Owners re-wrap the File DEK for a recipient's <b>X25519</b> public key (or share-specific key envelope) with optional <b>Argon2id password protection</b>, expiration timestamps, download count limits, and instant revocation. The server never sees plaintext. <i>Honest limitation:</i> Revoking a share prevents future server access, but already downloaded local copies on a recipient's device cannot be remotely erased.",
                "<b>Analytics &amp; Exportable Reports:</b> The <code>/analytics</code> dashboard renders live PostgreSQL aggregations using Recharts (backup success/failure rates, deduplication savings, storage growth, threat detections, recovery stats) and exports authentic <b>CSV</b> and binary <b>PDF</b> reports generated server-side via ReportLab.",
            ],
            styles,
        )
    )

    el.append(Spacer(1, 10))
    return el


def build_section_4(styles: dict) -> List:
    el = []
    el.append(section_header("04", "How to Start, Stop & Verify SecureVault Locally", styles))
    el.append(
        Paragraph(
            "You can launch SecureVault on Windows using either <b>Option A (Native PowerShell — Recommended "
            "when Docker Desktop is not running)</b> or <b>Option B (Docker Compose — Starts PostgreSQL, "
            "Redis, Celery, Backend, and Frontend together)</b>.",
            styles["Body"],
        )
    )

    # Prerequisites
    el.append(Paragraph("4.1 Environment Prerequisites", styles["H2"]))
    pre_rows = [
        ["PostgreSQL 18", "Required (Installed locally at C:\\Program Files\\PostgreSQL\\18\\bin\\)", "Stores all relational metadata with FORCE RLS."],
        ["Python 3.12 (.venv)", "Required (Pre-configured in backend\\.venv\\)", "Runs FastAPI API, Alembic migrations, AI engine &amp; pytest."],
        ["Node.js 20+ / npm", "Required (Dependencies installed in frontend\\node_modules\\)", "Runs React + TypeScript Vite dev server &amp; build."],
        ["Docker Desktop", "Optional (Required only for Docker Compose / Redis broker)", "Provides live Redis + Celery workers alongside PG."],
        ["AWS Credentials", "Optional (Required only when STORAGE_BACKEND=aws_s3)", "Enables live AWS S3 uploads, Object Lock &amp; DR CRR."],
        ["Rustup / Cargo", "Optional (Required only to compile Windows Tauri .exe)", "Builds desktop/src-tauri &amp; desktop/backup-agent."],
    ]
    el.append(
        styled_table(
            ["Dependency", "Requirement Status", "Purpose"],
            pre_rows,
            [105, 195, CONTENT_W - 300],
            styles,
        )
    )
    el.append(Spacer(1, 8))

    # Option A
    el.append(Paragraph("4.2 Option A: Native Windows Launch (3 PowerShell Terminals)", styles["H2"]))
    el.append(
        Paragraph(
            "Open three separate PowerShell windows in the project root "
            "<code>C:\\Users\\THE EYE INFORMATIQUE\\Desktop\\secure vault</code> and run these commands in order:",
            styles["Body"],
        )
    )
    el.append(
        code_block(
            [
                'cd "C:\\Users\\THE EYE INFORMATIQUE\\Desktop\\secure vault"',
                '& "C:\\Program Files\\PostgreSQL\\18\\bin\\postgres.exe" -D postgres_data -p 5432',
            ],
            styles,
            caption="Terminal 1 — Start PostgreSQL 18 Database (Keep Open)",
        )
    )
    el.append(
        code_block(
            [
                'cd "C:\\Users\\THE EYE INFORMATIQUE\\Desktop\\secure vault\\backend"',
                '.venv\\Scripts\\alembic.exe upgrade head',
                '.venv\\Scripts\\python.exe -m uvicorn app.main:app --host 0.0.0.0 --port 8000 --reload',
            ],
            styles,
            caption="Terminal 2 — Apply Migrations & Start FastAPI Control Plane (:8000)",
        )
    )
    el.append(
        code_block(
            [
                'cd "C:\\Users\\THE EYE INFORMATIQUE\\Desktop\\secure vault\\frontend"',
                'npm run dev',
            ],
            styles,
            caption="Terminal 3 — Start React + TypeScript Frontend (:5173)",
        )
    )
    el.append(
        Paragraph(
            "Once all three terminals are running, open your browser to: "
            "<b>Web Application:</b> <code>http://localhost:5173</code>  |  "
            "<b>Interactive Swagger API Docs:</b> <code>http://localhost:8000/api/docs</code>  |  "
            "<b>Health Endpoint:</b> <code>http://localhost:8000/api/v1/health</code>.",
            styles["Body"],
        )
    )

    # Option B
    el.append(Paragraph("4.3 Option B: Full Stack via Docker Compose (Includes Redis &amp; Celery)", styles["H2"]))
    el.append(
        Paragraph(
            "First launch <b>Docker Desktop</b> from the Windows Start Menu and wait until the bottom-left status "
            "bar shows <b>Engine running</b> (green). Then run:",
            styles["Body"],
        )
    )
    el.append(
        code_block(
            [
                'cd "C:\\Users\\THE EYE INFORMATIQUE\\Desktop\\secure vault"',
                'Copy-Item .env.example .env   # Skip if .env already exists',
                'docker compose up --build',
                '# In a second terminal once containers are healthy:',
                'docker compose exec backend alembic upgrade head',
            ],
            styles,
            caption="Docker Compose Startup (PostgreSQL + Redis + Celery + FastAPI + Frontend)",
        )
    )

    # Stopping & Testing
    el.append(Paragraph("4.4 Stopping Cleanly &amp; Running Automated Verification", styles["H2"]))
    el.append(
        code_block(
            [
                '# Stop Native Servers: Press Ctrl+C in Terminals 3, 2, and 1',
                '# Stop Docker Stack:   docker compose down',
                '',
                '# Run the Full 26-Test Security, Integration & Build Verification Script:',
                'cd "C:\\Users\\THE EYE INFORMATIQUE\\Desktop\\secure vault"',
                'powershell -ExecutionPolicy Bypass -File scripts\\run_tests_with_pg.ps1',
            ],
            styles,
            caption="Clean Shutdown & End-to-End Test Suite Execution",
        )
    )

    el.append(Spacer(1, 10))
    return el


def build_section_5(styles: dict) -> List:
    el = [PageBreak()]
    el.append(section_header("05", "Step-by-Step User Walkthrough (Using Every Screen)", styles))
    el.append(
        Paragraph(
            "Follow this end-to-end operational sequence to experience every major capability of SecureVault "
            "in the web interface at <code>http://localhost:5173</code>.",
            styles["Body"],
        )
    )

    walkthrough_rows = [
        [
            "Step 1\nSystem Diagnostics\n(/status)",
            "Verify Control Plane API shows <b>CONNECTED (1.0.0)</b> and PostgreSQL shows <b>CONNECTED "
            "(0009_secure_file_sharing)</b>. Inspect the live Zero-Knowledge Cryptographic Posture card "
            "(AES-256-GCM, Argon2id, X25519/Ed25519, AWS KMS Prohibited). Note: Redis shows UNAVAILABLE "
            "without Docker and AWS S3 shows NOT CONFIGURED until real AWS keys are supplied.",
        ],
        [
            "Step 2\nRegister &amp; Verify\n(/register)",
            "Click <b>Create Account</b>, enter your email, full name, and a strong password (min 12 chars "
            "with mixed classes), and choose <b>Individual</b> or <b>Organization</b> account type. In local "
            "development mode, copy the verification token displayed/logged and complete email verification.",
        ],
        [
            "Step 3\nSign In\n(/login)",
            "Authenticate with your verified credentials. SecureVault issues a short-lived JWT access token "
            "and an HttpOnly/rotating refresh token bound to your session record. If MFA is enabled, enter "
            "your 6-digit TOTP code or one of your 10 single-use recovery codes.",
        ],
        [
            "Step 4\nVault Keys &amp; Recovery\n(/vault-keys)",
            "<b>Do this before uploading files.</b> Initialize your Zero-Knowledge Vault Key Profile "
            "(Argon2id parameters + versioned key metadata), generate your offline <b>Recovery Key</b>, and "
            "save it securely offline. You can also rotate keys here with automatic anti-downgrade validation.",
        ],
        [
            "Step 5\nEncrypted Files\n(/files)",
            "Create folders, select local files, and click <b>Encrypt &amp; Upload</b>. Your browser's Web "
            "Crypto API generates a random 256-bit File DEK, encrypts chunks with AES-256-GCM + unique nonces "
            "+ canonical AAD, wraps the DEK, and uploads ciphertext only. Test <b>Download &amp; Decrypt</b>, "
            "inspect <b>Version History</b>, delete to <b>Trash</b>, and <b>Restore</b>.",
        ],
        [
            "Step 6\nOrganizations &amp; RBAC\n(/organizations)",
            "Create an organization, add departments, invite team members (generates secure hashed invite "
            "tokens), assign roles (Owner, Org Admin, Backup Admin, Security Admin, Auditor), enforce mandatory "
            "MFA, and manage tenant storage quotas — all isolated via PostgreSQL FORCE RLS.",
        ],
        [
            "Step 7\nDevices &amp; Agent\n(/devices)",
            "Register a Windows endpoint with its Ed25519/X25519 public keys and an explicit allowlist of "
            "folders to protect. Monitor heartbeats, disk health, backup status, and test <b>Isolate</b> or "
            "<b>Revoke</b> controls for compromised endpoints.",
        ],
        [
            "Step 8\nBackups &amp; Recovery\n(/backups)",
            "Create a <b>Retention Policy</b> and a <b>Backup Policy</b> (full / incremental / differential, "
            "schedule, exclusions), trigger a backup job, inspect job items and retry behavior, verify clean "
            "<b>Recovery Points</b>, and run a cryptographically verified point-in-time <b>Restore Job</b>.",
        ],
        [
            "Step 9\nAI Threat Detection &amp; SOC\n(/soc)",
            "Submit or review endpoint behavioral telemetry scored live by <code>sv-threat-v1.0</code>. "
            "Inspect severity, detection confidence, and behavioral indicators. For suspected ransomware, "
            "observe automatic clean recovery point preservation + backup pause, add analyst notes, mark false "
            "positives, or approve device isolation. Verify the Ed25519 audit chain and export signed checkpoints.",
        ],
        [
            "Step 10\nSharing &amp; Reports\n(/analytics)",
            "Review live Recharts visualizations for backup reliability, storage efficiency, and threats. "
            "Export live <b>CSV</b> or binary <b>PDF</b> compliance reports. Create zero-knowledge encrypted "
            "shares (X25519 recipient envelopes, optional Argon2id password, expiry, download cap) and test "
            "instant share revocation.",
        ],
        [
            "Step 11\nAccount Security\n(/security)",
            "Enable <b>TOTP MFA</b> (scan secret/URI + generate 10 recovery codes), register a <b>WebAuthn "
            "Passkey</b>, audit your login history, and revoke active sessions across other browsers or devices.",
        ],
    ]
    el.append(
        styled_table(
            ["Workflow Step &amp; Route", "Exact Actions &amp; What Happens Under the Hood"],
            walkthrough_rows,
            [115, CONTENT_W - 115],
            styles,
        )
    )
    el.append(Spacer(1, 8))
    el.append(
        callout(
            "Using the Interactive API Documentation (Swagger UI)",
            "Developers and evaluators can exercise every REST endpoint directly at "
            "<code>http://localhost:8000/api/docs</code>. Call <code>POST /api/v1/auth/login</code>, copy "
            "the returned <code>access_token</code>, click the green <b>Authorize</b> button in the top-right "
            "corner, and paste <code>Bearer &lt;token&gt;</code> to run authenticated requests.",
            styles,
            kind="info",
        )
    )
    return el


def build_section_6(styles: dict) -> List:
    el = [PageBreak()]
    el.append(section_header("06", "Administrator Operations & AWS Cloud Deployment", styles))

    el.append(Paragraph("6.1 Organizational &amp; SOC Administrator Workflows", styles["H2"]))
    el.append(
        bullet_list(
            [
                "<b>Enforce Organization MFA:</b> Organization Owners/Admins should enable mandatory MFA under <code>/organizations</code> so no member can access organizational metadata without a second factor.",
                "<b>Monitor &amp; Triage SOC Incidents:</b> Security Admins review high-risk detections on <code>/soc</code>. Confirm whether a high-modification burst is legitimate (e.g., build tool — mark as <i>false positive</i> to release holds) or active ransomware (approve <i>device isolation</i> and recover from the preserved clean <code>RecoveryPoint</code>).",
                "<b>Verify &amp; Anchor Audit Logs:</b> Auditors and Security Admins run periodic audit verification (<code>GET /api/v1/audit/verify</code>) and trigger external checkpoint anchoring (<code>POST /api/v1/audit/checkpoints</code>) so the latest signed chain tip is backed up outside PostgreSQL.",
                "<b>Least-Privilege Separation:</b> Auditors have read-only verification permissions; Backup Admins manage policies and restores; Platform Super Admins manage service health and account suspension without ever gaining plaintext decryption access.",
            ],
            styles,
        )
    )

    el.append(Paragraph("6.2 Activating Live AWS S3 &amp; Terraform Infrastructure", styles["H2"]))
    el.append(
        Paragraph(
            "SecureVault ships with complete modular Terraform infrastructure in "
            "<code>infrastructure/aws/terraform/</code> provisioning: Primary &amp; DR S3 buckets "
            "(Versioning + Object Lock + Cross-Region Replication), dedicated Audit Checkpoint bucket, "
            "least-privilege IAM roles, infrastructure-only AWS KMS key, SQS/SNS queues, ECS Fargate "
            "service definitions, CloudWatch logging, and AWS WAFv2 rules.",
            styles["Body"],
        )
    )
    el.append(
        code_block(
            [
                '# 1. Configure AWS storage in .env (NEVER commit .env to GitHub):',
                'STORAGE_BACKEND=aws_s3',
                'AWS_REGION=us-east-1',
                'AWS_DR_REGION=us-west-2',
                'AWS_S3_BUCKET_PRIMARY=securevault-prod-primary-<unique-id>',
                'AWS_S3_BUCKET_DR=securevault-prod-dr-<unique-id>',
                'AWS_S3_BUCKET_AUDIT_CHECKPOINTS=securevault-prod-audit-<unique-id>',
                '# Prefer IAM Task Roles on ECS Fargate; use short-lived STS creds locally.',
                '',
                '# 2. Deploy AWS infrastructure with Terraform:',
                'cd infrastructure/aws/terraform',
                'terraform init',
                'terraform plan -var-file="prod.tfvars"',
                'terraform apply -var-file="prod.tfvars"',
            ],
            styles,
            caption="AWS S3 Activation & Terraform Provisioning Steps",
        )
    )
    el.append(
        callout(
            "Safety Warning for S3 Object Lock Compliance Mode",
            "Do NOT enable irreversible S3 Object Lock <b>COMPLIANCE</b> retention mode on production buckets "
            "until you have tested retention windows in a staging account using <b>GOVERNANCE</b> mode first. "
            "Objects locked in COMPLIANCE mode cannot be deleted even by the AWS account root user until expiry.",
            styles,
            kind="danger",
        )
    )

    el.append(Paragraph("6.3 Building the Windows Desktop Backup Agent", styles["H2"]))
    el.append(
        Paragraph(
            "The Rust backup agent core (<code>desktop/backup-agent/</code>) and Tauri 2 shell "
            "(<code>desktop/src-tauri/</code>) are complete in source form. On a Windows workstation with "
            "<b>Rustup / Cargo</b> and <b>Visual Studio C++ Build Tools</b> installed, compile and test with:",
            styles["Body"],
        )
    )
    el.append(
        code_block(
            [
                'cd "C:\\Users\\THE EYE INFORMATIQUE\\Desktop\\secure vault\\desktop\\backup-agent"',
                'cargo test',
                'cd "..\\"',
                'npm install',
                'npm run tauri build',
            ],
            styles,
            caption="Compiling the Windows Tauri 2 + Rust Desktop Agent",
        )
    )
    el.append(Spacer(1, 10))
    return el


def build_section_7(styles: dict) -> List:
    el = []
    el.append(section_header("07", "Troubleshooting & Honest Verification Summary", styles))

    el.append(Paragraph("7.1 Quick Troubleshooting Reference", styles["H2"]))
    ts_rows = [
        [
            "docker compose fails:\n//./pipe/dockerDesktopLinuxEngine\nnot found",
            "Docker Desktop Engine is not running.",
            "Either open Docker Desktop and wait for 'Engine running', OR use Option A (Native Windows PowerShell launch in Section 4.2) which requires no Docker.",
        ],
        [
            "/status shows\nRedis Broker: UNAVAILABLE",
            "Redis container is not started (normal during Native Windows launch).",
            "Completely safe for local testing — FastAPI uses an automatic in-memory fallback for rate limiting. Start Redis via <code>docker compose up -d redis</code> when needed.",
        ],
        [
            "/status shows\nAWS S3: NOT CONFIGURED",
            "Real AWS credentials &amp; bucket names are not set in <code>.env</code>.",
            "Normal for local mode (uses <code>local_encrypted_vault</code>). Configure <code>STORAGE_BACKEND=aws_s3</code> and IAM/STS credentials for live cloud storage.",
        ],
        [
            "PostgreSQL fails to bind\nport 5432",
            "Another PostgreSQL service or prior instance already owns port 5432.",
            "Check running listeners with <code>netstat -ano | findstr :5432</code> or stop the existing Windows PostgreSQL service before starting <code>postgres.exe</code>.",
        ],
        [
            "HTTP 401 on protected API\nafter token refresh",
            "Refresh token expired or a previously rotated token was replayed (family revoked).",
            "Sign in again via <code>/login</code> to establish a clean session family.",
        ],
        [
            "Cannot decrypt file after\npassword reset",
            "Zero-knowledge Vault KEK cannot be unwrapped without the prior password or Recovery Key.",
            "Use your offline <b>Recovery Key</b> on <code>/vault-keys</code> to unwrap and re-bind your vault key material to the new password.",
        ],
    ]
    el.append(
        styled_table(
            ["Symptom", "Root Cause", "Resolution"],
            ts_rows,
            [132, 138, CONTENT_W - 270],
            styles,
        )
    )
    el.append(Spacer(1, 10))

    el.append(Paragraph("7.2 Automated Verification &amp; Honest Production Readiness", styles["H2"]))
    el.append(
        Paragraph(
            "In accordance with SecureVault's strict anti-exaggeration policy, the table below distinguishes "
            "what has been <b>executed and verified locally</b> from external prerequisites required before "
            "declaring full internet-facing production readiness:",
            styles["Body"],
        )
    )
    ver_rows = [
        [
            "Backend Security &amp; Integration Suite",
            "VERIFIED (26 / 26 PASSED)",
            "Executed against live PostgreSQL 18.3 (Alembic 0001–0009): IAM, MFA, WebAuthn, FORCE RLS isolation, AES-256-GCM/X25519/Ed25519 crypto, dedup, backup/restore, AI detection, SOC containment, audit tamper detection, sharing, CSV/PDF reports &amp; 15-step E2E lifecycle.",
        ],
        [
            "Frontend TypeScript &amp; Vite Build",
            "VERIFIED (0 ERRORS)",
            "<code>tsc --noEmit</code> and <code>vite build</code> (2,061 modules) succeeded cleanly across all 12 application views.",
        ],
        [
            "AI Threat Detection Model",
            "TRAINED &amp; EVALUATED",
            "<code>sv-threat-v1.0</code> serialized to <code>ai-models/models/threat_detector_v1.joblib</code> with documented precision, recall, F1, FPR, and confusion matrices.",
        ],
        [
            "AWS S3 Live Cloud Deployment",
            "READY — CREDENTIALS NEEDED",
            "Genuine <code>boto3</code> SigV4 code &amp; Terraform IaC implemented; live AWS deployment awaits user AWS account, IAM roles, and <code>terraform apply</code>.",
        ],
        [
            "Windows Desktop .exe Compilation",
            "SOURCE COMPLETE — RUSTUP NEEDED",
            "Tauri 2 + Rust agent source implemented; compiling the signed Windows installer requires installing Rustup/Cargo on the build machine.",
        ],
        [
            "Production Operational Readiness",
            "PRE-PRODUCTION CHECKLIST",
            "Running locally is not production readiness. Complete AWS Terraform rollout, TLS certificates, external penetration testing, and live DR failover drills before onboarding production customers.",
        ],
    ]
    el.append(
        styled_table(
            ["Verification Area", "Honest Status", "Evidence / Remaining Prerequisite"],
            ver_rows,
            [125, 118, CONTENT_W - 243],
            styles,
        )
    )
    el.append(Spacer(1, 10))
    el.append(
        callout(
            "Further Repository Documentation (15 Companion Guides)",
            "For deep-dive diagrams, full ERD schemas, complete REST contracts, threat models, and AWS DR runbooks, "
            "see the <code>docs/</code> directory in the repository: <code>SYSTEM_ARCHITECTURE.md</code>, "
            "<code>DATABASE_DESIGN.md</code>, <code>API_DOCUMENTATION.md</code>, <code>SECURITY_ARCHITECTURE.md</code>, "
            "<code>THREAT_MODEL.md</code>, <code>ENCRYPTION_DESIGN.md</code>, <code>KEY_MANAGEMENT.md</code>, "
            "<code>BACKUP_AND_RECOVERY.md</code>, <code>AI_THREAT_DETECTION.md</code>, <code>AWS_DEPLOYMENT.md</code>, "
            "<code>TESTING_REPORT.md</code>, <code>USER_GUIDE.md</code>, <code>ADMINISTRATOR_GUIDE.md</code>, and "
            "<code>TROUBLESHOOTING.md</code>.",
            styles,
            kind="info",
        )
    )
    return el


# ---------------------------------------------------------------------------
# Entry Point
# ---------------------------------------------------------------------------
def generate_pdf() -> Path:
    OUTPUT_PDF.parent.mkdir(parents=True, exist_ok=True)
    styles = build_styles()

    doc = SimpleDocTemplate(
        str(OUTPUT_PDF),
        pagesize=A4,
        leftMargin=MARGIN_L,
        rightMargin=MARGIN_R,
        topMargin=MARGIN_T,
        bottomMargin=MARGIN_B,
        title="SecureVault v1.0.0 — System Architecture & Complete User Manual",
        author="SecureVault Engineering",
        subject="Zero-Knowledge Cloud Backup, Cybersecurity & Disaster Recovery Documentation",
    )

    story: List = []
    story.extend(build_cover_page(styles))
    story.extend(build_section_1(styles))
    story.extend(build_section_2(styles))
    story.extend(build_section_3(styles))
    story.extend(build_section_4(styles))
    story.extend(build_section_5(styles))
    story.extend(build_section_6(styles))
    story.extend(build_section_7(styles))

    doc.build(story, canvasmaker=SecureVaultCanvas)
    return OUTPUT_PDF


if __name__ == "__main__":
    out = generate_pdf()
    print(f"Generated PDF successfully: {out} ({out.stat().st_size:,} bytes)")
