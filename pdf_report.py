import io
from datetime import datetime
from reportlab.lib.pagesizes import letter
from reportlab.lib import colors
from reportlab.platypus import (
    SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle, HRFlowable, KeepTogether
)
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.units import inch

def generate_pdf(scan_data):
    """
    Generates a professional cybersecurity-styled PDF report for a URL scan record.
    Returns a BytesIO buffer containing the PDF bytes.
    """
    buffer = io.BytesIO()
    doc = SimpleDocTemplate(
        buffer,
        pagesize=letter,
        rightMargin=36,
        leftMargin=36,
        topMargin=36,
        bottomMargin=36
    )

    styles = getSampleStyleSheet()

    # Custom Color Palette
    PRIMARY_COLOR = colors.HexColor("#0f172a")    # Slate 900
    SECONDARY_COLOR = colors.HexColor("#1e293b")  # Slate 800
    ACCENT_COLOR = colors.HexColor("#0ea5e9")     # Sky 500
    TEXT_COLOR = colors.HexColor("#334155")       # Slate 700
    LIGHT_BG = colors.HexColor("#f8fafc")         # Slate 50
    BORDER_COLOR = colors.HexColor("#cbd5e1")     # Slate 300

    verdict = scan_data.get("verdict", "suspicious").lower()
    if verdict == "safe":
        VERDICT_BG = colors.HexColor("#dcfce7")   # Light green
        VERDICT_FG = colors.HexColor("#15803d")   # Dark green
        VERDICT_TEXT = "LEGITIMATE / SAFE"
    elif verdict == "phishing":
        VERDICT_BG = colors.HexColor("#fee2e2")   # Light red
        VERDICT_FG = colors.HexColor("#b91c1c")   # Dark red
        VERDICT_TEXT = "PHISHING DETECTED"
    else:
        VERDICT_BG = colors.HexColor("#fef3c7")   # Light yellow
        VERDICT_FG = colors.HexColor("#b45309")   # Dark amber
        VERDICT_TEXT = "SUSPICIOUS WEBSITE"

    # Define Styles
    title_style = ParagraphStyle(
        'DocTitle',
        parent=styles['Heading1'],
        fontName='Helvetica-Bold',
        fontSize=20,
        leading=24,
        textColor=colors.white,
        alignment=0
    )

    subtitle_style = ParagraphStyle(
        'DocSubTitle',
        parent=styles['Normal'],
        fontName='Helvetica-Bold',
        fontSize=11,
        leading=14,
        textColor=ACCENT_COLOR,
        alignment=0
    )

    h2_style = ParagraphStyle(
        'SectionHeader',
        parent=styles['Heading2'],
        fontName='Helvetica-Bold',
        fontSize=12,
        leading=16,
        textColor=PRIMARY_COLOR,
        spaceBefore=10,
        spaceAfter=6
    )

    normal_style = ParagraphStyle(
        'BodyDark',
        parent=styles['Normal'],
        fontName='Helvetica',
        fontSize=9,
        leading=13,
        textColor=TEXT_COLOR
    )

    bold_label_style = ParagraphStyle(
        'BoldLabel',
        parent=normal_style,
        fontName='Helvetica-Bold',
        textColor=PRIMARY_COLOR
    )

    verdict_badge_style = ParagraphStyle(
        'VerdictBadge',
        parent=styles['Heading2'],
        fontName='Helvetica-Bold',
        fontSize=14,
        leading=18,
        textColor=VERDICT_FG,
        alignment=1
    )

    code_style = ParagraphStyle(
        'CodeURL',
        parent=normal_style,
        fontName='Courier-Bold',
        fontSize=8.5,
        leading=11,
        textColor=PRIMARY_COLOR
    )

    story = []

    # 1. Header Banner
    header_data = [
        [
            Paragraph("🛡️ <b>PHISHSHIELD AI</b>", title_style),
            Paragraph("SECURITY ANALYSIS REPORT", ParagraphStyle('RightSub', parent=subtitle_style, alignment=2, textColor=colors.white))
        ],
        [
            Paragraph("Automated Cybersecurity & Phishing URL Detection Engine", subtitle_style),
            Paragraph(f"Generated: {scan_data.get('scanned_at', datetime.now().strftime('%Y-%m-%d %H:%M:%S'))}", ParagraphStyle('RightDate', parent=normal_style, alignment=2, textColor=colors.HexColor("#94a3b8")))
        ]
    ]

    header_table = Table(header_data, colWidths=[3.5*inch, 3.9*inch])
    header_table.setStyle(TableStyle([
        ('BACKGROUND', (0,0), (-1,-1), PRIMARY_COLOR),
        ('PADDING', (0,0), (-1,-1), 10),
        ('VALIGN', (0,0), (-1,-1), 'MIDDLE'),
        ('BOTTOMPADDING', (0,1), (-1,1), 10),
    ]))
    story.append(header_table)
    story.append(Spacer(1, 12))

    # 2. Target URL & Verdict Table
    url_text = scan_data.get("url", "N/A")
    risk_score = scan_data.get("risk_score", 0.0)
    confidence = scan_data.get("confidence", 0.0)
    phish_prob = scan_data.get("phishing_prob", 0.0)
    legit_prob = scan_data.get("legit_prob", 0.0)
    scan_id = scan_data.get("id", "N/A")
    source_text = scan_data.get("source", "Web Platform")

    summary_table_data = [
        [
            Paragraph("Scan ID:", bold_label_style),
            Paragraph(f"#{scan_id}", normal_style),
            Paragraph("Final Verdict:", bold_label_style),
            Paragraph(f"<b>{VERDICT_TEXT}</b>", verdict_badge_style)
        ],
        [
            Paragraph("Target URL:", bold_label_style),
            Paragraph(url_text, code_style),
            Paragraph("Risk Score:", bold_label_style),
            Paragraph(f"<b>{risk_score:.1f}%</b>", ParagraphStyle('RiskVal', parent=bold_label_style, textColor=VERDICT_FG))
        ],
        [
            Paragraph("Scan Timestamp:", bold_label_style),
            Paragraph(str(scan_data.get("scanned_at", "N/A")), normal_style),
            Paragraph("Confidence:", bold_label_style),
            Paragraph(f"<b>{confidence:.1f}%</b>", normal_style)
        ],
        [
            Paragraph("Scan Source:", bold_label_style),
            Paragraph(f"<b>{source_text}</b>", normal_style),
            Paragraph("Engine Version:", bold_label_style),
            Paragraph("PhishShield v2.0 AI", normal_style)
        ]
    ]

    summary_table = Table(summary_table_data, colWidths=[1.1*inch, 3.4*inch, 1.1*inch, 1.8*inch])
    summary_table.setStyle(TableStyle([
        ('BACKGROUND', (0,0), (-1,-1), LIGHT_BG),
        ('BOX', (0,0), (-1,-1), 1, BORDER_COLOR),
        ('INNERGRID', (0,0), (-1,-1), 0.5, colors.HexColor("#e2e8f0")),
        ('PADDING', (0,0), (-1,-1), 7),
        ('VALIGN', (0,0), (-1,-1), 'MIDDLE'),
        ('SPAN', (3,0), (3,0)),  # Verdict badge row span
        ('BACKGROUND', (3,0), (3,0), VERDICT_BG),
    ]))
    story.append(summary_table)
    story.append(Spacer(1, 14))

    # 3. Detection Engine Analysis Section
    story.append(Paragraph("DETECTION ANALYSIS BREAKDOWN", h2_style))
    story.append(HRFlowable(width="100%", thickness=1.5, color=PRIMARY_COLOR, spaceAfter=8))

    ml_result = scan_data.get("ml_result", f"Phishing: {phish_prob:.1f}%, Safe: {legit_prob:.1f}%")
    rule_result = scan_data.get("rule_result", f"{len(scan_data.get('reasons', []))} suspicious indicators")

    detection_data = [
        [
            Paragraph("<b>Machine Learning Engine</b>", ParagraphStyle('W1', parent=bold_label_style, textColor=colors.white)),
            Paragraph("<b>Rule-Based Detection Engine</b>", ParagraphStyle('W2', parent=bold_label_style, textColor=colors.white))
        ],
        [
            Paragraph(f"<b>ML Verdict:</b> {ml_result}<br/><b>Probabilities:</b> Phishing ({phish_prob:.1f}%) | Safe ({legit_prob:.1f}%)", normal_style),
            Paragraph(f"<b>Rules Summary:</b> {rule_result}<br/><b>Status:</b> {'Rules Flagged Potential Threat' if verdict != 'safe' else 'All Security Rules Passed'}", normal_style)
        ]
    ]
    det_table = Table(detection_data, colWidths=[3.7*inch, 3.7*inch])
    det_table.setStyle(TableStyle([
        ('BACKGROUND', (0,0), (-1,0), SECONDARY_COLOR),
        ('TEXTCOLOR', (0,0), (-1,0), colors.white),
        ('BACKGROUND', (0,1), (-1,1), LIGHT_BG),
        ('BOX', (0,0), (-1,-1), 1, BORDER_COLOR),
        ('INNERGRID', (0,0), (-1,-1), 0.5, colors.HexColor("#e2e8f0")),
        ('PADDING', (0,0), (-1,-1), 8),
    ]))

    story.append(det_table)
    story.append(Spacer(1, 14))

    # 4. Triggered Security Rules & Reasons
    reasons = scan_data.get("reasons", [])
    story.append(Paragraph("TRIGGERED SECURITY RULES & INDICATORS", h2_style))
    story.append(HRFlowable(width="100%", thickness=1.5, color=PRIMARY_COLOR, spaceAfter=8))

    if reasons:
        reason_rows = [[Paragraph("<b>Feature / Rule</b>", ParagraphStyle('TH1', parent=bold_label_style, textColor=colors.white)),
                        Paragraph("<b>Security Risk Details</b>", ParagraphStyle('TH2', parent=bold_label_style, textColor=colors.white))]]
        for r in reasons:
            feat_name = r.get("feature", "Security Flag")
            detail_text = r.get("detail", "Suspicious pattern detected.")
            reason_rows.append([
                Paragraph(f"<b>{feat_name}</b>", ParagraphStyle('RFeat', parent=bold_label_style, textColor=colors.HexColor("#b91c1c"))),
                Paragraph(detail_text, normal_style)
            ])
        
        reasons_table = Table(reason_rows, colWidths=[2.2*inch, 5.2*inch])
        reasons_table.setStyle(TableStyle([
            ('BACKGROUND', (0,0), (-1,0), PRIMARY_COLOR),
            ('BACKGROUND', (0,1), (-1,-1), colors.HexColor("#fff5f5")),
            ('BOX', (0,0), (-1,-1), 1, colors.HexColor("#fca5a5")),
            ('INNERGRID', (0,0), (-1,-1), 0.5, colors.HexColor("#fecaca")),
            ('PADDING', (0,0), (-1,-1), 7),
            ('VALIGN', (0,0), (-1,-1), 'MIDDLE'),
        ]))
        story.append(reasons_table)
    else:
        no_flags_box = Table([[Paragraph("<b>Clean Scan:</b> No suspicious indicators or phishing rules were triggered for this URL.", ParagraphStyle('Clean', parent=normal_style, textColor=colors.HexColor("#15803d")))]], colWidths=[7.4*inch])
        no_flags_box.setStyle(TableStyle([
            ('BACKGROUND', (0,0), (-1,-1), colors.HexColor("#f0fdf4")),
            ('BOX', (0,0), (-1,-1), 1, colors.HexColor("#86efac")),
            ('PADDING', (0,0), (-1,-1), 8),
        ]))
        story.append(no_flags_box)

    story.append(Spacer(1, 14))

    # 5. Extracted URL Features Table
    features = scan_data.get("detected_features", {})
    if features:
        story.append(Paragraph("EXTRACTED URL TECHNICAL FEATURES", h2_style))
        story.append(HRFlowable(width="100%", thickness=1.5, color=PRIMARY_COLOR, spaceAfter=8))

        feat_headers = [
            Paragraph("<b>Feature Name</b>", ParagraphStyle('FTH1', parent=bold_label_style, textColor=colors.white)),
            Paragraph("<b>Raw Value</b>", ParagraphStyle('FTH2', parent=bold_label_style, textColor=colors.white, alignment=1)),
            Paragraph("<b>Security Interpretation</b>", ParagraphStyle('FTH3', parent=bold_label_style, textColor=colors.white))
        ]
        feat_table_rows = [feat_headers]

        feature_meanings = {
            "having_IP_Address": ("Raw IP Address", {1: ("Legitimate", "Domain name used"), -1: ("Phishing Flag", "Raw IP used in URL")}),
            "URL_Length": ("URL Length", {1: ("Normal", "URL < 54 chars"), 0: ("Medium", "54 to 75 chars"), -1: ("Suspicious", "Extremely long URL (>75 chars)")}),
            "Shortining_Service": ("Link Shortener", {1: ("Direct", "Standard domain"), -1: ("Phishing Flag", "Shortening service used")}),
            "having_At_Symbol": ("'@' Symbol", {1: ("Absent", "Standard URL format"), -1: ("Phishing Flag", "Contains '@' symbol")}),
            "double_slash_redirecting": ("Double Slash '//'", {1: ("Normal", "Standard protocol location"), -1: ("Phishing Flag", "Redirect double slash after pos 7")}),
            "Prefix_Suffix": ("Hyphen '-' in Domain", {1: ("Absent", "Standard domain name"), -1: ("Suspicious Flag", "Hyphen present in domain name")}),
            "having_Sub_Domain": ("Subdomain Depth", {1: ("Normal", "0-1 subdomains"), 0: ("Suspicious", "2 subdomains"), -1: ("Phishing Flag", "3+ subdomains")}),
            "HTTPS_token": ("HTTPS Token Spoofing", {1: ("Clean", "No 'https' token in domain"), -1: ("Phishing Flag", "'https' embedded inside domain name")}),
            "Redirect": ("HTTP Redirect Count", {1: ("Normal", "<= 1 redirect"), 0: ("Suspicious", "2-3 redirects"), -1: ("Phishing Flag", "> 3 redirects")}),
            "Favicon": ("Favicon Domain", {1: ("Legitimate", "Same-domain or default"), -1: ("Suspicious Flag", "Favicon loaded from external domain")})
        }

        for feat_key, feat_val in features.items():
            meta = feature_meanings.get(feat_key, (feat_key, {}))
            friendly_name = meta[0]
            val_map = meta[1]
            interp_tuple = val_map.get(feat_val, (f"Val: {feat_val}", "Standard feature state"))
            
            if feat_val == -1:
                status_color = colors.HexColor("#b91c1c")
                badge = f"<b>{interp_tuple[0]}</b>"
            elif feat_val == 0:
                status_color = colors.HexColor("#b45309")
                badge = f"<b>{interp_tuple[0]}</b>"
            else:
                status_color = colors.HexColor("#15803d")
                badge = f"{interp_tuple[0]}"

            feat_table_rows.append([
                Paragraph(friendly_name, bold_label_style),
                Paragraph(str(feat_val), ParagraphStyle('CenterVal', parent=normal_style, alignment=1)),
                Paragraph(f"<font color='{status_color.hexval()}'>{badge}</font> — {interp_tuple[1]}", normal_style)
            ])

        feat_table = Table(feat_table_rows, colWidths=[2.2*inch, 1.0*inch, 4.2*inch])
        feat_table.setStyle(TableStyle([
            ('BACKGROUND', (0,0), (-1,0), PRIMARY_COLOR),
            ('BACKGROUND', (0,1), (-1,-1), LIGHT_BG),
            ('BOX', (0,0), (-1,-1), 1, BORDER_COLOR),
            ('INNERGRID', (0,0), (-1,-1), 0.5, colors.HexColor("#e2e8f0")),
            ('PADDING', (0,0), (-1,-1), 5),
            ('VALIGN', (0,0), (-1,-1), 'MIDDLE'),
        ]))
        story.append(KeepTogether(feat_table))

    story.append(Spacer(1, 14))

    # 6. Security Verdict & Actionable Recommendations
    story.append(KeepTogether([
        Paragraph("SECURITY VERDICT & RECOMMENDATIONS", h2_style),
        HRFlowable(width="100%", thickness=1.5, color=PRIMARY_COLOR, spaceAfter=8)
    ]))

    if verdict == "phishing":
        rec_title = "CRITICAL WARNING: HIGH RISK PHISHING SITE DETECTED"
        rec_items = [
            "<b>Do NOT submit credentials or personal information:</b> This domain displays multiple structural and behavioral traits of a phishing attack.",
            "<b>Do NOT download attachments:</b> Malicious links often attempt drive-by downloads or credential theft.",
            "<b>Verify the legitimate portal:</b> Always access services directly via official bookmarked domain names.",
            "<b>Report the URL:</b> Report this phishing attempt to your organization's IT security team or anti-phishing registry."
        ]
        rec_bg = colors.HexColor("#fef2f2")
        rec_box_border = colors.HexColor("#f87171")
        rec_fg = colors.HexColor("#991b1b")
    elif verdict == "suspicious":
        rec_title = "CAUTION REQUIRED: SUSPICIOUS URL DETECTED"
        rec_items = [
            "<b>Exercise caution:</b> This URL exhibits suspicious anomalies (e.g., typosquatting or brand impersonation).",
            "<b>Check domain spelling carefully:</b> Ensure the domain matches the official corporate or service domain.",
            "<b>Avoid entering passwords:</b> Do not enter login details until identity is independently verified."
        ]
        rec_bg = colors.HexColor("#fffbeb")
        rec_box_border = colors.HexColor("#fbbf24")
        rec_fg = colors.HexColor("#92400e")
    else:
        rec_title = "VERDICT: SAFE / LEGITIMATE WEBSITE"
        rec_items = [
            "<b>No malicious indicators detected:</b> The target URL passed all machine learning classification and rule checks.",
            "<b>Standard web safety practices apply:</b> Always check for standard HTTPS encryption and verify web addresses before entering sensitive data."
        ]
        rec_bg = colors.HexColor("#f0fdf4")
        rec_box_border = colors.HexColor("#4ade80")
        rec_fg = colors.HexColor("#166534")

    rec_content = [Paragraph(f"<b>{rec_title}</b>", ParagraphStyle('RecHead', parent=bold_label_style, textColor=rec_fg, fontSize=10, leading=14))]
    for item in rec_items:
        rec_content.append(Paragraph(f"• {item}", ParagraphStyle('RecBullet', parent=normal_style, spaceBefore=3)))

    rec_table = Table([[rec_content]], colWidths=[7.4*inch])
    rec_table.setStyle(TableStyle([
        ('BACKGROUND', (0,0), (-1,-1), rec_bg),
        ('BOX', (0,0), (-1,-1), 1.5, rec_box_border),
        ('PADDING', (0,0), (-1,-1), 10),
    ]))
    story.append(KeepTogether(rec_table))

    story.append(Spacer(1, 20))

    # Footer note
    footer_p = Paragraph("<i>This report was dynamically generated by PhishShield AI URL Analysis Engine. Telemetry is evaluated strictly on URL string properties and HTTP header security checks without executing malicious code payloads.</i>", ParagraphStyle('Foot', parent=normal_style, fontSize=7.5, leading=10, textColor=colors.HexColor("#64748b"), alignment=1))
    story.append(footer_p)

    doc.build(story)
    buffer.seek(0)
    return buffer
