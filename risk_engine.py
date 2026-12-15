"""
Explainable risk-scoring engine for supplier due diligence.

How it works
------------
Every supplier starts from a neutral BASE score. Each piece of evidence (documents,
quality, delivery, finance, compliance) adds or removes points. The final score is
clamped to 0-100 (higher = riskier) and mapped to Low / Medium / High.

Some findings are "critical flags" (e.g. a missing mandatory certification). A critical
flag forces the supplier to High Risk no matter how good the rest of the profile is.

Every adjustment is recorded as a factor with a plain-English reason, so the system can
explain exactly why a supplier received its classification. The engine is deliberately
rule-based and transparent: procurement and audit teams can read, challenge and tune it.
All thresholds and weights live in the constants below.
"""

BASE_SCORE = 25
HIGH_THRESHOLD = 60
MEDIUM_THRESHOLD = 30
CRITICAL_FLOOR = 60  # minimum score shown when a critical flag is raised

# Certifications every supplier must hold. IATF 16949 (automotive quality) is not
# demanded from categories that do not make production parts.
MANDATORY_CERTS = {
    "iso9001": "ISO 9001 (Quality Management)",
    "iatf16949": "IATF 16949 (Automotive Quality)",
}
CERTS_EXEMPT_FROM_IATF = {"Packaging", "Logistics Services"}
OPTIONAL_CERTS = {"iso14001": "ISO 14001 (Environmental Management)"}

CATEGORIES = [
    "Raw Materials", "Spare Parts", "Electronic Components", "Tyres & Rubber",
    "Castings & Forgings", "Packaging", "Logistics Services", "Other",
]

SCHEDULE_OPTIONS = ["Yes", "Partially", "No"]
FINANCIAL_OPTIONS = ["Strong", "Moderate", "Weak"]
COMPLIANCE_OPTIONS = ["Compliant", "Partially Compliant", "Non-Compliant"]


def required_certs(category):
    certs = dict(MANDATORY_CERTS)
    if category in CERTS_EXEMPT_FROM_IATF:
        certs.pop("iatf16949")
    return certs


def missing_documents(s):
    """Return a list of human-readable missing documents for a supplier row/dict."""
    missing = []
    if not s["reg_verified"]:
        missing.append("Business registration proof (not verified)")
    if not s["gst_submitted"]:
        missing.append("GST registration certificate")
    if not s["license_submitted"]:
        missing.append("Business licence")
    for key, label in required_certs(s["category"]).items():
        if not s[key]:
            missing.append(label)
    return missing


def _level(score):
    if score >= HIGH_THRESHOLD:
        return "High"
    if score >= MEDIUM_THRESHOLD:
        return "Medium"
    return "Low"


def assess_risk(s, a):
    """
    s: supplier mapping (document flags, category, name)
    a: assessment mapping (on_time_pct, can_meet_schedule, quality_rating,
       complaints, financial, compliance)
    Returns a dict with score, level, flags, factors, summary, recommendation.
    """
    factors, flags = [], []
    score = BASE_SCORE

    def add(group, label, pts, detail):
        nonlocal score
        score += pts
        factors.append({"group": group, "label": label, "points": pts, "detail": detail})

    # ---- Documentation ----------------------------------------------------
    if not s["reg_verified"]:
        add("Documents", "Business registration not verified", +25,
            "A valid business registration could not be confirmed.")
    if not s["gst_submitted"]:
        add("Documents", "GST registration missing", +10, "GST registration has not been submitted.")
    if not s["license_submitted"]:
        add("Documents", "Business licence missing", +10, "No business licence on file.")

    missing_certs = [lbl for k, lbl in required_certs(s["category"]).items() if not s[k]]
    for lbl in missing_certs:
        add("Documents", f"Mandatory certification missing: {lbl}", +20,
            f"{lbl} is mandatory for the {s['category']} category.")
    if missing_certs:
        flags.append("Missing mandatory certification: " + ", ".join(missing_certs))

    if s["iso14001"]:
        add("Documents", "Optional ISO 14001 held", -2, "Environmental certification is a small positive.")

    if not missing_documents(s):
        add("Documents", "Complete documentation", -6,
            "Registration, GST, licence and all mandatory certifications are in place.")

    # ---- Quality ----------------------------------------------------------
    c = int(a["complaints"])
    if c == 0:
        add("Quality", "No quality complaints in 12 months", -5, "Clean complaint history.")
    elif c <= 2:
        add("Quality", f"{c} quality complaint(s) in 12 months", +6, "Isolated complaints; monitor.")
    elif c <= 4:
        add("Quality", f"Repeated quality complaints ({c})", +16,
            "Three or more complaints in 12 months indicates a recurring problem.")
    else:
        add("Quality", f"Chronic quality complaints ({c})", +26,
            "Five or more complaints in 12 months indicates a systemic quality failure.")
        flags.append(f"{c} quality complaints in the last 12 months")

    q = int(a["quality_rating"])
    q_pts = {5: -8, 4: -4, 3: +3, 2: +12, 1: +20}[q]
    q_note = {5: "Excellent", 4: "Good", 3: "Average", 2: "Poor", 1: "Very poor"}[q]
    add("Quality", f"Quality rating {q}/5 ({q_note})", q_pts, "Based on incoming inspection and audit results.")

    # ---- Delivery ---------------------------------------------------------
    ot = float(a["on_time_pct"])
    if ot >= 95:
        pts = -8
    elif ot >= 90:
        pts = -3
    elif ot >= 80:
        pts = +6
    elif ot >= 70:
        pts = +15
    else:
        pts = +25
    add("Delivery", f"On-time delivery {ot:g}%", pts,
        "Strong delivery record." if pts < 0 else "Below the 90% on-time target." if pts < 25 else
        "Delivery performance is severely below target.")

    sched = a["can_meet_schedule"]
    sp = {"Yes": 0, "Partially": +8, "No": +18}[sched]
    if sp:
        add("Delivery", f"Can meet required schedule: {sched}", sp,
            "Supplier capacity does not fully cover the required delivery schedule.")
    else:
        factors.append({"group": "Delivery", "label": "Can meet required schedule: Yes", "points": 0,
                        "detail": "Capacity matches the required delivery schedule."})

    # ---- Finance ----------------------------------------------------------
    fin = a["financial"]
    fp = {"Strong": -5, "Moderate": +4, "Weak": +16}[fin]
    add("Finance", f"Financial stability: {fin}", fp,
        {"Strong": "Low risk of supply interruption from insolvency.",
         "Moderate": "Acceptable, but watch working-capital trends.",
         "Weak": "Weak finances raise the risk of supply interruption."}[fin])

    # ---- Compliance -------------------------------------------------------
    comp = a["compliance"]
    cp = {"Compliant": -5, "Partially Compliant": +10, "Non-Compliant": +25}[comp]
    add("Compliance", f"Compliance status: {comp}", cp,
        {"Compliant": "Meets the company's minimum compliance standards.",
         "Partially Compliant": "Some compliance gaps need to be closed.",
         "Non-Compliant": "Does not meet the company's minimum compliance standards."}[comp])
    if comp == "Non-Compliant":
        flags.append("Does not meet minimum compliance standards")

    # ---- Final score ------------------------------------------------------
    raw = score
    score = max(0, min(100, raw))
    if flags:
        score = max(score, CRITICAL_FLOOR)
    level = "High" if flags else _level(score)
    floored = bool(flags) and raw < CRITICAL_FLOOR

    # ---- Narrative --------------------------------------------------------
    drivers = sorted([f for f in factors if f["points"] > 0], key=lambda f: -f["points"])[:3]
    helpers = sorted([f for f in factors if f["points"] < 0], key=lambda f: f["points"])[:2]
    parts = [f"{s['name']} is classified {level} Risk with a score of {score}/100."]
    if flags:
        parts.append("Critical flag" + ("s" if len(flags) > 1 else "") + " raised: " + "; ".join(flags) + ". "
                     "A critical flag always results in High Risk.")
    if drivers:
        parts.append("Main risk drivers: " + "; ".join(d["label"] for d in drivers) + ".")
    if helpers:
        parts.append("Mitigating strengths: " + "; ".join(h["label"] for h in helpers) + ".")
    if floored:
        parts.append(f"The raw score was {raw}, but it is raised to {CRITICAL_FLOOR} because of the critical flag.")

    if level == "High":
        rec = ("Do not approve yet. Request the missing documents or corrective action plan, "
               "or reject. Approval of a High Risk supplier needs a written justification.")
    elif level == "Medium":
        rec = "Approval is possible with conditions: set a review date and track the risk drivers above."
    else:
        rec = "Suitable for approval. Re-assess at the next scheduled review."

    return {
        "score": score, "level": level, "flags": flags, "factors": factors,
        "summary": " ".join(parts), "recommendation": rec,
        "missing_docs": missing_documents(s),
    }
