#!/usr/bin/env python3
"""
Build the Soloh Margin Dashboard (CFO method) from the live Margin Dashboard.

Source of candidate data: the published Margin Dashboard
(prashanttyagi3112/soloh-ob-dashboard, index.html). Its encrypted dataset is
decrypted with that site's password, every candidate is recalculated with the
CFO (Peter) method below, and the result is encrypted with THIS site's password.

Usage:
    python3 build.py --source ../soloh-ob-dashboard/index.html \
        --source-password "MARGIN-DASHBOARD-PASSWORD" --password "THIS-SITE-PASSWORD"
    (or set SOURCE_PASSWORD and DASHBOARD_PASSWORD env vars)

CFO method (OB_Candidates_Pay_Packages_Soloh workbook as modified by Peter, 10/16/2026):
    Burden (load)  = 13%  (named cell "Burden" = 'Client Fees'!B10)
    Gross revenue  = Bill rate x Guaranteed hrs/wk x Weeks                 (col P)
    Net revenue    = Gross revenue x (1 - MSP %)                           (col Q)
    Regular        = Weeks x min(G,40) x W2 x (1 + Burden)                 (col S)
    OT             = Weeks x max(G-40,0) x OT rate x (1 + Burden)          (col T)
    Stipend        = Weekly stipend x Weeks                                (col U)
    NBO            = NBO hrs x W2 x (1 + Burden)                           (col V)
    Client fees    = Recruiting + onboarding cost ('Client Fees'!B11, $0)  (col W)
    Net profit     = Net revenue - (Regular + OT + Stipend + NBO + Client fees)   (col X)
    Net profit %   = Net profit / Net revenue                              (col Y, "NP Check")
    Target         = 10% minimum net profit % (Peter's email, 10/16/2026)
    Weeks          = ROUND((End - Start) / 7, 0)                           (col G)
No other rounding is applied.

One-time costs: the Margin Dashboard carries a per-candidate "One-time costs" column
(e.g. travel reimbursement). Peter's sheet has no such column; it is deducted together
is NOT deducted (Prashant's decision, 10/16/2026), matching Peter's sheet. It is shown for reference only.
"""
import argparse, base64, datetime as dt, json, os, re, secrets, sys
from zoneinfo import ZoneInfo
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives import hashes

HERE = os.path.dirname(os.path.abspath(__file__))
ET = ZoneInfo("America/New_York")
PBKDF2_ITER = 310000

BURDEN = 0.13
TARGET = 0.10
ONBOARDING_COST = 0.0      # Peter's 'Client Fees'!B11
ONE_TIME_IN_PROFIT = False   # Prashant 10/16/2026: leave one-time costs out (Tiana McCullom $700)
METHOD_VERSION = "CFO method v1 (Peter, 10/16/2026)"


def b64d(s): return base64.b64decode(s)
def b64e(b): return base64.b64encode(b).decode()

def kdf(pw, salt, it):
    return PBKDF2HMAC(algorithm=hashes.SHA256(), length=32, salt=salt, iterations=it).derive(pw.encode())

def read_source(path, pw):
    html = open(path, encoding="utf-8").read()
    m = re.search(r'const ENC = (\{"v": 1.*?\});', html, re.S)
    if not m: sys.exit("Encrypted data block not found in source dashboard.")
    blob = json.loads(m.group(1))
    try:
        pt = AESGCM(kdf(pw, b64d(blob["salt"]), blob["iter"])).decrypt(b64d(blob["iv"]), b64d(blob["ct"]), None)
    except Exception:
        sys.exit("Could not decrypt the source dashboard: wrong source password?")
    return json.loads(pt)

def encrypt(payload: bytes, pw: str):
    salt, iv = secrets.token_bytes(16), secrets.token_bytes(12)
    ct = AESGCM(kdf(pw, salt, PBKDF2_ITER)).encrypt(iv, payload, None)
    return {"v": 1, "kdf": "PBKDF2-SHA256", "iter": PBKDF2_ITER, "salt": b64e(salt), "iv": b64e(iv), "ct": b64e(ct)}


def target_status(m):
    if m is None: return None
    r = round(m * 100, 1)             # judged on the % shown (1 decimal)
    return "above" if r > TARGET * 100 else "at" if r == TARGET * 100 else "below"

def cfo(r, dq):
    """Recalculate one record with the CFO method. Never invents missing inputs."""
    who, sheet, row = r.get("candidate"), r.get("sheet"), r.get("row")
    # Keep the original dashboard's numbers for the side-by-side comparison
    r["orig"] = {"netProfit": r.get("netProfit"), "marginPctGross": r.get("marginPct"),
                 "marginPctNet": (r["netProfit"] / r["netRev"]) if r.get("netProfit") is not None and r.get("netRev") else None}
    G, W2, OT, stip = r.get("guarHrs"), r.get("w2"), r.get("ot"), r.get("stipend")
    bill, msp, nbo, wk = r.get("bill"), r.get("msp"), r.get("nbo"), r.get("weeks")
    need = {"Bill rate": bill, "Guaranteed hrs/wk": G, "Weeks (start/end dates)": wk, "W2 rate": W2,
            "Weekly stipend": stip, "MSP fee %": msp, "NBO hours": nbo}
    if G is not None and G > 40: need["OT rate"] = OT
    missing = [k for k, v in need.items() if v is None]
    c = {"burden": BURDEN, "target": TARGET, "missing": missing}
    if missing:
        dq.append({"sev": "error", "sheet": sheet, "row": row, "who": who,
                   "msg": "Not calculated: missing " + ", ".join(missing) + ". Margin is left blank until this is supplied."})
        r.update({"netProfit": None, "marginPct": None, "weeklyProfit": None, "cfo": c, "targetStatus": None})
        return
    if G <= 0 or wk <= 0 or bill <= 0:
        dq.append({"sev": "error", "sheet": sheet, "row": row, "who": who,
                   "msg": "Not calculated: guaranteed hours, weeks and bill rate must be above zero."})
        r.update({"netProfit": None, "marginPct": None, "weeklyProfit": None, "cfo": c, "targetStatus": None})
        return
    gross = bill * G * wk
    net = gross * (1 - msp)
    reg = wk * min(G, 40) * W2 * (1 + BURDEN)
    ot = wk * (max(G - 40, 0) * (OT or 0)) * (1 + BURDEN)
    # Stipend prorated to hours worked (stipend x hours / 40) where Prashant said so, e.g. Sara Khalil
    stp = stip * (G * wk) / 40 if r.get("stipendProrated") else stip * wk
    nbo_c = nbo * (W2 * (1 + BURDEN))
    onetime = (r.get("oneTime") or 0) if (ONE_TIME_IN_PROFIT or r.get("deductOneTime")) else 0
    bonus = r.get("bonus") or 0          # candidate bonus Prashant chose to deduct (e.g. Graydon 2nd ext., $400)
    fees = ONBOARDING_COST + onetime + bonus
    profit = net - (reg + ot + stp + nbo_c + fees)
    margin = profit / net if net else None
    # Peter's column Z (kept on his sheet for reference): NBO at bill rate net of MSP
    z = net - wk * (min(G, 40) * W2 + max(G - 40, 0) * (OT or 0)) * (1 + BURDEN) - stp - nbo * bill * (1 - msp) - ONBOARDING_COST - onetime - bonus
    c.update({"gross": gross, "net": net, "mspFee": gross - net, "regular": reg, "ot": ot, "stipend": stp,
              "nbo": nbo_c, "onboarding": ONBOARDING_COST, "oneTime": onetime, "bonus": bonus, "clientFees": fees,
              "targetProfit": TARGET * net, "gapToTarget": profit - TARGET * net,
              "variance": (margin - TARGET) if margin is not None else None,
              "colZ": z, "colZMargin": z / net if net else None})
    r.update({"grossRev": gross, "netRev": net, "netProfit": profit, "marginPct": margin,
              "weeklyProfit": profit / wk, "cfo": c, "targetStatus": target_status(margin)})


# ---- Records that exist only on this dashboard (Prashant, 11/2/2026) ----
# Completed assignments and extensions from the Timedot invoice SLHINV01, confirmed one by one.
# Placement / invoice fees are NOT deducted (Prashant's instruction).
EXTRA_FEES = {
    "NYC H+H / RightSourcing": {"msp": 0.07, "nbo": 16.0, "source": "Provided by Prashant 11/2/2026"},
    "NYC H+H / RightSourcing (Allied)": {"msp": 0.07, "nbo": 8.0, "source": "Provided by Prashant 11/2/2026: 8 NBO hours on the first contract for all Allied roles"},
    "SGHS - Brunswick (BudE)": {"msp": 0.065, "nbo": 0.0, "source": "Provided by Prashant 11/4/2026"},
    "One Brooklyn Health (BHMC)": {"msp": 0.065, "nbo": 0.0, "source": "Provided by Prashant 12/10/2026"},
    "NYC H+H / RightSourcing (Ancillary)": {"msp": 0.07, "nbo": 8.0, "source": "Provided by Prashant 11/23/2026: 8 NBO hours for the CNA - SNF roles (Joanne Sokora, Marly Alexandre)"},
}
EXTRA_RECORDS = [
    {"row": 1001, "sheet": "Completed Assignments", "status": "Completed", "kind": "Contract",
     "candidate": "Graydon Massiah", "client": "NYC H+H / RightSourcing",
     "facilityUnit": "Kings County Hospital, Brooklyn NY, Radiology", "facility": "Kings County Hospital",
     "unit": "Radiologic Technologist - Radiographer", "req": "Eng 36330117",
     "start": "2025-09-08", "end": "2025-12-13", "shift": "Days", "hrsShift": None, "guarHrs": 40.0,
     "w2": 70.50, "ot": 70.00, "stipend": 0.0, "bill": 98.00, "billAfter": None, "msp": 0.07, "nbo": 8.0,
     "team": "TTT", "recruiter": "Sky (Suryakant)", "oneTime": 0, "reason": None, "extra": {},
     "note": "No-stipend contract. Pay from the signed assignment confirmation; dates confirmed by Prashant 11/2/2026."},
    {"row": 1002, "sheet": "Extensions", "status": "Completed", "kind": "Extension",
     "candidate": "Graydon Massiah", "client": "NYC H+H / RightSourcing",
     "facilityUnit": "Kings County Hospital, Brooklyn NY, Radiology", "facility": "Kings County Hospital",
     "unit": "Radiologic Technologist - Radiographer", "req": "Eng 36330117 · 1st extension",
     "start": "2025-12-14", "end": "2026-02-07", "shift": "Days", "hrsShift": None, "guarHrs": 40.0,
     "w2": 27.57, "ot": 75.00, "stipend": 1897.0, "bill": 98.00, "billAfter": None, "msp": 0.07, "nbo": 0.0,
     "team": "TTT", "recruiter": "Sky (Suryakant)", "oneTime": 0, "reason": None, "extra": {},
     "note": "1st extension. Pay from the signed extension confirmation; NBO 0 per Prashant 11/2/2026. Bill rate $98 throughout per Prashant."},
    {"row": 1003, "sheet": "Extensions", "status": "Completed", "kind": "Extension",
     "candidate": "Graydon Massiah", "client": "NYC H+H / RightSourcing",
     "facilityUnit": "Kings County Hospital, Brooklyn NY, Radiology", "facility": "Kings County Hospital",
     "unit": "Radiologic Technologist - Radiographer", "req": "Eng 36330117 · 2nd extension",
     "start": "2026-02-23", "end": "2026-04-04", "shift": "Days", "hrsShift": None, "guarHrs": 40.0,
     "w2": 70.00, "ot": 105.00, "stipend": 0.0, "bill": 98.00, "billAfter": None, "msp": 0.07, "nbo": 0.0,
     "team": "TTT", "recruiter": "Sky (Suryakant)", "oneTime": 0, "bonus": 400.0, "deductOneTime": True, "reason": None, "extra": {},
     "note": "2nd extension after a two-week break. All-W2, no stipend. $400 bonus on first paycheck (Priya, 2/3/2026), deducted from profit per Prashant 11/2/2026. Dates and pay per Prashant 11/2/2026. Bill rate $98 throughout per Prashant."},
    {"row": 1004, "sheet": "Extensions", "status": "Completed", "kind": "Extension",
     "candidate": "Graydon Massiah", "client": "NYC H+H / RightSourcing",
     "facilityUnit": "Kings County Hospital, Brooklyn NY, Radiology Diagnostic", "facility": "Kings County Hospital",
     "unit": "Radiologic Technologist - Radiographer", "req": "Eng 36330117 · 3rd extension",
     "start": "2026-04-05", "end": "2026-05-30", "shift": "Days", "hrsShift": 8.0, "guarHrs": 40.0,
     "w2": 71.00, "ot": 106.50, "stipend": 0.0, "bill": 98.00, "billAfter": None, "msp": 0.07, "nbo": 0.0,
     "team": "TTT", "recruiter": "Sky (Suryakant)", "oneTime": 0, "bonus": 500.0, "reason": None, "extra": {},
     "note": "Local assignment confirmation: $71/hr all W2, OT $106.50, $500 one-time bonus with first extension paycheck (deducted). 5x8 days. Bill rate $98 throughout per Prashant."},
    {"row": 1005, "sheet": "Extensions", "status": "Completed", "kind": "Extension",
     "candidate": "Graydon Massiah", "client": "NYC H+H / RightSourcing",
     "facilityUnit": "Kings County Hospital, Brooklyn NY, Radiology Diagnostic", "facility": "Kings County Hospital",
     "unit": "Radiologic Technologist - Radiographer", "req": "Eng 36330117 · 4th extension",
     "start": "2026-07-25", "end": "2026-09-19", "shift": "Days", "hrsShift": 8.0, "guarHrs": 40.0,
     "w2": 71.00, "ot": 106.50, "stipend": 0.0, "bill": 98.00, "billAfter": None, "msp": 0.07, "nbo": 0.0,
     "team": "TTT", "recruiter": "Sky (Suryakant)", "oneTime": 0, "bonus": 0.0, "reason": None, "extra": {},
     "note": "Local assignment confirmation: $71/hr all W2, OT $106.50. 5x8 days. Bill rate $98 throughout per Prashant."},
    {"row": 1006, "sheet": "Extensions", "status": "Started", "kind": "Extension",
     "candidate": "Graydon Massiah", "client": "NYC H+H / RightSourcing",
     "facilityUnit": "Kings County Hospital, Brooklyn NY, Radiology Diagnostic", "facility": "Kings County Hospital",
     "unit": "Radiologic Technologist - Radiographer", "req": "Eng 36330117 · 5th extension",
     "start": "2026-09-27", "end": "2026-11-14", "shift": "Days", "hrsShift": 8.0, "guarHrs": 40.0,
     "w2": 73.75, "ot": 90.00, "stipend": 0.0, "bill": 98.00, "billAfter": None, "msp": 0.07, "nbo": 0.0,
     "team": "TTT", "recruiter": "Sky (Suryakant)", "oneTime": 0, "bonus": 0.0, "reason": None, "extra": {},
     "note": "Local assignment confirmation signed 10/1/2026 (version B): $2,950/wk all W2 ($73.75 x 40), OT $90. Running; shows in Started until 11/14/2026, then moves to Completed Assignments/Extensions automatically. Off 5/31-7/24 and 9/20-9/26/2026."},
    {"row": 1007, "sheet": "Completed Assignments", "status": "Completed", "kind": "Contract",
     "candidate": "Jaime Goldberg", "client": "Atlantic Health (Allied and Nursing)",
     "facilityUnit": "Morristown Medical Center, Morristown NJ, Radiology", "facility": "Morristown Medical Center",
     "unit": "X-Ray Technician", "req": "Eng 36351713",
     "start": "2025-09-15", "end": "2025-12-13", "shift": "Nights", "hrsShift": 12.5, "guarHrs": 37.5,
     "w2": 24.00, "ot": 55.00, "stipend": 1561.0, "bill": 88.00, "billAfter": None, "msp": 0.05, "nbo": 0.0,
     "team": "TTT", "recruiter": "Shivani Bhatt", "oneTime": 0, "bonus": 0.0, "reason": None, "extra": {},
     "note": "Signed travel assignment confirmation: $24 W2 + $1,561/wk stipend ($2,521/wk at 40 hrs), OT $55, 6p-7a. Billed and paid on 37.5 hrs/wk per Prashant 11/2/2026. 0 NBO for Allied."},
    {"row": 1008, "sheet": "Extensions", "status": "Completed", "kind": "Extension",
     "candidate": "Jaime Goldberg", "client": "Atlantic Health (Allied and Nursing)",
     "facilityUnit": "Morristown Medical Center, Morristown NJ, Radiology", "facility": "Morristown Medical Center",
     "unit": "X-Ray Technician", "req": "Eng 36351713 · 1st extension",
     "start": "2025-12-14", "end": "2026-03-15", "shift": "Nights", "hrsShift": 12.5, "guarHrs": 37.5,
     "w2": 24.00, "ot": 55.00, "stipend": 1561.0, "bill": 88.00, "billAfter": None, "msp": 0.05, "nbo": 0.0,
     "team": "TTT", "recruiter": "Shivani Bhatt", "oneTime": 0, "bonus": 0.0, "reason": None, "extra": {},
     "note": "Signed extension assignment form: same pay as contract. Bill rate $88 unchanged (Magnit extension offer). Billed and paid on 37.5 hrs/wk per Prashant 11/2/2026."},
    {"row": 1009, "sheet": "Completed Assignments", "status": "Completed", "kind": "Contract",
     "candidate": "Nimatoulaye Barry", "client": "NYC H+H / RightSourcing",
     "facilityUnit": "Elmhurst Hospital Center, Elmhurst NY, Radiology (MRI)", "facility": "Elmhurst Hospital Center",
     "unit": "MRI Technologist", "req": "Eng 36559602",
     "start": "2025-11-19", "end": "2026-02-21", "shift": "Days", "hrsShift": 7.0, "guarHrs": round(516.14 / 13, 4),
     "w2": 17.80, "ot": 50.00, "stipend": 1897.0, "bill": 98.00, "billAfter": None, "msp": 0.07, "nbo": 0.0,
     "team": "TTT", "recruiter": "Ravi/Guddu", "oneTime": 0, "bonus": 0.0, "reason": None, "extra": {},
     "note": "Signed travel assignment confirmation: $17.80 W2 + $1,897/wk stipend ($2,520/wk at 35 hrs), OT $50. Revenue and pay use the actual 516.14 hrs billed and paid in Magnit (avg 39.70 hrs/wk over 13 wks), adjustment line ignored, per Prashant 11/2/2026."},
    {"row": 1010, "sheet": "Cancelled Offers", "status": "Cancelled", "kind": "Contract",
     "candidate": "Levene Cameron", "client": "Wellstar",
     "facilityUnit": "Wellstar Kennestone Regional Medical Center, Marietta GA, Acute Care (via Stability / BudE)", "facility": "Wellstar Kennestone Regional Medical Center",
     "unit": "RN - Acute Care", "req": "BudE Job 14410 · Placement 5377",
     "start": "2025-11-24", "end": "2026-02-21", "shift": "Nights", "hrsShift": 12.0, "guarHrs": 36.0,
     "w2": 17.00, "ot": 60.00, "stipend": 1246.0, "bill": 70.00, "billAfter": None, "msp": 0.065, "nbo": 24.0,
     "team": "TTT", "recruiter": "Rashika Varshney", "oneTime": 0, "bonus": 0.0, "extra": {},
     "reason": "Started 12/1/2025 but did not complete 30 days. Contract terminated by client 1/2/2026. Profit shown is the estimate for the planned 13-week contract.",
     "note": "Signed travel assignment confirmation: $17 W2 + $1,246/wk stipend ($1,858/wk at 36 hrs), OT $60. Bill rate $70 (Stability/BudE). Planned 11/24/2025-2/21/2026; RTO 2/5/2026."},
    {"row": 1011, "sheet": "Completed Assignments", "status": "Completed", "kind": "Contract",
     "candidate": "Sara Khalil", "client": "NYC H+H / RightSourcing",
     "facilityUnit": "NYC+ Community Care (home visits), New York NY", "facility": "NYC+ Community Care",
     "unit": "Registered Dietitian", "req": "Eng 36560035",
     "start": "2025-11-24", "end": "2026-02-21", "shift": "Days", "hrsShift": 8.0, "guarHrs": round(375.5 / 13, 4),
     "w2": 16.50, "ot": 60.00, "stipend": 2017.0, "stipendProrated": True, "bill": 85.00, "billAfter": None, "msp": 0.07, "nbo": 16.0,
     "team": "TTT", "recruiter": "Prashant Tyagi", "oneTime": 0, "bonus": 0.0, "reason": None, "extra": {},
     "note": "Updated travel assignment confirmation (11/4/2025): $16.50 W2 + $2,017/wk stipend ($2,677/wk at 40 hrs), OT $60. Form dates 11/17/2025-2/14/2026; first Magnit timecard w/e 11/29/2025, so start taken as 11/24/2025. Hours = 375.5 invoiced in Magnit, adjustments ignored; 16 NBO hours one time on this contract only, per Prashant. Bill rate $85 (Magnit $79.05/hr net of 7% MSP)."},
    {"row": 1012, "sheet": "Extensions", "status": "Completed", "kind": "Extension",
     "candidate": "Sara Khalil", "client": "NYC H+H / RightSourcing",
     "facilityUnit": "NYC+ Community Care (home visits), New York NY", "facility": "NYC+ Community Care",
     "unit": "Registered Dietitian", "req": "Eng 36560035 · 1st extension",
     "start": "2026-02-22", "end": "2026-04-18", "shift": "Days", "hrsShift": 8.0, "guarHrs": round(279.5 / 8, 4),
     "w2": 17.00, "ot": 60.00, "stipend": 1990.0, "stipendProrated": True, "bill": 85.00, "billAfter": None, "msp": 0.07, "nbo": 0.0,
     "team": "TTT", "recruiter": "Prashant Tyagi", "oneTime": 0, "bonus": 0.0, "reason": None, "extra": {},
     "note": "Signed extension form: $17 W2 + $1,990/wk stipend ($2,670/wk at 40 hrs), OT $60. Hours = 279.5 invoiced in Magnit. Bill rate $85."},
    {"row": 1014, "sheet": "Extensions", "status": "Completed", "kind": "Extension",
     "candidate": "Sara Khalil", "client": "NYC H+H / RightSourcing",
     "facilityUnit": "NYC+ Community Care (home visits), New York NY", "facility": "NYC+ Community Care",
     "unit": "Registered Dietitian", "req": "Eng 36560035 · 2nd extension",
     "start": "2026-04-19", "end": "2026-06-13", "shift": "Days", "hrsShift": 8.0, "guarHrs": round(199.0 / 8, 4),
     "w2": 17.00, "ot": 60.00, "stipend": 1990.0, "stipendProrated": True, "bill": 85.00, "billAfter": None, "msp": 0.07, "nbo": 0.0,
     "team": "TTT", "recruiter": "Prashant Tyagi", "oneTime": 0, "bonus": 0.0, "reason": None, "extra": {},
     "note": "Hours = 199 invoiced in Magnit (0 hrs w/e 5/2 and 5/9). Pay same as 1st and 3rd extensions ($17 W2 + $1,990/wk stipend), confirmed by Prashant 11/4/2026."},
    {"row": 1013, "sheet": "Extensions", "status": "Completed", "kind": "Extension",
     "candidate": "Sara Khalil", "client": "NYC H+H / RightSourcing",
     "facilityUnit": "NYC+ Community Care (home visits), New York NY", "facility": "NYC+ Community Care",
     "unit": "Registered Dietitian", "req": "Eng 36560035 · 3rd extension",
     "start": "2026-06-14", "end": "2026-08-08", "shift": "Days", "hrsShift": 8.0, "guarHrs": round(282.0 / 8, 4),
     "w2": 17.00, "ot": 60.00, "stipend": 1990.0, "stipendProrated": True, "bill": 85.00, "billAfter": None, "msp": 0.07, "nbo": 0.0,
     "team": "TTT", "recruiter": "Prashant Tyagi", "oneTime": 0, "bonus": 500.0, "reason": None, "extra": {},
     "note": "Signed extension form: $17 W2 + $1,990/wk stipend, OT $60, $500 extension bonus with first paycheck (deducted). Hours = 282 invoiced in Magnit. Bill rate $85."},
    {"row": 1015, "sheet": "Onboarding Candidates", "status": "Cancelled", "kind": "Contract",
     "candidate": "Benjamin Niyi Israel", "client": "Baptist Winter Reduced MSP",
     "facilityUnit": "Baptist Health Lexington, Lexington KY, Progressive Care Unit", "facility": "Baptist Health Lexington",
     "unit": "RN - Progressive Care Unit", "req": "Req 37805476",
     "start": "2026-11-30", "end": "2027-02-27", "shift": "Nights", "hrsShift": 12.0, "guarHrs": 36.0,
     "w2": 30.77, "ot": 85.00, "stipend": 1435.0, "bill": 93.00, "billAfter": None, "msp": 0.065, "nbo": 12.0,
     "team": "HST", "recruiter": "Momin Ginai", "oneTime": 0, "bonus": 0.0, "reason": "Cancelled 11/18/2026 per Prashant: did not complete all onboarding/compliance requirements in time and was running short on the deadline.", "extra": {},
     "note": "Baptist MSP official offer 11/3/2026 (bill $93, 3x12 nights, no RTO). Pay per signed OL as summarized by Anand 11/3: $30.77 W2 x 36 + $1,435/wk stipend = $2,542.72/wk, OT $85. MSP 6.5% (net new offer 11/3/2026). Added per Prashant 11/4/2026."},
    {"row": 1016, "sheet": "Completed Assignments", "status": "Completed", "kind": "Contract",
     "candidate": "Pier Smith", "client": "Wellstar",
     "facilityUnit": "Wellstar Douglas Hospital, Douglasville GA, GI/Pulmonary Lab (via BUDe)", "facility": "Wellstar Douglas Hospital",
     "unit": "RN - GI/Pulmonary Lab", "req": "BUDe Job 43367",
     "start": "2026-07-20", "end": "2026-10-17", "shift": "Days", "hrsShift": 8.0, "guarHrs": 40.0,
     "w2": 25.25, "ot": 55.00, "stipend": 1246.0, "bill": 70.00, "billAfter": None, "msp": 0.06, "nbo": 0.0,
     "team": "TTT", "recruiter": "Amit Negi", "oneTime": 0, "bonus": 0.0, "reason": None, "extra": {},
     "note": "Signed travel assignment confirmation: $25.25 W2 + up to $1,246/wk stipend ($2,256/wk at 40 hrs), OT $55 (form's '$890 taxable base' is a typo). 40 hrs guaranteed per Prashant. Bill $70, MSP 6%, no NBO per Prashant 11/4/2026. RTO 8/10, 9/21, 9/22."},
    {"row": 1017, "sheet": "Cancelled Offers", "status": "Cancelled", "kind": "Contract",
     "candidate": "Jaide Fields", "client": "Wellstar",
     "facilityUnit": "Wellstar Kennestone Regional Medical Center, Marietta GA, Acute Care Float (via BUDe)", "facility": "Wellstar Kennestone Regional Medical Center",
     "unit": "RN - Acute Care Float", "req": "BUDe Job 43430",
     "start": "2026-06-22", "end": "2026-09-19", "shift": "Nights", "hrsShift": 12.0, "guarHrs": 36.0,
     "w2": 18.00, "ot": 50.00, "stipend": 1120.0, "bill": 70.00, "billAfter": None, "msp": 0.065, "nbo": 24.0,
     "team": "TTT", "recruiter": "Bhanu Singh", "oneTime": 0, "bonus": 0.0, "extra": {},
     "reason": "Offer accepted 6/1/2026 (signed confirmation, revised 6/4/2026) but the candidate did not start. Profit shown is the estimate for the planned 13-week contract.",
     "note": "BUDe offer 6/1/2026: RN Acute Care Float, nights 3x12 (36 hrs), 6/22-9/19/2026, bill $70. Signed confirmation: $18 W2 + up to $1,120/wk stipend ($1,768/wk at 36 hrs), OT $50. Did not start per Prashant 11/4/2026."},
    {"row": 1018, "sheet": "Completed Assignments", "status": "Completed", "kind": "Contract",
     "candidate": "Debra Poweless", "client": "MVHS (via HWL)",
     "facilityUnit": "MVHS Wynn Hospital, Utica NY, Med Surg 7th Floor", "facility": "MVHS Wynn Hospital",
     "unit": "RN - Medical / Surgical", "req": "HWL MVHS Inc.-AN-1590",
     "start": "2026-06-22", "end": "2026-09-12", "shift": "Nights", "hrsShift": 12.0, "guarHrs": 36.0,
     "w2": 33.50, "ot": 85.00, "stipend": 1246.0, "bill": 87.54, "billAfter": None, "msp": 0.0, "nbo": 0.0,
     "team": "TTT", "recruiter": "Rashika Varshney", "oneTime": 0, "bonus": 0.0, "reason": None, "extra": {},
     "note": "Signed assignment confirmation: $33.50 W2 + up to $1,246/wk stipend ($2,452/wk at 36 hrs), OT $85. Form end 9/19/2026; Extension 1 began 9/13, so contract taken as ending 9/12. Bill $87.54 per Prashant 11/4/2026. HWL clients: 0% MSP, 0 NBO per Prashant 11/4/2026."},
    {"row": 1019, "sheet": "Extensions", "status": "Started", "kind": "Extension",
     "candidate": "Debra Poweless", "client": "MVHS (via HWL)",
     "facilityUnit": "MVHS Wynn Hospital, Utica NY, Med Surg 7th Floor", "facility": "MVHS Wynn Hospital",
     "unit": "RN - Medical / Surgical", "req": "HWL MVHS Inc.-AN-1590-EXT1 · 1st extension",
     "start": "2026-09-13", "end": "2026-12-12", "shift": "Nights", "hrsShift": 12.0, "guarHrs": 36.0,
     "w2": 35.50, "ot": 85.00, "stipend": 1246.0, "bill": 87.54, "billAfter": None, "msp": 0.0, "nbo": 0.0,
     "team": "TTT", "recruiter": "Rashika Varshney", "oneTime": 0, "bonus": 0.0, "reason": None, "extra": {},
     "note": "Signed extension confirmation: $35.50 W2 + up to $1,246/wk stipend ($2,524/wk at 36 hrs), OT $85. Bill $87.54 per Prashant 11/4/2026. Currently active per Prashant 11/4/2026; only this extension was signed."},
    {"row": 1020, "sheet": "Completed Assignments", "status": "Completed", "kind": "Contract",
     "candidate": "Andrzej D Kurtyko", "client": "MVHS (via HWL)",
     "facilityUnit": "MVHS Wynn Hospital, Utica NY, Med Surg 7th Floor", "facility": "MVHS Wynn Hospital",
     "unit": "RN - Medical / Surgical", "req": "HWL MVHS Inc.-AN-1578",
     "start": "2026-06-01", "end": "2026-08-29", "shift": "Days", "hrsShift": 12.0, "guarHrs": 36.0,
     "w2": 37.62, "ot": 70.00, "stipend": 1246.0, "bill": 87.89, "billAfter": None, "msp": 0.0, "nbo": 0.0,
     "team": "TTT", "recruiter": "Vibhanshu Tyagi", "oneTime": 0, "bonus": 0.0, "reason": None, "extra": {},
     "note": "Signed assignment confirmation: $37.62 W2 + up to $1,246/wk stipend ($2,600/wk at 36 hrs), OT $70. Bill $87.89 per HWL confirmation. Start 6/1/2026 per Prashant 11/4/2026."},
    {"row": 1021, "sheet": "Extensions", "status": "Started", "kind": "Extension",
     "candidate": "Andrzej D Kurtyko", "client": "MVHS (via HWL)",
     "facilityUnit": "MVHS Wynn Hospital, Utica NY, Intermediate Care (IMCU)", "facility": "MVHS Wynn Hospital",
     "unit": "RN - Intermediate Care", "req": "HWL MVHS Inc.-AN-1757 · 1st extension",
     "start": "2026-09-07", "end": "2027-01-07", "shift": "Days", "hrsShift": 12.0, "guarHrs": 48.0,   # end 12/7/2026 -> 1/7/2027 per Prashant 12/26/2026 (confirmed after a brief 1/30 correction)
     "w2": 45.47, "ot": 70.00, "stipend": 1246.0, "bill": 90.69, "billAfter": None, "msp": 0.0, "nbo": 0.0,
     "team": "TTT", "recruiter": "Vibhanshu Tyagi", "oneTime": 0, "bonus": 0.0, "reason": None, "extra": {},
     "note": "Signed IMCU extension: $45.47 W2 (40 hrs) + 8 OT hrs at $70 + up to $1,246/wk stipend ($3,625/wk at 48 hrs). Bill $90.69 per HWL (OT bill only after 48 hrs). End 12/7/2026 per HWL, chosen by Prashant 11/4/2026 (signed form says 1/7/2027)."},
    {"row": 1022, "sheet": "Completed Assignments", "status": "Completed", "kind": "Contract",
     "candidate": "Jeff Pradere", "client": "MVHS (via HWL)",
     "facilityUnit": "MVHS Wynn Hospital, Utica NY, Med Surg 7th Floor", "facility": "MVHS Wynn Hospital",
     "unit": "RN - Medical / Surgical", "req": "HWL MVHS Inc.-AN-1449",
     "start": "2026-03-02", "end": "2026-06-06", "shift": "Nights", "hrsShift": 12.0, "guarHrs": 36.0,
     "w2": 35.00, "ot": 52.50, "stipend": 1246.0, "bill": 87.89, "billAfter": None, "msp": 0.0, "nbo": 0.0,
     "team": "TTT", "recruiter": "Bhawna Kumari", "oneTime": 0, "bonus": 0.0, "reason": None, "extra": {},
     "note": "Signed assignment confirmation: $35 W2 + $1,246/wk stipend ($2,506/wk at 36 hrs), OT $52.50 after 48 hrs. Bill $87.89 per HWL work order and Prashant 11/4/2026. Dates 3/2-6/6/2026 per signed form and HWL work order (HWL agency note mentions 2/16)."},
    {"row": 1023, "sheet": "Extensions", "status": "Completed", "kind": "Extension",
     "candidate": "Jeff Pradere", "client": "MVHS (via HWL)",
     "facilityUnit": "MVHS Wynn Hospital, Utica NY, Med Surg 7th Floor", "facility": "MVHS Wynn Hospital",
     "unit": "RN - Medical / Surgical", "req": "HWL MVHS Inc.-AN-1449-EXT2 · 1st extension",
     "start": "2026-06-07", "end": "2026-09-05", "shift": "Nights", "hrsShift": 12.0, "guarHrs": 36.0,
     "w2": 35.00, "ot": 52.50, "stipend": 1246.0, "bill": 87.89, "billAfter": None, "msp": 0.0, "nbo": 0.0,
     "team": "TTT", "recruiter": "Bhawna Kumari", "oneTime": 0, "bonus": 0.0, "reason": None, "extra": {},
     "note": "HWL work order AN-1449-EXT2: 6/7-9/5/2026, 36 hrs, bill $87.89. Pay same as initial contract ($35 W2 + $1,246 stipend), confirmed by Prashant 11/4/2026."},
    {"row": 1024, "sheet": "Completed Assignments", "status": "Completed", "kind": "Contract",
     "candidate": "Areriye F. Ayala", "client": "SGHS - Brunswick (BudE)",
     "facilityUnit": "Southeast Georgia Health System - Brunswick, PCU", "facility": "SGHS - Brunswick",
     "unit": "RN - PCU", "req": "BudE / Stability Managed Services",
     "start": "2026-03-02", "end": "2026-05-02", "shift": "Days", "hrsShift": 12.0, "guarHrs": 36.0,
     "w2": 16.00, "ot": 40.00, "stipend": 1224.0, "bill": 78.00, "billAfter": None, "msp": 0.065, "nbo": 0.0,
     "team": "TTT", "recruiter": "Priti Negi", "oneTime": 0, "bonus": 0.0, "reason": None, "extra": {},
     "note": "First signed agreement: $16 W2 + $1,224/wk stipend ($1,800/wk at 36 hrs), OT $40, kept for the whole contract per Prashant 11/4/2026. Started 3/2, did not extend past 5/2. Bill $78 per Stability/BudE agency confirmation, unchanged all contract. MSP 6.5%, NBO 0."},
    {"row": 1026, "sheet": "Completed Assignments", "status": "Completed", "kind": "Contract",
     "candidate": "Hilary Chambers", "client": "SGHS - Brunswick (BudE)",
     "facilityUnit": "Southeast Georgia Health System - Brunswick, L&D", "facility": "SGHS - Brunswick",
     "unit": "RN - Labor & Delivery", "req": "BudE / Stability Managed Services",
     "start": "2025-11-10", "end": "2026-02-14", "shift": "Nights", "hrsShift": 12.0, "guarHrs": 36.0,
     "w2": 18.00, "ot": 50.00, "stipend": 1600.0, "bill": 83.00, "billAfter": None, "msp": 0.065, "nbo": 0.0,
     "team": "TTT", "recruiter": "Ruby Bisht", "oneTime": 0, "bonus": 0.0, "reason": None, "extra": {},
     "note": "Signed clinical agreement (as Hilary Engle): $18 W2 + $1,600/wk stipend ($2,248/wk at 36 hrs), OT $50. Bill $83 per Stability/BudE agency confirmation (10/16/2025), 14 weeks. MSP 6.5%, NBO 0 (SGHS Brunswick)."},
    {"row": 1027, "sheet": "Extensions", "status": "Completed", "kind": "Extension",
     "candidate": "Hilary Chambers", "client": "SGHS - Brunswick (BudE)",
     "facilityUnit": "Southeast Georgia Health System - Brunswick, L&D", "facility": "SGHS - Brunswick",
     "unit": "RN - Labor & Delivery", "req": "BudE / Stability Managed Services · 1st extension",
     "start": "2026-02-15", "end": "2026-05-16", "shift": "Nights", "hrsShift": 12.0, "guarHrs": 36.0,
     "w2": 18.00, "ot": 50.00, "stipend": 1600.0, "bill": 82.00, "billAfter": None, "msp": 0.065, "nbo": 0.0,
     "team": "TTT", "recruiter": "Ruby Bisht", "oneTime": 0, "bonus": 300.0, "reason": None, "extra": {},
     "note": "Signed extension form: $18 W2 + up to $1,600/wk stipend ($2,248/wk at 36 hrs), OT $50, $300 extension bonus (deducted). Bill $82 per Stability/BudE agency confirmation (2/5/2026), 13 weeks. MSP 6.5%, NBO 0."},
    {"row": 1028, "sheet": "Onboarding", "status": "Onboarding", "kind": "Contract",
     "candidate": "Monica Sentman", "client": "Baptist Winter Reduced MSP",
     "facilityUnit": "Baptist Health Richmond, Richmond KY, Emergency Department", "facility": "Baptist Health Richmond",
     "unit": "RN - Emergency Department", "req": "Request #37812483",
     "start": "2026-11-30", "end": "2027-02-27", "shift": "Nights", "hrsShift": 12.0, "guarHrs": 36.0,
     "w2": 30.00, "ot": 60.00, "stipend": 1267.0, "bill": 91.00, "billAfter": None, "msp": 0.065, "nbo": 12.0,
     "team": "TTT", "recruiter": "Guddu Kumar", "oneTime": 0, "bonus": 0.0, "reason": None, "extra": {},
     "note": "Signed offer letter & clinical agreement (SignNow 11/5/2026): $30 W2 + $1,267/wk stipend ($2,347/wk at 36 hrs), OT $60, nights. Bill $91 per Baptist MSP offer notification 11/5/2026. Offer after 10/21/2026, so Baptist winter reduced MSP 6.5%, NBO 12. Offer accepted 11/5/2026."},
    {"row": 1029, "sheet": "Onboarding", "status": "Onboarding", "kind": "Contract",
     "candidate": "Edward Fleming", "client": "Baptist Winter Reduced MSP",
     "facilityUnit": "Baptist Health Hardin, Elizabethtown KY, ICU Float Pool", "facility": "Baptist Health Hardin",
     "unit": "RN - ICU Float Pool", "req": "Request #37817513",
     "start": "2026-11-30", "end": "2027-02-27", "shift": "Nights", "hrsShift": 12.0, "guarHrs": 36.0,
     "w2": 56.49, "ot": 80.00, "stipend": 1267.0, "bill": 130.00, "billAfter": None, "msp": 0.065, "nbo": 12.0,
     "team": "TTT", "recruiter": "Momin Ginai", "oneTime": 0, "bonus": 500.0, "reason": None, "extra": {},
     "note": "Signed Soloh offer letter (SignNow 11/6/2026): $56.49 W2 + up to $1,267/wk stipend ($3,300/wk at 36 hrs), OT $80, 3x12 nights, $500 joining bonus (deducted). Bill $130 per Baptist MSP offer notification. Agency switch from Flexcare; offer after 10/21/2026, so Baptist winter reduced MSP 6.5%, NBO 12. Accepted 11/6/2026."},
    {"row": 1030, "sheet": "Onboarding", "status": "Onboarding", "kind": "Contract",
     "candidate": "Joanne Sokora", "client": "NYC H+H / RightSourcing (Ancillary)",
     "facilityUnit": "Coler Memorial Hospital, New York NY, Long Term Care (BSC01 C53/54)", "facility": "Coler Memorial Hospital",
     "unit": "CNA - SNF (Long Term Care)", "req": "Req 37831336 · Eng 37936401",
     "start": "2027-01-04", "end": "2027-04-03", "shift": "Evenings", "hrsShift": 8.0, "guarHrs": 40.0,   # start 12/14 -> 12/15 (board 12/10) -> 1/4/2027 per Prashant (board 12/16); end 3/13 -> 4/3 to keep the same length, synced 12/25/2026
     "w2": 33.00, "ot": 56.00, "stipend": 0.0, "bill": 56.65, "billAfter": None, "msp": 0.07, "nbo": 8.0,
     "team": "TTT", "recruiter": "Prashant Tyagi", "oneTime": 0, "bonus": 0.0, "reason": None, "extra": {},
     "note": "Signed Soloh Local Assignment Confirmation (SignNow 11/20/2026): $33/hr all W2, OT $56 after 40 hrs, 5x8 evenings 3:30 PM-12:00 AM, local (no stipend). Bill $56.65 per Magnit Fill Notification 11/19/2026 (Magnit start 12/8; board and letter start 12/14). NBO 8 per Prashant 11/23/2026. Accepted 11/20/2026."},
    {"row": 1031, "sheet": "Onboarding", "status": "Onboarding", "kind": "Contract",
     "candidate": "Marly Alexandre", "client": "NYC H+H / RightSourcing (Ancillary)",
     "facilityUnit": "Coler Memorial Hospital, New York NY", "facility": "Coler Memorial Hospital",
     "unit": "CNA - SNF", "req": "Eng 37953939",
     "start": "2026-12-29", "end": "2027-04-03", "shift": "Nights", "hrsShift": 8.0, "guarHrs": 40.0,   # start 12/15 -> 12/29 per Prashant (board 12/16; cleared to start 12/25); end 3/20 -> 4/3 to keep the same length, synced 12/25/2026
     "w2": 40.00, "ot": 60.00, "stipend": 0.0, "bill": 56.65, "billAfter": None, "msp": 0.07, "nbo": 8.0,
     "team": "TTT", "recruiter": "Prashant Tyagi", "oneTime": 0, "bonus": 0.0, "reason": None, "extra": {},
     "note": "Signed Soloh offer letter (SignNow 11/23/2026): $40/hr all W2, OT/holiday $60 after 40 hrs, 5x8 nights 11:30 PM-8:00 AM, local (no stipend). Bill $56.65, same as Joanne Sokora per Prashant 11/23/2026. Dates per NYC H+H MSP offer 12/15/2026-3/20/2027 (letter says 12/14-3/13). NBO 8 per Prashant. Accepted 11/23/2026."},
    {"row": 1032, "sheet": "Extensions", "status": "Started", "kind": "Extension",
     "candidate": "Graydon Massiah", "client": "NYC H+H / RightSourcing",
     "facilityUnit": "Kings County Hospital, Brooklyn NY, Radiology Diagnostic", "facility": "Kings County Hospital",
     "unit": "Radiologic Technologist - Radiographer", "req": "Eng 36330117 · 6th extension",
     "start": "2026-11-15", "end": "2027-01-09", "shift": "Days", "hrsShift": 8.0, "guarHrs": 40.0,
     "w2": round((2950 - 1967) / 40, 4), "ot": 95.00, "stipend": 1967.0, "bill": 98.00, "billAfter": None, "msp": 0.07, "nbo": 0.0,
     "team": "TTT", "recruiter": "Sky (Suryakant)", "oneTime": 0, "bonus": 0.0, "reason": None, "extra": {},
     "note": "Signed Local Assignment Confirmation (SignNow 11/20/2026): $2,950/wk, OT $90 after 40 hrs, 5x8, 11/14/2026-1/9/2027 (dashboard starts 11/15, the day after the 5th extension ends). Split per Prashant 11/23/2026: stipend $1,967/wk + W2 $24.575/hr. OT $95 per Prashant 11/23/2026 (signed form says $90). Bill rate $98, same as before, per Prashant 11/23/2026. No NBO on extensions."},
    {"row": 1033, "sheet": "Onboarding", "status": "Onboarding", "kind": "Contract",
     "candidate": "Oneil Brown", "client": "NYC H+H / RightSourcing (Ancillary)",
     "facilityUnit": "Lincoln Hospital, Bronx NY, Emergency Services - Adult", "facility": "Lincoln Hospital",
     "unit": "Patient Care Associate - Emergency Room", "req": "Req 37873511",
     "start": "2026-12-29", "end": "2027-04-03", "shift": "Evenings", "hrsShift": 8.0, "guarHrs": 40.0,
     "w2": 33.00, "ot": 55.00, "stipend": 0.0, "bill": 50.00, "billAfter": None, "msp": 0.07, "nbo": 0.0,
     "team": "TTT", "recruiter": "Prashant Tyagi", "oneTime": 0, "bonus": 0.0, "reason": None, "extra": {},
     "note": "Signed Soloh Local Assignment Confirmation (SignNow 12/2/2026): $33/hr all W2, OT $55 after 40 hrs, 5x8 3:00 PM-11:30 PM, local (no stipend). Bill $50 per Prashant 12/2/2026 6:43 PM ET (corrected from $40 given at 6:40 PM ET); NBO 0 per Prashant 12/2/2026. NYC H+H MSP offer (Ancillary) 12/2/2026. Accepted 12/2/2026."},
    {"row": 1034, "sheet": "Onboarding", "status": "Onboarding", "kind": "Contract",
     "candidate": "Katheryn Finescu", "client": "NYC H+H / RightSourcing",
     "facilityUnit": "South Brooklyn Health (Coney Island Hospital), Brooklyn NY, Radiology Diagnostic", "facility": "South Brooklyn Health",
     "unit": "CT Technologist", "req": "Req 37974095 · Eng 38038115",
     "start": "2027-01-04", "end": "2027-04-10", "shift": "Evenings", "hrsShift": 8.0, "guarHrs": 40.0,
     "w2": 31.2857, "ot": 85.00, "stipend": 2288.0, "bill": 114.14, "billAfter": None, "msp": 0.07, "nbo": 0.0,
     "team": "TTT", "recruiter": "Prashant Tyagi", "oneTime": 0, "bonus": 0.0, "reason": None, "extra": {},
     "note": "Two pay periods per Prashant 12/10/2026 (signed at these rates): 1/4-2/28/2027 $39.00/hr W2 + $1,967/wk stipend; 3/1-4/10/2027 $21.00/hr W2 + $2,716/wk stipend; OT $85 after 40 hrs; 5x8 4:00 PM-12:00 AM. Dashboard row uses the 14-week weighted averages (W2 $31.29, stipend $2,288/wk), which give the same totals. Offer letter signed 12/10/2026 showed $42 / $24 W2. 40 hrs/wk, bill $114.14, MSP 7%, NBO 0 per Prashant 12/10/2026 (Magnit fill notice 12/10 lists 35 hrs/wk). Accepted 12/10/2026."},
    {"row": 1035, "sheet": "Onboarding", "status": "Onboarding", "kind": "Contract",
     "candidate": "Mark O'Connell", "client": "NYC H+H / RightSourcing",
     "facilityUnit": "South Brooklyn Health (Coney Island Hospital), Brooklyn NY, Radiology Diagnostic", "facility": "South Brooklyn Health",
     "unit": "CT Technologist", "req": "Req 37974134 · Eng 38037952",
     "start": "2027-01-04", "end": "2027-04-10", "shift": "Evenings", "hrsShift": 8.0, "guarHrs": 40.0,
     "w2": 31.2857, "ot": 85.00, "stipend": 2288.0, "bill": 114.14, "billAfter": None, "msp": 0.07, "nbo": 0.0,
     "team": "TTT", "recruiter": "Prashant Tyagi", "oneTime": 0, "bonus": 0.0, "reason": None, "extra": {},
     "note": "Same terms as Katheryn Finescu per Prashant 12/10/2026: 1/4-2/28/2027 $39.00/hr W2 + $1,967/wk stipend; 3/1-4/10/2027 $21.00/hr W2 + $2,716/wk stipend; 40 hrs/wk, bill $114.14, MSP 7%, NBO 0. Dashboard row uses the 14-week weighted averages (W2 $31.29, stipend $2,288/wk), which give the same totals. OT $85, confirmed by Prashant 12/10/2026. Dates and 4:00 PM-12:00 AM shift per Soloh Compliance Board (offer letter signed 12/10/2026). Accepted 12/10/2026."},
    {"row": 1036, "sheet": "Onboarding", "status": "Onboarding", "kind": "Contract",
     "candidate": "Jessica Sutherland", "client": "Norton Health",
     "facilityUnit": "Norton Audubon Hospital, Louisville KY, 4E*NAH (4th floor)", "facility": "Norton Audubon Hospital",
     "unit": "RN Telemetry", "req": "Req 37980851 · Eng 38038237",
     "start": "2027-01-10", "end": "2027-04-10", "shift": "Nights", "hrsShift": 12.0, "guarHrs": 48.0,
     "w2": 42.91, "ot": 64.37, "stipend": 1484.0, "bill": 100.00, "billAfter": None, "msp": 0.06, "nbo": 12.0,
     "team": "TTT", "recruiter": "Mona Sinha", "oneTime": 0, "bonus": 0.0, "reason": None, "extra": {},
     "note": "Signed Travel Assignment Confirmation (SignNow 12/8/2026): 48 guaranteed hrs/wk nights 6:45 PM-7:15 AM, $42.91/hr W2, OT $64.37 after 40 hrs, stipend up to $1,484/wk, weekly gross $3,715.32; first 8 orientation hrs at $16.50. Bill $100 per Magnit fill notice 12/10/2026 (which lists 36 hrs/wk); all 48 hrs billed at the straight rate per the Soloh 48-hr rule. Norton MSP 6%, NBO 12. Letter spells recruiter 'Mona Shina'."},
    {"row": 1037, "sheet": "Onboarding", "status": "Onboarding", "kind": "Contract",
     "candidate": "Paul Spann", "client": "Norton Health",
     "facilityUnit": "Norton Brownsboro Hospital, Louisville KY, 3W/4W*NBH", "facility": "Norton Brownsboro Hospital",
     "unit": "RN Progressive Care Unit (PCU)", "req": "Req 37892011 · Eng 38035016",
     "start": "2027-01-17", "end": "2027-04-17", "shift": "Days", "hrsShift": 12.0, "guarHrs": 36.0,
     "w2": 33.10, "ot": 70.00, "stipend": 1484.0, "bill": 97.00, "billAfter": None, "msp": 0.06, "nbo": 12.0,
     "team": "HST", "recruiter": "Apoorva Singh", "oneTime": 0, "bonus": 0.0, "reason": None, "extra": {},
     "note": "Signed Travel Assignment Confirmation (SignNow 12/9/2026): 3x12 days, 36 guaranteed hrs/wk, $33.10/hr W2, OT $70 after 40 hrs, stipend up to $1,484/wk, weekly gross $2,675. Bill $97 per Magnit fill notice 12/9/2026 (RN PCU, 3W/4W*NBH, 4960 Norton Healthcare Blvd). Letter says Norton Hospital, Tele, recruiter Kritika Wadhwa; team HST / recruiter Apoorva Singh per Prashant on the Compliance Board, confirmed by Prashant 12/10/2026. Norton MSP 6%, NBO 12."},
    {"row": 1038, "sheet": "Onboarding", "status": "Onboarding", "kind": "Contract",
     "candidate": "Jaime Padilla", "client": "Baptist Winter Reduced MSP",
     "facilityUnit": "Baptist Health Hardin, Elizabethtown KY, PCU", "facility": "Baptist Health Hardin",
     "unit": "RN Progressive Care Unit (PCU)", "req": "Req 37966364",
     "start": "2027-01-04", "end": "2027-04-03", "shift": "Nights", "hrsShift": 12.0, "guarHrs": 36.0,
     "w2": 30.10, "ot": 45.15, "stipend": 1267.0, "bill": 88.00, "billAfter": None, "msp": 0.065, "nbo": 12.0,
     "team": "TTT", "recruiter": "Ananya Sharma", "oneTime": 0, "bonus": 0.0, "reason": None, "extra": {},
     "note": "Signed Travel Assignment Confirmation (SignNow 12/7/2026): 3x12 nights, 36 qualifying hrs, $30.10/hr W2, OT and holiday $45.15, stipend up to $1,267/wk, weekly gross $2,350. Bill $88 per Baptist MSP offer 12/7/2026 (RTO 2/14, 3/27-3/28, 4/6-4/7). Net new Baptist placement offered 12/7/2026, so 6.5% MSP; NBO 12."},
    {"row": 1039, "sheet": "Onboarding", "status": "Onboarding", "kind": "Contract",
     "candidate": "Monique Vickerie", "client": "One Brooklyn Health (BHMC)",
     "facilityUnit": "Brookdale University Hospital Medical Center, Brooklyn NY, 6111 E/R Nursing (floating within ED)", "facility": "Brookdale University Hospital Medical Center",
     "unit": "RN Emergency Department", "req": "Req 37832523",
     "start": "2027-01-11", "end": "2027-04-10", "shift": "Nights", "hrsShift": 11.5, "guarHrs": 34.5,
     "w2": 21.25, "ot": 80.00, "stipend": 1967.0, "bill": 102.00, "billAfter": None, "msp": 0.065, "nbo": 0.0,
     "team": "TTT", "recruiter": "Abhinav Chirantan", "oneTime": 0, "bonus": 500.0, "reason": None, "extra": {},
     "note": "Signed Travel Assignment Confirmation (SignNow 11/25/2026): 3x11.5 nights 7 PM-7:30 AM, 34.5 qualifying hrs, $21.25/hr W2, OT and holiday $80, stipend up to $1,967/wk, weekly gross $2,700 (letter also lists a $1,000 extension bonus). Bill $102 per Magnit offer 11/24/2026. OBH MSP 6.5%, NBO 0, $500 candidate bonus deducted per Prashant 12/10/2026."},
    {"row": 1040, "sheet": "Onboarding", "status": "Onboarding", "kind": "Contract",
     "candidate": "Kathrina Dizon Ramos", "client": "One Brooklyn Health (BHMC)",
     "facilityUnit": "Brookdale University Hospital Medical Center, Brooklyn NY, 6111 E/R Nursing (floating within ED)", "facility": "Brookdale University Hospital Medical Center",
     "unit": "RN Emergency Room", "req": "Req/Eng 37966490",
     "start": "2027-01-11", "end": "2027-04-10", "shift": "Nights", "hrsShift": 11.5, "guarHrs": 34.5,
     "w2": 21.00, "ot": 81.00, "stipend": 1967.0, "bill": 102.00, "billAfter": None, "msp": 0.065, "nbo": 0.0,
     "team": "HST", "recruiter": "Yash Ahlawat", "oneTime": 0, "bonus": 0.0, "reason": None, "extra": {},
     "note": "Signed Travel Assignment Confirmation (SignNow 12/10/2026): 3x12 nights 7 PM-7:30 AM, $21.00/hr W2, OT $81 after 40 hrs, stipend up to $1,967/wk, weekly gross $2,691.50 (= 34.5 hrs x $21 + $1,967; letter lists 36 qualifying hrs); RTO 3/26-4/3/2027. Bill $102 per BHMC offer 12/9/2026. 34.5 guaranteed hrs per offer-accepted email 12/10. OBH MSP 6.5%, NBO 0. Letter names Prashant Tyagi as recruiter; team HST / recruiter Yash Ahlawat per Prashant on the Compliance Board."},
    {"row": 1041, "sheet": "Onboarding", "status": "Onboarding", "kind": "Contract",
     "candidate": "Verlande Petit-Jean", "client": "Norton Health",
     "facilityUnit": "Norton Hospital, Louisville KY, 5ACJK*NH", "facility": "Norton Hospital",
     "unit": "RN Telemetry", "req": "Req 38053203 · Eng 38054145",
     "start": "2027-01-17", "end": "2027-04-17", "shift": "Nights", "hrsShift": 12.0, "guarHrs": 48.0,
     "w2": 32.0477, "ot": 90.00, "stipend": 1797.9231, "bill": 100.00, "billAfter": None, "msp": 0.06, "nbo": 0.0,
     "team": "HST", "recruiter": "Apoorva Singh", "oneTime": 0, "bonus": 0.0, "reason": None, "extra": {},
     "note": "Signed Extension Acceptance Form (SignNow 12/10/2026), 4x12 nights 6:45 PM-7:15 AM, 48 qualifying hrs, $3,800/wk gross, OT $90 after 40 hrs: 1/17-1/31/2027 $39.90/hr W2 + $1,484/wk stipend; 2/1-4/17/2027 $30.62/hr W2 + $1,855/wk stipend. Dashboard row uses the 13-week weighted averages (W2 $32.05, stipend $1,797.92/wk). RTO 2/2, 2/12-2/26, 3/21-3/31 (not deducted). Bill $100 per Magnit fill notice 12/14/2026 (48 hrs/wk, all billed straight). Continuing on her Norton unit (previously via Trustaff), so NBO 0. Form names Tabish Alam; team HST / recruiter Apoorva Singh per Prashant on the Compliance Board. Norton MSP 6%."},
    {"row": 1042, "sheet": "Onboarding", "status": "Onboarding", "kind": "Contract",
     "candidate": "Geoffrey Charles", "client": "NYC H+H / RightSourcing (Allied)",
     "facilityUnit": "NYC H+H Gotham Health East New York, 2094 Pitkin Avenue, Brooklyn NY, Pharmacy", "facility": "Gotham Health East New York",
     "unit": "Pharmacy Technician", "req": "Req 38001527 · Eng 38095316",
     "start": "2027-01-12", "end": "2027-04-17", "shift": "Days", "hrsShift": 7.5, "guarHrs": 37.5,
     "w2": 35.00, "ot": 55.00, "stipend": 0.0, "bill": 52.00, "billAfter": None, "msp": 0.07, "nbo": 8.0,
     "team": "TTT", "recruiter": "Prashant Tyagi", "oneTime": 0, "bonus": 0.0, "reason": None, "extra": {},
     "note": "Signed NYCHH Local Assignment Confirmation (SignNow 12/22/2026): $35/hr W2, OT and holiday $55 after 40 hrs, 8:30 AM-5:00 PM, local (no stipend); letter says the first 16 hrs are orientation not entered in Magnit. Bill $52 per Magnit fill notice 12/22/2026 (37.5 hrs/wk, 1/12-4/17/2027; letter end date reads 04/7/27). NYCHH Allied MSP 7%, NBO 8 on first contract."},
    {"row": 1043, "sheet": "Extensions", "status": "Started", "kind": "Extension",
     "candidate": "Ana Arias", "client": "Norton Health",
     "facilityUnit": "Norton Clark, Jeffersonville IN, Tele", "facility": "Norton Clark",
     "unit": "Telemetry", "req": "Req 37672001 / Eng 37741034 · 1st extension",
     "start": "2027-01-31", "end": "2027-05-01", "shift": "Days", "hrsShift": 12.0, "guarHrs": 36.0,
     "w2": 36.00, "ot": 100.00, "stipend": 1267.0, "bill": 95.00, "billAfter": None, "msp": 0.06, "nbo": 0.0,
     "team": "TTT", "recruiter": "Rashika Varshney", "oneTime": 0, "bonus": 0.0, "reason": None, "extra": {},
     "note": "Signed Extension Letter (SignNow 12/24/2026): $36.00/hr W2, OT $100 after 40 hrs, stipend up to $1,267/wk, 36 qualifying hrs, weekly gross $2,563/36 hrs; RTO 3/7-3/13/2027. (Letter still shows the old 11/09/2026-01/30/2027 dates.) Extension dates 1/31-5/1/2027 and bill $95 (same) per Norton offer from Camille Hall 12/10/2026, which lists 48 hrs/wk; 36 hrs used per the signed letter. Extended per Prashant 12/26/2026. No NBO on extensions."},
    {"row": 1044, "sheet": "Extensions", "status": "Started", "kind": "Extension",
     "candidate": "Tayana Fluellyn", "client": "Baptist Health",
     "facilityUnit": "Baptist Health Hardin, Elizabethtown KY, ICU", "facility": "Baptist Health Hardin",
     "unit": "ICU", "req": "Req 37701467 / Eng 37748590 · 1st extension",
     "start": "2027-01-31", "end": "2027-05-01", "shift": "Days", "hrsShift": 12.0, "guarHrs": 36.0,
     "w2": 37.75, "ot": 77.00, "stipend": 1267.0, "bill": 90.00, "billAfter": None, "msp": 0.08, "nbo": 0.0,
     "team": "TTT", "recruiter": "Saket Thakur", "oneTime": 0, "bonus": 0.0, "reason": None, "extra": {},
     "note": "Signed Travel Assignment Confirmation - Extension (sent by Bhanu 12/17/2026): 1/31-5/1/2027 (13 wks), 3x12 days, 36 guaranteed hrs, $37.75/hr W2 (was $32.00), OT $77 (was $75), stipend up to $1,267/wk, weekly gross $2,626. Bill $90 (same) per Baptist MSP Extension Offer Notice 12/13/2026. Extension of a pre-10/21 placement, so Baptist MSP stays 8%. Extended per Prashant 12/26/2026. No NBO on extensions."},
]

# Projected Invoice tab: months whose TackleHire invoice payment Prashant has confirmed received, e.g. {"2026-01": True}
PAID_MONTHS = {}

def add_extras(D):
    """Append this dashboard's own records and client fees; skips any already present (same name + start)."""
    D.setdefault("fees", {}).update(EXTRA_FEES)
    have = {((r.get("candidate") or "").strip().lower(), r.get("start")) for r in D["records"]}
    for x in EXTRA_RECORDS:
        if ((x["candidate"]).strip().lower(), x["start"]) in have: continue
        r = dict(x)
        if r.get("kind") == "Extension":
            r["nbo"] = 0.0   # Prashant 11/5/2026: NBO is charged on initial contracts only, never on extensions
        d0, d1 = dt.date.fromisoformat(r["start"]), dt.date.fromisoformat(r["end"])
        r["weeks"] = float(round((d1 - d0).days / 7))
        G, W2, OT = r["guarHrs"], r["w2"], r["ot"] or 0
        if W2 is None or r["stipend"] is None:   # pay terms not on file (e.g. a cancelled offer)
            r["weeklyTaxable"] = r["weeklyGross"] = r["contractGrossPay"] = None
        else:
            r["weeklyTaxable"] = min(G, 40) * W2 + max(G - 40, 0) * OT
            r["weeklyGross"] = r["weeklyTaxable"] + r["stipend"]
            r["contractGrossPay"] = r["weeklyGross"] * r["weeks"]
        r["weeklyBill"] = r["bill"] * G
        r["orig"] = None
        D["records"].append(r)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--source", default=os.path.join(HERE, "..", "prashanttyagi3112", "soloh-ob-dashboard", "index.html"))
    ap.add_argument("--source-password", default=os.environ.get("SOURCE_PASSWORD"))
    ap.add_argument("--password", default=os.environ.get("DASHBOARD_PASSWORD"))
    ap.add_argument("--invoice-password", default=os.environ.get("INVOICE_PASSWORD"),
                    help="password for the Invoice Eligibility / Invoice Projection tabs")
    ap.add_argument("--out", default=os.path.join(HERE, "index.html"))
    ap.add_argument("--state", help="automation state file (default: <source repo>/vault/state.json.enc)")
    ap.add_argument("--dump-json", help="also write the decrypted dataset here (never commit it)")
    a = ap.parse_args()
    if not a.password or not a.source_password:
        sys.exit("Both --password and --source-password are required.")
    if not a.invoice_password:
        sys.exit("--invoice-password (or INVOICE_PASSWORD) is required so the Invoice Eligibility and Invoice Projection tabs are rebuilt with the new candidates.")

    D = read_source(a.source, a.source_password)
    # Candidates Prashant chose to keep off this dashboard (automation state, locked with the source password)
    st_path = a.state or os.path.join(os.path.dirname(os.path.abspath(a.source)), "vault", "state.json.enc")
    if os.path.exists(st_path):
        sb = json.loads(open(st_path, encoding="utf-8").read())
        st = json.loads(AESGCM(kdf(a.source_password, b64d(sb["salt"]), sb["iter"])).decrypt(b64d(sb["iv"]), b64d(sb["ct"]), None))
        skip = {(k or "").strip().lower() for k in st.get("skipSoloh", {})}
        if skip:
            D["records"] = [r for r in D["records"] if (r.get("candidate") or "").strip().lower() not in skip]
    add_extras(D)
    # Status moves Prashant made on this dashboard (10/28/2026): kept on every rebuild
    STATUS_OVERRIDES = {"blessing madu": "Started", "suze etienne": "Started",
                        "shannen amy charles": "Started",   # started 11/9/2026 per Prashant
                        "matthew conia": "Started", "tiana mccullom": "Started",   # started per Prashant 11/17/2026
                        "nitashia fryman": "Started",
                        "christina bhandari": "Started",
                        "marly alexandre": "Started",   # started 12/29/2026 per Prashant / Soloh Compliance Board, synced 12/30/2026   # started 12/14/2026 per Soloh Compliance Board, synced 12/25/2026
                        "dawn clarke": "Started", "monica sentman": "Started", "edward fleming": "Started"}   # started 11/30/2026 per Soloh Compliance Board, synced 12/1/2026   # started 11/22/2026 per Soloh Compliance Board, synced 11/23/2026
    for r in D["records"]:
        k = (r.get("candidate") or "").strip().lower()
        if k in STATUS_OVERRIDES and r.get("status") != "Cancelled":
            r["status"] = STATUS_OVERRIDES[k]
    # Offers the Soloh Compliance Board shows as declined/closed: moved to Cancelled offers on every rebuild
    CANCELLED_OVERRIDES = {
        "nicole brooks": "Declined after acceptance on 11/4/2026 for personal reasons; Norton cancelled Req 37782350 (Eng 37795817 withdrawn). Per Soloh Compliance Board, synced 11/17/2026.",
        "alex morgan romero": "Contract terminated by Baptist Health effective immediately on 11/24/2026 (Eng 37664628; reason given: falsification of documentation). Assignment had been suspended since 11/16/2026 pending a fit-for-duty evaluation. Per Soloh Compliance Board, synced 12/1/2026.",
        "oneil brown": "Engagement closed after acceptance: RightSourcing (DJ) said on 12/3/2026 they cannot move ahead because a 365-day cooling period applies to former NYC H+H FTEs returning as temps (his Harlem role ended 2026). Per Soloh Compliance Board, synced 12/10/2026.",
        "anna fofung": "Engagement cancelled after acceptance: Norton MSP (Magnit) sent a Requisition Cancellation Notification for Req 37774276 / Eng 37826425 on 11/18/2026 (no reason given). Per Soloh Compliance Board, synced 11/23/2026.",
    }
    for r in D["records"]:
        k = (r.get("candidate") or "").strip().lower()
        if k in CANCELLED_OVERRIDES:
            r["status"] = "Cancelled"
            r["reason"] = r.get("reason") or CANCELLED_OVERRIDES[k]
    # Team names shown on this dashboard (Prashant, 10/19/2026): Harsh's Team -> HST, Tackle's Team -> TTT
    TEAM_LABELS = {"harsh's team": "HST", "harsh team": "HST", "tackle's team": "TTT", "tackle team": "TTT"}
    for r in D["records"]:
        t = (r.get("team") or "").replace("’", "'").strip().lower()
        if t in TEAM_LABELS: r["team"] = TEAM_LABELS[t]
    # Method-dependent notes from the source are recalculated here; data notes are kept.
    dq = [q for q in D.get("quality", []) if not re.search(r"Negative net profit|well above the group median|Excel shows", q.get("msg", ""))]
    # Pay changes Prashant gave for this dashboard only (applied before the CFO calculation)
    PAY_OVERRIDES = {
        "ana arias": {"w2": 36.00, "ot": 100.00, "note": "Pay changed per Prashant 11/18/2026: W2 $36.00, OT $100.00."},
    }
    for r in D["records"]:
        po = PAY_OVERRIDES.get((r.get("candidate") or "").strip().lower())
        if po and r.get("kind") != "Extension":
            r["w2"], r["ot"] = po["w2"], po["ot"]
            G = r.get("guarHrs") or 0
            r["weeklyTaxable"] = min(G, 40) * r["w2"] + max(G - 40, 0) * r["ot"]
            if r.get("stipend") is not None:
                r["weeklyGross"] = r["weeklyTaxable"] + r["stipend"]
                r["contractGrossPay"] = r["weeklyGross"] * (r.get("weeks") or 0)
            dq.append({"sev": "info", "sheet": r["sheet"], "row": r["row"], "who": r["candidate"], "msg": po["note"]})
    # Date changes Prashant confirmed for this dashboard (weeks kept the same)
    DATE_OVERRIDES = {
        "christina bhandari": {"start": "2026-12-14", "end": "2027-03-13",
                               "note": "Start moved 11/16/2026 -> 12/14/2026 per Soloh Compliance Board, confirmed by Prashant 12/10/2026; end moved 2/13/2027 -> 3/13/2027 to keep 13 weeks."},
    }
    for r in D["records"]:
        do = DATE_OVERRIDES.get((r.get("candidate") or "").strip().lower())
        if do and r.get("kind") != "Extension":
            r["start"], r["end"] = do["start"], do["end"]
            dq.append({"sev": "info", "sheet": r["sheet"], "row": r["row"], "who": r["candidate"], "msg": do["note"]})
    for r in D["records"]:
        cfo(r, dq)
        if r["status"] != "Cancelled" and r.get("netProfit") is not None and r["netProfit"] < 0:
            dq.append({"sev": "error", "sheet": r["sheet"], "row": r["row"], "who": r["candidate"], "msg": "Negative net profit (CFO method)."})
        if r.get("bonus"):
            dq.append({"sev": "info", "sheet": r["sheet"], "row": r["row"], "who": r["candidate"],
                       "msg": f"${r['bonus']:,.0f} bonus deducted with Client fees (col W), per Prashant 11/2/2026."})
        if r.get("oneTime"):
            dq.append({"sev": "info", "sheet": r["sheet"], "row": r["row"], "who": r["candidate"],
                       "msg": f"One-time costs of ${r['oneTime']:,.0f} " + ("deducted with Client fees (col W)." if (ONE_TIME_IN_PROFIT or r.get("deductOneTime")) else "not deducted (left out, as in Peter's sheet).")})
    names = {}
    for r in D["records"]:
        k = (r.get("candidate") or "").strip().lower()
        if k and k in names and names[k]["status"] != "Cancelled" and r["status"] != "Cancelled":
            dq.append({"sev": "warn", "sheet": r["sheet"], "row": r["row"], "who": r["candidate"], "msg": "Same name appears more than once among active offers."})
        names.setdefault(k, r)

    D["source"] = {"dashboard": "Margin Dashboard (soloh-ob-dashboard)", "builtAt": D.get("builtAt"), "workbook": D.get("workbook")}
    D["builtAt"] = dt.datetime.now(ET).strftime("%a %m/%d/%Y %I:%M %p ET")
    D["method"] = {"version": METHOD_VERSION, "burden": BURDEN, "target": TARGET, "onboarding": ONBOARDING_COST,
                   "oneTimeIncluded": ONE_TIME_IN_PROFIT, "sourceLoad": D.get("settings", {}).get("payroll_load")}
    D["quality"] = dq
    if a.dump_json:
        with open(a.dump_json, "w") as fh: json.dump(D, fh, indent=1, default=str)
    blob = encrypt(json.dumps(D, default=str).encode(), a.password)
    html = open(os.path.join(HERE, "template.html"), encoding="utf-8").read()
    if "/*__ENCRYPTED_DATA__*/null" not in html: sys.exit("Placeholder missing from template.html")
    html = html.replace("/*__ENCRYPTED_DATA__*/null", json.dumps(blob))
    # Invoice Eligibility + Invoice Projection tabs: every non-cancelled contract, locked with their own password.
    keys = ['row','sheet','candidate','unit','start','end','kind','req','facility','client','team','recruiter','status']
    inv = {'paid': PAID_MONTHS, 'rows': [{k: r.get(k) for k in keys} for r in D["records"] if r["status"] != "Cancelled"]}
    if "/*__INVOICE_DATA__*/null" not in html: sys.exit("Invoice placeholder missing from template.html")
    # Reconcile: the invoice tabs must hold exactly the Overview's contracts (added AND removed candidates follow automatically).
    ov = {(r.get("candidate"), r.get("start"), r.get("row")) for r in D["records"] if r["status"] != "Cancelled"}
    iv = {(r["candidate"], r["start"], r["row"]) for r in inv["rows"]}
    if ov != iv: sys.exit(f"Invoice tabs out of step with Overview: missing {sorted(ov - iv)}, extra {sorted(iv - ov)}")
    fee = lambda r: 1500 if r.get("kind") == "Extension" else 2000
    proj = sum(fee(r) for r in inv["rows"] if r.get("end"))
    html = html.replace("/*__INVOICE_DATA__*/null", json.dumps(encrypt(json.dumps(inv, default=str).encode(), a.invoice_password)))
    with open(a.out, "w", encoding="utf-8") as fh:
        fh.write(html)
    act = [r for r in D["records"] if r["status"] != "Cancelled"]
    below = [r["candidate"] for r in act if r.get("targetStatus") == "below"]
    print(f"Built {a.out}: {len(act)} active, {len(D['records'])-len(act)} cancelled; below 10% target: {', '.join(below) or 'none'}")
    print(f"Invoice tabs reconciled with Overview: {len(inv['rows'])} contracts, Invoice Projection total ${proj:,.0f}")

if __name__ == "__main__":
    main()
