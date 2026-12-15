"""Demo data: two users and twelve suppliers so the dashboard is not empty on first run."""
import json
from datetime import datetime, timedelta
from werkzeug.security import generate_password_hash
import risk_engine as engine

# name, contact, email, phone, reg no, category, location,
# docs (reg, gst, lic, iso9001, iatf, iso14001),
# assessment (on_time, schedule, quality, complaints, financial, compliance) or None, status
SUPPLIERS = [
    ("Sundaram Precision Castings", "R. Venkatesh", "venkatesh@sundaramcast.example", "+91 44 2345 6789", "U27100TN2004PTC052311", "Castings & Forgings", "Chennai, Tamil Nadu", (1,1,1,1,1,1), (97,"Yes",5,0,"Strong","Compliant"), "Approved"),
    ("Kaveri Electronics Pvt Ltd", "Anita Rao", "anita@kaverielec.example", "+91 80 4123 9087", "U32109KA2012PTC065482", "Electronic Components", "Bengaluru, Karnataka", (1,1,1,1,0,0), (92,"Yes",4,1,"Moderate","Compliant"), "Pending"),
    ("Deccan Rubber Works", "Sameer Kulkarni", "sameer@deccanrubber.example", "+91 20 2765 4412", "U25110MH2001PTC133920", "Tyres & Rubber", "Pune, Maharashtra", (1,1,1,1,1,0), (82,"Partially",3,3,"Moderate","Partially Compliant"), "Pending"),
    ("Apex Fasteners India", "Lakshmi Narayan", "lakshmi@apexfasteners.example", "+91 422 220 3344", "U28910TZ2008PTC015678", "Spare Parts", "Coimbatore, Tamil Nadu", (1,1,1,1,1,0), (96,"Yes",4,0,"Strong","Compliant"), "Approved"),
    ("Nilgiri Packaging Solutions", "Joseph Mathew", "joseph@nilgiripack.example", "+91 821 255 0910", "U21020KA2015PTC081234", "Packaging", "Mysuru, Karnataka", (1,1,1,1,0,0), (91,"Yes",4,1,"Moderate","Compliant"), "Pending"),
    ("Western Steel Traders", "Imran Shaikh", "imran@westernsteel.example", "+91 22 4012 7788", "WST/MH/2019/0042", "Raw Materials", "Mumbai, Maharashtra", (0,1,0,0,0,0), (68,"No",2,5,"Weak","Non-Compliant"), "Rejected"),
    ("Orbit Wiring Harness Co", "Divya Menon", "divya@orbitwiring.example", "+91 4344 276 120", "U31300TN2010PTC074455", "Electronic Components", "Hosur, Tamil Nadu", (1,1,1,1,1,0), (85,"Partially",3,2,"Moderate","Compliant"), "Pending"),
    ("Trident Logistics Services", "Karthik S", "karthik@tridentlogi.example", "+91 44 4567 1100", "U63090TN2007PTC063210", "Logistics Services", "Chennai, Tamil Nadu", (1,1,1,1,0,0), (89,"Yes",3,2,"Strong","Compliant"), "Approved"),
    ("Himalaya Alloys Ltd", "Pooja Malhotra", "pooja@himalayaalloys.example", "+91 124 430 5566", "U27200HR2006PLC036789", "Raw Materials", "Gurugram, Haryana", (1,0,1,1,1,0), (93,"Yes",4,1,"Moderate","Compliant"), "Documents Requested"),
    ("Vega Sensors Technologies", "Arjun Reddy", "arjun@vegasensors.example", "+91 40 6677 8899", "U26100TG2018PTC124560", "Electronic Components", "Hyderabad, Telangana", (1,1,1,1,1,0), (88,"Yes",3,2,"Moderate","Non-Compliant"), "Pending"),
    ("NewEra Plastics", "Farah Khan", "farah@newerapla.example", "+91 79 2630 4455", "U25200GJ2022PTC130045", "Spare Parts", "Ahmedabad, Gujarat", (1,1,0,1,0,0), None, "Pending"),
    ("Southern Bearings Ltd", "M. Gopalan", "gopalan@southernbearings.example", "+91 80 2299 3030", "U29130KA1998PLC023901", "Spare Parts", "Bengaluru, Karnataka", (1,1,1,1,1,1), (98,"Yes",5,0,"Strong","Compliant"), "Approved"),
]


def run(db):
    stamp = lambda days: (datetime.now() - timedelta(days=days)).strftime("%Y-%m-%d %H:%M")
    ts = stamp(40)
    db.execute("INSERT INTO users (username, full_name, password_hash, role, created_at) VALUES (?,?,?,?,?)",
               ("admin", "System Administrator", generate_password_hash("admin123"), "admin", ts))
    db.execute("INSERT INTO users (username, full_name, password_hash, role, created_at) VALUES (?,?,?,?,?)",
               ("manager", "Priya Sharma", generate_password_hash("manager123"), "manager", ts))
    manager_id = 2
    keys = ("reg_verified", "gst_submitted", "license_submitted", "iso9001", "iatf16949", "iso14001")
    for i, (name, contact, email, phone, reg, cat, loc, docs, assess, status) in enumerate(SUPPLIERS):
        created = stamp(30 - i * 2)
        d = dict(zip(keys, docs))
        cur = db.execute(
            """INSERT INTO suppliers (name, contact_person, email, phone, registration_number, category, location,
               reg_verified, gst_submitted, license_submitted, iso9001, iatf16949, iso14001, status, created_by, created_at)
               VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
            (name, contact, email, phone, reg, cat, loc, *docs, status, manager_id, created))
        sid = cur.lastrowid
        if assess:
            on_time, sched, q, comp, fin, compl = assess
            a = dict(on_time_pct=on_time, can_meet_schedule=sched, quality_rating=q, complaints=comp,
                     financial=fin, compliance=compl)
            s = {"name": name, "category": cat, **d}
            r = engine.assess_risk(s, a)
            db.execute("""INSERT INTO assessments (supplier_id, assessed_by, on_time_pct, can_meet_schedule,
                          quality_rating, complaints, financial, compliance, remarks, risk_score, risk_level,
                          explanation, created_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                       (sid, manager_id, on_time, sched, q, comp, fin, compl, "Initial assessment (demo data).",
                        r["score"], r["level"], json.dumps(r), created))
        if status in ("Approved", "Rejected", "Documents Requested"):
            label = {"Approved": "Approved", "Rejected": "Rejected",
                     "Documents Requested": "Additional documents requested"}[status]
            comment = {"Approved": "Meets all requirements.",
                       "Rejected": "Registration unverified, no licence, and repeated quality failures.",
                       "Documents Requested": "Please submit the GST registration certificate."}[status]
            db.execute("INSERT INTO decisions (supplier_id, decided_by, decision, comment, risk_level, created_at) "
                       "VALUES (?,?,?,?,?,?)", (sid, manager_id, label, comment, None, created))
