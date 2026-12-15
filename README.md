# SupplierGate: Intelligent Supplier Due Diligence & Risk Assessment

A web application where procurement managers register suppliers, verify documents, assess performance,
receive an **explained** risk classification (Low / Medium / High) and approve, reject or request documents.

Stack: Python 3.9+, Flask, SQLite (built in), plain HTML/CSS/JS. No Node, no build step, no database server.

## Run in VS Code

1. Open this folder in VS Code (File > Open Folder).
2. Open a terminal (Ctrl+`) and create a virtual environment:
   - Windows: `python -m venv venv` then `venv\Scripts\activate`
   - macOS/Linux: `python3 -m venv venv` then `source venv/bin/activate`
3. Install dependencies: `pip install -r requirements.txt`
4. Start the app: `python app.py`
5. Open http://127.0.0.1:5000

(Or press F5 in VS Code and choose "Run SupplierGate".)

The database (`instance/suppliers.db`) is created on first run with demo data. To reset, stop the app and delete the `instance` folder.

## Demo accounts

| Role | Username | Password |
|---|---|---|
| Procurement manager | `manager` | `manager123` |
| Administrator | `admin` | `admin123` |

Change these in **Users** (admin) before any real use.

## Requirement coverage

| # | Requirement | Where |
|---|---|---|
| 1 | Secure login, separate roles | Password hashing, sessions, CSRF tokens, login lockout; roles enforced per route |
| 2 | Supplier registration | Name, contact, email, phone, registration no., category, location, with validation |
| 3 | Document verification | Registration verified, GST, licence, ISO 9001, IATF 16949, ISO 14001 |
| 4 | Supplier assessment | On-time %, schedule capability, quality rating, complaints, financial stability, compliance |
| 5 | Risk engine | `risk_engine.py`: score 0-100 mapped to Low / Medium / High |
| 6 | Approval workflow | Approve / Reject / Request documents, comments, decision history |
| 7 | Dashboard | Total, approved, pending, high-risk, risk mix, status, category |
| 8 | Search and filter | Text search plus category, risk level, status; CSV export |

## The AI risk-scoring mechanism

`risk_engine.py` is an explainable, rule-based scoring model.

- Start at 25. Each finding adds or removes points (e.g. repeated complaints +16, on-time delivery 95%+ gives -8,
  complete documentation -6).
- **Critical flags force High Risk**: missing mandatory certification, Non-Compliant status, 5+ complaints in 12 months.
- Every result stores a plain-English summary, the critical flags, a recommendation, and a factor-by-factor
  breakdown with points. The supplier page shows a risk meter and the "Why this score" list.
- The assessment form shows a **live preview** of the classification as you type.
- Editing a supplier's documents automatically re-runs the engine, and a supplier in "Documents Requested"
  returns to "Pending" so the manager sees it again.
- Weights and thresholds are constants at the top of the file, so the model is easy to tune and audit.

## Business rules worth knowing

- Only **procurement managers** can approve, reject or request documents. Administrators manage users, edit and delete suppliers.
- A supplier must be assessed before any decision.
- Approving a **High Risk** supplier requires a written justification (15+ characters).
- IATF 16949 is not mandatory for Packaging and Logistics Services (`CERTS_EXEMPT_FROM_IATF`).

## Project layout

```
app.py            Flask routes, auth, validation, database
risk_engine.py    Risk scoring and explanations
seed.py           Demo users and suppliers
templates/        Jinja HTML pages
static/           style.css, app.js
instance/         SQLite database and secret key (created on first run)
```

## Ideas to extend

Certificate expiry dates and alerts, file uploads for documents, email notifications to suppliers,
a trained ML model alongside the rules, audit log export, PostgreSQL for production.
