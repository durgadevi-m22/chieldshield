# CHILDSHIELD — AI-Assisted Child Labour Reporting & Response Platform

> **Protecting Childhood. Empowering Communities.**  
> Built in **Python (FastAPI + SQLite)** and **C++17 (TF-IDF NLP & Duplicate Detection Engine)** to support **United Nations Sustainable Development Goal 8 (Target 8.7)**, **SDG 4**, **SDG 10**, and **SDG 16**.

---

## Architecture Overview

- **Backend & Web Server:** Python 3.14, FastAPI, Uvicorn, Jinja2 server-rendered templates
- **AI / NLP & Duplicate Engine:** C++17 (`cpp_engine/`) with automatic synchronized Python fallback (`app/ai_engine.py`)
  - TF-IDF cosine similarity duplicate detection
  - Haversine geo-proximity matching & temporal window comparison
  - Hazard keyword extraction, completeness scoring, and priority suggestion (High / Medium / Low)
  - Optional external pretrained AI API hook (`CHILDSHIELD_AI_ENDPOINT` + `CHILDSHIELD_AI_API_KEY`)
  - **Mandatory human verification:** AI never auto-rejects reports or marks allegations as confirmed
- **Database:** Local SQLite (`data/childshield.db`) implementing all **11 relational tables**, plus a production **Supabase PostgreSQL** schema with Row-Level Security policies at `supabase/schema.sql`
- **Mapping & Charts:** OpenStreetMap + Leaflet interactive generalized heatmap (with offline coordinate-plot fallback) and zero-CDN interactive SVG charts
- **Security:** PBKDF2-HMAC-SHA256 password hashing, HMAC-signed HttpOnly session cookies, hashed anonymous tracking codes, strict 4-role RBAC enforcement, SHA-256 checksummed evidence uploads, immutable audit logs, and privacy-jittered public geo-coordinates

---

## Quick Start

```powershell
cd C:\Users\Hxtreme\.gemini\antigravity\scratch\childshield
pip install -r requirements.txt
python run.py
```

Open **http://127.0.0.1:8000** in your browser.

On first launch, CHILDSHIELD automatically creates `data/childshield.db` with all 11 tables and seeds clearly-labelled fictional **`DEMO DATA`** (zero real child-identifying information).

---

## Compiling the C++17 Engine (Optional)

If you have MinGW-w64 (`g++`), `clang++`, or CMake installed:

```powershell
cd cpp_engine
.\build.ps1
```

Once `cpp_engine/build/childshield_engine.exe` exists, Python automatically switches from `python_fallback_demo` to the compiled `cpp_engine` binary without any code changes.

---

## Demonstration Login Accounts (`DEMO DATA`)

| Role | Email | Password |
|------|-------|----------|
| **Citizen** | `citizen@demo.childshield.org` | `DemoCitizen@2026` |
| **Authorized Authority** | `authority@demo.childshield.org` | `DemoAuth@2026` |
| **NGO Representative** | `ngo@demo.childshield.org` | `DemoNgo@2026` |
| **System Administrator** | `admin@demo.childshield.org` | `DemoAdmin@2026` |

Sample anonymous tracking credentials:
- **Complaint ID:** `CS-2026-0001-DM01`
- **Verification Code:** `DEMO1001`

---

## Database Tables (11)

1. `users`
2. `ngo_organizations`
3. `report_categories`
4. `reports`
5. `report_evidence`
6. `ai_analysis`
7. `duplicate_report_groups`
8. `case_assignments`
9. `case_status_history`
10. `audit_logs`
11. `notifications`
