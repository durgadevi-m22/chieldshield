"""Realistic fictional DEMO DATA seeder for CHILDSHIELD.

Strictly zero real child-identifying information. Every demo record is flagged is_demo = 1.
"""
from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone

from app.ai_engine import analyze_report
from app.config import DISTRICT_COORDS
from app.database import db_session
from app.security import hash_password, hash_tracking_code, privacy_jitter_coord

CATEGORIES = [
    ("Industrial workplaces", "Factories, brick kilns, glassworks, garment looms, pyrotechnic or chemical units.", "High"),
    ("Shops and commercial establishments", "Retail stores, bakeries, wholesale godowns, markets, and commercial stalls.", "Low"),
    ("Hotels and restaurants", "Eateries, dhabas, kitchens, catering services, and roadside tea stalls.", "Medium"),
    ("Construction sites", "Building construction, scaffolding, excavation, masonry, and roadworks.", "High"),
    ("Agricultural activities", "Commercial farming, pesticide spraying, cotton/sugarcane harvesting, and plantations.", "Medium"),
    ("Informal workplaces", "Auto repair garages, scrap sorting, street vending, home workshops, and recycling yards.", "Medium"),
    ("Other suspected situations", "Any other environment where suspected child labour requires verification.", "Medium"),
]

# Fictional demo accounts documented on the Demo Access page
DEMO_NGOS = [
    (
        "BrightFuture Child Welfare Trust [DEMO]",
        "NGO-DEMO-MH-2026-01",
        json.dumps(["Mumbai Suburban", "Pune", "Surat"]),
        "coord@brightfuture-demo.org",
        "+91-000-000-1001",
        1,
    ),
    (
        "SafeChildhood India Foundation [DEMO]",
        "NGO-DEMO-TN-2026-02",
        json.dumps(["Chennai", "Coimbatore", "Virudhunagar", "North East Delhi"]),
        "response@safechildhood-demo.org",
        "+91-000-000-1002",
        1,
    ),
]

DEMO_USERS = [
    # (full_name, email, password, role, status, title, state, district, ngo_index)
    ("Aarav Mehta [DEMO Citizen]", "citizen@demo.childshield.org", "DemoCitizen@2026", "citizen", "approved", "Registered Community Member", "Maharashtra", "Pune", None),
    ("Priya Nair [DEMO Authority]", "authority@demo.childshield.org", "DemoAuth@2026", "authority", "approved", "District Child Protection Officer", "Maharashtra", "Mumbai Suburban", None),
    ("Vikram Rao [DEMO Authority]", "authority2@demo.childshield.org", "DemoAuth@2026", "authority", "approved", "Assistant Labour Commissioner", "Tamil Nadu", "Virudhunagar", None),
    ("Meera Krishnan [DEMO NGO]", "ngo@demo.childshield.org", "DemoNgo@2026", "ngo", "approved", "Field Intervention Coordinator", "Maharashtra", "Pune", 0),
    ("Rohan Das [DEMO NGO]", "ngo2@demo.childshield.org", "DemoNgo@2026", "ngo", "approved", "Rehabilitation Case Lead", "Tamil Nadu", "Chennai", 1),
    ("Ananya Sharma [DEMO Admin]", "admin@demo.childshield.org", "DemoAdmin@2026", "admin", "approved", "Platform System Administrator", "Delhi", "South Delhi", None),
    ("Kavita Joshi [DEMO Pending]", "pending.ngo@demo.childshield.org", "DemoPending@2026", "ngo", "pending", "Outreach Officer (Pending Approval)", "Gujarat", "Ahmedabad", 0),
]

DEMO_REPORTS = [
    {
        "complaint_id": "CS-2026-0001-DM01",
        "track_code": "DEMO1001",
        "anon": False,
        "reporter_idx": 0,
        "title": "Suspected underage workers at brick kiln on outskirts",
        "description": "Multiple children under 10 and early teens observed carrying heavy loads of wet bricks daily for 12 hours near an industrial brick kiln during school hours. No protective gear visible and families appear restricted to site quarters.",
        "labour_type": "Hazardous industrial / kiln labour",
        "category": "Industrial workplaces",
        "location": "North industrial belt near brick kiln cluster",
        "state": "Uttar Pradesh",
        "district": "Varanasi",
        "days_ago": 14,
        "status": "Action Initiated",
        "assign_auth": 2,
        "assign_ngo": 1,
    },
    {
        "complaint_id": "CS-2026-0002-DM02",
        "track_code": "DEMO1002",
        "anon": True,
        "reporter_idx": None,
        "title": "Children allegedly handling firecracker chemical mixtures",
        "description": "Neighbors reported suspected night shift activity in a small unlicensed shed producing firecracker components. Young children may be handling toxic chemicals without safety equipment and working overnight.",
        "labour_type": "Hazardous chemical / pyrotechnic work",
        "category": "Industrial workplaces",
        "location": "Semi-urban eastern warehouse lane",
        "state": "Tamil Nadu",
        "district": "Virudhunagar",
        "days_ago": 6,
        "status": "Verification in Progress",
        "assign_auth": 2,
        "assign_ngo": 1,
    },
    {
        "complaint_id": "CS-2026-0003-DM03",
        "track_code": "DEMO1003",
        "anon": True,
        "reporter_idx": None,
        "title": "Potential duplicate: overnight firecracker shed activity",
        "description": "Unlicensed pyrotechnic shed operating late at night with young children possibly packing firecracker chemical mixtures without protective masks. Similar shed suspected near eastern warehouse area.",
        "labour_type": "Hazardous chemical / pyrotechnic work",
        "category": "Industrial workplaces",
        "location": "Eastern warehouse road outskirts",
        "state": "Tamil Nadu",
        "district": "Virudhunagar",
        "days_ago": 4,
        "status": "Under Review",
        "assign_auth": 2,
        "assign_ngo": None,
    },
    {
        "complaint_id": "CS-2026-0004-DM04",
        "track_code": "DEMO1004",
        "anon": False,
        "reporter_idx": 0,
        "title": "Suspected underage helpers at commercial construction site",
        "description": "Three young-looking workers seen mixing cement and moving heavy loads near upper scaffolding at a residential construction site without safety harnesses or helmets during regular school hours.",
        "labour_type": "Construction / height hazard",
        "category": "Construction sites",
        "location": "Western bypass commercial plot sector",
        "state": "Maharashtra",
        "district": "Mumbai Suburban",
        "days_ago": 9,
        "status": "Verification in Progress",
        "assign_auth": 1,
        "assign_ngo": 0,
    },
    {
        "complaint_id": "CS-2026-0005-DM05",
        "track_code": "DEMO1005",
        "anon": True,
        "reporter_idx": None,
        "title": "Suspected child labour at highway dhaba kitchen",
        "description": "Two adolescents observed washing dishes and working in a hot restaurant kitchen late until midnight daily. Allegedly not attending school and working long hours for very low or unpaid wages.",
        "labour_type": "Hospitality / extended hours",
        "category": "Hotels and restaurants",
        "location": "National highway service plaza zone",
        "state": "Maharashtra",
        "district": "Pune",
        "days_ago": 11,
        "status": "Action Initiated",
        "assign_auth": 1,
        "assign_ngo": 0,
    },
    {
        "complaint_id": "CS-2026-0006-DM06",
        "track_code": "DEMO1006",
        "anon": True,
        "reporter_idx": None,
        "title": "Garage workshop employing young boys in welding area",
        "description": "Local auto repair garage allegedly employs minors to grind metal parts and assist with welding machinery without protective goggles. One child appeared injured on the arm recently.",
        "labour_type": "Informal mechanical / welding",
        "category": "Informal workplaces",
        "location": "Old industrial motor market area",
        "state": "Delhi",
        "district": "North East Delhi",
        "days_ago": 3,
        "status": "Submitted",
        "assign_auth": 1,
        "assign_ngo": 1,
    },
    {
        "complaint_id": "CS-2026-0007-DM07",
        "track_code": "DEMO1007",
        "anon": False,
        "reporter_idx": 0,
        "title": "Young children sorting sharp scrap metal at recycling yard",
        "description": "Community observer noted young children sorting scrap electronics and metal sheets every day near a wholesale recycling yard. Exposed to sharp debris and dust with no gloves.",
        "labour_type": "Informal scrap sorting",
        "category": "Informal workplaces",
        "location": "Southern wholesale depot periphery",
        "state": "Gujarat",
        "district": "Surat",
        "days_ago": 18,
        "status": "Resolved",
        "assign_auth": 1,
        "assign_ngo": 0,
    },
    {
        "complaint_id": "CS-2026-0008-DM08",
        "track_code": "DEMO1008",
        "anon": True,
        "reporter_idx": None,
        "title": "Alleged garment loom night work behind locked shutter",
        "description": "Anonymous tip alleges several minors work inside a small garment loom unit with shutter kept locked during late evening hours. Suspected bonded arrangement or unpaid overtime.",
        "labour_type": "Bonded / night loom work",
        "category": "Industrial workplaces",
        "location": "Textile cluster lane west",
        "state": "Tamil Nadu",
        "district": "Tiruppur",
        "days_ago": 2,
        "status": "Submitted",
        "assign_auth": 2,
        "assign_ngo": 1,
    },
    {
        "complaint_id": "CS-2026-0009-DM09",
        "track_code": "DEMO1009",
        "anon": True,
        "reporter_idx": None,
        "title": "Suspected underage pesticide spraying on cotton farm",
        "description": "During peak season, adolescents were observed carrying pesticide spray tanks across agricultural cotton fields without masks or protective clothing during daytime school hours.",
        "labour_type": "Agricultural chemical exposure",
        "category": "Agricultural activities",
        "location": "Rural agricultural belt east",
        "state": "Maharashtra",
        "district": "Nagpur",
        "days_ago": 21,
        "status": "Resolved",
        "assign_auth": 1,
        "assign_ngo": 0,
    },
    {
        "complaint_id": "CS-2026-0010-DM10",
        "track_code": "DEMO1010",
        "anon": False,
        "reporter_idx": 0,
        "title": "Children assisting at busy wholesale market tea stall",
        "description": "A small roadside tea stall near the vegetable market appears to have a young boy serving customers daily during morning school hours. Needs welfare check and education outreach.",
        "labour_type": "Commercial / tea stall",
        "category": "Shops and commercial establishments",
        "location": "Central bazaar junction area",
        "state": "Karnataka",
        "district": "Bengaluru Urban",
        "days_ago": 16,
        "status": "Closed",
        "assign_auth": 2,
        "assign_ngo": 1,
    },
    {
        "complaint_id": "CS-2026-0011-DM11",
        "track_code": "DEMO1011",
        "anon": True,
        "reporter_idx": None,
        "title": "Suspected minors working at glass bangle furnace unit",
        "description": "Reports indicate children assisting near hot furnace ovens in an informal bangle finishing workshop. High heat exposure and long hours suspected with no safety equipment.",
        "labour_type": "Hazardous furnace work",
        "category": "Industrial workplaces",
        "location": "Inner artisan workshop zone",
        "state": "Uttar Pradesh",
        "district": "Agra",
        "days_ago": 8,
        "status": "Under Review",
        "assign_auth": 2,
        "assign_ngo": None,
    },
    {
        "complaint_id": "CS-2026-0012-DM12",
        "track_code": "DEMO1012",
        "anon": True,
        "reporter_idx": None,
        "title": "Delivery helpers seen carrying heavy bakery crates",
        "description": "Two younger teens observed carrying heavy loads of bakery crates from a commercial shop every morning before dawn and missing school regularly.",
        "labour_type": "Commercial delivery / lifting",
        "category": "Shops and commercial establishments",
        "location": "Market arcade northern block",
        "state": "West Bengal",
        "district": "Kolkata",
        "days_ago": 24,
        "status": "Resolved",
        "assign_auth": 1,
        "assign_ngo": 1,
    },
    {
        "complaint_id": "CS-2026-0013-DM13",
        "track_code": "DEMO1013",
        "anon": True,
        "reporter_idx": None,
        "title": "Duplicate report: young workers on western bypass scaffolding",
        "description": "Follow-up citizen report noting young-looking workers on residential construction scaffolding near western bypass without safety harnesses, working long hours with cement bags.",
        "labour_type": "Construction / height hazard",
        "category": "Construction sites",
        "location": "Western bypass residential zone",
        "state": "Maharashtra",
        "district": "Mumbai Suburban",
        "days_ago": 7,
        "status": "Under Review",
        "assign_auth": 1,
        "assign_ngo": 0,
    },
    {
        "complaint_id": "CS-2026-0014-DM14",
        "track_code": "DEMO1014",
        "anon": True,
        "reporter_idx": None,
        "title": "Suspected late-night catering helpers at banquet hotel",
        "description": "Several underage-appearing helpers observed clearing banquet tables and working in the hotel kitchen past midnight during wedding events.",
        "labour_type": "Hospitality / late-night",
        "category": "Hotels and restaurants",
        "location": "Ring road hospitality corridor",
        "state": "Rajasthan",
        "district": "Jaipur",
        "days_ago": 5,
        "status": "Under Review",
        "assign_auth": 1,
        "assign_ngo": None,
    },
    {
        "complaint_id": "CS-2026-0015-DM15",
        "track_code": "DEMO1015",
        "anon": True,
        "reporter_idx": None,
        "title": "Roadside car wash shop using school-age boys",
        "description": "Shop near commercial parking zone employs young boys for car wash duties every day with soap chemicals and no protective gloves.",
        "labour_type": "Informal service work",
        "category": "Informal workplaces",
        "location": "Commercial parking zone east",
        "state": "Telangana",
        "district": "Hyderabad",
        "days_ago": 12,
        "status": "Verification in Progress",
        "assign_auth": 2,
        "assign_ngo": 1,
    },
    {
        "complaint_id": "CS-2026-0016-DM16",
        "track_code": "DEMO1016",
        "anon": True,
        "reporter_idx": None,
        "title": "Suspected underage farmhands during sugarcane harvest",
        "description": "Seasonal migrant families accompanied by children missing school; adolescents seen helping bundle cut sugarcane in hot open fields.",
        "labour_type": "Agricultural harvest work",
        "category": "Agricultural activities",
        "location": "River valley farmland cluster",
        "state": "Bihar",
        "district": "Patna",
        "days_ago": 29,
        "status": "Closed",
        "assign_auth": 2,
        "assign_ngo": None,
    },
]


def seed_demo_data() -> None:
    """Idempotent seed function that populates all 11 tables on first run."""
    with db_session() as conn:
        existing_users = conn.execute("SELECT COUNT(*) FROM users").fetchone()[0]
        if existing_users > 0:
            return

        now = datetime.now(timezone.utc)
        now_iso = now.isoformat()

        # 1. Categories
        cat_map: dict[str, int] = {}
        for name, desc, risk in CATEGORIES:
            cur = conn.execute(
                "INSERT INTO report_categories (name, description, risk_baseline, is_active, created_at) VALUES (?, ?, ?, 1, ?)",
                (name, desc, risk, now_iso),
            )
            cat_map[name] = cur.lastrowid

        # 2. NGO organizations
        ngo_ids: list[int] = []
        for name, reg, districts, email, phone, verified in DEMO_NGOS:
            cur = conn.execute(
                """
                INSERT INTO ngo_organizations (name, registration_number, focus_districts, contact_email, contact_phone, is_verified, is_demo, created_at)
                VALUES (?, ?, ?, ?, ?, ?, 1, ?)
                """,
                (name, reg, districts, email, phone, verified, now_iso),
            )
            ngo_ids.append(cur.lastrowid)

        # 3. Users
        user_ids: list[int] = []
        for full_name, email, password, role, approval, title, state, district, ngo_idx in DEMO_USERS:
            ngo_id = ngo_ids[ngo_idx] if ngo_idx is not None else None
            cur = conn.execute(
                """
                INSERT INTO users (full_name, email, password_hash, role, approval_status, department_or_title, jurisdiction_state, jurisdiction_district, ngo_id, is_demo, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?)
                """,
                (full_name, email, hash_password(password), role, approval, title, state, district, ngo_id, now_iso),
            )
            user_ids.append(cur.lastrowid)

        admin_id = user_ids[5]

        # 4. Reports + AI analysis + duplicates + assignments + histories
        inserted_reports: list[dict] = []
        complaint_to_db_id: dict[str, int] = {}

        for r in DEMO_REPORTS:
            created_dt = now - timedelta(days=r["days_ago"])
            updated_dt = created_dt + timedelta(hours=18 if r["status"] != "Submitted" else 1)
            obs_date = (created_dt - timedelta(days=1)).strftime("%Y-%m-%d")

            base_coords = DISTRICT_COORDS.get((r["state"], r["district"]), (22.9734, 78.6569))
            gen_lat, gen_lng = privacy_jitter_coord(r["complaint_id"], base_coords[0], base_coords[1])

            reporter_uid = user_ids[r["reporter_idx"]] if r["reporter_idx"] is not None else None
            reporter_name = "Aarav Mehta [DEMO]" if (not r["anon"] and reporter_uid) else ""
            reporter_contact = "citizen@demo.childshield.org" if (not r["anon"] and reporter_uid) else ""

            target_payload = {
                "report_id": r["complaint_id"],
                "title": r["title"],
                "description": r["description"],
                "labour_type": r["labour_type"],
                "workplace_category": r["category"],
                "state": r["state"],
                "district": r["district"],
                "general_location": r["location"],
                "date_observed": obs_date,
                "latitude": gen_lat,
                "longitude": gen_lng,
                "has_evidence": False,
            }

            ai_res = analyze_report(target_payload, inserted_reports)
            priority = ai_res["suggested_priority"]
            verified = 1 if r["status"] in {"Action Initiated", "Resolved", "Closed"} else 0

            cur = conn.execute(
                """
                INSERT INTO reports (
                    complaint_id, tracking_code_hash, reporter_user_id, is_anonymous,
                    reporter_name, reporter_contact, title, description, labour_type,
                    category_id, workplace_category, general_location, state, district,
                    generalized_lat, generalized_lng, date_observed, status, priority,
                    verified_by_authority, authority_notes, is_demo, created_at, updated_at
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?, ?)
                """,
                (
                    r["complaint_id"],
                    hash_tracking_code(r["track_code"]),
                    reporter_uid,
                    1 if r["anon"] else 0,
                    reporter_name,
                    reporter_contact,
                    r["title"],
                    r["description"],
                    r["labour_type"],
                    cat_map[r["category"]],
                    r["category"],
                    r["location"],
                    r["state"],
                    r["district"],
                    gen_lat,
                    gen_lng,
                    obs_date,
                    r["status"],
                    priority,
                    verified,
                    "DEMO DATA: Allegation flagged for standard verification workflow." if verified else "",
                    created_dt.isoformat(),
                    updated_dt.isoformat(),
                ),
            )
            report_db_id = cur.lastrowid
            complaint_to_db_id[r["complaint_id"]] = report_db_id
            inserted_reports.append(target_payload)

            # AI analysis record
            conn.execute(
                """
                INSERT INTO ai_analysis (
                    report_id, engine_mode, model_version, predicted_category, suggested_priority,
                    priority_score, confidence_score, completeness_score, extracted_keywords,
                    risk_indicators, priority_factors, summary, requires_human_verification,
                    reviewed_by, reviewed_at, created_at
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?, ?, ?)
                """,
                (
                    report_db_id,
                    ai_res.get("engine_mode", "python_fallback_demo"),
                    ai_res.get("model_version", "childshield-py-fallback-tfidf-v1.0"),
                    ai_res["predicted_category"],
                    ai_res["suggested_priority"],
                    ai_res["priority_score"],
                    ai_res["confidence_score"],
                    ai_res["completeness_score"],
                    json.dumps(ai_res["extracted_keywords"]),
                    json.dumps(ai_res["risk_indicators"]),
                    json.dumps(ai_res["priority_factors"]),
                    ai_res["summary"],
                    user_ids[r["assign_auth"]] if verified else None,
                    updated_dt.isoformat() if verified else None,
                    created_dt.isoformat(),
                ),
            )

            # Duplicate links
            for dup in ai_res.get("duplicates", []):
                matched_id = complaint_to_db_id.get(dup["matched_report_id"])
                if matched_id:
                    conn.execute(
                        """
                        INSERT OR IGNORE INTO duplicate_report_groups (
                            primary_report_id, related_report_id, similarity_score,
                            text_similarity, geo_proximity_score, temporal_score, reason,
                            review_status, created_at
                        )
                        VALUES (?, ?, ?, ?, ?, ?, ?, 'pending', ?)
                        """,
                        (
                            report_db_id,
                            matched_id,
                            dup["similarity_score"],
                            dup["text_similarity"],
                            dup["geo_proximity_score"],
                            dup["temporal_score"],
                            dup["reason"],
                            created_dt.isoformat(),
                        ),
                    )

            # Assignments
            if r["assign_auth"] is not None:
                conn.execute(
                    """
                    INSERT INTO case_assignments (
                        report_id, assigned_to_user_id, assigned_by, role_scope,
                        assignment_notes, is_active, created_at, updated_at
                    )
                    VALUES (?, ?, ?, 'authority', 'Assigned for district verification [DEMO]', 1, ?, ?)
                    """,
                    (report_db_id, user_ids[r["assign_auth"]], admin_id, created_dt.isoformat(), updated_dt.isoformat()),
                )
            if r["assign_ngo"] is not None:
                conn.execute(
                    """
                    INSERT INTO case_assignments (
                        report_id, assigned_ngo_id, assigned_by, role_scope,
                        assignment_notes, intervention_progress, is_active, created_at, updated_at
                    )
                    VALUES (?, ?, ?, 'ngo', 'Coordinated welfare outreach support [DEMO]', ?, 1, ?, ?)
                    """,
                    (
                        report_db_id,
                        ngo_ids[r["assign_ngo"]],
                        user_ids[r["assign_auth"]],
                        "Initial family counselling and school re-enrollment outreach initiated [DEMO]."
                        if r["status"] in {"Action Initiated", "Resolved"}
                        else "Awaiting authority verification confirmation before field intervention.",
                        created_dt.isoformat(),
                        updated_dt.isoformat(),
                    ),
                )

            # Status history progression
            status_chain = ["Submitted"]
            if r["status"] in {"Under Review", "Verification in Progress", "Action Initiated", "Resolved", "Closed"}:
                status_chain.append("Under Review")
            if r["status"] in {"Verification in Progress", "Action Initiated", "Resolved", "Closed"}:
                status_chain.append("Verification in Progress")
            if r["status"] in {"Action Initiated", "Resolved", "Closed"}:
                status_chain.append("Action Initiated")
            if r["status"] in {"Resolved", "Closed"}:
                status_chain.append("Resolved")
            if r["status"] == "Closed":
                status_chain.append("Closed")

            prev_status = None
            for step_idx, st in enumerate(status_chain):
                step_time = (created_dt + timedelta(hours=step_idx * 10)).isoformat()
                pub_notes = {
                    "Submitted": "Report received securely and queued for human review.",
                    "Under Review": "Assigned reviewer is examining allegation details and AI triage summary.",
                    "Verification in Progress": "Authorized team initiated field verification in the general area.",
                    "Action Initiated": "Protective and welfare coordination actions have commenced.",
                    "Resolved": "Case intervention completed; child-protection safeguards recorded.",
                    "Closed": "Administrative review completed and archived.",
                }
                conn.execute(
                    """
                    INSERT INTO case_status_history (
                        report_id, old_status, new_status, public_note, internal_note,
                        changed_by, changed_by_role, created_at
                    )
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        report_db_id,
                        prev_status,
                        st,
                        pub_notes[st],
                        f"DEMO workflow transition to {st}." if step_idx > 0 else "Automated intake record.",
                        user_ids[r["assign_auth"]] if step_idx > 0 else reporter_uid,
                        "authority" if step_idx > 0 else "system",
                        step_time,
                    ),
                )
                prev_status = st

        # 5. Initial Audit Logs
        audit_seed = [
            (admin_id, "admin", "SEED_DEMO_DATA", "system", "init", "Loaded 16 fictional DEMO DATA reports across 11 tables."),
            (user_ids[1], "authority", "VERIFY_CASE", "report", "CS-2026-0005-DM05", "Demo verification recorded for hospitality report."),
            (user_ids[2], "authority", "FLAG_DUPLICATE_REVIEW", "duplicate_group", "CS-2026-0003-DM03", "Queued similar Virudhunagar reports for human comparison."),
            (admin_id, "admin", "ACCOUNT_PENDING", "user", "pending.ngo@demo.childshield.org", "New NGO representative awaiting admin approval."),
        ]
        for actor_id, role, action, etype, eid, details in audit_seed:
            conn.execute(
                """
                INSERT INTO audit_logs (actor_user_id, actor_role, action, entity_type, entity_id, details, ip_address, created_at)
                VALUES (?, ?, ?, ?, ?, ?, '127.0.0.1', ?)
                """,
                (actor_id, role, action, etype, eid, details, now_iso),
            )

        # 6. Initial Notifications
        notif_seed = [
            (user_ids[1], "authority", "High-Priority Review Queue", "3 high-priority DEMO reports require manual authority verification.", "danger", "CS-2026-0006-DM06"),
            (user_ids[2], "authority", "Potential Duplicate Detected", "CS-2026-0003-DM03 shows strong similarity to CS-2026-0002-DM02.", "warning", "CS-2026-0003-DM03"),
            (user_ids[3], "ngo", "New Coordinated Case Assignment", "Your organization has been assigned CS-2026-0004-DM04 for follow-up readiness.", "info", "CS-2026-0004-DM04"),
            (user_ids[5], "admin", "Pending NGO Approval", "Kavita Joshi [DEMO Pending] requested NGO Representative access.", "warning", ""),
            (user_ids[0], "citizen", "Status Update on CS-2026-0005-DM05", "Action Initiated — protective welfare coordination has begun.", "success", "CS-2026-0005-DM05"),
        ]
        for uid, target_role, title, msg, level, cid in notif_seed:
            conn.execute(
                """
                INSERT INTO notifications (user_id, role_target, title, message, level, related_complaint_id, is_read, created_at)
                VALUES (?, ?, ?, ?, ?, ?, 0, ?)
                """,
                (uid, target_role, title, msg, level, cid, now_iso),
            )
