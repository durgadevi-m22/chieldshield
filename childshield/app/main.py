"""Main FastAPI application for CHILDSHIELD."""
from __future__ import annotations

import hashlib
import json
import secrets
import time
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from fastapi import FastAPI, File, Form, HTTPException, Query, Request, UploadFile, status
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates

from app.ai_engine import analyze_report, get_engine_status
from app.config import (
    ALLOWED_UPLOAD_EXTENSIONS,
    ALLOWED_UPLOAD_MIMES,
    CASE_STATUSES,
    DEMO_MODE,
    DISTRICT_COORDS,
    MAX_UPLOAD_BYTES,
    PRIORITIES,
    SESSION_COOKIE_NAME,
    SESSION_MAX_AGE_SECONDS,
    STATIC_DIR,
    TEMPLATE_DIR,
    UPLOAD_DIR,
)
from app.database import db_session, init_db
from app.schemas import (
    AssignCaseRequest,
    CategoryCreateRequest,
    CategoryUpdateRequest,
    DuplicateReviewRequest,
    LoginRequest,
    NgoNoteRequest,
    RegisterRequest,
    StatusUpdateRequest,
    TrackRequest,
    UserAdminUpdateRequest,
)
from app.security import (
    create_notification,
    create_session_token,
    generate_complaint_id,
    generate_tracking_code,
    get_optional_user,
    hash_password,
    hash_tracking_code,
    log_audit,
    mask_contact,
    privacy_jitter_coord,
    require_roles,
    require_user,
    sanitize_filename,
    verify_password,
    verify_tracking_code,
)
from app.seed import seed_demo_data

APP_START_TIME = time.time()


@asynccontextmanager
async def lifespan(_app: FastAPI):
    init_db()
    seed_demo_data()
    yield


app = FastAPI(
    title="CHILDSHIELD API",
    description="AI-Assisted Child Labour Reporting & Response Platform (UN SDG 8.7)",
    version="1.0.0",
    lifespan=lifespan,
)

app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")
templates = Jinja2Templates(directory=str(TEMPLATE_DIR))


def _client_ip(request: Request) -> str:
    return request.client.host if request.client else "unknown"


def _base_context(request: Request, page_title: str, active_nav: str = "") -> dict[str, Any]:
    user = get_optional_user(request)
    unread_count = 0
    if user:
        with db_session() as conn:
            unread_count = conn.execute(
                "SELECT COUNT(*) FROM notifications WHERE user_id = ? AND is_read = 0",
                (user["id"],),
            ).fetchone()[0]
    return {
        "request": request,
        "page_title": page_title,
        "active_nav": active_nav,
        "user": user,
        "demo_mode": DEMO_MODE,
        "engine_status": get_engine_status(),
        "unread_count": unread_count,
        "statuses": CASE_STATUSES,
        "priorities": PRIORITIES,
    }


def _dashboard_url_for_role(role: str) -> str:
    return {
        "citizen": "/dashboard/citizen",
        "authority": "/dashboard/authority",
        "ngo": "/dashboard/ngo",
        "admin": "/dashboard/admin",
    }.get(role, "/")


def _can_access_report(conn: Any, user: dict[str, Any], report_row: Any) -> bool:
    role = user["role"]
    if role == "admin":
        return True
    if role == "citizen":
        return report_row["reporter_user_id"] == user["id"]
    if role == "authority":
        # Authorities see cases assigned to them directly (or unassigned Submitted cases in their jurisdiction)
        assigned = conn.execute(
            """
            SELECT 1 FROM case_assignments
            WHERE report_id = ? AND assigned_to_user_id = ? AND role_scope = 'authority' AND is_active = 1
            """,
            (report_row["id"], user["id"]),
        ).fetchone()
        return assigned is not None
    if role == "ngo":
        if not user.get("ngo_id"):
            return False
        assigned = conn.execute(
            """
            SELECT 1 FROM case_assignments
            WHERE report_id = ? AND assigned_ngo_id = ? AND role_scope = 'ngo' AND is_active = 1
            """,
            (report_row["id"], user["ngo_id"]),
        ).fetchone()
        return assigned is not None
    return False


def _serialize_report_for_role(conn: Any, row: Any, user: dict[str, Any] | None) -> dict[str, Any]:
    d = dict(row)
    role = user["role"] if user else "public"

    # Strict privacy protection: never expose reporter contact/identity to NGOs or unauthorized users
    if role == "ngo" or role == "public":
        d["reporter_name"] = "Anonymous / Protected"
        d["reporter_contact"] = "Restricted"
        d["authority_notes"] = ""
    elif role == "authority":
        if d["is_anonymous"]:
            d["reporter_name"] = "Anonymous Reporter"
            d["reporter_contact"] = "Protected (Anonymous)"
        else:
            d["reporter_contact"] = mask_contact(d.get("reporter_contact", ""))
    elif role == "citizen":
        d["authority_notes"] = ""

    # Remove internal hash
    d.pop("tracking_code_hash", None)

    ai_row = conn.execute("SELECT * FROM ai_analysis WHERE report_id = ?", (d["id"],)).fetchone()
    if ai_row and role in {"authority", "admin", "ngo"}:
        ai_dict = dict(ai_row)
        for field in ("extracted_keywords", "risk_indicators", "priority_factors"):
            try:
                ai_dict[field] = json.loads(ai_dict.get(field) or "[]")
            except Exception:
                ai_dict[field] = []
        d["ai_analysis"] = ai_dict
    else:
        d["ai_analysis"] = None

    dup_rows = conn.execute(
        """
        SELECT dg.id, dg.similarity_score, dg.text_similarity, dg.geo_proximity_score,
               dg.temporal_score, dg.reason, dg.review_status,
               r2.complaint_id AS related_complaint_id, r2.title AS related_title,
               r2.district AS related_district, r2.status AS related_status
        FROM duplicate_report_groups dg
        JOIN reports r2 ON r2.id = dg.related_report_id
        WHERE dg.primary_report_id = ?
        UNION ALL
        SELECT dg.id, dg.similarity_score, dg.text_similarity, dg.geo_proximity_score,
               dg.temporal_score, dg.reason, dg.review_status,
               r1.complaint_id AS related_complaint_id, r1.title AS related_title,
               r1.district AS related_district, r1.status AS related_status
        FROM duplicate_report_groups dg
        JOIN reports r1 ON r1.id = dg.primary_report_id
        WHERE dg.related_report_id = ?
        """,
        (d["id"], d["id"]),
    ).fetchall()
    d["duplicates"] = [dict(x) for x in dup_rows] if role in {"authority", "admin"} else []

    ev_rows = conn.execute(
        "SELECT id, original_filename, mime_type, size_bytes, created_at FROM report_evidence WHERE report_id = ?",
        (d["id"],),
    ).fetchall()
    d["evidence"] = [dict(x) for x in ev_rows]

    assign_rows = conn.execute(
        """
        SELECT ca.id, ca.role_scope, ca.assignment_notes, ca.intervention_progress, ca.updated_at,
               u.id AS authority_user_id, u.full_name AS authority_name,
               n.id AS ngo_id, n.name AS ngo_name
        FROM case_assignments ca
        LEFT JOIN users u ON ca.assigned_to_user_id = u.id
        LEFT JOIN ngo_organizations n ON ca.assigned_ngo_id = n.id
        WHERE ca.report_id = ? AND ca.is_active = 1
        """,
        (d["id"],),
    ).fetchall()
    d["assignments"] = [dict(x) for x in assign_rows]

    hist_rows = conn.execute(
        """
        SELECT h.id, h.old_status, h.new_status, h.public_note, h.internal_note,
               h.changed_by_role, h.created_at, u.full_name AS changed_by_name
        FROM case_status_history h
        LEFT JOIN users u ON h.changed_by = u.id
        WHERE h.report_id = ?
        ORDER BY h.created_at ASC
        """,
        (d["id"],),
    ).fetchall()
    history = []
    for h in hist_rows:
        hd = dict(h)
        if role in {"citizen", "public"}:
            hd["internal_note"] = ""
            hd["changed_by_name"] = "Authorized Reviewer" if hd["changed_by_role"] in {"authority", "admin"} else hd["changed_by_role"].title()
        history.append(hd)
    d["history"] = history
    return d


# ==============================================================================
# HTML PAGE ROUTES
# ==============================================================================


@app.get("/", response_class=HTMLResponse)
def page_index(request: Request):
    with db_session() as conn:
        stats = {
            "total_reports": conn.execute("SELECT COUNT(*) FROM reports").fetchone()[0],
            "resolved_cases": conn.execute("SELECT COUNT(*) FROM reports WHERE status IN ('Resolved', 'Closed')").fetchone()[0],
            "partner_ngos": conn.execute("SELECT COUNT(*) FROM ngo_organizations WHERE is_verified = 1").fetchone()[0],
            "districts_covered": conn.execute("SELECT COUNT(DISTINCT district) FROM reports").fetchone()[0],
        }
    ctx = _base_context(request, "CHILDSHIELD — Protecting Childhood. Empowering Communities.", "home")
    ctx["stats"] = stats
    return templates.TemplateResponse(request, "index.html", ctx)


@app.get("/auth", response_class=HTMLResponse)
def page_auth(request: Request):
    user = get_optional_user(request)
    if user:
        return RedirectResponse(url=_dashboard_url_for_role(user["role"]), status_code=302)
    with db_session() as conn:
        ngos = [dict(r) for r in conn.execute("SELECT id, name FROM ngo_organizations WHERE is_verified = 1 ORDER BY name").fetchall()]
    ctx = _base_context(request, "Sign In & Registration — CHILDSHIELD", "auth")
    ctx["ngos"] = ngos
    ctx["states_districts"] = sorted(DISTRICT_COORDS.keys())
    return templates.TemplateResponse(request, "auth.html", ctx)


@app.get("/report", response_class=HTMLResponse)
def page_report(request: Request):
    with db_session() as conn:
        categories = [dict(r) for r in conn.execute("SELECT * FROM report_categories WHERE is_active = 1 ORDER BY id").fetchall()]
    state_map: dict[str, list[str]] = {}
    for st, dist in sorted(DISTRICT_COORDS.keys()):
        state_map.setdefault(st, []).append(dist)
    ctx = _base_context(request, "Report a Case — CHILDSHIELD", "report")
    ctx["categories"] = categories
    ctx["state_map_json"] = json.dumps(state_map)
    return templates.TemplateResponse(request, "report.html", ctx)


@app.get("/track", response_class=HTMLResponse)
def page_track(request: Request):
    ctx = _base_context(request, "Track a Report — CHILDSHIELD", "track")
    ctx["prefill_id"] = request.query_params.get("id", "")
    return templates.TemplateResponse(request, "track.html", ctx)


@app.get("/map", response_class=HTMLResponse)
def page_map(request: Request):
    with db_session() as conn:
        categories = [r[0] for r in conn.execute("SELECT name FROM report_categories WHERE is_active = 1 ORDER BY name").fetchall()]
        districts = [r[0] for r in conn.execute("SELECT DISTINCT district FROM reports ORDER BY district").fetchall()]
    ctx = _base_context(request, "Regional Case Map & Heatmap — CHILDSHIELD", "map")
    ctx["categories"] = categories
    ctx["districts"] = districts
    return templates.TemplateResponse(request, "map.html", ctx)


@app.get("/analytics", response_class=HTMLResponse)
def page_analytics(request: Request):
    ctx = _base_context(request, "Analytics & SDG 8 Impact — CHILDSHIELD", "analytics")
    return templates.TemplateResponse(request, "analytics.html", ctx)


@app.get("/dashboard")
def page_dashboard_redirect(request: Request):
    user = get_optional_user(request)
    if not user:
        return RedirectResponse(url="/auth", status_code=302)
    return RedirectResponse(url=_dashboard_url_for_role(user["role"]), status_code=302)


@app.get("/dashboard/citizen", response_class=HTMLResponse)
def page_dashboard_citizen(request: Request):
    user = get_optional_user(request)
    if not user:
        return RedirectResponse(url="/auth?next=/dashboard/citizen", status_code=302)
    if user["role"] not in {"citizen", "admin"}:
        return RedirectResponse(url=_dashboard_url_for_role(user["role"]), status_code=302)
    return templates.TemplateResponse(request, "dashboard_citizen.html", _base_context(request, "Citizen Portal — CHILDSHIELD", "dashboard"))


@app.get("/dashboard/authority", response_class=HTMLResponse)
def page_dashboard_authority(request: Request):
    user = get_optional_user(request)
    if not user:
        return RedirectResponse(url="/auth?next=/dashboard/authority", status_code=302)
    if user["role"] not in {"authority", "admin"}:
        return RedirectResponse(url=_dashboard_url_for_role(user["role"]), status_code=302)
    return templates.TemplateResponse(request, "dashboard_authority.html", _base_context(request, "Authority Dashboard — CHILDSHIELD", "dashboard"))


@app.get("/dashboard/ngo", response_class=HTMLResponse)
def page_dashboard_ngo(request: Request):
    user = get_optional_user(request)
    if not user:
        return RedirectResponse(url="/auth?next=/dashboard/ngo", status_code=302)
    if user["role"] not in {"ngo", "admin"}:
        return RedirectResponse(url=_dashboard_url_for_role(user["role"]), status_code=302)
    return templates.TemplateResponse(request, "dashboard_ngo.html", _base_context(request, "NGO Dashboard — CHILDSHIELD", "dashboard"))


@app.get("/dashboard/admin", response_class=HTMLResponse)
def page_dashboard_admin(request: Request):
    user = get_optional_user(request)
    if not user:
        return RedirectResponse(url="/auth?next=/dashboard/admin", status_code=302)
    if user["role"] != "admin":
        return RedirectResponse(url=_dashboard_url_for_role(user["role"]), status_code=302)
    return templates.TemplateResponse(request, "dashboard_admin.html", _base_context(request, "Administrator Console — CHILDSHIELD", "dashboard"))


# ==============================================================================
# AUTHENTICATION & USER API
# ==============================================================================


@app.post("/api/auth/register")
def api_register(payload: RegisterRequest, request: Request):
    email = payload.email.strip().lower()
    if "@" not in email or "." not in email:
        raise HTTPException(status_code=400, detail="Please enter a valid email address.")
    if payload.role == "ngo" and not payload.ngo_id:
        raise HTTPException(status_code=400, detail="NGO Representatives must select an organization.")

    approval_status = "approved" if payload.role == "citizen" else "pending"
    now = datetime.now(timezone.utc).isoformat()

    with db_session() as conn:
        exists = conn.execute("SELECT 1 FROM users WHERE email = ?", (email,)).fetchone()
        if exists:
            raise HTTPException(status_code=409, detail="An account with this email already exists.")
        cur = conn.execute(
            """
            INSERT INTO users (
                full_name, email, password_hash, role, approval_status,
                department_or_title, jurisdiction_state, jurisdiction_district,
                ngo_id, is_demo, created_at
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?)
            """,
            (
                payload.full_name.strip(),
                email,
                hash_password(payload.password),
                payload.role,
                approval_status,
                payload.department_or_title.strip(),
                payload.jurisdiction_state.strip(),
                payload.jurisdiction_district.strip(),
                payload.ngo_id if payload.role == "ngo" else None,
                now,
            ),
        )
        new_uid = cur.lastrowid

    log_audit(new_uid, payload.role, "USER_REGISTER", "user", str(new_uid), f"Registered as {payload.role} ({approval_status})", _client_ip(request))
    if approval_status == "pending":
        with db_session() as conn:
            admins = conn.execute("SELECT id FROM users WHERE role = 'admin'").fetchall()
        for a in admins:
            create_notification(
                title=f"Pending {payload.role.upper()} Account Approval",
                message=f"{payload.full_name.strip()} ({email}) requested {payload.role} access.",
                level="warning",
                user_id=a["id"],
                role_target="admin",
            )
        return {
            "ok": True,
            "approval_status": "pending",
            "message": "Registration submitted! Authority and NGO accounts require Administrator verification before sign-in.",
        }

    resp = JSONResponse({
        "ok": True,
        "approval_status": "approved",
        "redirect": _dashboard_url_for_role(payload.role),
        "message": "Account created successfully. Welcome to CHILDSHIELD.",
    })
    resp.set_cookie(
        key=SESSION_COOKIE_NAME,
        value=create_session_token(new_uid, payload.role),
        httponly=True,
        samesite="lax",
        max_age=SESSION_MAX_AGE_SECONDS,
    )
    return resp


@app.post("/api/auth/login")
def api_login(payload: LoginRequest, request: Request):
    email = payload.email.strip().lower()
    with db_session() as conn:
        user = conn.execute("SELECT * FROM users WHERE email = ?", (email,)).fetchone()
        if not user or not verify_password(payload.password, user["password_hash"]):
            log_audit(None, "anonymous", "LOGIN_FAILED", "user", email, "Invalid credentials", _client_ip(request))
            raise HTTPException(status_code=401, detail="Invalid email or password.")
        if user["approval_status"] == "pending":
            raise HTTPException(
                status_code=403,
                detail="Your account is pending Administrator approval. Please wait for verification.",
            )
        if user["approval_status"] == "suspended":
            raise HTTPException(
                status_code=403,
                detail="Your account has been suspended. Contact a System Administrator.",
            )
        conn.execute(
            "UPDATE users SET last_login_at = ? WHERE id = ?",
            (datetime.now(timezone.utc).isoformat(), user["id"]),
        )

    log_audit(user["id"], user["role"], "LOGIN_SUCCESS", "user", str(user["id"]), "Authenticated via password", _client_ip(request))
    resp = JSONResponse({
        "ok": True,
        "role": user["role"],
        "full_name": user["full_name"],
        "redirect": _dashboard_url_for_role(user["role"]),
    })
    resp.set_cookie(
        key=SESSION_COOKIE_NAME,
        value=create_session_token(user["id"], user["role"]),
        httponly=True,
        samesite="lax",
        max_age=SESSION_MAX_AGE_SECONDS,
    )
    return resp


@app.post("/api/auth/logout")
def api_logout(request: Request):
    user = get_optional_user(request)
    if user:
        log_audit(user["id"], user["role"], "LOGOUT", "user", str(user["id"]), "Signed out", _client_ip(request))
    resp = JSONResponse({"ok": True, "redirect": "/"})
    resp.delete_cookie(SESSION_COOKIE_NAME)
    return resp


@app.get("/api/me")
def api_me(request: Request):
    user = get_optional_user(request)
    return {"authenticated": user is not None, "user": user, "engine_status": get_engine_status()}


# ==============================================================================
# REPORT SUBMISSION, EVIDENCE UPLOAD, TRACKING
# ==============================================================================


@app.post("/api/reports")
async def api_submit_report(
    request: Request,
    title: str = Form(...),
    description: str = Form(...),
    labour_type: str = Form(...),
    workplace_category: str = Form(...),
    general_location: str = Form(...),
    state: str = Form(...),
    district: str = Form(...),
    date_observed: str = Form(...),
    is_anonymous: str = Form("true"),
    reporter_name: str = Form(""),
    reporter_contact: str = Form(""),
    evidence: UploadFile | None = File(default=None),
):
    if len(title.strip()) < 5:
        raise HTTPException(status_code=400, detail="Report title must be at least 5 characters.")
    if len(description.strip()) < 20:
        raise HTTPException(status_code=400, detail="Please provide at least 20 characters describing the suspected situation.")

    anon_flag = is_anonymous.lower() in {"true", "1", "yes", "on"}
    user = get_optional_user(request)

    # Validate optional evidence upload strictly
    saved_evidence = None
    if evidence and evidence.filename:
        ext = Path(evidence.filename).suffix.lower()
        if ext not in ALLOWED_UPLOAD_EXTENSIONS:
            raise HTTPException(
                status_code=400,
                detail=f"Unsupported file type '{ext}'. Allowed: {', '.join(sorted(ALLOWED_UPLOAD_EXTENSIONS))}",
            )
        if evidence.content_type and evidence.content_type not in ALLOWED_UPLOAD_MIMES:
            raise HTTPException(status_code=400, detail="Unsupported MIME type for supporting evidence.")
        raw_bytes = await evidence.read()
        if len(raw_bytes) > MAX_UPLOAD_BYTES:
            raise HTTPException(status_code=400, detail="Evidence file exceeds the 5 MB safety limit.")
        if len(raw_bytes) > 0:
            stored_name = f"{secrets.token_hex(12)}{ext}"
            target_path = UPLOAD_DIR / stored_name
            target_path.write_bytes(raw_bytes)
            saved_evidence = {
                "original_filename": sanitize_filename(evidence.filename),
                "stored_filename": stored_name,
                "mime_type": evidence.content_type or "application/octet-stream",
                "size_bytes": len(raw_bytes),
                "sha256_checksum": hashlib.sha256(raw_bytes).hexdigest(),
            }

    now = datetime.now(timezone.utc)
    now_iso = now.isoformat()
    year = now.year
    tracking_code = generate_tracking_code()

    with db_session() as conn:
        next_seq = conn.execute("SELECT COUNT(*) + 1 FROM reports").fetchone()[0]
        complaint_id = generate_complaint_id(year, next_seq)

        cat_row = conn.execute(
            "SELECT id FROM report_categories WHERE name = ?",
            (workplace_category.strip(),),
        ).fetchone()
        category_id = cat_row["id"] if cat_row else None

        base_lat, base_lng = DISTRICT_COORDS.get((state.strip(), district.strip()), (22.9734, 78.6569))
        gen_lat, gen_lng = privacy_jitter_coord(complaint_id, base_lat, base_lng)

        existing_rows = conn.execute(
            """
            SELECT complaint_id, title, description, labour_type, workplace_category,
                   state, district, general_location, date_observed, generalized_lat, generalized_lng
            FROM reports
            ORDER BY id DESC
            LIMIT 200
            """
        ).fetchall()
        existing_payloads = [
            {
                "report_id": ex["complaint_id"],
                "title": ex["title"],
                "description": ex["description"],
                "labour_type": ex["labour_type"],
                "workplace_category": ex["workplace_category"],
                "state": ex["state"],
                "district": ex["district"],
                "general_location": ex["general_location"],
                "date_observed": ex["date_observed"],
                "latitude": ex["generalized_lat"],
                "longitude": ex["generalized_lng"],
                "has_evidence": False,
            }
            for ex in existing_rows
        ]

        target_payload = {
            "report_id": complaint_id,
            "title": title.strip(),
            "description": description.strip(),
            "labour_type": labour_type.strip(),
            "workplace_category": workplace_category.strip(),
            "state": state.strip(),
            "district": district.strip(),
            "general_location": general_location.strip(),
            "date_observed": date_observed.strip(),
            "latitude": gen_lat,
            "longitude": gen_lng,
            "has_evidence": saved_evidence is not None,
        }

        ai_res = analyze_report(target_payload, existing_payloads)

        cur = conn.execute(
            """
            INSERT INTO reports (
                complaint_id, tracking_code_hash, reporter_user_id, is_anonymous,
                reporter_name, reporter_contact, title, description, labour_type,
                category_id, workplace_category, general_location, state, district,
                generalized_lat, generalized_lng, date_observed, status, priority,
                verified_by_authority, authority_notes, is_demo, created_at, updated_at
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'Submitted', ?, 0, '', 0, ?, ?)
            """,
            (
                complaint_id,
                hash_tracking_code(tracking_code),
                user["id"] if user else None,
                1 if anon_flag else 0,
                "" if anon_flag else (reporter_name.strip() or (user["full_name"] if user else "")),
                "" if anon_flag else (reporter_contact.strip() or (user["email"] if user else "")),
                title.strip(),
                description.strip(),
                labour_type.strip(),
                category_id,
                workplace_category.strip(),
                general_location.strip(),
                state.strip(),
                district.strip(),
                gen_lat,
                gen_lng,
                date_observed.strip(),
                ai_res["suggested_priority"],
                now_iso,
                now_iso,
            ),
        )
        report_db_id = cur.lastrowid

        if saved_evidence:
            conn.execute(
                """
                INSERT INTO report_evidence (
                    report_id, original_filename, stored_filename, mime_type,
                    size_bytes, sha256_checksum, uploaded_by, created_at
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    report_db_id,
                    saved_evidence["original_filename"],
                    saved_evidence["stored_filename"],
                    saved_evidence["mime_type"],
                    saved_evidence["size_bytes"],
                    saved_evidence["sha256_checksum"],
                    user["id"] if user else None,
                    now_iso,
                ),
            )

        conn.execute(
            """
            INSERT INTO ai_analysis (
                report_id, engine_mode, model_version, predicted_category, suggested_priority,
                priority_score, confidence_score, completeness_score, extracted_keywords,
                risk_indicators, priority_factors, summary, requires_human_verification, created_at
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?)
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
                now_iso,
            ),
        )

        # Save duplicate candidates for human review
        for dup in ai_res.get("duplicates", []):
            matched = conn.execute(
                "SELECT id FROM reports WHERE complaint_id = ?",
                (dup["matched_report_id"],),
            ).fetchone()
            if matched:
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
                        matched["id"],
                        dup["similarity_score"],
                        dup["text_similarity"],
                        dup["geo_proximity_score"],
                        dup["temporal_score"],
                        dup["reason"],
                        now_iso,
                    ),
                )

        # Auto-assign to matching-state authority (or primary active authority) for rapid triage
        auth_row = conn.execute(
            """
            SELECT id FROM users
            WHERE role = 'authority' AND approval_status = 'approved'
            ORDER BY CASE WHEN jurisdiction_state = ? THEN 0 ELSE 1 END, id ASC
            LIMIT 1
            """,
            (state.strip(),),
        ).fetchone()
        if auth_row:
            conn.execute(
                """
                INSERT INTO case_assignments (
                    report_id, assigned_to_user_id, assigned_by, role_scope,
                    assignment_notes, is_active, created_at, updated_at
                )
                VALUES (?, ?, NULL, 'authority', 'Auto-routed on intake for human review.', 1, ?, ?)
                """,
                (report_db_id, auth_row["id"], now_iso, now_iso),
            )

        conn.execute(
            """
            INSERT INTO case_status_history (
                report_id, old_status, new_status, public_note, internal_note,
                changed_by, changed_by_role, created_at
            )
            VALUES (?, NULL, 'Submitted', 'Report received securely and queued for human authority review.', 'AI triage metadata attached.', ?, ?, ?)
            """,
            (
                report_db_id,
                user["id"] if user else None,
                user["role"] if user else "citizen_anonymous",
                now_iso,
            ),
        )

        # Notifications
        if user:
            conn.execute(
                """
                INSERT INTO notifications (user_id, role_target, title, message, level, related_complaint_id, is_read, created_at)
                VALUES (?, 'citizen', ?, ?, 'success', ?, 0, ?)
                """,
                (user["id"], "Report Submitted Securely", f"Your report {complaint_id} has been received and queued for review.", complaint_id, now_iso),
            )
        if auth_row:
            level = "danger" if ai_res["suggested_priority"] == "High" else "info"
            conn.execute(
                """
                INSERT INTO notifications (user_id, role_target, title, message, level, related_complaint_id, is_read, created_at)
                VALUES (?, 'authority', ?, ?, ?, ?, 0, ?)
                """,
                (
                    auth_row["id"],
                    f"{ai_res['suggested_priority']}-Priority Report Intake",
                    f"{complaint_id} ({district.strip()}, {state.strip()}) requires manual human verification.",
                    level,
                    complaint_id,
                    now_iso,
                ),
            )
            if ai_res.get("duplicates"):
                conn.execute(
                    """
                    INSERT INTO notifications (user_id, role_target, title, message, level, related_complaint_id, is_read, created_at)
                    VALUES (?, 'authority', ?, ?, 'warning', ?, 0, ?)
                    """,
                    (
                        auth_row["id"],
                        "Potential Duplicate Reports Flagged",
                        f"{complaint_id} matched {len(ai_res['duplicates'])} existing report(s) for comparison.",
                        complaint_id,
                        now_iso,
                    ),
                )

    log_audit(
        user["id"] if user else None,
        user["role"] if user else "anonymous",
        "REPORT_SUBMITTED",
        "report",
        complaint_id,
        f"Category={workplace_category}, SuggestedPriority={ai_res['suggested_priority']}, Engine={ai_res.get('engine_mode')}",
        _client_ip(request),
    )

    return {
        "ok": True,
        "complaint_id": complaint_id,
        "tracking_code": tracking_code,
        "status": "Submitted",
        "ai_preview": {
            "suggested_priority": ai_res["suggested_priority"],
            "predicted_category": ai_res["predicted_category"],
            "priority_score": ai_res["priority_score"],
            "duplicate_count": len(ai_res.get("duplicates", [])),
            "engine_mode": ai_res.get("engine_mode"),
            "is_demo_mode": ai_res.get("is_demo_mode", True),
            "requires_human_verification": True,
        },
        "message": "Report submitted securely. Save your Complaint ID and Tracking Code for safe anonymous status checks.",
    }


@app.post("/api/track")
def api_track_report(payload: TrackRequest):
    cid = payload.complaint_id.strip().upper()
    code = payload.tracking_code.strip().upper()
    with db_session() as conn:
        row = conn.execute("SELECT * FROM reports WHERE UPPER(complaint_id) = ?", (cid,)).fetchone()
        if not row or not verify_tracking_code(code, row["tracking_code_hash"]):
            raise HTTPException(
                status_code=404,
                detail="No report matched that Complaint ID and Tracking Code. Please verify both values.",
            )
        hist = conn.execute(
            """
            SELECT new_status, public_note, created_at
            FROM case_status_history
            WHERE report_id = ?
            ORDER BY created_at ASC
            """,
            (row["id"],),
        ).fetchall()
    return {
        "ok": True,
        "report": {
            "complaint_id": row["complaint_id"],
            "title": row["title"],
            "workplace_category": row["workplace_category"],
            "state": row["state"],
            "district": row["district"],
            "status": row["status"],
            "created_at": row["created_at"],
            "updated_at": row["updated_at"],
            "is_demo": bool(row["is_demo"]),
            "notice": "Public tracking displays sanitized status milestones only. Reporter identity and internal investigation notes remain strictly confidential.",
            "timeline": [dict(h) for h in hist],
        },
    }


@app.get("/api/evidence/{evidence_id}")
def api_download_evidence(evidence_id: int, request: Request):
    user = require_roles(request, {"authority", "admin", "ngo", "citizen"})
    with db_session() as conn:
        ev = conn.execute(
            """
            SELECT e.*, r.reporter_user_id, r.id AS rep_id
            FROM report_evidence e
            JOIN reports r ON r.id = e.report_id
            WHERE e.id = ?
            """,
            (evidence_id,),
        ).fetchone()
        if not ev:
            raise HTTPException(status_code=404, detail="Evidence file not found.")
        rep_row = conn.execute("SELECT * FROM reports WHERE id = ?", (ev["rep_id"],)).fetchone()
        if not _can_access_report(conn, user, rep_row):
            raise HTTPException(status_code=403, detail="Unauthorized to access this evidence file.")

    file_path = (UPLOAD_DIR / ev["stored_filename"]).resolve()
    if not file_path.exists() or UPLOAD_DIR.resolve() not in file_path.parents:
        raise HTTPException(status_code=404, detail="Stored evidence file is missing.")
    log_audit(user["id"], user["role"], "VIEW_EVIDENCE", "evidence", str(evidence_id), ev["original_filename"], _client_ip(request))
    return FileResponse(path=str(file_path), media_type=ev["mime_type"], filename=ev["original_filename"])


# ==============================================================================
# PUBLIC GENERALIZED MAP & ANALYTICS
# ==============================================================================


@app.get("/api/map/cases")
def api_map_cases(
    request: Request,
    district: str = Query(""),
    category: str = Query(""),
    priority: str = Query(""),
    status_filter: str = Query("", alias="status"),
):
    user = get_optional_user(request)
    is_privileged = user is not None and user["role"] in {"authority", "admin"}

    where = ["1=1"]
    params: list[Any] = []
    if district:
        where.append("district = ?")
        params.append(district)
    if category:
        where.append("workplace_category = ?")
        params.append(category)
    if priority:
        where.append("priority = ?")
        params.append(priority)
    if status_filter:
        where.append("status = ?")
        params.append(status_filter)

    sql = f"""
        SELECT complaint_id, workplace_category, state, district,
               generalized_lat, generalized_lng, status, priority, is_demo, created_at,
               title
        FROM reports
        WHERE {' AND '.join(where)}
    """
    with db_session() as conn:
        rows = conn.execute(sql, params).fetchall()

    points = []
    region_stats: dict[str, dict[str, Any]] = {}
    for r in rows:
        if r["generalized_lat"] is None or r["generalized_lng"] is None:
            continue
        # Public map rounds coordinates further to ~11 km grid for strict child/reporter privacy
        lat = round(float(r["generalized_lat"]), 3 if is_privileged else 2)
        lng = round(float(r["generalized_lng"]), 3 if is_privileged else 2)
        points.append({
            "complaint_id": r["complaint_id"] if is_privileged else "Generalized Region Cluster",
            "title": r["title"] if is_privileged else f"{r['workplace_category']} allegation",
            "workplace_category": r["workplace_category"],
            "state": r["state"],
            "district": r["district"],
            "lat": lat,
            "lng": lng,
            "priority": r["priority"],
            "status": r["status"],
            "is_demo": bool(r["is_demo"]),
        })
        key = f"{r['district']}, {r['state']}"
        st = region_stats.setdefault(key, {
            "region": key,
            "district": r["district"],
            "state": r["state"],
            "total": 0,
            "high": 0,
            "pending_verification": 0,
            "resolved": 0,
        })
        st["total"] += 1
        if r["priority"] == "High":
            st["high"] += 1
        if r["status"] in {"Submitted", "Under Review", "Verification in Progress"}:
            st["pending_verification"] += 1
        if r["status"] in {"Resolved", "Closed"}:
            st["resolved"] += 1

    regions_sorted = sorted(region_stats.values(), key=lambda x: (x["high"], x["total"]), reverse=True)
    return {
        "ok": True,
        "privacy_notice": "Locations shown are generalized/aggregated to protect vulnerable children and reporters.",
        "is_privileged_view": is_privileged,
        "points": points,
        "regions": regions_sorted,
    }


@app.get("/api/analytics/overview")
def api_analytics_overview():
    with db_session() as conn:
        total = conn.execute("SELECT COUNT(*) FROM reports").fetchone()[0]
        by_priority = {r[0]: r[1] for r in conn.execute("SELECT priority, COUNT(*) FROM reports GROUP BY priority").fetchall()}
        by_status = {r[0]: r[1] for r in conn.execute("SELECT status, COUNT(*) FROM reports GROUP BY status").fetchall()}
        by_category = [
            {"label": r[0], "count": r[1]}
            for r in conn.execute("SELECT workplace_category, COUNT(*) FROM reports GROUP BY workplace_category ORDER BY COUNT(*) DESC").fetchall()
        ]
        by_region = [
            {"label": f"{r[0]} ({r[1]})", "count": r[2]}
            for r in conn.execute("SELECT district, state, COUNT(*) FROM reports GROUP BY state, district ORDER BY COUNT(*) DESC LIMIT 10").fetchall()
        ]
        over_time = [
            {"label": r[0], "count": r[1]}
            for r in conn.execute(
                """
                SELECT SUBSTR(created_at, 1, 10) AS day, COUNT(*)
                FROM reports
                GROUP BY day
                ORDER BY day ASC
                """
            ).fetchall()
        ]
        dup_count = conn.execute("SELECT COUNT(*) FROM duplicate_report_groups").fetchone()[0]
        dup_confirmed = conn.execute("SELECT COUNT(*) FROM duplicate_report_groups WHERE review_status = 'confirmed_duplicate'").fetchone()[0]
        resolved_count = conn.execute("SELECT COUNT(*) FROM reports WHERE status IN ('Resolved', 'Closed')").fetchone()[0]
        demo_count = conn.execute("SELECT COUNT(*) FROM reports WHERE is_demo = 1").fetchone()[0]

        # Average turnaround hours from Submitted -> first Action Initiated / Resolved
        turnaround_rows = conn.execute(
            """
            SELECT r.created_at, MIN(h.created_at) AS first_action
            FROM reports r
            JOIN case_status_history h ON h.report_id = r.id
            WHERE h.new_status IN ('Verification in Progress', 'Action Initiated', 'Resolved')
            GROUP BY r.id
            """
        ).fetchall()

    hours_list = []
    for tr in turnaround_rows:
        try:
            t0 = datetime.fromisoformat(tr["created_at"])
            t1 = datetime.fromisoformat(tr["first_action"])
            diff_h = max(0.5, (t1 - t0).total_seconds() / 3600.0)
            hours_list.append(diff_h)
        except Exception:
            pass
    avg_turnaround_hours = round(sum(hours_list) / len(hours_list), 1) if hours_list else 0.0

    return {
        "ok": True,
        "is_demo_dataset": demo_count > 0,
        "demo_records": demo_count,
        "summary": {
            "total_reports": total,
            "high_priority": by_priority.get("High", 0),
            "pending_verification": by_status.get("Submitted", 0) + by_status.get("Under Review", 0) + by_status.get("Verification in Progress", 0),
            "resolved_cases": resolved_count,
            "resolution_rate": round((resolved_count / total) * 100.0, 1) if total else 0.0,
            "duplicate_flags": dup_count,
            "duplicates_confirmed": dup_confirmed,
            "avg_turnaround_hours": avg_turnaround_hours,
        },
        "by_priority": [{"label": p, "count": by_priority.get(p, 0)} for p in ["High", "Medium", "Low"]],
        "by_status": [{"label": s, "count": by_status.get(s, 0)} for s in CASE_STATUSES],
        "by_category": by_category,
        "by_region": by_region,
        "over_time": over_time,
        "engine_status": get_engine_status(),
    }


# ==============================================================================
# ROLE-SCOPED CASE & DASHBOARD APIS
# ==============================================================================


@app.get("/api/cases")
def api_list_cases(
    request: Request,
    q: str = Query(""),
    priority: str = Query(""),
    status_filter: str = Query("", alias="status"),
    category: str = Query(""),
):
    user = require_user(request)
    role = user["role"]

    where = ["1=1"]
    params: list[Any] = []

    if role == "citizen":
        where.append("r.reporter_user_id = ?")
        params.append(user["id"])
    elif role == "authority":
        where.append(
            """
            EXISTS (
                SELECT 1 FROM case_assignments ca
                WHERE ca.report_id = r.id AND ca.assigned_to_user_id = ? AND ca.role_scope = 'authority' AND ca.is_active = 1
            )
            """
        )
        params.append(user["id"])
    elif role == "ngo":
        where.append(
            """
            EXISTS (
                SELECT 1 FROM case_assignments ca
                WHERE ca.report_id = r.id AND ca.assigned_ngo_id = ? AND ca.role_scope = 'ngo' AND ca.is_active = 1
            )
            """
        )
        params.append(user["ngo_id"] or -1)

    if q.strip():
        like = f"%{q.strip()}%"
        where.append("(r.complaint_id LIKE ? OR r.title LIKE ? OR r.district LIKE ? OR r.state LIKE ?)")
        params.extend([like, like, like, like])
    if priority:
        where.append("r.priority = ?")
        params.append(priority)
    if status_filter:
        where.append("r.status = ?")
        params.append(status_filter)
    if category:
        where.append("r.workplace_category = ?")
        params.append(category)

    sql = f"""
        SELECT r.*
        FROM reports r
        WHERE {' AND '.join(where)}
        ORDER BY
            CASE r.priority WHEN 'High' THEN 0 WHEN 'Medium' THEN 1 ELSE 2 END,
            r.created_at DESC
    """
    with db_session() as conn:
        rows = conn.execute(sql, params).fetchall()
        cases = [_serialize_report_for_role(conn, row, user) for row in rows]

    stats = {
        "total": len(cases),
        "pending_verification": sum(1 for c in cases if c["status"] in {"Submitted", "Under Review", "Verification in Progress"}),
        "verified": sum(1 for c in cases if c["verified_by_authority"]),
        "high_priority": sum(1 for c in cases if c["priority"] == "High"),
        "follow_up": sum(1 for c in cases if c["status"] in {"Action Initiated", "Verification in Progress"}),
        "resolved": sum(1 for c in cases if c["status"] in {"Resolved", "Closed"}),
        "with_duplicates": sum(1 for c in cases if len(c.get("duplicates", [])) > 0),
    }
    return {"ok": True, "stats": stats, "cases": cases}


@app.get("/api/cases/{complaint_id}")
def api_get_case(complaint_id: str, request: Request):
    user = require_user(request)
    with db_session() as conn:
        row = conn.execute("SELECT * FROM reports WHERE complaint_id = ?", (complaint_id,)).fetchone()
        if not row:
            raise HTTPException(status_code=404, detail="Case not found.")
        if not _can_access_report(conn, user, row):
            raise HTTPException(status_code=403, detail="You are not authorized to access this case.")
        case = _serialize_report_for_role(conn, row, user)
    return {"ok": True, "case": case}


@app.patch("/api/cases/{complaint_id}/status")
def api_update_case_status(complaint_id: str, payload: StatusUpdateRequest, request: Request):
    user = require_roles(request, {"authority", "admin"})
    if payload.new_status not in CASE_STATUSES:
        raise HTTPException(status_code=400, detail="Invalid case status.")
    if payload.priority and payload.priority not in PRIORITIES:
        raise HTTPException(status_code=400, detail="Invalid priority value.")

    now_iso = datetime.now(timezone.utc).isoformat()
    with db_session() as conn:
        row = conn.execute("SELECT * FROM reports WHERE complaint_id = ?", (complaint_id,)).fetchone()
        if not row:
            raise HTTPException(status_code=404, detail="Case not found.")
        if not _can_access_report(conn, user, row):
            raise HTTPException(status_code=403, detail="You are not assigned to this case.")

        old_status = row["status"]
        new_priority = payload.priority or row["priority"]
        new_verified = int(payload.verified_by_authority) if payload.verified_by_authority is not None else row["verified_by_authority"]
        new_notes = row["authority_notes"]
        if payload.internal_note.strip():
            prefix = f"[{now_iso[:10]} {user['full_name']}] "
            new_notes = (new_notes + "\n" if new_notes else "") + prefix + payload.internal_note.strip()

        conn.execute(
            """
            UPDATE reports
            SET status = ?, priority = ?, verified_by_authority = ?, authority_notes = ?, updated_at = ?
            WHERE id = ?
            """,
            (payload.new_status, new_priority, new_verified, new_notes, now_iso, row["id"]),
        )
        conn.execute(
            """
            UPDATE ai_analysis SET reviewed_by = ?, reviewed_at = ? WHERE report_id = ?
            """,
            (user["id"], now_iso, row["id"]),
        )
        pub_note = payload.public_note.strip() or f"Case status updated to '{payload.new_status}' following authorized review."
        conn.execute(
            """
            INSERT INTO case_status_history (
                report_id, old_status, new_status, public_note, internal_note,
                changed_by, changed_by_role, created_at
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (row["id"], old_status, payload.new_status, pub_note, payload.internal_note.strip(), user["id"], user["role"], now_iso),
        )

        if row["reporter_user_id"]:
            conn.execute(
                """
                INSERT INTO notifications (user_id, role_target, title, message, level, related_complaint_id, is_read, created_at)
                VALUES (?, 'citizen', ?, ?, 'info', ?, 0, ?)
                """,
                (row["reporter_user_id"], f"Status Update: {complaint_id}", f"Moved from {old_status} to {payload.new_status}.", complaint_id, now_iso),
            )

    log_audit(
        user["id"],
        user["role"],
        "UPDATE_CASE_STATUS",
        "report",
        complaint_id,
        f"{old_status} -> {payload.new_status}; priority={new_priority}; verified={new_verified}",
        _client_ip(request),
    )
    return {"ok": True, "message": f"Case {complaint_id} updated to '{payload.new_status}'."}


@app.post("/api/cases/{complaint_id}/assign")
def api_assign_case(complaint_id: str, payload: AssignCaseRequest, request: Request):
    user = require_roles(request, {"authority", "admin"})
    now_iso = datetime.now(timezone.utc).isoformat()
    with db_session() as conn:
        row = conn.execute("SELECT * FROM reports WHERE complaint_id = ?", (complaint_id,)).fetchone()
        if not row:
            raise HTTPException(status_code=404, detail="Case not found.")

        if payload.authority_user_id:
            target_auth = conn.execute(
                "SELECT id, full_name FROM users WHERE id = ? AND role = 'authority' AND approval_status = 'approved'",
                (payload.authority_user_id,),
            ).fetchone()
            if not target_auth:
                raise HTTPException(status_code=400, detail="Selected authority account is invalid or unapproved.")
            conn.execute(
                "UPDATE case_assignments SET is_active = 0 WHERE report_id = ? AND role_scope = 'authority'",
                (row["id"],),
            )
            conn.execute(
                """
                INSERT INTO case_assignments (
                    report_id, assigned_to_user_id, assigned_by, role_scope, assignment_notes, is_active, created_at, updated_at
                )
                VALUES (?, ?, ?, 'authority', ?, 1, ?, ?)
                """,
                (row["id"], target_auth["id"], user["id"], payload.assignment_notes.strip(), now_iso, now_iso),
            )
            create_notification(
                title="New Case Assignment",
                message=f"You have been assigned {complaint_id} for review and verification.",
                level="info",
                user_id=target_auth["id"],
                role_target="authority",
                related_complaint_id=complaint_id,
            )

        if payload.ngo_id:
            ngo = conn.execute("SELECT id, name FROM ngo_organizations WHERE id = ? AND is_verified = 1", (payload.ngo_id,)).fetchone()
            if not ngo:
                raise HTTPException(status_code=400, detail="Selected NGO organization is invalid.")
            conn.execute(
                "UPDATE case_assignments SET is_active = 0 WHERE report_id = ? AND role_scope = 'ngo'",
                (row["id"],),
            )
            conn.execute(
                """
                INSERT INTO case_assignments (
                    report_id, assigned_ngo_id, assigned_by, role_scope, assignment_notes, is_active, created_at, updated_at
                )
                VALUES (?, ?, ?, 'ngo', ?, 1, ?, ?)
                """,
                (row["id"], ngo["id"], user["id"], payload.assignment_notes.strip(), now_iso, now_iso),
            )
            ngo_users = conn.execute("SELECT id FROM users WHERE ngo_id = ? AND role = 'ngo' AND approval_status = 'approved'", (ngo["id"],)).fetchall()
            for nu in ngo_users:
                create_notification(
                    title="NGO Case Coordination Assigned",
                    message=f"{ngo['name']} has been assigned follow-up support for {complaint_id}.",
                    level="info",
                    user_id=nu["id"],
                    role_target="ngo",
                    related_complaint_id=complaint_id,
                )

    log_audit(
        user["id"],
        user["role"],
        "ASSIGN_CASE",
        "report",
        complaint_id,
        f"authority={payload.authority_user_id}, ngo={payload.ngo_id}",
        _client_ip(request),
    )
    return {"ok": True, "message": f"Assignments updated for {complaint_id}."}


@app.post("/api/cases/{complaint_id}/ngo-note")
def api_ngo_note(complaint_id: str, payload: NgoNoteRequest, request: Request):
    user = require_roles(request, {"ngo", "admin"})
    now_iso = datetime.now(timezone.utc).isoformat()
    with db_session() as conn:
        row = conn.execute("SELECT * FROM reports WHERE complaint_id = ?", (complaint_id,)).fetchone()
        if not row:
            raise HTTPException(status_code=404, detail="Case not found.")
        if not _can_access_report(conn, user, row):
            raise HTTPException(status_code=403, detail="Unauthorized to update this NGO assignment.")

        assign = conn.execute(
            """
            SELECT id, intervention_progress FROM case_assignments
            WHERE report_id = ? AND role_scope = 'ngo' AND is_active = 1
            ORDER BY id DESC LIMIT 1
            """,
            (row["id"],),
        ).fetchone()
        if assign:
            stamp = f"[{now_iso[:10]} {user['full_name']}] "
            updated_text = ((assign["intervention_progress"] or "") + "\n").lstrip() + stamp + payload.intervention_progress.strip()
            conn.execute(
                "UPDATE case_assignments SET intervention_progress = ?, updated_at = ? WHERE id = ?",
                (updated_text, now_iso, assign["id"]),
            )
        conn.execute(
            """
            INSERT INTO case_status_history (
                report_id, old_status, new_status, public_note, internal_note,
                changed_by, changed_by_role, created_at
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                row["id"],
                row["status"],
                row["status"],
                payload.public_update.strip() or "Partner NGO logged a follow-up welfare intervention update.",
                payload.intervention_progress.strip(),
                user["id"],
                user["role"],
                now_iso,
            ),
        )
        conn.execute("UPDATE reports SET updated_at = ? WHERE id = ?", (now_iso, row["id"]))

    log_audit(user["id"], user["role"], "NGO_FOLLOW_UP_NOTE", "report", complaint_id, "Added intervention progress note", _client_ip(request))
    return {"ok": True, "message": "NGO follow-up note recorded."}


@app.get("/api/directory/assignables")
def api_assignables(request: Request):
    require_roles(request, {"authority", "admin"})
    with db_session() as conn:
        authorities = [
            dict(r)
            for r in conn.execute(
                "SELECT id, full_name, department_or_title, jurisdiction_state, jurisdiction_district FROM users WHERE role = 'authority' AND approval_status = 'approved' ORDER BY full_name"
            ).fetchall()
        ]
        ngos = [
            dict(r)
            for r in conn.execute("SELECT id, name, focus_districts FROM ngo_organizations WHERE is_verified = 1 ORDER BY name").fetchall()
        ]
    return {"ok": True, "authorities": authorities, "ngos": ngos}


# ==============================================================================
# NOTIFICATIONS
# ==============================================================================


@app.get("/api/notifications")
def api_notifications(request: Request):
    user = require_user(request)
    with db_session() as conn:
        rows = conn.execute(
            """
            SELECT id, title, message, level, related_complaint_id, is_read, created_at
            FROM notifications
            WHERE user_id = ?
            ORDER BY created_at DESC
            LIMIT 30
            """,
            (user["id"],),
        ).fetchall()
    return {"ok": True, "notifications": [dict(r) for r in rows]}


@app.post("/api/notifications/read-all")
def api_notifications_read_all(request: Request):
    user = require_user(request)
    with db_session() as conn:
        conn.execute("UPDATE notifications SET is_read = 1 WHERE user_id = ?", (user["id"],))
    return {"ok": True}


# ==============================================================================
# ADMINISTRATOR API
# ==============================================================================


@app.get("/api/admin/overview")
def api_admin_overview(request: Request):
    require_roles(request, {"admin"})
    with db_session() as conn:
        users = [
            dict(r)
            for r in conn.execute(
                """
                SELECT u.id, u.full_name, u.email, u.role, u.approval_status,
                       u.department_or_title, u.jurisdiction_state, u.jurisdiction_district,
                       u.ngo_id, u.is_demo, u.created_at, u.last_login_at, n.name AS ngo_name
                FROM users u
                LEFT JOIN ngo_organizations n ON u.ngo_id = n.id
                ORDER BY CASE u.approval_status WHEN 'pending' THEN 0 ELSE 1 END, u.id ASC
                """
            ).fetchall()
        ]
        categories = [dict(r) for r in conn.execute("SELECT * FROM report_categories ORDER BY id ASC").fetchall()]
        ngos = [dict(r) for r in conn.execute("SELECT * FROM ngo_organizations ORDER BY name ASC").fetchall()]
        duplicates = [
            dict(r)
            for r in conn.execute(
                """
                SELECT dg.id, dg.similarity_score, dg.text_similarity, dg.geo_proximity_score,
                       dg.temporal_score, dg.reason, dg.review_status, dg.created_at,
                       r1.complaint_id AS primary_id, r1.title AS primary_title, r1.district AS primary_district,
                       r2.complaint_id AS related_id, r2.title AS related_title, r2.district AS related_district
                FROM duplicate_report_groups dg
                JOIN reports r1 ON r1.id = dg.primary_report_id
                JOIN reports r2 ON r2.id = dg.related_report_id
                ORDER BY dg.similarity_score DESC
                """
            ).fetchall()
        ]
        audit_logs = [
            dict(r)
            for r in conn.execute(
                """
                SELECT a.id, a.actor_role, a.action, a.entity_type, a.entity_id,
                       a.details, a.ip_address, a.created_at, u.full_name AS actor_name
                FROM audit_logs a
                LEFT JOIN users u ON a.actor_user_id = u.id
                ORDER BY a.id DESC
                LIMIT 60
                """
            ).fetchall()
        ]
        stats = {
            "total_users": len(users),
            "pending_approvals": sum(1 for u in users if u["approval_status"] == "pending"),
            "total_reports": conn.execute("SELECT COUNT(*) FROM reports").fetchone()[0],
            "pending_duplicates": sum(1 for d in duplicates if d["review_status"] == "pending"),
            "uptime_seconds": int(time.time() - APP_START_TIME),
        }

    return {
        "ok": True,
        "stats": stats,
        "users": users,
        "categories": categories,
        "ngos": ngos,
        "duplicates": duplicates,
        "audit_logs": audit_logs,
        "engine_status": get_engine_status(),
    }


@app.patch("/api/admin/users/{user_id}")
def api_admin_update_user(user_id: int, payload: UserAdminUpdateRequest, request: Request):
    admin = require_roles(request, {"admin"})
    with db_session() as conn:
        target = conn.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
        if not target:
            raise HTTPException(status_code=404, detail="User not found.")
        new_status = payload.approval_status or target["approval_status"]
        new_role = payload.role or target["role"]
        new_ngo = payload.ngo_id if payload.ngo_id is not None else target["ngo_id"]
        conn.execute(
            "UPDATE users SET approval_status = ?, role = ?, ngo_id = ? WHERE id = ?",
            (new_status, new_role, new_ngo, user_id),
        )
        if new_status != target["approval_status"]:
            create_notification(
                title="Account Status Updated",
                message=f"Your account status is now '{new_status}'.",
                level="success" if new_status == "approved" else "warning",
                user_id=user_id,
                role_target=new_role,
            )

    log_audit(admin["id"], "admin", "UPDATE_USER", "user", str(user_id), f"status={new_status}, role={new_role}", _client_ip(request))
    return {"ok": True, "message": "User account updated."}


@app.patch("/api/admin/duplicates/{dup_id}")
def api_admin_review_duplicate(dup_id: int, payload: DuplicateReviewRequest, request: Request):
    user = require_roles(request, {"admin", "authority"})
    with db_session() as conn:
        dup = conn.execute("SELECT * FROM duplicate_report_groups WHERE id = ?", (dup_id,)).fetchone()
        if not dup:
            raise HTTPException(status_code=404, detail="Duplicate group entry not found.")
        conn.execute(
            "UPDATE duplicate_report_groups SET review_status = ?, reviewed_by = ? WHERE id = ?",
            (payload.review_status, user["id"], dup_id),
        )
    log_audit(user["id"], user["role"], "REVIEW_DUPLICATE", "duplicate_group", str(dup_id), payload.review_status, _client_ip(request))
    return {"ok": True, "message": f"Duplicate flag marked as '{payload.review_status}'."}


@app.post("/api/admin/categories")
def api_admin_add_category(payload: CategoryCreateRequest, request: Request):
    admin = require_roles(request, {"admin"})
    now_iso = datetime.now(timezone.utc).isoformat()
    with db_session() as conn:
        try:
            conn.execute(
                "INSERT INTO report_categories (name, description, risk_baseline, is_active, created_at) VALUES (?, ?, ?, 1, ?)",
                (payload.name.strip(), payload.description.strip(), payload.risk_baseline, now_iso),
            )
        except Exception:
            raise HTTPException(status_code=409, detail="Category name already exists.")
    log_audit(admin["id"], "admin", "CREATE_CATEGORY", "category", payload.name.strip(), payload.risk_baseline, _client_ip(request))
    return {"ok": True, "message": "Report category added."}


@app.patch("/api/admin/categories/{cat_id}")
def api_admin_update_category(cat_id: int, payload: CategoryUpdateRequest, request: Request):
    admin = require_roles(request, {"admin"})
    with db_session() as conn:
        cat = conn.execute("SELECT * FROM report_categories WHERE id = ?", (cat_id,)).fetchone()
        if not cat:
            raise HTTPException(status_code=404, detail="Category not found.")
        is_active = int(payload.is_active) if payload.is_active is not None else cat["is_active"]
        risk = payload.risk_baseline or cat["risk_baseline"]
        desc = payload.description if payload.description is not None else cat["description"]
        conn.execute(
            "UPDATE report_categories SET is_active = ?, risk_baseline = ?, description = ? WHERE id = ?",
            (is_active, risk, desc, cat_id),
        )
    log_audit(admin["id"], "admin", "UPDATE_CATEGORY", "category", str(cat_id), f"active={is_active}, risk={risk}", _client_ip(request))
    return {"ok": True, "message": "Category updated."}


@app.get("/api/health")
def api_health():
    with db_session() as conn:
        db_ok = conn.execute("SELECT 1").fetchone()[0] == 1
    return {
        "status": "healthy" if db_ok else "degraded",
        "database": "sqlite_connected" if db_ok else "error",
        "uptime_seconds": int(time.time() - APP_START_TIME),
        "engine_status": get_engine_status(),
        "demo_mode": DEMO_MODE,
    }
