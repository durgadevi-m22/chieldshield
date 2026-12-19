"""SQLite database management and schema initialization for all 11 CHILDSHIELD tables."""
from __future__ import annotations

import sqlite3
from contextlib import contextmanager
from typing import Iterator

from app.config import DB_PATH

SCHEMA_SQL = """
PRAGMA foreign_keys = ON;
PRAGMA journal_mode = WAL;

CREATE TABLE IF NOT EXISTS ngo_organizations (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL UNIQUE,
    registration_number TEXT,
    focus_districts TEXT DEFAULT '[]',
    contact_email TEXT,
    contact_phone TEXT,
    is_verified INTEGER NOT NULL DEFAULT 0,
    is_demo INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    full_name TEXT NOT NULL,
    email TEXT NOT NULL UNIQUE,
    password_hash TEXT NOT NULL,
    role TEXT NOT NULL CHECK (role IN ('citizen', 'authority', 'ngo', 'admin')),
    approval_status TEXT NOT NULL DEFAULT 'approved' CHECK (approval_status IN ('pending', 'approved', 'suspended')),
    department_or_title TEXT DEFAULT '',
    jurisdiction_state TEXT DEFAULT '',
    jurisdiction_district TEXT DEFAULT '',
    ngo_id INTEGER REFERENCES ngo_organizations(id) ON DELETE SET NULL,
    is_demo INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL,
    last_login_at TEXT
);

CREATE TABLE IF NOT EXISTS report_categories (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL UNIQUE,
    description TEXT DEFAULT '',
    risk_baseline TEXT NOT NULL DEFAULT 'Medium' CHECK (risk_baseline IN ('Low', 'Medium', 'High')),
    is_active INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS reports (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    complaint_id TEXT NOT NULL UNIQUE,
    tracking_code_hash TEXT NOT NULL,
    reporter_user_id INTEGER REFERENCES users(id) ON DELETE SET NULL,
    is_anonymous INTEGER NOT NULL DEFAULT 1,
    reporter_name TEXT DEFAULT '',
    reporter_contact TEXT DEFAULT '',
    title TEXT NOT NULL,
    description TEXT NOT NULL,
    labour_type TEXT NOT NULL,
    category_id INTEGER REFERENCES report_categories(id) ON DELETE SET NULL,
    workplace_category TEXT NOT NULL,
    general_location TEXT NOT NULL,
    state TEXT NOT NULL,
    district TEXT NOT NULL,
    generalized_lat REAL,
    generalized_lng REAL,
    date_observed TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'Submitted' CHECK (
        status IN ('Submitted', 'Under Review', 'Verification in Progress', 'Action Initiated', 'Resolved', 'Closed')
    ),
    priority TEXT NOT NULL DEFAULT 'Medium' CHECK (priority IN ('High', 'Medium', 'Low')),
    verified_by_authority INTEGER NOT NULL DEFAULT 0,
    authority_notes TEXT DEFAULT '',
    is_demo INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS report_evidence (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    report_id INTEGER NOT NULL REFERENCES reports(id) ON DELETE CASCADE,
    original_filename TEXT NOT NULL,
    stored_filename TEXT NOT NULL,
    mime_type TEXT NOT NULL,
    size_bytes INTEGER NOT NULL,
    sha256_checksum TEXT NOT NULL,
    uploaded_by INTEGER REFERENCES users(id) ON DELETE SET NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS ai_analysis (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    report_id INTEGER NOT NULL UNIQUE REFERENCES reports(id) ON DELETE CASCADE,
    engine_mode TEXT NOT NULL,
    model_version TEXT NOT NULL,
    predicted_category TEXT,
    suggested_priority TEXT CHECK (suggested_priority IN ('High', 'Medium', 'Low')),
    priority_score REAL DEFAULT 0,
    confidence_score REAL DEFAULT 0,
    completeness_score REAL DEFAULT 0,
    extracted_keywords TEXT DEFAULT '[]',
    risk_indicators TEXT DEFAULT '[]',
    priority_factors TEXT DEFAULT '[]',
    summary TEXT NOT NULL,
    requires_human_verification INTEGER NOT NULL DEFAULT 1,
    reviewed_by INTEGER REFERENCES users(id) ON DELETE SET NULL,
    reviewed_at TEXT,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS duplicate_report_groups (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    primary_report_id INTEGER NOT NULL REFERENCES reports(id) ON DELETE CASCADE,
    related_report_id INTEGER NOT NULL REFERENCES reports(id) ON DELETE CASCADE,
    similarity_score REAL NOT NULL,
    text_similarity REAL DEFAULT 0,
    geo_proximity_score REAL DEFAULT 0,
    temporal_score REAL DEFAULT 0,
    reason TEXT DEFAULT '',
    review_status TEXT NOT NULL DEFAULT 'pending' CHECK (review_status IN ('pending', 'confirmed_duplicate', 'dismissed')),
    reviewed_by INTEGER REFERENCES users(id) ON DELETE SET NULL,
    created_at TEXT NOT NULL,
    UNIQUE (primary_report_id, related_report_id)
);

CREATE TABLE IF NOT EXISTS case_assignments (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    report_id INTEGER NOT NULL REFERENCES reports(id) ON DELETE CASCADE,
    assigned_to_user_id INTEGER REFERENCES users(id) ON DELETE SET NULL,
    assigned_ngo_id INTEGER REFERENCES ngo_organizations(id) ON DELETE SET NULL,
    assigned_by INTEGER REFERENCES users(id) ON DELETE SET NULL,
    role_scope TEXT NOT NULL CHECK (role_scope IN ('authority', 'ngo')),
    assignment_notes TEXT DEFAULT '',
    intervention_progress TEXT DEFAULT '',
    is_active INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS case_status_history (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    report_id INTEGER NOT NULL REFERENCES reports(id) ON DELETE CASCADE,
    old_status TEXT,
    new_status TEXT NOT NULL,
    public_note TEXT DEFAULT '',
    internal_note TEXT DEFAULT '',
    changed_by INTEGER REFERENCES users(id) ON DELETE SET NULL,
    changed_by_role TEXT DEFAULT 'system',
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS audit_logs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    actor_user_id INTEGER REFERENCES users(id) ON DELETE SET NULL,
    actor_role TEXT DEFAULT 'system',
    action TEXT NOT NULL,
    entity_type TEXT NOT NULL,
    entity_id TEXT DEFAULT '',
    details TEXT DEFAULT '',
    ip_address TEXT DEFAULT '',
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS notifications (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER REFERENCES users(id) ON DELETE CASCADE,
    role_target TEXT,
    title TEXT NOT NULL,
    message TEXT NOT NULL,
    level TEXT NOT NULL DEFAULT 'info' CHECK (level IN ('info', 'success', 'warning', 'danger')),
    related_complaint_id TEXT DEFAULT '',
    is_read INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_reports_status ON reports(status);
CREATE INDEX IF NOT EXISTS idx_reports_priority ON reports(priority);
CREATE INDEX IF NOT EXISTS idx_reports_district ON reports(state, district);
CREATE INDEX IF NOT EXISTS idx_reports_category ON reports(workplace_category);
CREATE INDEX IF NOT EXISTS idx_reports_created ON reports(created_at DESC);
CREATE INDEX IF NOT EXISTS idx_assignments_report ON case_assignments(report_id, is_active);
CREATE INDEX IF NOT EXISTS idx_assignments_user ON case_assignments(assigned_to_user_id, is_active);
CREATE INDEX IF NOT EXISTS idx_assignments_ngo ON case_assignments(assigned_ngo_id, is_active);
CREATE INDEX IF NOT EXISTS idx_history_report ON case_status_history(report_id, created_at);
CREATE INDEX IF NOT EXISTS idx_audit_created ON audit_logs(created_at DESC);
CREATE INDEX IF NOT EXISTS idx_notifications_user ON notifications(user_id, is_read);
"""


def get_connection() -> sqlite3.Connection:
    conn = sqlite3.connect(str(DB_PATH), timeout=15.0)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON;")
    return conn


@contextmanager
def db_session() -> Iterator[sqlite3.Connection]:
    conn = get_connection()
    try:
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def init_db() -> None:
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    with db_session() as conn:
        conn.executescript(SCHEMA_SQL)
