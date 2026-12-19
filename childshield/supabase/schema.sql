-- CHILDSHIELD — Supabase / PostgreSQL Production Schema
-- Supporting UN SDG 8 (Target 8.7), SDG 4, SDG 10, SDG 16
-- Privacy-first relational design with Row-Level Security (RLS) policies.

CREATE EXTENSION IF NOT EXISTS "pgcrypto";

-- 1. ngo_organizations
CREATE TABLE IF NOT EXISTS ngo_organizations (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    name TEXT NOT NULL UNIQUE,
    registration_number TEXT,
    focus_districts TEXT[] DEFAULT '{}',
    contact_email TEXT,
    contact_phone TEXT,
    is_verified BOOLEAN NOT NULL DEFAULT FALSE,
    is_demo BOOLEAN NOT NULL DEFAULT FALSE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- 2. users
CREATE TABLE IF NOT EXISTS users (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    full_name TEXT NOT NULL,
    email TEXT NOT NULL UNIQUE,
    password_hash TEXT NOT NULL,
    role TEXT NOT NULL CHECK (role IN ('citizen', 'authority', 'ngo', 'admin')),
    approval_status TEXT NOT NULL DEFAULT 'approved' CHECK (approval_status IN ('pending', 'approved', 'suspended')),
    department_or_title TEXT,
    jurisdiction_state TEXT,
    jurisdiction_district TEXT,
    ngo_id UUID REFERENCES ngo_organizations(id) ON DELETE SET NULL,
    is_demo BOOLEAN NOT NULL DEFAULT FALSE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    last_login_at TIMESTAMPTZ
);

-- 3. report_categories
CREATE TABLE IF NOT EXISTS report_categories (
    id SERIAL PRIMARY KEY,
    name TEXT NOT NULL UNIQUE,
    description TEXT,
    risk_baseline TEXT NOT NULL DEFAULT 'Medium' CHECK (risk_baseline IN ('Low', 'Medium', 'High')),
    is_active BOOLEAN NOT NULL DEFAULT TRUE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- 4. reports
CREATE TABLE IF NOT EXISTS reports (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    complaint_id TEXT NOT NULL UNIQUE,
    tracking_code_hash TEXT NOT NULL,
    reporter_user_id UUID REFERENCES users(id) ON DELETE SET NULL,
    is_anonymous BOOLEAN NOT NULL DEFAULT TRUE,
    reporter_name TEXT,
    reporter_contact TEXT,
    title TEXT NOT NULL,
    description TEXT NOT NULL,
    labour_type TEXT NOT NULL,
    category_id INTEGER REFERENCES report_categories(id),
    workplace_category TEXT NOT NULL,
    general_location TEXT NOT NULL,
    state TEXT NOT NULL,
    district TEXT NOT NULL,
    generalized_lat DOUBLE PRECISION,
    generalized_lng DOUBLE PRECISION,
    date_observed DATE NOT NULL,
    status TEXT NOT NULL DEFAULT 'Submitted' CHECK (
        status IN ('Submitted', 'Under Review', 'Verification in Progress', 'Action Initiated', 'Resolved', 'Closed')
    ),
    priority TEXT NOT NULL DEFAULT 'Medium' CHECK (priority IN ('High', 'Medium', 'Low')),
    verified_by_authority BOOLEAN NOT NULL DEFAULT FALSE,
    authority_notes TEXT,
    is_demo BOOLEAN NOT NULL DEFAULT FALSE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- 5. report_evidence
CREATE TABLE IF NOT EXISTS report_evidence (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    report_id UUID NOT NULL REFERENCES reports(id) ON DELETE CASCADE,
    original_filename TEXT NOT NULL,
    stored_path TEXT NOT NULL,
    mime_type TEXT NOT NULL,
    size_bytes BIGINT NOT NULL,
    sha256_checksum TEXT NOT NULL,
    uploaded_by UUID REFERENCES users(id) ON DELETE SET NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- 6. ai_analysis
CREATE TABLE IF NOT EXISTS ai_analysis (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    report_id UUID NOT NULL UNIQUE REFERENCES reports(id) ON DELETE CASCADE,
    engine_mode TEXT NOT NULL,
    model_version TEXT NOT NULL,
    predicted_category TEXT,
    suggested_priority TEXT CHECK (suggested_priority IN ('High', 'Medium', 'Low')),
    priority_score DOUBLE PRECISION,
    confidence_score DOUBLE PRECISION,
    completeness_score DOUBLE PRECISION,
    extracted_keywords JSONB DEFAULT '[]'::jsonb,
    risk_indicators JSONB DEFAULT '[]'::jsonb,
    priority_factors JSONB DEFAULT '[]'::jsonb,
    summary TEXT NOT NULL,
    requires_human_verification BOOLEAN NOT NULL DEFAULT TRUE,
    reviewed_by UUID REFERENCES users(id) ON DELETE SET NULL,
    reviewed_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- 7. duplicate_report_groups
CREATE TABLE IF NOT EXISTS duplicate_report_groups (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    primary_report_id UUID NOT NULL REFERENCES reports(id) ON DELETE CASCADE,
    related_report_id UUID NOT NULL REFERENCES reports(id) ON DELETE CASCADE,
    similarity_score DOUBLE PRECISION NOT NULL,
    text_similarity DOUBLE PRECISION,
    geo_proximity_score DOUBLE PRECISION,
    temporal_score DOUBLE PRECISION,
    reason TEXT,
    review_status TEXT NOT NULL DEFAULT 'pending' CHECK (review_status IN ('pending', 'confirmed_duplicate', 'dismissed')),
    reviewed_by UUID REFERENCES users(id) ON DELETE SET NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (primary_report_id, related_report_id)
);

-- 8. case_assignments
CREATE TABLE IF NOT EXISTS case_assignments (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    report_id UUID NOT NULL REFERENCES reports(id) ON DELETE CASCADE,
    assigned_to_user_id UUID REFERENCES users(id) ON DELETE SET NULL,
    assigned_ngo_id UUID REFERENCES ngo_organizations(id) ON DELETE SET NULL,
    assigned_by UUID REFERENCES users(id) ON DELETE SET NULL,
    role_scope TEXT NOT NULL CHECK (role_scope IN ('authority', 'ngo')),
    assignment_notes TEXT,
    intervention_progress TEXT,
    is_active BOOLEAN NOT NULL DEFAULT TRUE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- 9. case_status_history
CREATE TABLE IF NOT EXISTS case_status_history (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    report_id UUID NOT NULL REFERENCES reports(id) ON DELETE CASCADE,
    old_status TEXT,
    new_status TEXT NOT NULL,
    public_note TEXT,
    internal_note TEXT,
    changed_by UUID REFERENCES users(id) ON DELETE SET NULL,
    changed_by_role TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- 10. audit_logs
CREATE TABLE IF NOT EXISTS audit_logs (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    actor_user_id UUID REFERENCES users(id) ON DELETE SET NULL,
    actor_role TEXT,
    action TEXT NOT NULL,
    entity_type TEXT NOT NULL,
    entity_id TEXT,
    details TEXT,
    ip_address TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- 11. notifications
CREATE TABLE IF NOT EXISTS notifications (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id UUID REFERENCES users(id) ON DELETE CASCADE,
    role_target TEXT,
    title TEXT NOT NULL,
    message TEXT NOT NULL,
    level TEXT NOT NULL DEFAULT 'info' CHECK (level IN ('info', 'success', 'warning', 'danger')),
    related_complaint_id TEXT,
    is_read BOOLEAN NOT NULL DEFAULT FALSE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- Indexes for performance
CREATE INDEX IF NOT EXISTS idx_reports_status ON reports(status);
CREATE INDEX IF NOT EXISTS idx_reports_priority ON reports(priority);
CREATE INDEX IF NOT EXISTS idx_reports_district ON reports(state, district);
CREATE INDEX IF NOT EXISTS idx_reports_category ON reports(workplace_category);
CREATE INDEX IF NOT EXISTS idx_reports_created_at ON reports(created_at DESC);
CREATE INDEX IF NOT EXISTS idx_assignments_user ON case_assignments(assigned_to_user_id);
CREATE INDEX IF NOT EXISTS idx_assignments_ngo ON case_assignments(assigned_ngo_id);
CREATE INDEX IF NOT EXISTS idx_history_report ON case_status_history(report_id, created_at);
CREATE INDEX IF NOT EXISTS idx_notifications_user ON notifications(user_id, is_read);
CREATE INDEX IF NOT EXISTS idx_audit_created ON audit_logs(created_at DESC);

-- Enable Row-Level Security (RLS)
ALTER TABLE reports ENABLE ROW LEVEL SECURITY;
ALTER TABLE report_evidence ENABLE ROW LEVEL SECURITY;
ALTER TABLE ai_analysis ENABLE ROW LEVEL SECURITY;
ALTER TABLE case_assignments ENABLE ROW LEVEL SECURITY;
ALTER TABLE case_status_history ENABLE ROW LEVEL SECURITY;
ALTER TABLE audit_logs ENABLE ROW LEVEL SECURITY;
ALTER TABLE notifications ENABLE ROW LEVEL SECURITY;

-- Example RLS Policies (adjust auth.uid() mapping when using Supabase Auth)
CREATE POLICY "citizens_view_own_reports" ON reports
    FOR SELECT USING (reporter_user_id = auth.uid());

CREATE POLICY "admins_view_all_reports" ON reports
    FOR ALL USING (
        EXISTS (SELECT 1 FROM users u WHERE u.id = auth.uid() AND u.role = 'admin' AND u.approval_status = 'approved')
    );

CREATE POLICY "authorities_view_assigned_reports" ON reports
    FOR SELECT USING (
        EXISTS (
            SELECT 1 FROM case_assignments ca
            WHERE ca.report_id = reports.id AND ca.assigned_to_user_id = auth.uid() AND ca.is_active = TRUE
        )
    );

CREATE POLICY "ngos_view_org_assigned_reports" ON reports
    FOR SELECT USING (
        EXISTS (
            SELECT 1 FROM users u
            JOIN case_assignments ca ON ca.assigned_ngo_id = u.ngo_id
            WHERE u.id = auth.uid() AND u.role = 'ngo' AND ca.report_id = reports.id AND ca.is_active = TRUE
        )
    );
