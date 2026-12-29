-- VOS Phase 2: Lead Validation & Exploitation Testing Engine
-- Initial database schema

-- =====================================================================
-- 1. Leads table: suspicious code patterns requiring investigation
-- =====================================================================
CREATE TABLE IF NOT EXISTS leads (
    id              BIGSERIAL PRIMARY KEY,
    source_type     TEXT NOT NULL CHECK (source_type IN ('static_analysis', 'dynamic_analysis', 'manual', 'ai_detection', 'fuzzing')),
    source_location TEXT NOT NULL,  -- file:line, URL, or other identifier
    pattern_type    TEXT NOT NULL,  -- vulnerability class/pattern (e.g., 'sqli', 'xss', 'rce')
    confidence      REAL NOT NULL CHECK (confidence >= 0 AND confidence <= 1),
    state           TEXT NOT NULL DEFAULT 'DISCOVERED' 
                    CHECK (state IN ('DISCOVERED', 'INVESTIGATING', 'CONFIRMED', 'REJECTED', 'INCONCLUSIVE', 'NEEDS_REVIEW')),
    description     TEXT NOT NULL DEFAULT '',
    metadata        JSONB NOT NULL DEFAULT '{}',
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_leads_state ON leads(state);
CREATE INDEX IF NOT EXISTS idx_leads_pattern ON leads(pattern_type);
CREATE INDEX IF NOT EXISTS idx_leads_created ON leads(created_at DESC);

-- =====================================================================
-- 2. Findings table: validated vulnerabilities
-- =====================================================================
CREATE TABLE IF NOT EXISTS findings (
    id                  BIGSERIAL PRIMARY KEY,
    lead_id             BIGINT NOT NULL REFERENCES leads(id) ON DELETE CASCADE,
    cwe_id              TEXT NOT NULL DEFAULT '',
    severity            TEXT NOT NULL CHECK (severity IN ('critical', 'high', 'medium', 'low', 'info')),
    title               TEXT NOT NULL,
    description         TEXT NOT NULL DEFAULT '',
    evidence            JSONB NOT NULL DEFAULT '[]',
    reproduction_steps  TEXT[] NOT NULL DEFAULT '{}',
    status              TEXT NOT NULL DEFAULT 'confirmed'
                        CHECK (status IN ('confirmed', 'false_positive', 'needs_review', 'resolved')),
    validated_at        TIMESTAMPTZ NOT NULL DEFAULT now(),
    created_at          TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at          TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE(lead_id)  -- One finding per lead
);

CREATE INDEX IF NOT EXISTS idx_findings_severity ON findings(severity);
CREATE INDEX IF NOT EXISTS idx_findings_status ON findings(status);
CREATE INDEX IF NOT EXISTS idx_findings_created ON findings(created_at DESC);

-- =====================================================================
-- 3. Validation runs table: track pipeline execution
-- =====================================================================
CREATE TABLE IF NOT EXISTS validation_runs (
    id              BIGSERIAL PRIMARY KEY,
    lead_id         BIGINT NOT NULL REFERENCES leads(id) ON DELETE CASCADE,
    pipeline_step   INTEGER NOT NULL CHECK (pipeline_step >= 1 AND pipeline_step <= 14),
    status          TEXT NOT NULL CHECK (status IN ('running', 'completed', 'failed', 'skipped')),
    step_name       TEXT NOT NULL,
    started_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    completed_at    TIMESTAMPTZ,
    duration_ms     BIGINT,
    error           TEXT NOT NULL DEFAULT '',
    metadata        JSONB NOT NULL DEFAULT '{}'
);

CREATE INDEX IF NOT EXISTS idx_validation_runs_lead ON validation_runs(lead_id);
CREATE INDEX IF NOT EXISTS idx_validation_runs_status ON validation_runs(status);

-- =====================================================================
-- 4. Evidence table: collected validation artifacts
-- =====================================================================
CREATE TABLE IF NOT EXISTS evidence (
    id              BIGSERIAL PRIMARY KEY,
    lead_id         BIGINT NOT NULL REFERENCES leads(id) ON DELETE CASCADE,
    run_id          BIGINT REFERENCES validation_runs(id) ON DELETE SET NULL,
    type            TEXT NOT NULL CHECK (type IN ('output', 'screenshot', 'network', 'file_change', 'log', 'artifact')),
    name            TEXT NOT NULL,
    content         JSONB NOT NULL,
    timestamp       TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_evidence_lead ON evidence(lead_id);
CREATE INDEX IF NOT EXISTS idx_evidence_run ON evidence(run_id);
CREATE INDEX IF NOT EXISTS idx_evidence_type ON evidence(type);

-- =====================================================================
-- 5. Test cases table: generated tests for validation
-- =====================================================================
CREATE TABLE IF NOT EXISTS test_cases (
    id              BIGSERIAL PRIMARY KEY,
    lead_id         BIGINT NOT NULL REFERENCES leads(id) ON DELETE CASCADE,
    name            TEXT NOT NULL,
    description     TEXT NOT NULL DEFAULT '',
    test_type       TEXT NOT NULL CHECK (test_type IN ('unit', 'integration', 'exploitation', 'reproduction')),
    payload         TEXT NOT NULL,
    expected_result TEXT NOT NULL DEFAULT '',
    metadata        JSONB NOT NULL DEFAULT '{}',
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_test_cases_lead ON test_cases(lead_id);
CREATE INDEX IF NOT EXISTS idx_test_cases_type ON test_cases(test_type);

-- =====================================================================
-- 6. Execution environments table: track safe execution contexts
-- =====================================================================
CREATE TABLE IF NOT EXISTS execution_envs (
    id              BIGSERIAL PRIMARY KEY,
    lead_id         BIGINT REFERENCES leads(id) ON DELETE SET NULL,
    env_type        TEXT NOT NULL CHECK (env_type IN ('container', 'sandbox', 'vm', 'isolated_process')),
    status          TEXT NOT NULL CHECK (status IN ('creating', 'ready', 'running', 'destroyed', 'failed')),
    config          JSONB NOT NULL DEFAULT '{}',
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    destroyed_at    TIMESTAMPTZ
);

CREATE INDEX IF NOT EXISTS idx_envs_status ON execution_envs(status);
CREATE INDEX IF NOT EXISTS idx_envs_lead ON execution_envs(lead_id);

-- =====================================================================
-- 7. Lead state transitions: audit trail
-- =====================================================================
CREATE TABLE IF NOT EXISTS lead_transitions (
    id              BIGSERIAL PRIMARY KEY,
    lead_id         BIGINT NOT NULL REFERENCES leads(id) ON DELETE CASCADE,
    from_state      TEXT NOT NULL,
    to_state        TEXT NOT NULL,
    reason          TEXT NOT NULL DEFAULT '',
    triggered_by    TEXT NOT NULL DEFAULT 'system',
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_transitions_lead ON lead_transitions(lead_id);
CREATE INDEX IF NOT EXISTS idx_transitions_created ON lead_transitions(created_at DESC);

-- =====================================================================
-- Triggers for updated_at
-- =====================================================================
CREATE OR REPLACE FUNCTION set_updated_at() RETURNS trigger AS $$
BEGIN 
    NEW.updated_at = now(); 
    RETURN NEW; 
END;
$$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS trg_leads_upd ON leads;
CREATE TRIGGER trg_leads_upd BEFORE UPDATE ON leads
    FOR EACH ROW EXECUTE FUNCTION set_updated_at();

DROP TRIGGER IF EXISTS trg_findings_upd ON findings;
CREATE TRIGGER trg_findings_upd BEFORE UPDATE ON findings
    FOR EACH ROW EXECUTE FUNCTION set_updated_at();