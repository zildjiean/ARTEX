-- Structured reproduction steps of a finding (fork, patch AB), one row per finding.
-- steps is the ordered list (db.FindingStep). version counts the writes of this
-- row and is not findings.evidence_version. updated_by is agent or operator.
CREATE TABLE IF NOT EXISTS xfinit_finding_steps (
    finding_id BIGINT PRIMARY KEY REFERENCES findings(id) ON DELETE CASCADE,
    steps      JSONB NOT NULL DEFAULT '[]' CHECK (jsonb_typeof(steps) = 'array'),
    version    BIGINT NOT NULL DEFAULT 1,
    updated_by TEXT NOT NULL DEFAULT 'agent',
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
