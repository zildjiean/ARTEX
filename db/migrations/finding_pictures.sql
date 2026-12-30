-- Picture evidence of findings (fork, patch AI). The file is
-- <data>/evidence/pictures/<sha256>.png or .jpg. A picture that no finding has
-- goes with its task. checked_at stays NULL until a person has checked the
-- picture; the original is kept until original_until and then only its hash.
CREATE TABLE IF NOT EXISTS xfinit_finding_pictures (
    id          BIGSERIAL PRIMARY KEY,
    finding_id  BIGINT REFERENCES findings(id) ON DELETE CASCADE,
    task_id     BIGINT REFERENCES tasks(id) ON DELETE SET NULL,
    source      TEXT NOT NULL CHECK (source IN ('server','operator')),
    sha256      TEXT NOT NULL CHECK (sha256 ~ '^[0-9a-f]{64}$'),
    mime        TEXT NOT NULL CHECK (mime IN ('image/png','image/jpeg')),
    size        BIGINT NOT NULL CHECK (size > 0),
    width       INT NOT NULL,
    height      INT NOT NULL,
    url         TEXT NOT NULL DEFAULT '',
    title       TEXT NOT NULL DEFAULT '',
    http_status INT NOT NULL DEFAULT 0,
    role        TEXT NOT NULL DEFAULT '',
    warnings    JSONB NOT NULL DEFAULT '[]' CHECK (jsonb_typeof(warnings) = 'array'),
    traffic_id  TEXT NOT NULL DEFAULT '',
    captured_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    checked_at  TIMESTAMPTZ,
    original_until      TIMESTAMPTZ,
    original_deleted_at TIMESTAMPTZ
);
CREATE INDEX IF NOT EXISTS idx_xfinit_finding_pictures_finding ON xfinit_finding_pictures(finding_id);
CREATE INDEX IF NOT EXISTS idx_xfinit_finding_pictures_task ON xfinit_finding_pictures(task_id);
CREATE INDEX IF NOT EXISTS idx_xfinit_finding_pictures_sha ON xfinit_finding_pictures(sha256);
