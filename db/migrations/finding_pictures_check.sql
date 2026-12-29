-- depends-on: finding_pictures
-- The check of a picture by a person (fork, patch AJ), one row per picture.
-- edits are the hide boxes and marks. copy_* is the picture for a masked report,
-- with solid boxes in its pixels. real_* has the marks only, for a report with
-- real values; it goes with the original. page holds the visible words of the
-- page with their places, for suggestions; it goes with the original too.
CREATE TABLE IF NOT EXISTS xfinit_finding_picture_checks (
    picture_id      BIGINT PRIMARY KEY REFERENCES xfinit_finding_pictures(id) ON DELETE CASCADE,
    version         BIGINT NOT NULL DEFAULT 0,
    state           TEXT NOT NULL DEFAULT 'open' CHECK (state IN ('open','checked','unusable')),
    edits           JSONB NOT NULL DEFAULT '[]' CHECK (jsonb_typeof(edits) = 'array'),
    url             TEXT NOT NULL DEFAULT '',
    title           TEXT NOT NULL DEFAULT '',
    role            TEXT NOT NULL DEFAULT '',
    updated_by      TEXT NOT NULL DEFAULT '',
    updated_by_id   BIGINT NOT NULL DEFAULT 0,
    updated_at      TIMESTAMPTZ,
    original_sha256 TEXT NOT NULL DEFAULT '',
    copy_sha256     TEXT NOT NULL DEFAULT '',
    copy_mime       TEXT NOT NULL DEFAULT '',
    copy_width      INT NOT NULL DEFAULT 0,
    copy_height     INT NOT NULL DEFAULT 0,
    copy_data       BYTEA,
    real_sha256     TEXT NOT NULL DEFAULT '',
    real_mime       TEXT NOT NULL DEFAULT '',
    real_data       BYTEA,
    page            JSONB,
    CHECK (state <> 'checked' OR (copy_data IS NOT NULL AND updated_by <> '' AND updated_by_id > 0 AND original_sha256 <> ''))
);
