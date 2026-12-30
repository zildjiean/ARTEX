-- depends-on: finding_pictures
-- What is left in the database of the pictures of an archived task (fork), so that
-- a reader sees whether the copy it has is still the checked one. One row per
-- picture of a finding, written with the archive and gone with the restore. No
-- text of the picture. NULL: no report may show the picture.
CREATE TABLE IF NOT EXISTS xfinit_archived_pictures (
    picture_id  BIGINT PRIMARY KEY,
    finding_id  BIGINT NOT NULL,
    task_id     BIGINT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
    checked_at  TIMESTAMPTZ,
    copy_sha256 TEXT CHECK (copy_sha256 ~ '^[0-9a-f]{64}$'),
    CHECK ((checked_at IS NULL) = (copy_sha256 IS NULL))
);
CREATE INDEX IF NOT EXISTS idx_xfinit_archived_pictures_task ON xfinit_archived_pictures(task_id);
