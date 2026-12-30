-- "Use browser" of a task, off by default: only a task with it on may drive the
-- shared browser. Existing tasks keep it off.
ALTER TABLE tasks ADD COLUMN IF NOT EXISTS use_browser BOOLEAN NOT NULL DEFAULT false;
