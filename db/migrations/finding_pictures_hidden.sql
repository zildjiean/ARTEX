-- depends-on: finding_pictures_check
-- What the page showed under the hide boxes of a checked picture (fork, patch AK),
-- so that a masked report can hide the same words in the steps of the finding.
-- NULL: not known. Once the original is gone, only what still stands in the steps.
ALTER TABLE xfinit_finding_picture_checks ADD COLUMN IF NOT EXISTS hidden TEXT[];
