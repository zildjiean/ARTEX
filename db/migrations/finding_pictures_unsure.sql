-- depends-on: finding_pictures_hidden
-- True when something under the hide boxes of a checked picture is not in "hidden" by
-- itself (fork, patch AQ): a word that was cut, or several words written together.
-- NULL: not known, as "hidden".
ALTER TABLE xfinit_finding_picture_checks ADD COLUMN IF NOT EXISTS hidden_unsure BOOLEAN;
