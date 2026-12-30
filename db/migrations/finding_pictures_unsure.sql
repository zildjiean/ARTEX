-- depends-on: finding_pictures_hidden
-- True when ARTEX knows that "hidden" misses something under the hide boxes of a checked
-- picture (fork, patch AQ). False: it knows of no gap, which does not mean that "hidden"
-- is complete. NULL: not known, as "hidden".
ALTER TABLE xfinit_finding_picture_checks ADD COLUMN IF NOT EXISTS hidden_gap_known BOOLEAN;
