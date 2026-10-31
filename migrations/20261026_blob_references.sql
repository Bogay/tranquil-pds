-- collapse blob rows as we're switching from user+cid to just cid (again)
WITH merged AS (
    SELECT
        cid,
        MAX(created_at) AS latest_created_at,
        MAX(takedown_ref) AS takedown_ref,
        (ARRAY_AGG(created_by_user ORDER BY created_at, created_by_user))[1] AS kept_user
    FROM blobs
    GROUP BY cid
    HAVING COUNT(*) > 1
),
dropped AS (
    DELETE FROM blobs b
    USING merged m
    WHERE b.cid = m.cid AND b.created_by_user <> m.kept_user
)
UPDATE blobs b
SET created_at = m.latest_created_at,
    takedown_ref = COALESCE(b.takedown_ref, m.takedown_ref)
FROM merged m
WHERE b.cid = m.cid AND b.created_by_user = m.kept_user;

ALTER TABLE blobs DROP CONSTRAINT blobs_pkey;
DROP INDEX IF EXISTS idx_blobs_created_by_user;
ALTER TABLE blobs DROP COLUMN created_by_user;
ALTER TABLE blobs ADD PRIMARY KEY (cid);

CREATE INDEX idx_record_blobs_repo_blob ON record_blobs (repo_id, blob_cid);
DROP INDEX idx_record_blobs_repo_id;
