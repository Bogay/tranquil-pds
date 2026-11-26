-- All of these indexes exist as a duplicate unique index,
-- so they're just extra space and effort to write.
DROP INDEX IF EXISTS idx_records_repo_collection_rkey;
DROP INDEX IF EXISTS idx_session_tokens_access_jti;
DROP INDEX IF EXISTS idx_session_tokens_refresh_jti;
DROP INDEX IF EXISTS idx_external_identities_provider_user;
