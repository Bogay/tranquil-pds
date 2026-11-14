ALTER TABLE oauth_token DROP COLUMN IF EXISTS previous_refresh_token;
ALTER TABLE oauth_token DROP COLUMN IF EXISTS rotated_at;
