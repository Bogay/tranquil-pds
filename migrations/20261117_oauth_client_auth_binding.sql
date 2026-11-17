ALTER TABLE oauth_token ALTER COLUMN client_auth DROP NOT NULL;
UPDATE oauth_token SET client_auth = NULL WHERE client_auth->>'method' <> 'none';
UPDATE oauth_authorization_request SET client_auth = NULL WHERE client_auth->>'method' <> 'none';
