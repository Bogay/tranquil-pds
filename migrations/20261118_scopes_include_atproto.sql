UPDATE app_passwords
SET scopes = 'atproto ' || scopes
WHERE scopes IS NOT NULL AND NOT ('atproto' = ANY (string_to_array(scopes, ' ')));

UPDATE session_tokens
SET scope = 'atproto ' || scope
WHERE scope IS NOT NULL AND NOT ('atproto' = ANY (string_to_array(scope, ' ')));
