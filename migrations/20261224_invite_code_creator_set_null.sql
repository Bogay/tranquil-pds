ALTER TABLE invite_codes
    ALTER COLUMN created_by_user DROP NOT NULL,
    DROP CONSTRAINT invite_codes_created_by_user_fkey,
    ADD CONSTRAINT invite_codes_created_by_user_fkey
        FOREIGN KEY (created_by_user) REFERENCES users(id) ON DELETE SET NULL;
