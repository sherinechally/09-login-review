-- Adds email verification and password reset to the existing users table.
-- All new columns are nullable, so the ~40,000 existing rows stay valid and
-- existing users start out unverified (they can still log in).

-- Argon2id hashes are ~97 characters; make sure the column can hold them.
ALTER TABLE users ALTER COLUMN password_hash TYPE TEXT;

ALTER TABLE users
  ADD COLUMN email_verified_at              TIMESTAMPTZ,
  ADD COLUMN email_verification_token_hash  TEXT,
  ADD COLUMN email_verification_expires_at  TIMESTAMPTZ,
  ADD COLUMN password_reset_token_hash      TEXT,
  ADD COLUMN password_reset_expires_at      TIMESTAMPTZ;

-- Token lookups.
CREATE UNIQUE INDEX users_email_verification_token_hash_idx
  ON users (email_verification_token_hash) WHERE email_verification_token_hash IS NOT NULL;
CREATE UNIQUE INDEX users_password_reset_token_hash_idx
  ON users (password_reset_token_hash) WHERE password_reset_token_hash IS NOT NULL;

-- Login now looks users up with LOWER(email) = LOWER($1).
CREATE INDEX users_lower_email_idx ON users (LOWER(email));
