-- Enforces one account per email, ignoring case, at the database level.
-- The app checks for an existing account before inserting, but two signups
-- for the same email at the same moment can both pass that check; this index
-- makes the second INSERT fail (SQLSTATE 23505), which the app turns into
-- "An account with this email already exists".
--
-- The app relies on the index name below (UNIQUE_EMAIL_CONSTRAINT in src/auth.ts).

-- Stop with a clear message if existing rows already clash, e.g.
-- "Jon@example.com" and "jon@example.com". Those must be merged or cleaned up
-- by hand first. To list them:
--   SELECT LOWER(email), array_agg(id ORDER BY id), COUNT(*)
--   FROM users GROUP BY LOWER(email) HAVING COUNT(*) > 1;
DO $$
DECLARE
  clashes integer;
BEGIN
  SELECT COUNT(*) INTO clashes
  FROM (SELECT 1 FROM users GROUP BY LOWER(email) HAVING COUNT(*) > 1) d;
  IF clashes > 0 THEN
    RAISE EXCEPTION '% email(s) are used by more than one account (ignoring case); resolve them before adding the unique index', clashes;
  END IF;
END $$;

CREATE UNIQUE INDEX users_email_lower_unique ON users (LOWER(email));

-- Replaces the plain lookup index from 001; the unique index serves the same queries.
DROP INDEX IF EXISTS users_lower_email_idx;
