# Notes

Write here anything the task asks you to write: an explanation, a list, a review.
If the task asks for nothing written, leave this file as it is.

Task given:
Download the starter files: a signup and login module an AI assistant wrote, with tests that pass.(done) 
Review it as if it were a pull request going to production.(doing)
List the problems you find by severity, fix the most important ones and add tests for them.

## Review: problems by severity

Context that sets the severity: this module replaces the signup/login code in
production and runs against the existing `users` table (~40,000 accounts). The
sample rows in `fixtures/users-sample.json` show those accounts store unsalted
SHA-256 hex digests and have mixed-case emails.

### Critical

1. **SQL injection in `findByEmail`** — fixed.
   The email was interpolated into the SQL string (`${email}`), so any login or
   signup request could run arbitrary SQL against the users table. Now a
   parameterized query (`$1`). The `INSERT` and all new queries are parameterized too.

2. **Unsalted SHA-256 password hashes** — fixed.
   SHA-256 is fast and unsalted: a leaked table can be cracked at billions of
   guesses per second, and identical passwords share a hash. New passwords now use
   **Argon2id** (salted, memory-hard).
   - A plain swap would have locked out every existing user, because their stored
     hashes are SHA-256. Login now recognises both formats: Argon2 hashes are checked
     with `argon2.verify`, 64-char hex digests with SHA-256 + `timingSafeEqual`.
   - On a successful legacy login, the hash is replaced with Argon2id (also for
     Argon2i or weaker Argon2id settings). A failed upgrade does not block the login.
   - Unknown hash formats are rejected; a corrupted Argon2 hash fails cleanly.

### High

3. **Duplicate registration (race condition)** — fixed.
   Signup did check-then-insert, so two simultaneous signups for the same email
   could both pass the check and create two accounts. Migration `002` adds a unique
   index on `LOWER(email)`; signup maps the resulting Postgres unique violation
   (`23505` on `users_email_lower_unique`) to "An account with this email already
   exists". Other database errors are passed through unchanged.

4. **Login reveals which emails have accounts** — fixed.
   "No account found" vs "Incorrect password" let anyone test whether an email is
   registered. Both now return "Invalid email or password", and an unknown email
   still runs one Argon2 verify so response time doesn't give it away either.

5. **Email normalization** — fixed.
   Lookups were exact-match, so existing users stored as `Marta.Lopez@Example.com` or
   `OLGA.IVANOVA@EXAMPLE.COM` could not log in with a lowercase email, and the same
   person could sign up twice with different casing. Emails are now trimmed and
   lowercased on input, and looked up with `LOWER(email) = LOWER($1)`.

### Medium

6. **No password reset or email verification** — added.
   - Signup emails a verification link (24 h). `verifyEmail`, `resendVerificationEmail`,
     `isEmailVerified`.
   - `requestPasswordReset` emails a single-use link (1 h) and behaves the same for
     unknown emails; a new request cancels the previous link. `resetPassword` also
     marks the email verified.
   - Only SHA-256 hashes of tokens are stored, so a database leak gives no working links.
   - Unverified users can still log in, on purpose: all existing accounts start
     unverified. Gate features with `isEmailVerified` if needed.

7. **Non-constant-time hash comparison** — fixed (`!==` replaced by `timingSafeEqual`
   for legacy hashes; Argon2 verify is constant-time).

8. **`password_hash` column may be too narrow** — handled in migration `001`
   (`TEXT`). Argon2id hashes are ~97 characters vs 64 for SHA-256.

## Deploying

1. **Check for existing case-duplicate emails** (migration `002` stops if any exist):
   ```sql
   SELECT LOWER(email), array_agg(id ORDER BY id), COUNT(*)
   FROM users GROUP BY LOWER(email) HAVING COUNT(*) > 1;
   ```
   Merge or clean those accounts first.
2. Run `migrations/001_email_verification_and_password_reset.sql`, then `002_unique_email.sql`.
3. Implement the `Mailer` interface with the real email provider; the app builds the
   links (e.g. `https://app.example.com/reset?token=...`). Update callers:
   the constructor is now `new AuthService(db, mailer)`.
4. `argon2` is a native module: CI and production must run `npm install` on their own
   platform, not reuse a `node_modules` built elsewhere.

## Testing

`npm install` then `npm test` (Node 22.12+). 74 tests across `src/auth.test.ts` and
`src/fake-db.test.ts`; `auth.ts` has 100% line coverage. They cover:

- signup and login input (malformed emails, empty passwords, case and spaces)
- Argon2id hashing, legacy SHA-256 logins and hash upgrades, corrupted hashes
- the single generic login error
- email verification and password reset, including expiry, reuse, replaced links
  and mixing up the two token types
- simultaneous duplicate signups and mapping of the unique-index error
- the real sample rows from `fixtures/users-sample.json`
- the in-memory fake database itself, so it fails loudly on SQL it doesn't support
