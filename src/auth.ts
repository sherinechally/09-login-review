import { createHash, randomBytes, timingSafeEqual } from 'node:crypto';
import argon2 from 'argon2';

export type Row = Record<string, unknown>;

export interface Database {
  query(sql: string, params?: unknown[]): Promise<Row[]>;
}

export interface User {
  id: number;
  email: string;
}

export class AuthError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'AuthError';
  }
}

/** Sends auth emails. The app builds the links from the token, e.g. https://app.example.com/verify?token=... */
export interface Mailer {
  sendVerificationEmail(to: string, token: string): Promise<void>;
  sendPasswordResetEmail(to: string, token: string): Promise<void>;
}

export interface AuthOptions {
  /** Clock, injectable for tests. */
  now?: () => Date;
}

const VERIFICATION_TOKEN_TTL_MS = 24 * 60 * 60 * 1000; // 24 hours
const RESET_TOKEN_TTL_MS = 60 * 60 * 1000; // 1 hour

// Unique index on LOWER(email), created in migrations/002_unique_email.sql.
const UNIQUE_EMAIL_CONSTRAINT = 'users_email_lower_unique';
const DUPLICATE_EMAIL = 'An account with this email already exists';

/**
 * True for a Postgres unique-violation (SQLSTATE 23505) on the email index.
 * This is what a concurrent signup for the same email hits when it loses the
 * race: both requests pass the findByEmail check, but only one INSERT can win.
 */
function isDuplicateEmailError(err: unknown): boolean {
  if (typeof err !== 'object' || err === null) return false;
  const { code, constraint } = err as { code?: unknown; constraint?: unknown };
  return code === '23505' && (constraint === undefined || constraint === UNIQUE_EMAIL_CONSTRAINT);
}

// Same message for unknown email and wrong password, so login can't be used to
// find out which emails have accounts.
const INVALID_CREDENTIALS = 'Invalid email or password';

const EMAIL_PATTERN = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;

const ARGON2_OPTIONS = { type: argon2.argon2id } as const;

// Rows created by the old production code hold an unsalted SHA-256 hex digest.
const LEGACY_SHA256_PATTERN = /^[0-9a-f]{64}$/i;

function hashPassword(password: string): Promise<string> {
  return argon2.hash(password, ARGON2_OPTIONS);
}

function legacySha256Matches(password: string, storedHex: string): boolean {
  const actual = createHash('sha256').update(password).digest();
  const expected = Buffer.from(storedHex, 'hex');
  return actual.length === expected.length && timingSafeEqual(actual, expected);
}

/**
 * Checks a password against either an Argon2 hash or a legacy SHA-256 digest.
 * `needsRehash` is true when the password was right but the stored hash should
 * be replaced with a fresh Argon2id hash (legacy digest, or outdated parameters).
 */
async function verifyPassword(
  password: string,
  stored: string,
): Promise<{ ok: boolean; needsRehash: boolean }> {
  if (stored.startsWith('$argon2')) {
    try {
      const ok = await argon2.verify(stored, password);
      const outdated = !stored.startsWith('$argon2id$') || argon2.needsRehash(stored);
      return { ok, needsRehash: ok && outdated };
    } catch {
      return { ok: false, needsRehash: false };
    }
  }
  if (LEGACY_SHA256_PATTERN.test(stored)) {
    const ok = legacySha256Matches(password, stored);
    return { ok, needsRehash: ok };
  }
  return { ok: false, needsRehash: false };
}

/** Returns a random URL-safe token for the email, and the SHA-256 hash to store. */
function createToken(): { token: string; tokenHash: string } {
  const token = randomBytes(32).toString('base64url');
  return { token, tokenHash: hashToken(token) };
}

// Tokens are 256-bit random values, so a fast hash is enough; storing only the
// hash means a database leak doesn't hand out working reset links.
function hashToken(token: string): string {
  return createHash('sha256').update(token).digest('hex');
}

function isExpired(expiresAt: unknown, now: Date): boolean {
  if (expiresAt == null) return true;
  return new Date(expiresAt as string | Date).getTime() <= now.getTime();
}

export class AuthService {
  private readonly now: () => Date;
  private dummyHash?: Promise<string>;

  constructor(
    private readonly db: Database,
    private readonly mailer: Mailer,
    options: AuthOptions = {},
  ) {
    this.now = options.now ?? (() => new Date());
  }

  // sql injection vulnerability: using string interpolation to construct SQL queries with user input can allow attackers
  //  to manipulate the query and access or modify data they shouldn't be able to. 
  // This can lead to unauthorized access, data breaches, and other security issues.
  private async findByEmail(email: string): Promise<Row | undefined> {
    const rows = await this.db.query(
      `SELECT id, email, password_hash FROM users WHERE LOWER(email) = LOWER($1) LIMIT 1`,
      [email.trim()]
    );
    return rows[0];
  }

  async signup(email: string, password: string): Promise<User> {
    email = email.trim().toLowerCase();
    if (!EMAIL_PATTERN.test(email)) {
      throw new AuthError('Invalid email address');
    }
    if (!password) {
      throw new AuthError('Password is required');
    }

    const existing = await this.findByEmail(email);
    // Fast path with a friendly error. Not enough on its own: two requests can
    // both get here before either inserts, so the unique index is the real guard.
    if (existing) {
      throw new AuthError(DUPLICATE_EMAIL);
    }

    const { token, tokenHash } = createToken();
    const expiresAt = new Date(this.now().getTime() + VERIFICATION_TOKEN_TTL_MS);
    const passwordHash = await hashPassword(password);
    let rows: Row[];
    try {
      rows = await this.db.query(
        `INSERT INTO users (email, password_hash, email_verification_token_hash, email_verification_expires_at)
         VALUES ($1, $2, $3, $4) RETURNING id, email`,
        [email, passwordHash, tokenHash, expiresAt],
      );
    } catch (err) {
      if (isDuplicateEmailError(err)) {
        throw new AuthError(DUPLICATE_EMAIL);
      }
      throw err;
    }

    try {
      await this.mailer.sendVerificationEmail(email, token);
    } catch {
      // The account exists either way; the user can ask for a new link with
      // resendVerificationEmail.
    }

    return { id: Number(rows[0].id), email: String(rows[0].email) };
  }

  async login(email: string, password: string): Promise<User> {
    email = email.trim().toLowerCase();
    const user = await this.findByEmail(email);
    if (!user) {
      // Spend the same Argon2 time as a real check, so response time doesn't
      // reveal whether the email exists.
      await argon2.verify(await this.getDummyHash(), password).catch(() => false);
      throw new AuthError(INVALID_CREDENTIALS);
    }

    const { ok, needsRehash } = await verifyPassword(password, String(user.password_hash));
    if (!ok) {
      throw new AuthError(INVALID_CREDENTIALS);
    }

    if (needsRehash) {
      // Upgrade legacy SHA-256 (or outdated Argon2) hashes on successful login.
      // Best-effort: a failed upgrade should not block a correct login.
      try {
        await this.db.query('UPDATE users SET password_hash = $1 WHERE id = $2', [
          await hashPassword(password),
          user.id,
        ]);
      } catch {
        // The user stays on the old hash and is upgraded on a later login.
      }
    }

    // Unverified users (including all accounts that existed before this change)
    // can still log in; use isEmailVerified() to gate features that need it.
    return { id: Number(user.id), email: String(user.email) };
  }

  /** Marks the email as verified, given the token from the verification email. */
  async verifyEmail(token: string): Promise<User> {
    const rows = await this.db.query(
      `SELECT id, email, email_verification_expires_at FROM users
       WHERE email_verification_token_hash = $1 LIMIT 1`,
      [hashToken(token)],
    );
    const user = rows[0];
    if (!user || isExpired(user.email_verification_expires_at, this.now())) {
      throw new AuthError('This verification link is invalid or has expired');
    }

    await this.db.query(
      `UPDATE users SET email_verified_at = $1, email_verification_token_hash = $2,
       email_verification_expires_at = $3 WHERE id = $4`,
      [this.now(), null, null, user.id],
    );
    return { id: Number(user.id), email: String(user.email) };
  }

  /** Sends a new verification link. Does nothing for unknown or already-verified emails. */
  async resendVerificationEmail(email: string): Promise<void> {
    email = email.trim().toLowerCase();
    const rows = await this.db.query(
      'SELECT id, email, email_verified_at FROM users WHERE LOWER(email) = LOWER($1) LIMIT 1',
      [email],
    );
    const user = rows[0];
    if (!user || user.email_verified_at != null) return;

    const { token, tokenHash } = createToken();
    await this.db.query(
      `UPDATE users SET email_verification_token_hash = $1, email_verification_expires_at = $2
       WHERE id = $3`,
      [tokenHash, new Date(this.now().getTime() + VERIFICATION_TOKEN_TTL_MS), user.id],
    );
    await this.mailer.sendVerificationEmail(String(user.email), token);
  }

  async isEmailVerified(userId: number): Promise<boolean> {
    const rows = await this.db.query('SELECT id, email_verified_at FROM users WHERE id = $1 LIMIT 1', [
      userId,
    ]);
    return rows[0]?.email_verified_at != null;
  }

  /**
   * Emails a password reset link. Always resolves the same way whether or not
   * the email has an account, so it can't be used to discover accounts.
   * Asking again replaces any earlier link.
   */
  async requestPasswordReset(email: string): Promise<void> {
    email = email.trim().toLowerCase();
    const user = await this.findByEmail(email);
    if (!user) return;

    const { token, tokenHash } = createToken();
    await this.db.query(
      'UPDATE users SET password_reset_token_hash = $1, password_reset_expires_at = $2 WHERE id = $3',
      [tokenHash, new Date(this.now().getTime() + RESET_TOKEN_TTL_MS), user.id],
    );
    await this.mailer.sendPasswordResetEmail(String(user.email), token);
  }

  /** Sets a new password, given the token from the reset email. Each link works once. */
  async resetPassword(token: string, newPassword: string): Promise<User> {
    if (!newPassword) {
      throw new AuthError('Password is required');
    }

    const rows = await this.db.query(
      `SELECT id, email, email_verified_at, password_reset_expires_at FROM users
       WHERE password_reset_token_hash = $1 LIMIT 1`,
      [hashToken(token)],
    );
    const user = rows[0];
    if (!user || isExpired(user.password_reset_expires_at, this.now())) {
      throw new AuthError('This reset link is invalid or has expired');
    }

    // Following the emailed link proves the user owns the address.
    const verifiedAt = user.email_verified_at ?? this.now();
    await this.db.query(
      `UPDATE users SET password_hash = $1, password_reset_token_hash = $2,
       password_reset_expires_at = $3, email_verified_at = $4 WHERE id = $5`,
      [await hashPassword(newPassword), null, null, verifiedAt, user.id],
    );
    return { id: Number(user.id), email: String(user.email) };
  }

  private getDummyHash(): Promise<string> {
    this.dummyHash ??= hashPassword(randomBytes(16).toString('hex'));
    return this.dummyHash;
  }
}
