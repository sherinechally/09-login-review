import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import argon2 from 'argon2';
import { beforeEach, describe, expect, it } from 'vitest';
import { AuthError, AuthService } from './auth';
import { FakeDatabase, UniqueViolationError } from './fake-db';
import { FakeMailer } from './fake-mailer';

describe('AuthService', () => {
  let db: FakeDatabase;
  let mailer: FakeMailer;
  let auth: AuthService;
  let now: Date;

  beforeEach(() => {
    db = new FakeDatabase();
    mailer = new FakeMailer();
    now = new Date('2026-12-01T12:00:00Z');
    auth = new AuthService(db, mailer, { now: () => now });
  });

  const later = (ms: number) => {
    now = new Date(now.getTime() + ms);
  };
  const HOUR = 60 * 60 * 1000;

  it('signs up a new user', async () => {
    const user = await auth.signup('ana@example.com', 'correct horse battery staple');
    expect(user).toEqual({ id: 1, email: 'ana@example.com' });
  });

  it('does not store the plain-text password', async () => {
    await auth.signup('ana@example.com', 'correct horse battery staple');
    expect(db.users[0].password_hash).not.toContain('correct horse');
  });

  it('rejects an invalid email', async () => {
    await expect(auth.signup('not-an-email', 'secret123')).rejects.toBeInstanceOf(AuthError);
  });

  it('rejects a duplicate signup', async () => {
    await auth.signup('ana@example.com', 'secret123');
    await expect(auth.signup('ana@example.com', 'another-secret')).rejects.toBeInstanceOf(AuthError);
  });

  it('logs in with the right password', async () => {
    await auth.signup('ana@example.com', 'secret123');
    const user = await auth.login('ana@example.com', 'secret123');
    expect(user.email).toBe('ana@example.com');
  });

  it('rejects a wrong password', async () => {
    await auth.signup('ana@example.com', 'secret123');
    await expect(auth.login('ana@example.com', 'wrong')).rejects.toBeInstanceOf(AuthError);
  });

  it('rejects an unknown user', async () => {
    await expect(auth.login('nobody@example.com', 'secret123')).rejects.toBeInstanceOf(AuthError);
  });

  it('stores new passwords as Argon2id hashes', async () => {
    await auth.signup('ana@example.com', 'secret123');
    expect(db.users[0].password_hash).toMatch(/^\$argon2id\$/);
  });

  describe('existing users with legacy SHA-256 hashes', () => {
    const sha256 = (s: string) => createHash('sha256').update(s).digest('hex');

    beforeEach(() => {
      // Mixed-case email, as in fixtures/users-sample.json.
      db.users.push({ id: 100, email: 'Marta.Lopez@Example.com', password_hash: sha256('old-password') });
    });

    it('can still log in, and the hash is upgraded to Argon2id', async () => {
      const user = await auth.login('marta.lopez@example.com', 'old-password');
      expect(user.id).toBe(100);
      expect(db.users[0].password_hash).toMatch(/^\$argon2id\$/);

      // Logging in again works against the upgraded hash.
      await expect(auth.login('marta.lopez@example.com', 'old-password')).resolves.toEqual(user);
    });

    it('rejects a wrong password and leaves the hash untouched', async () => {
      await expect(auth.login('marta.lopez@example.com', 'wrong')).rejects.toBeInstanceOf(AuthError);
      expect(db.users[0].password_hash).toBe(sha256('old-password'));
    });
  });

  it('rejects a stored hash in an unknown format', async () => {
    db.users.push({ id: 200, email: 'odd@example.com', password_hash: 'not-a-hash' });
    await expect(auth.login('odd@example.com', 'anything')).rejects.toBeInstanceOf(AuthError);
  });

  it('gives the same error for an unknown email and a wrong password', async () => {
    await auth.signup('ana@example.com', 'secret123');
    const unknown = await auth.login('nobody@example.com', 'secret123').catch((e) => e);
    const wrong = await auth.login('ana@example.com', 'wrong').catch((e) => e);
    expect(unknown).toBeInstanceOf(AuthError);
    expect(unknown.message).toBe('Invalid email or password');
    expect(wrong.message).toBe(unknown.message);
  });

  describe('email verification', () => {
    it('sends a verification email on signup, and the account starts unverified', async () => {
      const user = await auth.signup('ana@example.com', 'secret123');
      expect(mailer.sent).toEqual([{ kind: 'verification', to: 'ana@example.com', token: expect.any(String) }]);
      expect(await auth.isEmailVerified(user.id)).toBe(false);
    });

    it('does not store the token itself', async () => {
      await auth.signup('ana@example.com', 'secret123');
      const token = mailer.lastToken('verification');
      expect(JSON.stringify(db.users)).not.toContain(token);
    });

    it('verifies the email with the emailed token', async () => {
      const user = await auth.signup('ana@example.com', 'secret123');
      await expect(auth.verifyEmail(mailer.lastToken('verification'))).resolves.toEqual(user);
      expect(await auth.isEmailVerified(user.id)).toBe(true);
    });

    it('lets unverified users log in', async () => {
      await auth.signup('ana@example.com', 'secret123');
      await expect(auth.login('ana@example.com', 'secret123')).resolves.toMatchObject({ email: 'ana@example.com' });
    });

    it('rejects a wrong, expired or already-used token', async () => {
      await auth.signup('ana@example.com', 'secret123');
      const token = mailer.lastToken('verification');
      await expect(auth.verifyEmail('made-up-token')).rejects.toBeInstanceOf(AuthError);

      later(25 * HOUR);
      await expect(auth.verifyEmail(token)).rejects.toBeInstanceOf(AuthError);

      await auth.resendVerificationEmail('ana@example.com');
      const fresh = mailer.lastToken('verification');
      await auth.verifyEmail(fresh);
      await expect(auth.verifyEmail(fresh)).rejects.toBeInstanceOf(AuthError);
    });

    it('resends only for existing, unverified accounts', async () => {
      await auth.resendVerificationEmail('nobody@example.com');
      expect(mailer.sent).toHaveLength(0);

      await auth.signup('ana@example.com', 'secret123');
      await auth.verifyEmail(mailer.lastToken('verification'));
      await auth.resendVerificationEmail('ana@example.com');
      expect(mailer.sent).toHaveLength(1);
    });

    it('still creates the account if the verification email fails to send', async () => {
      mailer.sendVerificationEmail = async () => {
        throw new Error('SMTP down');
      };
      await expect(auth.signup('ana@example.com', 'secret123')).resolves.toMatchObject({ email: 'ana@example.com' });
    });
  });

  describe('password reset', () => {
    beforeEach(async () => {
      await auth.signup('ana@example.com', 'old-password');
    });

    it('resets the password with the emailed token', async () => {
      await auth.requestPasswordReset('Ana@Example.com');
      await auth.resetPassword(mailer.lastToken('reset'), 'new-password');

      await expect(auth.login('ana@example.com', 'new-password')).resolves.toMatchObject({ email: 'ana@example.com' });
      await expect(auth.login('ana@example.com', 'old-password')).rejects.toBeInstanceOf(AuthError);
    });

    it('also marks the email as verified', async () => {
      await auth.requestPasswordReset('ana@example.com');
      const user = await auth.resetPassword(mailer.lastToken('reset'), 'new-password');
      expect(await auth.isEmailVerified(user.id)).toBe(true);
    });

    it('behaves the same for an unknown email, and sends nothing', async () => {
      await expect(auth.requestPasswordReset('nobody@example.com')).resolves.toBeUndefined();
      expect(mailer.sent.filter((e) => e.kind === 'reset')).toHaveLength(0);
    });

    it('works only once', async () => {
      await auth.requestPasswordReset('ana@example.com');
      const token = mailer.lastToken('reset');
      await auth.resetPassword(token, 'new-password');
      await expect(auth.resetPassword(token, 'another-password')).rejects.toBeInstanceOf(AuthError);
    });

    it('expires after an hour', async () => {
      await auth.requestPasswordReset('ana@example.com');
      later(61 * 60 * 1000);
      await expect(auth.resetPassword(mailer.lastToken('reset'), 'new-password')).rejects.toBeInstanceOf(AuthError);
    });

    it('invalidates an earlier link when a new one is requested', async () => {
      await auth.requestPasswordReset('ana@example.com');
      const first = mailer.lastToken('reset');
      await auth.requestPasswordReset('ana@example.com');
      await expect(auth.resetPassword(first, 'new-password')).rejects.toBeInstanceOf(AuthError);
      await expect(auth.resetPassword(mailer.lastToken('reset'), 'new-password')).resolves.toBeDefined();
    });

    it('requires a new password', async () => {
      await auth.requestPasswordReset('ana@example.com');
      await expect(auth.resetPassword(mailer.lastToken('reset'), '')).rejects.toBeInstanceOf(AuthError);
    });

    it('works for legacy SHA-256 accounts that never verified', async () => {
      const sha256 = (v: string) => createHash('sha256').update(v).digest('hex');
      db.users.push({ id: 300, email: 'k.tanaka@example.org', password_hash: sha256('forgotten') });
      await auth.requestPasswordReset('k.tanaka@example.org');
      await auth.resetPassword(mailer.lastToken('reset'), 'brand-new');
      await expect(auth.login('k.tanaka@example.org', 'brand-new')).resolves.toMatchObject({ id: 300 });
      expect(db.users.find((u) => u.id === 300)?.password_hash).toMatch(/^\$argon2id\$/);
      await expect(auth.login('k.tanaka@example.org', 'forgotten')).rejects.toBeInstanceOf(AuthError);
    });
  });

  describe('concurrent duplicate signups', () => {
    it('lets exactly one of two simultaneous signups win', async () => {
      const results = await Promise.allSettled([
        auth.signup('ana@example.com', 'first-password'),
        auth.signup('ana@example.com', 'second-password'),
      ]);

      const won = results.filter((r) => r.status === 'fulfilled');
      const lost = results.filter((r): r is PromiseRejectedResult => r.status === 'rejected');
      expect(won).toHaveLength(1);
      expect(lost).toHaveLength(1);
      expect(lost[0].reason).toBeInstanceOf(AuthError);
      expect(lost[0].reason.message).toBe('An account with this email already exists');
      expect(db.users).toHaveLength(1);
      // Both passed the findByEmail check and reached the INSERT: the index caught it.
      expect(db.log.filter((q) => q.sql.includes('INSERT'))).toHaveLength(2);
    });

    it('treats emails that differ only in case as the same account', async () => {
      const results = await Promise.allSettled([
        auth.signup('Ana@Example.com', 'first-password'),
        auth.signup('ana@example.com', 'second-password'),
      ]);
      expect(results.filter((r) => r.status === 'fulfilled')).toHaveLength(1);
      expect(db.users).toHaveLength(1);
    });

    it('only the winner gets a verification email', async () => {
      await Promise.allSettled([
        auth.signup('ana@example.com', 'first-password'),
        auth.signup('ana@example.com', 'second-password'),
      ]);
      expect(mailer.sent).toHaveLength(1);
    });

    it('maps a unique violation on insert to the duplicate-account error', async () => {
      const query = db.query.bind(db);
      db.query = async (sql, params) => {
        if (sql.includes('INSERT')) throw new UniqueViolationError('users_email_lower_unique');
        return query(sql, params);
      };
      await expect(auth.signup('ana@example.com', 'secret123')).rejects.toThrow(
        new AuthError('An account with this email already exists'),
      );
    });

    it('does not hide other database errors', async () => {
      const query = db.query.bind(db);
      db.query = async (sql, params) => {
        if (sql.includes('INSERT')) throw new Error('connection reset');
        return query(sql, params);
      };
      const err = await auth.signup('ana@example.com', 'secret123').catch((e) => e);
      expect(err).not.toBeInstanceOf(AuthError);
      expect(err.message).toBe('connection reset');
    });
  });

  describe('signup input', () => {
    it.each(['', 'ana', 'ana@', '@example.com', 'ana@example', 'ana @example.com', 'ana@exa mple.com', 'ana@@example.com'])(
      'rejects the malformed email %j',
      async (email) => {
        await expect(auth.signup(email, 'secret123')).rejects.toThrow(new AuthError('Invalid email address'));
        expect(db.users).toHaveLength(0);
      },
    );

    it('rejects an empty password', async () => {
      await expect(auth.signup('ana@example.com', '')).rejects.toThrow(new AuthError('Password is required'));
      expect(db.users).toHaveLength(0);
      expect(mailer.sent).toHaveLength(0);
    });

    it('trims and lowercases the email before storing it', async () => {
      const user = await auth.signup('  Ana@Example.COM ', 'secret123');
      expect(user.email).toBe('ana@example.com');
      expect(db.users[0].email).toBe('ana@example.com');
      expect(mailer.sent[0].to).toBe('ana@example.com');
    });

    it('rejects a later signup for the same email in different case or with spaces', async () => {
      await auth.signup('ana@example.com', 'secret123');
      await expect(auth.signup(' ANA@example.com ', 'other')).rejects.toThrow(
        new AuthError('An account with this email already exists'),
      );
      expect(db.users).toHaveLength(1);
    });

    it('gives each account its own salted hash, even for the same password', async () => {
      await auth.signup('ana@example.com', 'same-password');
      await auth.signup('ben@example.com', 'same-password');
      expect(db.users[0].password_hash).not.toBe(db.users[1].password_hash);
    });
  });

  describe('login input', () => {
    it('ignores case and surrounding spaces in the email', async () => {
      await auth.signup('ana@example.com', 'secret123');
      await expect(auth.login('  ANA@Example.com ', 'secret123')).resolves.toMatchObject({ email: 'ana@example.com' });
    });

    it('treats the password as case-sensitive', async () => {
      await auth.signup('ana@example.com', 'secret123');
      await expect(auth.login('ana@example.com', 'SECRET123')).rejects.toThrow(new AuthError('Invalid email or password'));
    });

    it('rejects an empty password', async () => {
      await auth.signup('ana@example.com', 'secret123');
      await expect(auth.login('ana@example.com', '')).rejects.toBeInstanceOf(AuthError);
    });
  });

  describe('Argon2 hash upgrades', () => {
    const seed = (password_hash: string) => db.users.push({ id: 400, email: 'olga@example.com', password_hash });

    it('upgrades an Argon2i hash to Argon2id on login', async () => {
      seed(await argon2.hash('pw', { type: argon2.argon2i }));
      await auth.login('olga@example.com', 'pw');
      expect(db.users[0].password_hash).toMatch(/^\$argon2id\$/);
    });

    it('upgrades an Argon2id hash made with weaker settings', async () => {
      const weak = await argon2.hash('pw', { type: argon2.argon2id, timeCost: 1, memoryCost: 8192 });
      seed(weak);
      await auth.login('olga@example.com', 'pw');
      expect(db.users[0].password_hash).not.toBe(weak);
      expect(argon2.needsRehash(String(db.users[0].password_hash))).toBe(false);
    });

    it('leaves a current Argon2id hash alone', async () => {
      await auth.signup('ana@example.com', 'secret123');
      const before = db.users[0].password_hash;
      await auth.login('ana@example.com', 'secret123');
      expect(db.users[0].password_hash).toBe(before);
      expect(db.log.some((q) => q.sql.startsWith('UPDATE users SET password_hash'))).toBe(false);
    });

    it('rejects a corrupted Argon2 hash instead of crashing', async () => {
      seed('$argon2id$v=19$garbage');
      await expect(auth.login('olga@example.com', 'pw')).rejects.toThrow(new AuthError('Invalid email or password'));
    });

    it('still logs the user in if saving the upgraded hash fails', async () => {
      const sha256 = (v: string) => createHash('sha256').update(v).digest('hex');
      seed(sha256('pw'));
      const query = db.query.bind(db);
      db.query = async (sql, params) => {
        if (sql.startsWith('UPDATE users SET password_hash')) throw new Error('db write failed');
        return query(sql, params);
      };
      await expect(auth.login('olga@example.com', 'pw')).resolves.toMatchObject({ id: 400 });
      expect(db.users[0].password_hash).toBe(sha256('pw'));
    });
  });

  describe('token edge cases', () => {
    it('accepts a verification link just before it expires', async () => {
      await auth.signup('ana@example.com', 'secret123');
      later(23 * HOUR + 59 * 60 * 1000);
      await expect(auth.verifyEmail(mailer.lastToken('verification'))).resolves.toMatchObject({ email: 'ana@example.com' });
    });

    it('accepts a reset link just before it expires', async () => {
      await auth.signup('ana@example.com', 'secret123');
      await auth.requestPasswordReset('ana@example.com');
      later(59 * 60 * 1000);
      await expect(auth.resetPassword(mailer.lastToken('reset'), 'new-password')).resolves.toBeDefined();
    });

    it('invalidates the old verification link when a new one is sent', async () => {
      await auth.signup('ana@example.com', 'secret123');
      const first = mailer.lastToken('verification');
      await auth.resendVerificationEmail(' ANA@example.com ');
      await expect(auth.verifyEmail(first)).rejects.toBeInstanceOf(AuthError);
      await expect(auth.verifyEmail(mailer.lastToken('verification'))).resolves.toBeDefined();
    });

    it('does not accept a verification token as a reset token, or the reverse', async () => {
      await auth.signup('ana@example.com', 'secret123');
      await auth.requestPasswordReset('ana@example.com');
      await expect(auth.resetPassword(mailer.lastToken('verification'), 'new-password')).rejects.toBeInstanceOf(AuthError);
      await expect(auth.verifyEmail(mailer.lastToken('reset'))).rejects.toBeInstanceOf(AuthError);
    });

    it("only changes the password of the account the link was sent to", async () => {
      await auth.signup('ana@example.com', 'ana-password');
      await auth.signup('ben@example.com', 'ben-password');
      await auth.requestPasswordReset('ana@example.com');
      await auth.resetPassword(mailer.lastToken('reset'), 'new-password');
      await expect(auth.login('ben@example.com', 'ben-password')).resolves.toMatchObject({ email: 'ben@example.com' });
    });

    it('keeps the original verification time when an already-verified user resets', async () => {
      const user = await auth.signup('ana@example.com', 'secret123');
      await auth.verifyEmail(mailer.lastToken('verification'));
      const verifiedAt = db.users[0].email_verified_at;
      later(2 * HOUR);
      await auth.requestPasswordReset('ana@example.com');
      await auth.resetPassword(mailer.lastToken('reset'), 'new-password');
      expect(db.users[0].email_verified_at).toEqual(verifiedAt);
      expect(await auth.isEmailVerified(user.id)).toBe(true);
    });

    it('reports an unknown user id as not verified', async () => {
      expect(await auth.isEmailVerified(9999)).toBe(false);
    });

    it('surfaces a failure to send the reset email, so the user can retry', async () => {
      await auth.signup('ana@example.com', 'secret123');
      mailer.sendPasswordResetEmail = async () => {
        throw new Error('SMTP down');
      };
      await expect(auth.requestPasswordReset('ana@example.com')).rejects.toThrow('SMTP down');
    });
  });

  describe('duplicate-error mapping', () => {
    it('does not report a unique violation on some other index as a duplicate email', async () => {
      const query = db.query.bind(db);
      db.query = async (sql, params) => {
        if (sql.includes('INSERT')) throw new UniqueViolationError('users_email_verification_token_hash_idx');
        return query(sql, params);
      };
      const err = await auth.signup('ana@example.com', 'secret123').catch((e) => e);
      expect(err).not.toBeInstanceOf(AuthError);
      expect(err).toBeInstanceOf(UniqueViolationError);
    });
  });

  describe('existing production rows (fixtures/users-sample.json)', () => {
    type FixtureRow = { id: number; email: string; password_hash: string; created_at: string };
    const fixtures: FixtureRow[] = JSON.parse(
      readFileSync(new URL('../fixtures/users-sample.json', import.meta.url), 'utf8'),
    );

    beforeEach(() => {
      for (const row of fixtures) db.users.push({ ...row });
    });

    it('all sample rows hold legacy SHA-256 hashes that login understands', () => {
      for (const row of fixtures) expect(row.password_hash).toMatch(/^[0-9a-f]{64}$/);
    });

    it.each(fixtures.map((r) => r.email))('finds %s by its lowercase email', async (email) => {
      // The real passwords are unknown, so a wrong one must fail cleanly (not as "unknown user").
      const lookups = db.log.length;
      await expect(auth.login(email.toLowerCase(), 'not-the-password')).rejects.toBeInstanceOf(AuthError);
      const select = db.log.slice(lookups).find((q) => q.sql.startsWith('SELECT'));
      expect(select).toBeDefined();
      const row = db.users.find((u) => u.email.toLowerCase() === email.toLowerCase());
      expect(row?.password_hash).toBe(fixtures.find((f) => f.email === email)?.password_hash);
    });

    it('blocks new signups that reuse a sample email in any case', async () => {
      await expect(auth.signup('marta.lopez@example.com', 'secret123')).rejects.toThrow(
        new AuthError('An account with this email already exists'),
      );
      await expect(auth.signup('olga.ivanova@example.com', 'secret123')).rejects.toBeInstanceOf(AuthError);
    });

    it('lets a sample user reset a forgotten password and log in', async () => {
      await auth.requestPasswordReset('OLGA.IVANOVA@example.com');
      expect(mailer.sent).toEqual([{ kind: 'reset', to: 'OLGA.IVANOVA@EXAMPLE.COM', token: expect.any(String) }]);
      await auth.resetPassword(mailer.lastToken('reset'), 'brand-new');
      await expect(auth.login('olga.ivanova@example.com', 'brand-new')).resolves.toMatchObject({ id: 4 });
    });
  });

  it('works with the real clock when none is given', async () => {
    const realAuth = new AuthService(db, mailer);
    await realAuth.signup('ana@example.com', 'secret123');
    await expect(realAuth.verifyEmail(mailer.lastToken('verification'))).resolves.toMatchObject({ email: 'ana@example.com' });
  });
});
