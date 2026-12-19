import { createHash } from 'node:crypto';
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
});
