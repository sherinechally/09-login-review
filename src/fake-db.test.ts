import { describe, expect, it } from 'vitest';
import { FakeDatabase, UniqueViolationError } from './fake-db';

// The auth tests are only as good as this stand-in, so check that it fails loudly
// on SQL it does not understand instead of quietly returning nothing.
describe('FakeDatabase', () => {
  it('throws on an unsupported query', async () => {
    await expect(new FakeDatabase().query('DELETE FROM users')).rejects.toThrow(/unsupported query/);
  });

  it('throws on an unsupported UPDATE assignment', async () => {
    await expect(new FakeDatabase().query('UPDATE users SET a = a + 1 WHERE id = 1')).rejects.toThrow(
      /unsupported assignment/,
    );
  });

  it('enforces case-insensitive unique emails like the real index', async () => {
    const db = new FakeDatabase();
    const insert = 'INSERT INTO users (email, password_hash) VALUES ($1, $2) RETURNING id';
    await db.query(insert, ['ana@example.com', 'h']);
    await expect(db.query(insert, ['ANA@example.com', 'h'])).rejects.toBeInstanceOf(UniqueViolationError);
    expect(db.users).toHaveLength(1);
  });

  it('does not match NULL columns in WHERE lookups', async () => {
    const db = new FakeDatabase();
    db.users.push({ id: 1, email: 'a@example.com', password_hash: 'h', password_reset_token_hash: null });
    const rows = await db.query('SELECT id FROM users WHERE password_reset_token_hash = $1', [null]);
    expect(rows).toEqual([]);
  });
});
