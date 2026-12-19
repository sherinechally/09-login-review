import type { Database, Row } from './auth';

/** Shaped like the error node-postgres throws for a unique violation. */
export class UniqueViolationError extends Error {
  readonly code = '23505';
  constructor(readonly constraint: string) {
    super(`duplicate key value violates unique constraint "${constraint}"`);
  }
}

interface UserRecord {
  id: number;
  email: string;
  password_hash: string;
  [column: string]: unknown;
}

/**
 * Minimal in-memory stand-in for the users table. Supports the statement
 * shapes used by the auth module:
 *   SELECT <cols> FROM users WHERE <col> = <value> [LIMIT n]
 *   SELECT <cols> FROM users WHERE LOWER(email) = LOWER(<value>) [LIMIT n]
 *   INSERT INTO users (<cols>) VALUES (<values>) RETURNING <cols>
 *   UPDATE users SET <col> = <value>[, <col> = <value> ...] WHERE id = <value>
 * where <value> is either a '$n' placeholder or a single-quoted literal.
 */
export class FakeDatabase implements Database {
  readonly users: UserRecord[] = [];
  readonly log: { sql: string; params: unknown[] }[] = [];
  private nextId = 1;

  async query(sql: string, params: unknown[] = []): Promise<Row[]> {
    this.log.push({ sql, params });
    const text = sql.trim().replace(/\s+/g, ' ');

    const select = text.match(
      /^SELECT (.+) FROM users WHERE (?:(\w+) = (\$\d+|'[^']*')|LOWER\(email\) = LOWER\((\$\d+|'[^']*')\))(?: LIMIT (\d+))?$/i,
    );
    if (select) {
      const [, cols, col, exactRaw, lowerRaw, limit] = select;
      const matches = col
        ? this.users.filter((u) => u[col] != null && u[col] === this.resolve(exactRaw, params))
        : this.users.filter(
            (u) => u.email.toLowerCase() === String(this.resolve(lowerRaw, params)).toLowerCase(),
          );
      return matches.slice(0, limit ? Number(limit) : undefined).map((u) => this.pick(u, cols));
    }

    const insert = text.match(/^INSERT INTO users \((.+)\) VALUES \((.+)\) RETURNING (.+)$/i);
    if (insert) {
      const [, cols, values, returning] = insert;
      const names = cols.split(',').map((c) => c.trim());
      const raws = values.split(',').map((v) => v.trim());
      const record: UserRecord = { id: 0, email: '', password_hash: '' };
      names.forEach((name, i) => {
        record[name] = this.resolve(raws[i], params);
      });
      // Mirror the unique index on LOWER(email) from migrations/002_unique_email.sql.
      const email = String(record.email).toLowerCase();
      if (this.users.some((u) => String(u.email).toLowerCase() === email)) {
        throw new UniqueViolationError('users_email_lower_unique');
      }
      record.id = this.nextId++;
      this.users.push(record);
      return [this.pick(record, returning)];
    }

    const update = text.match(/^UPDATE users SET (.+) WHERE id = (\$\d+|\d+)$/i);
    if (update) {
      const [, assignments, rawId] = update;
      const id = Number(rawId.startsWith('$') ? this.resolve(rawId, params) : rawId);
      const changes = assignments.split(',').map((a) => {
        const m = a.trim().match(/^(\w+) = (\$\d+|'[^']*')$/);
        if (!m) throw new Error(`FakeDatabase: unsupported assignment: ${a}`);
        return [m[1], this.resolve(m[2], params)] as const;
      });
      for (const u of this.users.filter((r) => r.id === id)) {
        for (const [col, value] of changes) u[col] = value;
      }
      return [];
    }

    throw new Error(`FakeDatabase: unsupported query: ${sql}`);
  }

  private resolve(raw: string, params: unknown[]): unknown {
    if (raw.startsWith('$')) return params[Number(raw.slice(1)) - 1];
    return raw.slice(1, -1);
  }

  private pick(record: UserRecord, cols: string): Row {
    if (cols.trim() === '*') return { ...record };
    const row: Row = {};
    for (const col of cols.split(',').map((c) => c.trim())) row[col] = record[col];
    return row;
  }
}
