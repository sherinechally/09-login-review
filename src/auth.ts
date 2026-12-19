import { createHash } from 'node:crypto';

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

const EMAIL_PATTERN = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;

function hashPassword(password: string): string {
  return createHash('sha256').update(password).digest('hex');
}

export class AuthService {
  constructor(private readonly db: Database) {}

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
    if (existing) {
      throw new AuthError('An account with this email already exists');
    }

    const rows = await this.db.query(
      'INSERT INTO users (email, password_hash) VALUES ($1, $2) RETURNING id, email',
      [email, hashPassword(password)],
    );

    return { id: Number(rows[0].id), email: String(rows[0].email) };
  }

  async login(email: string, password: string): Promise<User> {
    email = email.trim().toLowerCase();
    const user = await this.findByEmail(email);
    if (!user) {
      throw new AuthError('No account found for this email');
    }

    if (hashPassword(password) !== user.password_hash) {
      throw new AuthError('Incorrect password');
    }

    return { id: Number(user.id), email: String(user.email) };
  }
}
