import type { Mailer } from './auth';

/** Records sent emails instead of sending them. */
export class FakeMailer implements Mailer {
  readonly sent: { kind: 'verification' | 'reset'; to: string; token: string }[] = [];

  async sendVerificationEmail(to: string, token: string): Promise<void> {
    this.sent.push({ kind: 'verification', to, token });
  }

  async sendPasswordResetEmail(to: string, token: string): Promise<void> {
    this.sent.push({ kind: 'reset', to, token });
  }

  /** The token from the most recent email of this kind. */
  lastToken(kind: 'verification' | 'reset'): string {
    const email = [...this.sent].reverse().find((e) => e.kind === kind);
    if (!email) throw new Error(`no ${kind} email was sent`);
    return email.token;
  }
}
