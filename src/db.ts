import { Pool } from 'pg';

const connectionString = process.env.DATABASE_URL;

if (!connectionString) {
  throw new Error('DATABASE_URL is required');
}

export const pool = new Pool({
  connectionString,
  max: 10,
  idleTimeoutMillis: 30_000,
  connectionTimeoutMillis: 5_000,
});

interface PgErrorLike {
  code?: string;
}

export function isPgErrorCode(err: unknown, code: string): boolean {
  return typeof err === 'object' && err !== null && (err as PgErrorLike).code === code;
}
