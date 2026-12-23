import 'dotenv/config';
import express, { type Request, type Response } from 'express';
import helmet from 'helmet';
import cors from 'cors';
import rateLimit from 'express-rate-limit';
import bcrypt from 'bcrypt';
import { z } from 'zod';
import { pool, isPgErrorCode } from './db.js';

const app = express();

const port = Number(process.env.PORT ?? 3001);
const corsOrigin = process.env.CORS_ORIGIN ?? 'http://127.0.0.1:5173';
const BCRYPT_COST = 12;

app.disable('x-powered-by');
app.use(helmet());
app.use(
  cors({
    origin: corsOrigin,
    methods: ['GET', 'POST'],
  })
);
app.use(express.json({ limit: '10kb' }));

const authLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 20,
  standardHeaders: true,
  legacyHeaders: false,
  message: { error: 'Too many requests. Try again later.' },
});

const signupSchema = z.object({
  username: z.string().trim().min(3).max(30),
  email: z.string().trim().email().max(254),
  password: z
    .string()
    .min(8)
    .max(128)
    .refine((val) => Buffer.byteLength(val, 'utf8') <= 72, {
      message: 'Password must be 72 bytes or fewer for bcrypt.',
    }),
});

const loginSchema = z.object({
  email: z.string().trim().email().max(254),
  password: z.string().min(1).max(128),
});

app.get('/health', (_req: Request, res: Response) => {
  res.status(200).json({ status: 'ok' });
});

app.post('/api/signup', authLimiter, async (req: Request, res: Response) => {
  const parsed = signupSchema.safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: 'Invalid signup payload.' });
    return;
  }

  const username = parsed.data.username;
  const email = parsed.data.email.toLowerCase();
  const passwordHash = await bcrypt.hash(parsed.data.password, BCRYPT_COST);

  try {
    const result = await pool.query<{
      id: string;
      username: string;
      email: string;
      created_at: string;
    }>(
      `INSERT INTO users (username, email, password_hash)
       VALUES ($1, $2, $3)
       RETURNING id, username, email, created_at`,
      [username, email, passwordHash]
    );

    res.status(201).json({ user: result.rows[0] });
  } catch (err: unknown) {
    if (isPgErrorCode(err, '23505')) {
      res.status(409).json({ error: 'An account with that email already exists.' });
      return;
    }

    console.error('Signup DB error:', err);
    res.status(500).json({ error: 'Unable to complete registration.' });
  }
});

app.post('/api/login', authLimiter, async (req: Request, res: Response) => {
  const parsed = loginSchema.safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: 'Invalid login payload.' });
    return;
  }

  const email = parsed.data.email.toLowerCase();

  try {
    const result = await pool.query<{
      id: string;
      username: string;
      email: string;
      password_hash: string;
    }>(
      `SELECT id, username, email, password_hash
       FROM users
       WHERE email = $1
       LIMIT 1`,
      [email]
    );

    const user = result.rows[0];
    if (!user) {
      res.status(401).json({ error: 'Invalid credentials.' });
      return;
    }

    const validPassword = await bcrypt.compare(parsed.data.password, user.password_hash);
    if (!validPassword) {
      res.status(401).json({ error: 'Invalid credentials.' });
      return;
    }

    res.status(200).json({
      user: {
        id: user.id,
        username: user.username,
        email: user.email,
      },
    });
  } catch (err: unknown) {
    console.error('Login DB error:', err);
    res.status(500).json({ error: 'Unable to process login.' });
  }
});

const server = app.listen(port, '127.0.0.1', () => {
  console.log(`secure-auth-ts listening on http://127.0.0.1:${port}`);
});

async function shutdown(signal: string) {
  console.log(`Received ${signal}, closing HTTP server and DB pool...`);
  server.close(async () => {
    await pool.end();
    process.exit(0);
  });
}

process.on('SIGINT', () => void shutdown('SIGINT'));
process.on('SIGTERM', () => void shutdown('SIGTERM'));
