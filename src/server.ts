import 'dotenv/config';
import crypto from 'node:crypto';
import express, { type Request, type Response, type NextFunction } from 'express';
import helmet from 'helmet';
import cors from 'cors';
import cookieParser from 'cookie-parser';
import { rateLimit } from 'express-rate-limit';
import bcrypt from 'bcrypt';
import { z } from 'zod';
import { pool, isPgErrorCode } from './db.js';

type UserRole = 'user' | 'admin';

interface AuthUser {
  id: string;
  username: string;
  email: string;
  role: UserRole;
}

declare global {
  namespace Express {
    interface Request {
      user?: AuthUser;
    }
  }
}

const app = express();

const port = Number(process.env.PORT ?? 5050);
const corsOrigin = process.env.CORS_ORIGIN ?? 'http://localhost:5173';
const isProd = process.env.NODE_ENV === 'production';

const BCRYPT_COST = 12;
const SESSION_COOKIE_NAME = 'sid';
const SESSION_TTL_MS = 1000 * 60 * 60 * 24; // 24 hours

// Used for timing-safe dummy compares when a login email does not exist
const DUMMY_HASH = bcrypt.hashSync('dummy-password-for-timing', BCRYPT_COST);

function generateSessionToken(): string {
  return crypto.randomBytes(32).toString('hex');
}

function hashSessionToken(token: string): string {
  return crypto.createHash('sha256').update(token).digest('hex');
}

app.disable('x-powered-by');
app.use(helmet());
app.use(
  cors({
    origin: corsOrigin,
    credentials: true,
    methods: ['GET', 'POST'],
  })
);
app.use(express.json({ limit: '10kb' }));
app.use(cookieParser());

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

async function requireAuth(req: Request, res: Response, next: NextFunction) {
  const rawToken = req.cookies?.[SESSION_COOKIE_NAME];
  if (typeof rawToken !== 'string' || rawToken.length < 32) {
    res.status(401).json({ error: 'Authentication required.' });
    return;
  }

  try {
    const tokenHash = hashSessionToken(rawToken);
    const result = await pool.query<AuthUser>(
      `SELECT u.id, u.username, u.email, u.role
       FROM sessions s
       JOIN users u ON u.id = s.user_id
       WHERE s.token_hash = $1
         AND s.expires_at > NOW()
       LIMIT 1`,
      [tokenHash]
    );

    const user = result.rows[0];
    if (!user) {
      res.status(401).json({ error: 'Authentication required.' });
      return;
    }

    req.user = user;
    next();
  } catch (err: unknown) {
    console.error('Session lookup error:', err);
    res.status(500).json({ error: 'Unable to verify session.' });
  }
}

function requireRole(allowedRole: UserRole) {
  return (req: Request, res: Response, next: NextFunction) => {
    if (!req.user) {
      res.status(401).json({ error: 'Authentication required.' });
      return;
    }

    if (req.user.role !== allowedRole) {
      res.status(403).json({ error: 'Forbidden.' });
      return;
    }

    next();
  };
}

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
      role: UserRole;
      created_at: string;
    }>(
      `INSERT INTO users (username, email, password_hash)
       VALUES ($1, $2, $3)
       RETURNING id, username, email, role, created_at`,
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
    const result = await pool.query<AuthUser & { password_hash: string }>(
      `SELECT id, username, email, role, password_hash
       FROM users
       WHERE email = $1
       LIMIT 1`,
      [email]
    );

    const user = result.rows[0];
    const hashToCompare = user ? user.password_hash : DUMMY_HASH;
    const validPassword = await bcrypt.compare(parsed.data.password, hashToCompare);

    if (!user || !validPassword) {
      res.status(401).json({ error: 'Invalid credentials.' });
      return;
    }

    const rawToken = generateSessionToken();
    const tokenHash = hashSessionToken(rawToken);
    const expiresAt = new Date(Date.now() + SESSION_TTL_MS);

    await pool.query(
      `INSERT INTO sessions (user_id, token_hash, expires_at)
       VALUES ($1, $2, $3)`,
      [user.id, tokenHash, expiresAt]
    );

    res.cookie(SESSION_COOKIE_NAME, rawToken, {
      httpOnly: true,
      sameSite: 'lax',
      secure: isProd,
      expires: expiresAt,
      path: '/',
    });

    res.status(200).json({
      message: 'Authenticated',
      user: {
        id: user.id,
        username: user.username,
        email: user.email,
        role: user.role,
      },
    });
  } catch (err: unknown) {
    console.error('Login DB error:', err);
    res.status(500).json({ error: 'Unable to process login.' });
  }
});

app.post('/api/logout', async (req: Request, res: Response) => {
  const rawToken = req.cookies?.[SESSION_COOKIE_NAME];
  if (typeof rawToken === 'string' && rawToken.length > 0) {
    try {
      const tokenHash = hashSessionToken(rawToken);
      await pool.query(`DELETE FROM sessions WHERE token_hash = $1`, [tokenHash]);
    } catch (err: unknown) {
      console.error('Logout DB error:', err);
    }
  }

  res.clearCookie(SESSION_COOKIE_NAME, {
    httpOnly: true,
    sameSite: 'lax',
    secure: isProd,
    path: '/',
  });

  res.status(200).json({ message: 'Logged out.' });
});

app.get('/api/me', requireAuth, (req: Request, res: Response) => {
  res.status(200).json({ user: req.user });
});

app.get('/api/admin/check', requireAuth, requireRole('admin'), (req: Request, res: Response) => {
  res.status(200).json({ message: 'Admin access granted.', user: req.user });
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
