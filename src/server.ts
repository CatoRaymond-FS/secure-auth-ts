// --- Imports ---
// Load environment variables from .env before reading process.env
import dotenv from 'dotenv';
dotenv.config();

import express from 'express';
import type { Request, Response } from 'express';
import helmet from 'helmet';
import cors from 'cors';
import rateLimit from 'express-rate-limit';
import bcrypt from 'bcrypt';
import { z } from 'zod';

// --- Configuration & Constants ---
const app = express();
const PORT = Number(process.env.PORT) || 5050;
const CORS_ORIGIN = process.env.CORS_ORIGIN || 'http://localhost:5173';
// Work factor 12 (2^12 iterations): slows password guessing while keeping login responsive
const SALT_ROUNDS = 12;

// Temporary in-memory store for Phase 1 before moving to PostgreSQL
interface StoredUser {
  username: string;
  email: string;
  passwordHash: string;
}
const usersByEmail = new Map<string, StoredUser>();

// --- Middleware ---
// Sets safer HTTP response headers and removes X-Powered-By
app.use(helmet());

// Restricts cross-origin browser requests to the configured frontend origin
app.use(cors({ origin: CORS_ORIGIN }));

// Parses JSON bodies and caps request size at 10 KB to prevent oversized-payload abuse
app.use(express.json({ limit: '10kb' }));

// Rate limiter middleware: caps requests per IP within a 15-minute window
const authLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 5,
  standardHeaders: true,
  legacyHeaders: false,
  message: { error: 'Too many authentication attempts. Try again later.' },
});

// --- Validation Schemas (Zod) ---
// Validates incoming signup fields before touching user state or bcrypt
const signupSchema = z.object({
  username: z.string().trim().min(3).max(30),
  email: z.string().trim().email().max(254),
  // 72-byte ceiling aligns with bcrypt's byte limit and prevents huge-string CPU waste
  password: z.string().min(10).max(72),
});

// Validates incoming login fields before running bcrypt.compare
const loginSchema = z.object({
  email: z.string().trim().email().max(254),
  password: z.string().min(1).max(72),
});

// --- Routes ---
// Health check route to confirm the server is alive
app.get('/health', (_req: Request, res: Response) => {
  res.status(200).json({ status: 'ok' });
});

// Signup route: rate-limited, Zod-validated, and stores a salted bcrypt hash
app.post('/api/signup', authLimiter, async (req: Request, res: Response) => {
  const parsed = signupSchema.safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({
      error: 'Invalid input',
      details: parsed.error.issues.map((i) => ({ path: i.path.join('.'), message: i.message })),
    });
    return;
  }

  const normalizedEmail = parsed.data.email.toLowerCase();
  if (usersByEmail.has(normalizedEmail)) {
    // Generic message avoids revealing whether an email is already registered
    res.status(409).json({ error: 'Unable to complete registration' });
    return;
  }

  const passwordHash = await bcrypt.hash(parsed.data.password, SALT_ROUNDS);
  usersByEmail.set(normalizedEmail, {
    username: parsed.data.username,
    email: normalizedEmail,
    passwordHash,
  });

  res.status(201).json({
    message: 'User created',
    user: { username: parsed.data.username, email: normalizedEmail },
  });
});

// Login route: rate-limited first, then Zod-validated and verified via bcrypt.compare
app.post('/api/login', authLimiter, async (req: Request, res: Response) => {
  const parsed = loginSchema.safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: 'Invalid input' });
    return;
  }

  const normalizedEmail = parsed.data.email.toLowerCase();
  const user = usersByEmail.get(normalizedEmail);
  const passwordOk = user ? await bcrypt.compare(parsed.data.password, user.passwordHash) : false;

  if (!user || !passwordOk) {
    // Generic 401 prevents account/password oracle behavior
    res.status(401).json({ error: 'Invalid credentials' });
    return;
  }

  res.status(200).json({
    message: 'Authenticated',
    user: { username: user.username, email: user.email },
  });
});

// --- Server Startup ---
// Bind to 127.0.0.1 so local testing stays on loopback
app.listen(PORT, '127.0.0.1', () => {
  console.log(`secure-auth-ts listening on http://127.0.0.1:${PORT}`);
});
