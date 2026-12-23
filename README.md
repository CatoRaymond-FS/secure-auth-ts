# secure-auth-ts

A security-hardened authentication service built in TypeScript and Express as a defensive refactor from the legacy `loginWithAuth` project.

## Comparison With loginWithAuth

- **Secrets management:** Moves credentials and configuration out of source files (like `backend/db.js`) into `.env` (ignored by Git), paired with `.env.example`.
- **Transport & browser headers:** Adds `helmet` for safer HTTP response headers, disables `X-Powered-By`, and enforces explicit `cors` origin restrictions instead of permissive defaults.
- **Boundary validation:** Uses Zod schemas to reject malformed inputs with `400 Bad Request` and caps JSON payload size at `10kb`.
- **Credential hashing:** Uses `bcrypt` (cost factor 12) with a 72-byte password cap and `bcrypt.compare` verification, returning generic `401 Unauthorized` responses on failed logins.
- **Rate limiting:** Applies `express-rate-limit` on auth routes to throttle repeated attempts with `429 Too Many Requests`.
- **Database persistence & SQLi defense:** Replaced the Phase 1 in-memory `Map` with PostgreSQL via `pg.Pool` (`src/db.ts`), parameterized queries (`$1`, `$2`, `$3`), email normalization (`.toLowerCase()`), explicit column projections (never returning `password_hash`), and PostgreSQL `23505` unique-constraint handling mapped to a generic `409 Conflict`.
- **Graceful shutdown & port isolation:** Binds strictly to `127.0.0.1` (`PORT=5050` via `.env`) and closes both the HTTP server and `pg.Pool` on `SIGINT`/`SIGTERM`.

## Quick Verification

- Type-check: `npx tsc --noEmit`
- Run dev server: `npx tsx src/server.ts`
- Endpoints:
  - `GET /health` -> `200`
  - `POST /api/signup` -> `201` / `400` / `409` / `429`
  - `POST /api/login` -> `200` / `400` / `401` / `429`

## Roadmap

- [x] **Phase 1:** TypeScript/ESM baseline, Helmet, CORS, rate limiting, Zod validation, `bcrypt` hashing
- [x] **Phase 2:** PostgreSQL persistence (`pg.Pool`), parameterized queries, `23505` error mapping
- [ ] **Phase 3:** Session management (HttpOnly cookies / JWTs), RBAC, and timing-safe login
