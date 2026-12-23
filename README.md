# secure-auth-ts

A security-hardened authentication service built in TypeScript and Express as a defensive refactor from the legacy `loginWithAuth` project.

## Comparison With loginWithAuth

- **Secrets management:** Moves credentials and configuration out of source files (like `backend/db.js`) into `.env` (ignored by Git), paired with `.env.example`.
- **Transport & browser headers:** Adds `helmet` for safer HTTP response headers, disables `X-Powered-By`, and enforces explicit `cors` origin restrictions with credentials support instead of permissive defaults.
- **Boundary validation:** Uses Zod schemas to reject malformed inputs with `400 Bad Request` and caps JSON payload size at `10kb`.
- **Credential hashing:** Uses `bcrypt` (cost factor 12) with a 72-byte password cap, timing-safe dummy comparison on unknown emails, and `bcrypt.compare` verification, returning generic `401 Unauthorized` responses on failed logins.
- **Rate limiting:** Applies `express-rate-limit` on auth routes to throttle repeated attempts with `429 Too Many Requests`.
- **Database persistence & SQLi defense:** Uses PostgreSQL via `pg.Pool` (`src/db.ts`), parameterized queries (`$1`, `$2`, `$3`), email normalization (`.toLowerCase()`), explicit column projections (never returning `password_hash`), and PostgreSQL `23505` unique-constraint handling mapped to `409 Conflict`.
- **Stateful sessions & RBAC:** Stores SHA-256 hashed session tokens in PostgreSQL (`sessions` table with expiration), issues `HttpOnly` / `SameSite=Lax` (`sid`) cookies, revokes sessions on logout, and enforces `requireAuth` and `requireRole('admin')` middleware.
- **Graceful shutdown & port isolation:** Binds strictly to `127.0.0.1` (`PORT=5050` via `.env`) and closes both the HTTP server and `pg.Pool` on `SIGINT`/`SIGTERM`.

## Quick Verification

- Type-check: `npx tsc --noEmit`
- Run dev server: `npx tsx src/server.ts`
- Run auth & RBAC integration test: `npm run test:auth` (optional `ADMIN_DATABASE_URL` to exercise DB admin promotion and cleanup)
- Endpoints:
  - `GET /health` -> `200`
  - `POST /api/signup` -> `201` / `400` / `409` / `429`
  - `POST /api/login` -> `200` (sets `HttpOnly` `sid` cookie) / `400` / `401` / `429`
  - `POST /api/logout` -> `200` (deletes session row & clears cookie)
  - `GET /api/me` -> `200` / `401`
  - `GET /api/admin/check` -> `200` / `401` / `403`

## Roadmap

- [x] **Phase 1:** TypeScript/ESM baseline, Helmet, CORS, rate limiting, Zod validation, `bcrypt` hashing
- [x] **Phase 2:** PostgreSQL persistence (`pg.Pool`), parameterized queries, `23505` error mapping
- [x] **Phase 3:** SHA-256 hashed session cookies (`HttpOnly`, `SameSite=Lax`), logout revocation, RBAC middleware, and `node:test` flow suite
