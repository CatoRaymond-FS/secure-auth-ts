# secure-auth-ts

A security-hardened authentication service built in TypeScript and Express as a defensive refactor from the legacy loginWithAuth project.

## Comparison With loginWithAuth

- Secrets management: Moves credentials and configuration out of source files (like backend/db.js) into .env (ignored by Git), paired with .env.example.
- Transport & browser headers: Adds helmet for safer HTTP response headers and explicit cors origin restrictions instead of permissive defaults.
- Boundary validation: Uses Zod schemas to reject malformed inputs with 400 Bad Request and caps JSON payload size at 10kb.
- Credential hashing: Uses bcrypt (cost factor 12) with a 72-byte password cap and bcrypt.compare verification, returning generic 401 Unauthorized responses on failed logins.
- Rate limiting: Applies express-rate-limit on auth routes to throttle repeated attempts with 429 Too Many Requests.
- Storage roadmap: Currently uses an in-memory Map for Phase 1 flow testing ahead of PostgreSQL persistence and parameterized queries.

## Quick Verification

- Type-check: npx tsc --noEmit
- Run dev server: npx tsx src/server.ts
