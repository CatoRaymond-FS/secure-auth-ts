import assert from 'node:assert/strict';
import test from 'node:test';
import pg from 'pg';

const BASE_URL = process.env.AUTH_TEST_URL ?? 'http://127.0.0.1:5050';
const ADMIN_DB_URL = process.env.ADMIN_DATABASE_URL; // optional: postgresql://postgres:...@127.0.0.1:5432/secure_auth_db

function extractSidCookie(setCookieHeader: string | null): string | null {
  if (!setCookieHeader) return null;
  const match = setCookieHeader.match(/(?:^|,\s*)(sid=[^;]+)/);
  return match ? match[1] : null;
}

test('signup -> login cookie -> /me -> 403 admin -> logout -> 401', async () => {
  const suffix = `${Date.now()}-${Math.floor(Math.random() * 1e6)}`;
  const email = `smoke-${suffix}@example.com`;
  const password = 'StrongPassword123!';

  // 1. Signup
  const signupRes = await fetch(`${BASE_URL}/api/signup`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ username: `user_${suffix}`, email, password }),
  });
  assert.equal(signupRes.status, 201);
  const signupBody = (await signupRes.json()) as { user: { id: string; role: string } };
  assert.equal(signupBody.user.role, 'user');

  // 2. Duplicate signup -> 409
  const dupRes = await fetch(`${BASE_URL}/api/signup`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ username: `user_${suffix}`, email, password }),
  });
  assert.equal(dupRes.status, 409);

  // 3. Login -> 200 + HttpOnly Set-Cookie
  const loginRes = await fetch(`${BASE_URL}/api/login`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ email, password }),
  });
  assert.equal(loginRes.status, 200);
  const setCookie = loginRes.headers.get('set-cookie');
  assert.ok(setCookie, 'Expected Set-Cookie header');
  assert.match(setCookie, /HttpOnly/i);
  assert.match(setCookie, /SameSite=Lax/i);

  const cookieHeader = extractSidCookie(setCookie);
  assert.ok(cookieHeader, 'Expected sid cookie value');

  // 4. /api/me with cookie -> 200
  const meRes = await fetch(`${BASE_URL}/api/me`, {
    headers: { Cookie: cookieHeader },
  });
  assert.equal(meRes.status, 200);
  const meBody = (await meRes.json()) as { user: { email: string; role: string } };
  assert.equal(meBody.user.email, email);
  assert.equal(meBody.user.role, 'user');

  // 5. /api/admin/check as standard user -> 403
  const forbiddenRes = await fetch(`${BASE_URL}/api/admin/check`, {
    headers: { Cookie: cookieHeader },
  });
  assert.equal(forbiddenRes.status, 403);

  // 6. Optional DB-backed admin promotion check (if ADMIN_DATABASE_URL is set)
  if (ADMIN_DB_URL) {
    const pool = new pg.Pool({ connectionString: ADMIN_DB_URL });
    try {
      await pool.query(`UPDATE users SET role = 'admin' WHERE email = $1`, [email]);

      const adminLoginRes = await fetch(`${BASE_URL}/api/login`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ email, password }),
      });
      assert.equal(adminLoginRes.status, 200);
      const adminCookie = extractSidCookie(adminLoginRes.headers.get('set-cookie'));
      assert.ok(adminCookie);

      const adminCheckRes = await fetch(`${BASE_URL}/api/admin/check`, {
        headers: { Cookie: adminCookie },
      });
      assert.equal(adminCheckRes.status, 200);

      await fetch(`${BASE_URL}/api/logout`, {
        method: 'POST',
        headers: { Cookie: adminCookie },
      });
    } finally {
      await pool.query(`DELETE FROM users WHERE email = $1`, [email]);
      await pool.end();
    }
  }

  // 7. Logout revokes session -> subsequent /api/me is 401
  const logoutRes = await fetch(`${BASE_URL}/api/logout`, {
    method: 'POST',
    headers: { Cookie: cookieHeader },
  });
  assert.equal(logoutRes.status, 200);

  const afterLogoutRes = await fetch(`${BASE_URL}/api/me`, {
    headers: { Cookie: cookieHeader },
  });
  assert.equal(afterLogoutRes.status, 401);
});
