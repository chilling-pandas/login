# Secure Login System (Express + React + SQLite)

Implements PBKDF2-SHA512 password hashing, hashed account PINs, server-side sessions, account lockout, brute-force rate limiting, and password reset tokens. Backend is Express + SQLite; frontend is Vite + React.

## Stack
- Node/Express, Helmet, rate limiting
- SQLite (via better-sqlite3)
- PBKDF2-SHA512 (120k iterations), salted per user
- Separate hashed PIN credential per user
- Server-stored session tokens (SHA-256 hash, 24h expiry)
- React client with basic flows (register, login, reset)

## Setup
1) Install dependencies
```bash
cd server && npm install
cd ../client && npm install
```

If the server fails with a `better-sqlite3` native module error after upgrading Node, rebuild it:
```bash
cd server && npm rebuild better-sqlite3
```

2) Configure environment (optional)
```bash
cd server
cp .env.example .env
```

3) Run backend
```bash
cd server
npm run dev  # or npm start
# listens on http://localhost:4000
```

4) Run frontend
```bash
cd client
npm run dev
# Vite serves at http://localhost:5173 (proxy to /api)
```

Environment:
- `PORT` (default 4000)
- `CLIENT_ORIGIN` (default `http://localhost:5173`; comma-separated for multiple origins)
- `NODE_ENV` (`production` hides reset tokens in API responses)
- `EXPOSE_RESET_TOKEN` (`true` forces demo reset tokens in responses; use only for local demos)

Data:
- SQLite DB at `server/data/auth.db` created on first run.

## API (summary)
- `GET /api/health` — health check
- `GET /api/session` — validate Bearer session token
- `POST /api/logout` — revoke current session (Bearer token required)
- `POST /api/register` `{ email, username, password, pin }` — password must be 8+ chars with upper, lower, number, symbol; PIN must be 4 to 6 digits.
- `POST /api/login` `{ username, password }` (email also accepted) — returns `sessionToken`.
- `POST /api/login/pin` `{ username, pin }` (email also accepted) — quick login path after account setup.
- `POST /api/pin/set` `{ currentPassword, pin }` (Bearer token required) — set or rotate PIN for an existing account; rejects the current or previously cleared PIN.
- `POST /api/password/change` `{ currentPassword, newPassword }` (Bearer token required) — changes password, invalidates sessions, and clears PIN.
- `POST /api/password-reset/request` `{ email }` — issues a reset token (only returned when `EXPOSE_RESET_TOKEN=true` or not in production).
- `POST /api/password-reset/confirm` `{ token, newPassword }` — same password strength rules; invalidates existing sessions.

## Notes
- Lockout state, sessions, reset tokens, PIN credentials, and PIN history are stored server-side in SQLite.
- Reset tokens and session tokens are stored hashed (SHA-256); passwords and PINs use PBKDF2-SHA512.
- **Security rule**: whenever the password changes (reset or authenticated change), the server archives the old PIN hash, clears the active PIN, and rejects reusing that old PIN later.
- SQLite foreign keys are enabled (`PRAGMA foreign_keys=ON`) so session rows are cleaned automatically on user deletion.
- A lightweight `security_events` table logs important auth events (register/login/reset/password change/PIN updates).
- Replace demo reset-token delivery with email in production and keep `EXPOSE_RESET_TOKEN` unset/false.
