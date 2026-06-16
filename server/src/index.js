import 'dotenv/config';
import express from 'express';
import cors from 'cors';
import helmet from 'helmet';
import morgan from 'morgan';
import rateLimit from 'express-rate-limit';
import {
  clearFailures,
  createSession,
  createUser,
  deleteSessionByTokenHash,
  getSessionByTokenHash,
  getPinHistoryByUserId,
  getUserByEmail,
  getUserByUsername,
  getUserByResetTokenHash,
  logSecurityEvent,
  setLockState,
  setResetToken,
  updatePinRecord,
  updatePasswordRecord
} from './db.js';
import {
  createResetToken,
  createSessionToken,
  hashPin,
  hashPassword,
  hashToken,
  verifyPassword,
  verifyPin
} from './security.js';
import crypto from 'crypto';
import path from 'path';
import { fileURLToPath } from 'url';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const app = express();
app.set('trust proxy', 1);
const PORT = process.env.PORT || 4000;
const CLIENT_ORIGIN = process.env.CLIENT_ORIGIN || 'http://localhost:5173';
const EXPOSE_RESET_TOKEN =
  process.env.EXPOSE_RESET_TOKEN === 'true' || process.env.NODE_ENV !== 'production';

const MAX_FAILED_ATTEMPTS = 5;
const LOCKOUT_MINUTES = 15;
const RESET_TOKEN_MINUTES = 60;
const SESSION_HOURS = 24;
const MIN_PASSWORD_LENGTH = 8;

app.use(helmet());
const allowedOrigins = CLIENT_ORIGIN.split(',').map((o) => o.trim()).filter(Boolean);
const allowAllOrigins = allowedOrigins.length === 1 && allowedOrigins[0] === '*';
app.use(
  cors({
    origin: allowAllOrigins ? true : allowedOrigins,
    credentials: !allowAllOrigins
  })
);
app.use(express.json({ limit: '16kb' }));
app.use(morgan('dev'));

const registerLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 30,
  standardHeaders: true,
  legacyHeaders: false,
  message: { error: 'Too many registrations from this IP, try again later.' }
});

const loginLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 20,
  standardHeaders: true,
  legacyHeaders: false,
  message: { error: 'Too many login attempts, try again later.' }
});

const resetLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 10,
  standardHeaders: true,
  legacyHeaders: false,
  message: { error: 'Too many reset attempts, try again later.' }
});

const accountChangeLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 15,
  standardHeaders: true,
  legacyHeaders: false,
  message: { error: 'Too many account security changes. Try again later.' }
});

app.get('/api/health', (_req, res) => {
  res.json({ status: 'ok' });
});

app.get('/api/session', requireAuth, (req, res) => {
  res.json({ user: req.user });
});

app.post('/api/logout', requireAuth, (req, res) => {
  deleteSessionByTokenHash(req.sessionTokenHash);
  logSecurityEvent(req.user.id, 'logout');
  res.json({ message: 'Logged out.' });
});

app.post('/api/register', registerLimiter, (req, res) => {
  const email = normalizeEmail(req.body?.email);
  const username = normalizeUsername(req.body?.username);
  const password = req.body?.password;
  const pin = normalizePin(req.body?.pin);

  if (!email || !username || !password || !pin) {
    return res.status(400).json({ error: 'Email, username, password, and PIN required.' });
  }

  const emailError = validateEmail(email);
  if (emailError) {
    return res.status(400).json({ error: emailError });
  }
  const usernameError = validateUsername(username);
  if (usernameError) {
    return res.status(400).json({ error: usernameError });
  }

  const passwordError = validatePassword(password);
  if (passwordError) {
    return res.status(400).json({ error: passwordError });
  }
  const pinError = validatePin(pin);
  if (pinError) {
    return res.status(400).json({ error: pinError });
  }
  const existing = getUserByEmail(email);
  const existingUsername = getUserByUsername(username);
  if (existing) {
    return res.status(409).json({ error: 'Email already registered.' });
  }
  if (existingUsername) {
    return res.status(409).json({ error: 'Username already taken.' });
  }

  const { hash, salt, iterations } = hashPassword(password);
  const { hash: pinHash, salt: pinSalt, iterations: pinIterations } = hashPin(pin);
  try {
    createUser({
      email,
      username,
      password_hash: hash,
      salt,
      iterations,
      pin_hash: pinHash,
      pin_salt: pinSalt,
      pin_iterations: pinIterations
    });
    logSecurityEvent(null, 'register_success', { email, username });
    return res.status(201).json({ message: 'User registered.' });
  } catch (err) {
    console.error('Registration failed:', err);
    return res.status(500).json({ error: 'Registration failed.' });
  }
});

app.post('/api/login', loginLimiter, (req, res) => {
  const email = normalizeEmail(req.body?.email);
  const username = normalizeUsername(req.body?.username);
  const password = req.body?.password;

  if ((!email && !username) || !password) {
    return res.status(400).json({ error: 'Username or email and password required.' });
  }

  const user = username ? getUserByUsername(username) : getUserByEmail(email);
  if (!user) {
    return res.status(401).json({ error: 'Invalid credentials.' });
  }

  const lockError = checkAccountLock(user);
  if (lockError) {
    return res.status(423).json({ error: lockError });
  }

  const valid = verifyPassword(password, user.password_hash, user.salt, user.iterations);
  if (!valid) {
    logSecurityEvent(user.id, 'login_password_failed');
    return sendFailedAuth(res, user);
  }

  logSecurityEvent(user.id, 'login_password_success');
  return respondSuccessfulAuth(res, user);
});

app.post('/api/login/pin', loginLimiter, (req, res) => {
  const email = normalizeEmail(req.body?.email);
  const username = normalizeUsername(req.body?.username);
  const pin = normalizePin(req.body?.pin);

  if ((!email && !username) || !pin) {
    return res.status(400).json({ error: 'Username or email and PIN required.' });
  }

  const pinError = validatePin(pin);
  if (pinError) {
    return res.status(400).json({ error: pinError });
  }

  const user = username ? getUserByUsername(username) : getUserByEmail(email);
  if (!user) {
    return res.status(401).json({ error: 'Invalid credentials.' });
  }

  const lockError = checkAccountLock(user);
  if (lockError) {
    return res.status(423).json({ error: lockError });
  }

  const hasPin = Boolean(user.pin_hash && user.pin_salt && user.pin_iterations);
  if (!hasPin) {
    return res.status(400).json({ error: 'PIN is not configured for this account.' });
  }

  const valid = verifyPin(pin, user.pin_hash, user.pin_salt, user.pin_iterations);
  if (!valid) {
    logSecurityEvent(user.id, 'login_pin_failed');
    return sendFailedAuth(res, user);
  }

  logSecurityEvent(user.id, 'login_pin_success');
  return respondSuccessfulAuth(res, user, 'PIN login successful.');
});

app.post('/api/pin/set', accountChangeLimiter, requireAuth, (req, res) => {
  const currentPassword = req.body?.currentPassword;
  const pin = normalizePin(req.body?.pin);
  if (!currentPassword || !pin) {
    return res.status(400).json({ error: 'Current password and PIN required.' });
  }

  const pinError = validatePin(pin);
  if (pinError) {
    return res.status(400).json({ error: pinError });
  }

  const user = getUserByUsername(req.user.username);
  if (!user) {
    return res.status(401).json({ error: 'Authentication required.' });
  }

  const validPassword = verifyPassword(currentPassword, user.password_hash, user.salt, user.iterations);
  if (!validPassword) {
    logSecurityEvent(user.id, 'pin_set_failed_bad_password');
    return res.status(401).json({ error: 'Current password is incorrect.' });
  }

  if (isReusedPin(user.id, pin, user)) {
    logSecurityEvent(user.id, 'pin_set_failed_reused');
    return res.status(400).json({ error: 'New PIN must be different from your previous PIN.' });
  }

  const { hash, salt, iterations } = hashPin(pin);
  updatePinRecord(user.id, hash, salt, iterations);
  logSecurityEvent(user.id, 'pin_set_success');
  return res.json({ message: 'PIN updated.' });
});

app.post('/api/password/change', accountChangeLimiter, requireAuth, (req, res) => {
  const currentPassword = req.body?.currentPassword;
  const newPassword = req.body?.newPassword;
  if (!currentPassword || !newPassword) {
    return res.status(400).json({ error: 'Current password and new password required.' });
  }

  const passwordError = validatePassword(newPassword);
  if (passwordError) {
    return res.status(400).json({ error: passwordError });
  }

  const user = getUserByUsername(req.user.username);
  if (!user) {
    return res.status(401).json({ error: 'Authentication required.' });
  }

  const validPassword = verifyPassword(currentPassword, user.password_hash, user.salt, user.iterations);
  if (!validPassword) {
    logSecurityEvent(user.id, 'password_change_failed_bad_password');
    return res.status(401).json({ error: 'Current password is incorrect.' });
  }

  if (verifyPassword(newPassword, user.password_hash, user.salt, user.iterations)) {
    return res.status(400).json({ error: 'New password must be different from current password.' });
  }

  const { hash, salt, iterations } = hashPassword(newPassword);
  // Important: updatePasswordRecord also clears PIN and invalidates sessions.
  updatePasswordRecord(user.id, hash, salt, iterations, 'password_change');
  logSecurityEvent(user.id, 'password_change_success', { pinCleared: true });
  return res.json({
    message: 'Password updated. For security, your PIN was cleared—set a new PIN after signing in again.'
  });
});

app.post('/api/password-reset/request', resetLimiter, (req, res) => {
  const email = normalizeEmail(req.body?.email);
  if (!email) {
    return res.status(400).json({ error: 'Email required.' });
  }

  const emailError = validateEmail(email);
  if (emailError) {
    return res.status(400).json({ error: emailError });
  }

  const user = getUserByEmail(email);
  if (!user) {
    return res.json({ message: 'If the account exists, a reset link was issued.' });
  }

  const { token, tokenHash } = createResetToken();
  const expiresAt = Date.now() + RESET_TOKEN_MINUTES * 60 * 1000;
  setResetToken(user.id, tokenHash, expiresAt);
  logSecurityEvent(user.id, 'password_reset_requested', { expiresAt });

  const body = { message: 'If the account exists, a reset link was issued.' };
  if (EXPOSE_RESET_TOKEN) {
    body.resetToken = token;
    body.expiresAt = expiresAt;
  }

  return res.json(body);
});

app.post('/api/password-reset/confirm', resetLimiter, (req, res) => {
  const { token, newPassword } = req.body ?? {};
  if (!token || !newPassword) {
    return res.status(400).json({ error: 'Token and new password required.' });
  }

  const passwordError = validatePassword(newPassword);
  if (passwordError) {
    return res.status(400).json({ error: passwordError });
  }

  const tokenHash = crypto.createHash('sha256').update(String(token)).digest('hex');
  const user = getUserByResetTokenHash(tokenHash);
  if (!user || !user.reset_expires_at || user.reset_expires_at < Date.now()) {
    return res.status(400).json({ error: 'Invalid or expired token.' });
  }

  const { hash, salt, iterations } = hashPassword(newPassword);
  updatePasswordRecord(user.id, hash, salt, iterations, 'password_reset');
  logSecurityEvent(user.id, 'password_reset_confirmed', { pinCleared: true });
  return res.json({
    message:
      'Password updated. For security, your PIN was cleared—sign in with your new password and set a new PIN.'
  });
});

if (process.env.NODE_ENV === 'production') {
  const distPath = path.resolve(__dirname, '../../client/dist');
  app.use(express.static(distPath));
  app.get('*', (req, res, next) => {
    if (req.path.startsWith('/api')) {
      return next();
    }
    res.sendFile(path.join(distPath, 'index.html'));
  });
}

app.use((err, _req, res, _next) => {
  if (err?.type === 'entity.parse.failed') {
    return res.status(400).json({ error: 'Invalid JSON body.' });
  }
  console.error('Unhandled error:', err);
  return res.status(500).json({ error: 'Internal server error.' });
});

app.listen(PORT, () => {
  console.log(`Secure auth server listening on port ${PORT}`);
});

function requireAuth(req, res, next) {
  const header = req.headers.authorization;
  if (!header || !header.startsWith('Bearer ')) {
    return res.status(401).json({ error: 'Authentication required.' });
  }

  const token = header.slice(7).trim();
  if (!token) {
    return res.status(401).json({ error: 'Authentication required.' });
  }

  const tokenHash = hashToken(token);
  const session = getSessionByTokenHash(tokenHash);
  if (!session || !session.expires_at || session.expires_at < Date.now()) {
    if (session) {
      deleteSessionByTokenHash(tokenHash);
    }
    return res.status(401).json({ error: 'Session expired or invalid.' });
  }

  req.user = {
    id: session.id,
    email: session.email,
    username: session.username,
    hasPin: Boolean(session.pin_hash && session.pin_salt && session.pin_iterations)
  };
  req.sessionTokenHash = tokenHash;
  return next();
}

function respondSuccessfulAuth(res, user, message = 'Login successful.') {
  clearFailures(user.id);
  const { token, tokenHash } = createSessionToken();
  const expiresAt = Date.now() + SESSION_HOURS * 60 * 60 * 1000;
  createSession(user.id, tokenHash, expiresAt);
  return res.json({
    message,
    sessionToken: token,
    expiresAt,
    user: {
      id: user.id,
      email: user.email,
      username: user.username,
      hasPin: Boolean(user.pin_hash && user.pin_salt && user.pin_iterations)
    }
  });
}

function sendFailedAuth(res, user) {
  const now = Date.now();
  const failed = (user.failed_attempts || 0) + 1;
  if (failed >= MAX_FAILED_ATTEMPTS) {
    const lockUntil = now + LOCKOUT_MINUTES * 60 * 1000;
    setLockState(user.id, 0, lockUntil);
    return res.status(423).json({ error: `Account locked for ${LOCKOUT_MINUTES} minutes.` });
  }
  setLockState(user.id, failed);
  const attemptsLeft = MAX_FAILED_ATTEMPTS - failed;
  return res.status(401).json({ error: `Invalid credentials. Attempts left: ${attemptsLeft}` });
}

function checkAccountLock(user) {
  const now = Date.now();
  if (user.locked_until && user.locked_until > now) {
    const wait = Math.ceil((user.locked_until - now) / 1000);
    return `Account locked. Try again in ${wait} seconds.`;
  }
  return null;
}

function isReusedPin(userId, pin, currentUser) {
  const currentPinCredentials =
    currentUser.pin_hash && currentUser.pin_salt && currentUser.pin_iterations
      ? [
          {
            pin_hash: currentUser.pin_hash,
            pin_salt: currentUser.pin_salt,
            pin_iterations: currentUser.pin_iterations
          }
        ]
      : [];
  const historicalPinCredentials = getPinHistoryByUserId(userId);

  return [...currentPinCredentials, ...historicalPinCredentials].some((credential) =>
    verifyPin(pin, credential.pin_hash, credential.pin_salt, credential.pin_iterations)
  );
}

function normalizeEmail(value) {
  if (value == null) return '';
  return String(value).trim().toLowerCase();
}

function normalizeUsername(value) {
  if (value == null) return '';
  return String(value).trim();
}

function normalizePin(value) {
  if (value == null) return '';
  return String(value).trim();
}

function validateEmail(email) {
  if (!email || email.length > 254) {
    return 'A valid email is required.';
  }
  const emailPattern = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
  if (!emailPattern.test(email)) {
    return 'A valid email is required.';
  }
  return null;
}

function validateUsername(username) {
  if (!username || username.length < 3 || username.length > 32) {
    return 'Username must be 3 to 32 characters.';
  }
  if (!/^[a-zA-Z0-9_]+$/.test(username)) {
    return 'Username may only contain letters, numbers, and underscores.';
  }
  return null;
}

function validatePassword(password) {
  if (typeof password !== 'string' || password.length < MIN_PASSWORD_LENGTH) {
    return `Password must be at least ${MIN_PASSWORD_LENGTH} characters.`;
  }
  const hasUpper = /[A-Z]/.test(password);
  const hasLower = /[a-z]/.test(password);
  const hasDigit = /\d/.test(password);
  const hasSymbol = /[^A-Za-z0-9]/.test(password);
  if (!hasUpper || !hasLower || !hasDigit || !hasSymbol) {
    return 'Password must include upper, lower, number, and symbol characters.';
  }
  return null;
}

function validatePin(pin) {
  if (typeof pin !== 'string' || !/^\d{4,6}$/.test(pin)) {
    return 'PIN must be 4 to 6 digits.';
  }

  if (new Set(pin).size < 2) {
    return 'PIN must not use the same digit for every position.';
  }

  return null;
}
