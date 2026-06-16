import crypto from 'crypto';

const ITERATIONS = 120_000;
const KEY_LENGTH = 64; // 512 bits
const DIGEST = 'sha512';
const PIN_ITERATIONS = 80_000;

function safeEqualHex(a, b) {
  if (typeof a !== 'string' || typeof b !== 'string') {
    return false;
  }
  const bufA = Buffer.from(a, 'hex');
  const bufB = Buffer.from(b, 'hex');
  if (bufA.length !== bufB.length || bufA.length === 0) {
    return false;
  }
  return crypto.timingSafeEqual(bufA, bufB);
}

export function hashPassword(password, salt = crypto.randomBytes(16).toString('hex')) {
  const derivedKey = crypto.pbkdf2Sync(password, salt, ITERATIONS, KEY_LENGTH, DIGEST).toString('hex');
  return {
    salt,
    iterations: ITERATIONS,
    hash: derivedKey
  };
}

export function verifyPassword(password, storedHash, salt, iterations = ITERATIONS) {
  if (!password || !storedHash || !salt) {
    return false;
  }
  const derived = crypto.pbkdf2Sync(password, salt, iterations, KEY_LENGTH, DIGEST).toString('hex');
  return safeEqualHex(derived, storedHash);
}

export function hashPin(pin, salt = crypto.randomBytes(16).toString('hex')) {
  const derivedKey = crypto.pbkdf2Sync(pin, salt, PIN_ITERATIONS, KEY_LENGTH, DIGEST).toString('hex');
  return {
    salt,
    iterations: PIN_ITERATIONS,
    hash: derivedKey
  };
}

export function verifyPin(pin, storedHash, salt, iterations = PIN_ITERATIONS) {
  if (!pin || !storedHash || !salt) {
    return false;
  }
  const derived = crypto.pbkdf2Sync(pin, salt, iterations, KEY_LENGTH, DIGEST).toString('hex');
  return safeEqualHex(derived, storedHash);
}

export function createResetToken() {
  const token = crypto.randomBytes(32).toString('hex');
  const tokenHash = crypto.createHash('sha256').update(token).digest('hex');
  return { token, tokenHash };
}

export function createSessionToken() {
  const token = crypto.randomBytes(32).toString('hex');
  const tokenHash = crypto.createHash('sha256').update(token).digest('hex');
  return { token, tokenHash };
}

export function hashToken(token) {
  return crypto.createHash('sha256').update(token).digest('hex');
}
