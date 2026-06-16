import React, { useEffect, useMemo, useState } from 'react';

const apiBase = import.meta.env.VITE_API_URL || '/api';
const SESSION_STORAGE_KEY = 'authSession';
const QUICK_LOGIN_KEY = 'quickLogin';

function useForm(initial) {
  const [values, setValues] = useState(initial);
  const onChange = (e) => setValues((v) => ({ ...v, [e.target.name]: e.target.value }));
  const reset = () => setValues(initial);
  return { values, onChange, reset };
}

function loadStoredSession() {
  try {
    const raw = sessionStorage.getItem(SESSION_STORAGE_KEY);
    if (!raw) return null;
    const parsed = JSON.parse(raw);
    if (!parsed?.token || !parsed?.user?.username) return null;
    return parsed;
  } catch {
    return null;
  }
}

function saveSession(session) {
  sessionStorage.setItem(SESSION_STORAGE_KEY, JSON.stringify(session));
}

function clearStoredSession() {
  sessionStorage.removeItem(SESSION_STORAGE_KEY);
}

function loadQuickLogin() {
  try {
    const raw = localStorage.getItem(QUICK_LOGIN_KEY);
    if (!raw) return { username: '', hasPin: false };
    const parsed = JSON.parse(raw);
    return {
      username: parsed?.username || '',
      hasPin: Boolean(parsed?.hasPin)
    };
  } catch {
    return { username: '', hasPin: false };
  }
}

function saveQuickLogin(username, hasPin) {
  localStorage.setItem(QUICK_LOGIN_KEY, JSON.stringify({ username, hasPin: Boolean(hasPin) }));
  localStorage.setItem('lastUsername', username);
}

function clearQuickLogin() {
  localStorage.removeItem(QUICK_LOGIN_KEY);
  localStorage.removeItem('lastUsername');
}

async function apiFetch(path, { method = 'GET', body, token } = {}) {
  const headers = { 'Content-Type': 'application/json' };
  if (token) {
    headers.Authorization = `Bearer ${token}`;
  }
  const res = await fetch(`${apiBase}${path}`, {
    method,
    headers,
    body: body ? JSON.stringify(body) : undefined
  });
  const data = await res.json().catch(() => ({}));
  return { res, data };
}

const views = [
  { id: 'register', label: 'Register', blurb: 'Create a secure account with password + PIN.' },
  { id: 'login', label: 'Login', blurb: 'Enter your username and password to open your todo app.' },
  { id: 'reset-request', label: 'Reset Request', blurb: 'Request a reset link (demo token shown in dev).' },
  { id: 'reset-confirm', label: 'Reset Confirm', blurb: 'Confirm password reset with token.' }
];

const passwordHint = '8+ chars, upper & lower case, number, and symbol required.';
const pinHint = 'Use a 4 to 6 digit PIN. Avoid repeating the same digit.';
const pinPattern = '[0-9]{4,6}';

export default function App() {
  const registerForm = useForm({ email: '', username: '', password: '', pin: '' });
  const loginForm = useForm({ username: '', password: '' });
  const quickLoginForm = useForm({ pin: '' });
  const resetRequestForm = useForm({ email: '' });
  const resetConfirmForm = useForm({ token: '', newPassword: '' });
  const [messages, setMessages] = useState([]);
  const [view, setView] = useState('register');
  const [session, setSession] = useState(null);
  const [sessionChecking, setSessionChecking] = useState(true);
  const [rememberedUsername, setRememberedUsername] = useState(() => loadQuickLogin().username);
  const [rememberedHasPin, setRememberedHasPin] = useState(() => loadQuickLogin().hasPin);

  const addMessage = (text, type = 'info') => {
    setMessages((m) => [...m, { id: crypto.randomUUID(), text, type }]);
  };

  useEffect(() => {
    let cancelled = false;

    async function restoreSession() {
      const stored = loadStoredSession();
      if (!stored) {
        if (!cancelled) setSessionChecking(false);
        return;
      }

      const { res, data } = await apiFetch('/session', { token: stored.token });
      if (cancelled) return;

      if (res.ok) {
        setSession({ token: stored.token, user: data.user });
        saveQuickLogin(data.user.username, data.user.hasPin);
        setRememberedUsername(data.user.username);
        setRememberedHasPin(Boolean(data.user.hasPin));
      } else {
        clearStoredSession();
      }
      setSessionChecking(false);
    }

    restoreSession();
    return () => {
      cancelled = true;
    };
  }, []);

  const handle = async (path, payload, successText, onSuccess, token) => {
    try {
      const { res, data } = await apiFetch(path, { method: 'POST', body: payload, token });
      if (!res.ok) {
        addMessage(data.error || 'Request failed', 'error');
      } else {
        addMessage(successText || data.message || 'Success', 'success');
        if (data.resetToken) {
          addMessage(`Reset token (demo only): ${data.resetToken}`, 'info');
        }
        onSuccess?.(data);
      }
    } catch (err) {
      addMessage(err.message, 'error');
    }
  };

  const completeLogin = (data) => {
    const nextSession = { token: data.sessionToken, user: data.user };
    setSession(nextSession);
    saveSession(nextSession);
    saveQuickLogin(data.user.username, data.user.hasPin);
    setRememberedUsername(data.user.username);
    setRememberedHasPin(Boolean(data.user.hasPin));
    loginForm.reset();
    quickLoginForm.reset();
  };

  const syncSessionUser = (updates) => {
    setSession((current) => {
      if (!current) return current;
      const next = { ...current, user: { ...current.user, ...updates } };
      saveSession(next);
      saveQuickLogin(next.user.username, next.user.hasPin);
      setRememberedUsername(next.user.username);
      setRememberedHasPin(Boolean(next.user.hasPin));
      return next;
    });
  };

  const logout = async () => {
    if (session?.token) {
      await apiFetch('/logout', { method: 'POST', token: session.token });
    }
    clearStoredSession();
    setSession(null);
    setView('login');
    addMessage('Logged out. Sign in again with your password or PIN.', 'info');
  };

  const forgetRememberedUser = () => {
    clearQuickLogin();
    setRememberedUsername('');
    setRememberedHasPin(false);
    quickLoginForm.reset();
    addMessage('Cleared saved username for quick PIN login.', 'info');
  };

  const currentView = useMemo(() => views.find((v) => v.id === view), [view]);

  if (sessionChecking) {
    return (
      <div className="page">
        <p className="muted">Checking session…</p>
      </div>
    );
  }

  return (
    <div className="page">
      <header className="hero">
        <div>
          <p className="eyebrow">Secure Login System</p>
          <h1>Modern auth with strong hashing, passwords, and quick PIN unlock</h1>
          <p className="subhead">PBKDF2-SHA512 • salted per user • rate limiting • reset tokens</p>
          <div className="hero-actions">
            <button className="pill primary" onClick={() => setView('register')}>Create account</button>
            <button className="pill ghost" onClick={() => setView('login')}>Go to login</button>
          </div>
        </div>
        <div className="hero-card">
          <h3>Security highlights</h3>
          <ul>
            <li>PBKDF2-SHA512 (120k iterations)</li>
            <li>Separate hashed PIN secret per user</li>
            <li>Server-validated session tokens (24h)</li>
            <li>Lockout after 5 failed attempts / 15 minutes</li>
            <li>Reset tokens hashed with SHA-256</li>
          </ul>
        </div>
      </header>

      {!session && rememberedUsername && rememberedHasPin && (
        <section className="quick-login">
          <div>
            <p className="eyebrow">Quick unlock</p>
            <h2>Login as {rememberedUsername} with PIN</h2>
          </div>
          <form
            className="quick-login-form"
            onSubmit={(e) => {
              e.preventDefault();
              const pinError = validatePin(quickLoginForm.values.pin);
              if (pinError) {
                return addMessage(pinError, 'error');
              }
              handle(
                '/login/pin',
                { username: rememberedUsername, pin: quickLoginForm.values.pin },
                'Logged in with PIN',
                completeLogin
              );
            }}
          >
            <Input
              name="pin"
              label="PIN"
              type="password"
              inputMode="numeric"
              pattern={pinPattern}
              maxLength={6}
              value={quickLoginForm.values.pin}
              onChange={quickLoginForm.onChange}
              hint={pinHint}
            />
            <div className="row">
              <button type="submit" className="primary">Unlock with PIN</button>
              <button type="button" className="ghost" onClick={forgetRememberedUser}>
                Use another account
              </button>
            </div>
          </form>
        </section>
      )}

      {session ? (
        <TodoApp
          user={session.user}
          token={session.token}
          onLogout={logout}
          apiFetch={apiFetch}
          addMessage={addMessage}
          passwordHint={passwordHint}
          pinHint={pinHint}
          onUserUpdate={syncSessionUser}
        />
      ) : (
        <>
      <nav className="nav-tabs">
        {views.map((v) => (
          <button
            key={v.id}
            className={`pill ${v.id === view ? 'active' : 'ghost'}`}
            onClick={() => setView(v.id)}
          >
            {v.label}
          </button>
        ))}
      </nav>

      <section className="content">
        <div className="card">
          <header className="card-head">
            <div>
              <p className="eyebrow">{currentView?.label}</p>
              <h2>{currentView?.blurb}</h2>
            </div>
            <span className="badge">Demo</span>
          </header>
          {view === 'register' && (
            <form
              onSubmit={(e) => {
                e.preventDefault();
                const err = validateStrongPassword(registerForm.values.password);
                if (err) return addMessage(err, 'error');
                const pinError = validatePin(registerForm.values.pin);
                if (pinError) return addMessage(pinError, 'error');
                handle('/register', registerForm.values, 'Registered');
                registerForm.reset();
              }}
            >
              <Input name="username" label="Username" value={registerForm.values.username} onChange={registerForm.onChange} />
              <Input name="email" label="Email" type="email" value={registerForm.values.email} onChange={registerForm.onChange} />
              <Input name="password" label="Password" type="password" value={registerForm.values.password} onChange={registerForm.onChange} hint={passwordHint} />
              <Input
                name="pin"
                label="PIN"
                type="password"
                inputMode="numeric"
                pattern={pinPattern}
                maxLength={6}
                value={registerForm.values.pin}
                onChange={registerForm.onChange}
                hint={pinHint}
              />
              <button type="submit" className="primary">Create account</button>
            </form>
          )}

          {view === 'login' && (
            <form
              onSubmit={(e) => {
                e.preventDefault();
                if (!loginForm.values.password) {
                  return addMessage('Password required.', 'error');
                }
                handle('/login', loginForm.values, 'Logged in', completeLogin);
              }}
            >
              <Input name="username" label="Username" value={loginForm.values.username} onChange={loginForm.onChange} />
              <Input
                name="password"
                label="Password"
                type="password"
                value={loginForm.values.password}
                onChange={loginForm.onChange}
                hint={passwordHint}
              />
              <div className="row">
                <button type="submit" className="primary">Login</button>
                <button type="button" className="ghost" onClick={() => setView('reset-request')}>Forgot password?</button>
              </div>
            </form>
          )}

          {view === 'reset-request' && (
            <form
              onSubmit={(e) => {
                e.preventDefault();
                handle('/password-reset/request', resetRequestForm.values, 'Reset request submitted');
              }}
            >
              <Input name="email" label="Email" type="email" value={resetRequestForm.values.email} onChange={resetRequestForm.onChange} />
              <button type="submit" className="primary">Send reset link</button>
            </form>
          )}

          {view === 'reset-confirm' && (
            <form
              onSubmit={(e) => {
                e.preventDefault();
                const err = validateStrongPassword(resetConfirmForm.values.newPassword);
                if (err) return addMessage(err, 'error');
                handle('/password-reset/confirm', resetConfirmForm.values, 'Password updated');
                resetConfirmForm.reset();
              }}
            >
              <Input name="token" label="Reset token" value={resetConfirmForm.values.token} onChange={resetConfirmForm.onChange} />
              <Input name="newPassword" label="New password" type="password" value={resetConfirmForm.values.newPassword} onChange={resetConfirmForm.onChange} hint={passwordHint} />
              <button type="submit" className="primary">Update password</button>
            </form>
          )}
        </div>

        <aside className="messages card">
          <header className="card-head">
            <div>
              <p className="eyebrow">Activity</p>
              <h3>Recent messages</h3>
            </div>
          </header>
          <ul>
            {messages.length === 0 && <li className="muted">No messages yet.</li>}
            {messages.map((m) => (
              <li key={m.id} className={m.type}>
                <span className="dot" />
                <span>{m.text}</span>
              </li>
            ))}
          </ul>
        </aside>
      </section>
        </>
      )}
    </div>
  );
}

function TodoApp({
  user,
  token,
  onLogout,
  apiFetch,
  addMessage,
  passwordHint,
  pinHint,
  onUserUpdate
}) {
  const [items, setItems] = useState(() => {
    try {
      const raw = localStorage.getItem(`todos:${user.username}`);
      if (raw) return JSON.parse(raw);
    } catch {
      /* ignore */
    }
    return [
      { id: crypto.randomUUID(), text: 'Review today tasks', done: false },
      { id: crypto.randomUUID(), text: 'Ship the secure password + PIN login flow', done: true }
    ];
  });
  const [text, setText] = useState('');
  const [pinForm, setPinForm] = useState({ currentPassword: '', pin: '' });
  const [pwForm, setPwForm] = useState({ currentPassword: '', newPassword: '' });
  const [saving, setSaving] = useState(false);

  useEffect(() => {
    localStorage.setItem(`todos:${user.username}`, JSON.stringify(items));
  }, [items, user.username]);

  const addTodo = (e) => {
    e.preventDefault();
    const trimmed = text.trim();
    if (!trimmed) return;
    setItems((current) => [{ id: crypto.randomUUID(), text: trimmed, done: false }, ...current]);
    setText('');
  };

  const openItems = items.filter((item) => !item.done).length;

  const submitPinChange = async (e) => {
    e.preventDefault();
    const pinError = validatePin(pinForm.pin);
    if (pinError) return addMessage(pinError, 'error');
    if (!pinForm.currentPassword) return addMessage('Current password required.', 'error');
    setSaving(true);
    try {
      const { res, data } = await apiFetch('/pin/set', {
        method: 'POST',
        token,
        body: { currentPassword: pinForm.currentPassword, pin: pinForm.pin }
      });
      if (!res.ok) {
        addMessage(data.error || 'Failed to update PIN.', 'error');
      } else {
        addMessage(data.message || 'PIN updated.', 'success');
        onUserUpdate({ hasPin: true });
        setPinForm({ currentPassword: '', pin: '' });
      }
    } finally {
      setSaving(false);
    }
  };

  const submitPasswordChange = async (e) => {
    e.preventDefault();
    if (!pwForm.currentPassword) return addMessage('Current password required.', 'error');
    const err = validateStrongPassword(pwForm.newPassword);
    if (err) return addMessage(err, 'error');
    setSaving(true);
    try {
      const { res, data } = await apiFetch('/password/change', {
        method: 'POST',
        token,
        body: { currentPassword: pwForm.currentPassword, newPassword: pwForm.newPassword }
      });
      if (!res.ok) {
        addMessage(data.error || 'Failed to change password.', 'error');
      } else {
        addMessage(data.message || 'Password updated.', 'success');
        saveQuickLogin(user.username, false);
        onUserUpdate({ hasPin: false });
        setPwForm({ currentPassword: '', newPassword: '' });
        // Server invalidates sessions on password change; log out to keep UI consistent.
        onLogout();
      }
    } finally {
      setSaving(false);
    }
  };

  return (
    <main className="todo-shell">
      <section className="todo-top">
        <div>
          <p className="eyebrow">Todo app</p>
          <h2>Welcome, {user.username}</h2>
          <p className="subhead">{openItems} open task{openItems === 1 ? '' : 's'}</p>
        </div>
        <button type="button" className="ghost" onClick={onLogout}>Logout</button>
      </section>

      <section className="content" style={{ gridTemplateColumns: '1fr' }}>
        <div className="card">
          <header className="card-head">
            <div>
              <p className="eyebrow">Security</p>
              <h3>Manage password & PIN</h3>
            </div>
            <span className="badge">Account</span>
          </header>

          <div className="row" style={{ alignItems: 'start' }}>
            <form onSubmit={submitPinChange} style={{ flex: 1, minWidth: 260 }}>
              <p className="muted" style={{ marginTop: 0 }}>Change PIN (requires your password)</p>
              <Input
                name="currentPassword"
                label="Current password"
                type="password"
                value={pinForm.currentPassword}
                onChange={(e) => setPinForm((v) => ({ ...v, currentPassword: e.target.value }))}
              />
              <Input
                name="pin"
                label="New PIN"
                type="password"
                inputMode="numeric"
                pattern={pinPattern}
                maxLength={6}
                value={pinForm.pin}
                onChange={(e) => setPinForm((v) => ({ ...v, pin: e.target.value }))}
                hint={pinHint}
              />
              <button type="submit" className="primary" disabled={saving}>Update PIN</button>
            </form>

            <form onSubmit={submitPasswordChange} style={{ flex: 1, minWidth: 260 }}>
              <p className="muted" style={{ marginTop: 0 }}>Change password (this will clear your PIN)</p>
              <Input
                name="currentPassword"
                label="Current password"
                type="password"
                value={pwForm.currentPassword}
                onChange={(e) => setPwForm((v) => ({ ...v, currentPassword: e.target.value }))}
              />
              <Input
                name="newPassword"
                label="New password"
                type="password"
                value={pwForm.newPassword}
                onChange={(e) => setPwForm((v) => ({ ...v, newPassword: e.target.value }))}
                hint={passwordHint}
              />
              <button type="submit" className="primary" disabled={saving}>Update password</button>
            </form>
          </div>
        </div>
      </section>

      <form className="todo-form" onSubmit={addTodo}>
        <input
          value={text}
          onChange={(e) => setText(e.target.value)}
          placeholder="Add a task"
          aria-label="Add a task"
        />
        <button type="submit" className="primary">Add task</button>
      </form>

      <ul className="todo-list">
        {items.map((item) => (
          <li key={item.id} className={item.done ? 'done' : ''}>
            <label>
              <input
                type="checkbox"
                checked={item.done}
                onChange={() => {
                  setItems((current) =>
                    current.map((todo) =>
                      todo.id === item.id ? { ...todo, done: !todo.done } : todo
                    )
                  );
                }}
              />
              <span>{item.text}</span>
            </label>
            <button
              type="button"
              className="ghost small"
              onClick={() => setItems((current) => current.filter((todo) => todo.id !== item.id))}
            >
              Delete
            </button>
          </li>
        ))}
      </ul>
    </main>
  );
}

function Input({ label, hint, ...props }) {
  return (
    <label className="field">
      <span>{label}</span>
      <input {...props} required />
      {hint ? <small className="hint">{hint}</small> : null}
    </label>
  );
}

function validateStrongPassword(password) {
  if (!password || password.length < 8) {
    return 'Password must be at least 8 characters.';
  }
  const hasUpper = /[A-Z]/.test(password);
  const hasLower = /[a-z]/.test(password);
  const hasDigit = /\d/.test(password);
  const hasSymbol = /[^A-Za-z0-9]/.test(password);
  if (!hasUpper || !hasLower || !hasDigit || !hasSymbol) {
    return 'Password must include upper, lower, number, and symbol.';
  }
  return '';
}

function validatePin(pin) {
  if (!pin || !/^\d{4,6}$/.test(pin)) {
    return 'PIN must be 4 to 6 digits.';
  }
  if (new Set(pin).size < 2) {
    return 'PIN must not use the same digit for every position.';
  }
  return '';
}
