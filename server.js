const crypto = require('crypto');
const fs = require('fs');
const path = require('path');
const express = require('express');

const app = express();
app.use(express.json({ limit: '6mb' }));

const PORT = process.env.PORT || 3000;
const DATA_DIR = path.join(__dirname, 'data');
const PUBLIC_DIR = path.join(__dirname, 'public');

const USERS_PATH = path.join(DATA_DIR, 'users.json');
const LOGIN_LOGS_PATH = path.join(DATA_DIR, 'login-logs.json');
const BRAND_LOGOS_PATH = path.join(DATA_DIR, 'brand-logos.json');
const ORDERS_PATH = path.join(DATA_DIR, 'orders.json');
const PRODUCTS_PATH = path.join(DATA_DIR, 'products.json');

fs.mkdirSync(DATA_DIR, { recursive: true });
for (const [file, init] of [
  [USERS_PATH, '[]'],
  [LOGIN_LOGS_PATH, '[]'],
  [BRAND_LOGOS_PATH, '{}'],
  [ORDERS_PATH, '[]'],
  [PRODUCTS_PATH, '[]']
]) {
  if (!fs.existsSync(file)) fs.writeFileSync(file, init, 'utf8');
}

function readJson(file, fallback) {
  try {
    return JSON.parse(fs.readFileSync(file, 'utf8'));
  } catch (_) {
    return fallback;
  }
}

function writeJson(file, data) {
  fs.writeFileSync(file, JSON.stringify(data, null, 2), 'utf8');
}

function hashPassword(password, salt = crypto.randomBytes(16).toString('hex')) {
  const hash = crypto.scryptSync(password, salt, 64).toString('hex');
  return `${salt}:${hash}`;
}

function verifyPassword(password, stored) {
  const [salt, key] = String(stored || '').split(':');
  if (!salt || !key) return false;
  const derived = crypto.scryptSync(password, salt, 64);
  const keyBuf = Buffer.from(key, 'hex');
  return derived.length === keyBuf.length && crypto.timingSafeEqual(derived, keyBuf);
}

function recordLoginEvent({ email, name, method, req, status = 'success' }) {
  const logs = readJson(LOGIN_LOGS_PATH, []);
  logs.unshift({
    id: crypto.randomUUID(),
    email: String(email || '').toLowerCase().trim(),
    name: String(name || '').trim(),
    method,
    status,
    ip: req.headers['x-forwarded-for'] || req.socket.remoteAddress || '',
    userAgent: req.headers['user-agent'] || '',
    loggedInAt: new Date().toISOString()
  });
  writeJson(LOGIN_LOGS_PATH, logs.slice(0, 1000));
}

function signUserToken(user) {
  const secret = process.env.USER_AUTH_SECRET || 'change-this-user-secret';
  const payload = Buffer.from(JSON.stringify({
    sub: user.email,
    name: user.name,
    exp: Date.now() + 7 * 24 * 60 * 60 * 1000
  })).toString('base64url');
  const sig = crypto.createHmac('sha256', secret).update(payload).digest('base64url');
  return `${payload}.${sig}`;
}

const ADMIN_STEPS = [
  process.env.ADMIN_STEP_1 || 'hameed1',
  process.env.ADMIN_STEP_2 || 'autos2',
  process.env.ADMIN_STEP_3 || 'tga3',
  process.env.ADMIN_STEP_4 || 'vault4'
];
const ADMIN_SECRET = process.env.ADMIN_TOKEN_SECRET || 'change-this-admin-secret';
const stepSessions = new Map();
const activeAdminTokens = new Map();

function signAdminToken() {
  const exp = Date.now() + 12 * 60 * 60 * 1000;
  const nonce = crypto.randomBytes(12).toString('hex');
  const payload = Buffer.from(JSON.stringify({ role: 'admin', nonce, exp })).toString('base64url');
  const sig = crypto.createHmac('sha256', ADMIN_SECRET).update(payload).digest('base64url');
  const token = `${payload}.${sig}`;
  activeAdminTokens.set(token, exp);
  return token;
}

function requireAdmin(req, res, next) {
  const auth = req.headers.authorization || '';
  const token = auth.startsWith('Bearer ') ? auth.slice(7).trim() : String(req.headers['x-admin-token'] || '').trim();
  const exp = activeAdminTokens.get(token);
  if (!token || !exp || exp < Date.now()) {
    return res.status(401).json({ error: 'Admin verification required' });
  }
  next();
}

function sanitizeProduct(body, existingId = null) {
  const price = Math.max(0, Number(body.price) || 0);
  const discount = Math.min(95, Math.max(0, Number(body.discount) || 0));
  const finalPrice = Math.round(price * (1 - discount / 100));
  const image = typeof body.image === 'string' && body.image.length <= 4_500_000 ? body.image : '';
  return {
    id: existingId || `prod-${Date.now()}-${crypto.randomBytes(3).toString('hex')}`,
    name: String(body.name || '').trim(),
    category: String(body.category || 'CD-70 Engine').trim(),
    price,
    discount,
    finalPrice,
    featured: Boolean(body.featured),
    rating: String(body.rating || '4.8').trim(),
    description: String(body.description || '').trim(),
    image,
    updatedAt: new Date().toISOString()
  };
}

// Public catalog
app.get('/api/products', (req, res) => {
  res.json(readJson(PRODUCTS_PATH, []));
});

app.get('/api/brands/logos', (req, res) => {
  res.json(readJson(BRAND_LOGOS_PATH, {}));
});

app.post('/api/orders', (req, res) => {
  const orders = readJson(ORDERS_PATH, []);
  const orderId = `HA-${Date.now().toString().slice(-6)}`;
  const order = {
    orderId,
    ...req.body,
    createdAt: new Date().toISOString()
  };
  orders.unshift(order);
  writeJson(ORDERS_PATH, orders);
  res.json({ ok: true, orderId });
});

// User auth
app.post('/api/auth/register', (req, res) => {
  const { name, email, password } = req.body || {};
  const cleanEmail = String(email || '').toLowerCase().trim();
  if (!cleanEmail || !password || String(password).length < 6) {
    return res.status(400).json({ error: 'Valid email and password (min 6 chars) required' });
  }
  const users = readJson(USERS_PATH, []);
  if (users.some(u => u.email === cleanEmail)) {
    return res.status(409).json({ error: 'Account already exists' });
  }
  const user = {
    id: crypto.randomUUID(),
    name: String(name || cleanEmail.split('@')[0]).trim(),
    email: cleanEmail,
    provider: 'password',
    passwordHash: hashPassword(password),
    createdAt: new Date().toISOString()
  };
  users.push(user);
  writeJson(USERS_PATH, users);
  recordLoginEvent({ email: cleanEmail, name: user.name, method: 'register', req });
  res.json({ token: signUserToken(user), user: { name: user.name, email: user.email, provider: user.provider } });
});

app.post('/api/auth/login', (req, res) => {
  const { email, password } = req.body || {};
  const cleanEmail = String(email || '').toLowerCase().trim();
  const users = readJson(USERS_PATH, []);
  const user = users.find(u => u.email === cleanEmail && u.passwordHash);
  if (!user || !verifyPassword(password || '', user.passwordHash)) {
    recordLoginEvent({ email: cleanEmail, name: '', method: 'password', req, status: 'failed' });
    return res.status(401).json({ error: 'Invalid email or password' });
  }
  recordLoginEvent({ email: user.email, name: user.name, method: 'password', req });
  res.json({ token: signUserToken(user), user: { name: user.name, email: user.email, provider: 'password' } });
});

app.post('/api/auth/gmail', async (req, res) => {
  const { credential } = req.body || {};
  if (!credential) return res.status(400).json({ error: 'Missing Gmail credential' });
  try {
    const verifyRes = await fetch(`https://oauth2.googleapis.com/tokeninfo?id_token=${encodeURIComponent(credential)}`);
    if (!verifyRes.ok) return res.status(401).json({ error: 'Invalid Gmail token' });
    const info = await verifyRes.json();
    if (process.env.GOOGLE_CLIENT_ID && info.aud !== process.env.GOOGLE_CLIENT_ID) {
      return res.status(401).json({ error: 'Token audience mismatch' });
    }
    if (!info.email || info.email_verified !== 'true') {
      return res.status(401).json({ error: 'Email not verified' });
    }
    const cleanEmail = String(info.email).toLowerCase().trim();
    const name = info.name || cleanEmail.split('@')[0];
    const users = readJson(USERS_PATH, []);
    let user = users.find(u => u.email === cleanEmail);
    if (!user) {
      user = { id: crypto.randomUUID(), name, email: cleanEmail, provider: 'gmail', createdAt: new Date().toISOString() };
      users.push(user);
      writeJson(USERS_PATH, users);
    }
    recordLoginEvent({ email: cleanEmail, name, method: 'gmail', req });
    res.json({ token: signUserToken(user), user: { name, email: cleanEmail, provider: 'gmail' } });
  } catch (_) {
    res.status(500).json({ error: 'Gmail verification failed' });
  }
});

// 4-step Admin Vault Auth
app.post('/api/admin/step-auth', (req, res) => {
  const { step, password, sessionId } = req.body || {};
  const stepNum = Number(step);
  if (!Number.isInteger(stepNum) || stepNum < 1 || stepNum > 4) {
    return res.status(400).json({ error: 'Invalid step' });
  }
  let sid = sessionId;
  let state = sid ? stepSessions.get(sid) : null;
  if (stepNum === 1) {
    sid = crypto.randomUUID();
    state = { currentStep: 1, exp: Date.now() + 10 * 60 * 1000 };
    stepSessions.set(sid, state);
  } else if (!state || state.exp < Date.now() || state.currentStep !== stepNum) {
    return res.status(401).json({ error: 'Session expired' });
  }
  if (String(password || '') !== String(ADMIN_STEPS[stepNum - 1])) {
    stepSessions.delete(sid);
    return res.status(401).json({ error: 'Verification failed' });
  }
  if (stepNum < 4) {
    state.currentStep = stepNum + 1;
    return res.json({ sessionId: sid, nextStep: state.currentStep, completed: false });
  }
  stepSessions.delete(sid);
  res.json({ completed: true, token: signAdminToken() });
});

// Admin: Products CRUD + Discount
app.post('/api/admin/products', requireAdmin, (req, res) => {
  if (!req.body || !String(req.body.name || '').trim()) {
    return res.status(400).json({ error: 'Product name is required' });
  }
  const products = readJson(PRODUCTS_PATH, []);
  const item = sanitizeProduct(req.body);
  products.unshift(item);
  writeJson(PRODUCTS_PATH, products);
  res.json({ ok: true, product: item });
});

app.put('/api/admin/products/:id', requireAdmin, (req, res) => {
  const products = readJson(PRODUCTS_PATH, []);
  const idx = products.findIndex(p => String(p.id) === String(req.params.id));
  if (idx === -1) return res.status(404).json({ error: 'Product not found' });
  const prev = products[idx];
  const updated = sanitizeProduct({ ...prev, ...req.body, image: req.body.image || prev.image }, prev.id);
  products[idx] = updated;
  writeJson(PRODUCTS_PATH, products);
  res.json({ ok: true, product: updated });
});

app.delete('/api/admin/products/:id', requireAdmin, (req, res) => {
  const products = readJson(PRODUCTS_PATH, []).filter(p => String(p.id) !== String(req.params.id));
  writeJson(PRODUCTS_PATH, products);
  res.json({ ok: true });
});

// Admin: Login logs, orders, brand logos
app.get('/api/admin/login-users', requireAdmin, (req, res) => {
  const logs = readJson(LOGIN_LOGS_PATH, []);
  const users = readJson(USERS_PATH, []).map(u => ({
    name: u.name,
    email: u.email,
    provider: u.provider,
    createdAt: u.createdAt
  }));
  res.json({ users, logs });
});

app.get('/api/admin/orders', requireAdmin, (req, res) => {
  res.json(readJson(ORDERS_PATH, []));
});

app.post('/api/admin/brands/logo', requireAdmin, (req, res) => {
  const { brand, dataUrl } = req.body || {};
  if (!brand || typeof dataUrl !== 'string') {
    return res.status(400).json({ error: 'Brand and image data are required' });
  }
  const match = dataUrl.match(/^data:image\/(png|jpeg|jpg|webp|avif|svg\+xml);base64,([A-Za-z0-9+/=]+)$/);
  if (!match || dataUrl.length > 3_500_000) {
    return res.status(400).json({ error: 'Invalid or too large image' });
  }
  const logos = readJson(BRAND_LOGOS_PATH, {});
  logos[String(brand).trim()] = dataUrl;
  writeJson(BRAND_LOGOS_PATH, logos);
  res.json({ ok: true, brand, logos });
});

app.delete('/api/admin/brands/logo', requireAdmin, (req, res) => {
  const brand = req.query.brand;
  if (!brand) {
    writeJson(BRAND_LOGOS_PATH, {});
    return res.json({ ok: true, logos: {} });
  }
  const logos = readJson(BRAND_LOGOS_PATH, {});
  delete logos[String(brand).trim()];
  writeJson(BRAND_LOGOS_PATH, logos);
  res.json({ ok: true, logos });
});

app.use(express.static(PUBLIC_DIR));

app.listen(PORT, () => {
  console.log(`Hameed Autos server running on port ${PORT}`);
});
