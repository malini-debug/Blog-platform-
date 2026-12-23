const express = require('express');
const session = require('cookie-session');
const bcrypt = require('bcryptjs');
const { Pool } = require('pg');
const path = require('path');
const fs = require('fs');

const { DATABASE_URL, SESSION_SECRET, NODE_ENV, PORT = 3000 } = process.env;
if (!DATABASE_URL || !SESSION_SECRET) throw new Error('Set DATABASE_URL and SESSION_SECRET');

const db = new Pool({ connectionString: DATABASE_URL });
db.on('error', err => console.error(err));

const app = express();
app.set('trust proxy', 1);
app.use(express.json({ limit: '10kb' }));
app.use(session({
  name: 'session', keys: [SESSION_SECRET], maxAge: 24 * 60 * 60 * 1000,
  httpOnly: true, sameSite: 'lax', secure: NODE_ENV === 'production'
}));
app.use(express.static(path.join(__dirname, 'public')));

// Pass async errors to the error handler
const wrap = fn => (req, res, next) => fn(req, res, next).catch(next);
const fail = (res, code, error) => res.status(code).json({ error });
const auth = (req, res, next) => req.session.userId ? next() : fail(res, 401, 'Please log in');

function credentials(body) {
  const { email, password } = body || {};
  if (typeof email !== 'string' || !/^\S+@\S+\.\S+$/.test(email.trim()) || email.length > 254) return null;
  if (typeof password !== 'string' || password.length < 8 || Buffer.byteLength(password) > 72) return null;
  return { email: email.trim().toLowerCase(), password };
}

app.post('/api/register', wrap(async (req, res) => {
  const c = credentials(req.body);
  if (!c) return fail(res, 400, 'Enter a valid email and a password of 8 to 72 characters');
  const hash = await bcrypt.hash(c.password, 12);
  const { rows } = await db.query(
    'INSERT INTO users (email, password_hash) VALUES ($1, $2) ON CONFLICT (email) DO NOTHING RETURNING id',
    [c.email, hash]);
  if (!rows.length) return fail(res, 409, 'Email already registered');
  req.session.userId = rows[0].id;
  res.status(201).json({ ok: true });
}));

app.post('/api/login', wrap(async (req, res) => {
  const c = credentials(req.body);
  const user = c && (await db.query('SELECT * FROM users WHERE email = $1', [c.email])).rows[0];
  if (!user || !(await bcrypt.compare(c.password, user.password_hash)))
    return fail(res, 401, 'Wrong email or password');
  req.session.userId = user.id;
  res.json({ ok: true });
}));

app.post('/api/logout', (req, res) => { req.session = null; res.status(204).end(); });

const validId = v => /^[1-9]\d{0,8}$/.test(v);
const clean = (v, max) => typeof v === 'string' && v.trim() && v.trim().length <= max ? v.trim() : null;
const missing = res => fail(res, 404, 'Not found');

app.get('/api/me', auth, (req, res) => res.json({ id: req.session.userId }));

// Anyone can read. Only signed-in users can write, and only their own items can be changed.
app.get('/api/posts', wrap(async (req, res) => {
  const posts = (await db.query(`SELECT p.id, p.title, p.body, p.user_id, split_part(u.email, '@', 1) AS author
    FROM posts p JOIN users u ON u.id = p.user_id ORDER BY p.id DESC`)).rows;
  const comments = (await db.query(`SELECT c.id, c.post_id, c.body, c.user_id, split_part(u.email, '@', 1) AS author
    FROM comments c JOIN users u ON u.id = c.user_id ORDER BY c.id`)).rows;
  res.json(posts.map(p => ({ ...p, comments: comments.filter(c => c.post_id === p.id) })));
}));

app.post('/api/posts', auth, wrap(async (req, res) => {
  const title = clean(req.body?.title, 150), body = clean(req.body?.body, 5000);
  if (!title || !body) return fail(res, 400, 'Title and content are required');
  const { rows } = await db.query('INSERT INTO posts (title, body, user_id) VALUES ($1,$2,$3) RETURNING *',
    [title, body, req.session.userId]);
  res.status(201).json(rows[0]);
}));

app.put('/api/posts/:id', auth, wrap(async (req, res) => {
  if (!validId(req.params.id)) return missing(res);
  const title = clean(req.body?.title, 150), body = clean(req.body?.body, 5000);
  if (!title || !body) return fail(res, 400, 'Title and content are required');
  const { rows } = await db.query('UPDATE posts SET title=$1, body=$2 WHERE id=$3 AND user_id=$4 RETURNING *',
    [title, body, req.params.id, req.session.userId]);
  return rows.length ? res.json(rows[0]) : missing(res);
}));

app.post('/api/posts/:id/comments', auth, wrap(async (req, res) => {
  if (!validId(req.params.id)) return missing(res);
  const body = clean(req.body?.body, 500);
  if (!body) return fail(res, 400, 'Comment must be 1 to 500 characters');
  const { rows } = await db.query(
    'INSERT INTO comments (post_id, user_id, body) SELECT id, $2, $3 FROM posts WHERE id=$1 RETURNING *',
    [req.params.id, req.session.userId, body]);
  return rows.length ? res.status(201).json(rows[0]) : missing(res);
}));

for (const table of ['posts', 'comments']) {
  app.delete(`/api/${table}/:id`, auth, wrap(async (req, res) => {
    if (!validId(req.params.id)) return missing(res);
    const r = await db.query(`DELETE FROM ${table} WHERE id=$1 AND user_id=$2`,
      [req.params.id, req.session.userId]);
    return r.rowCount ? res.status(204).end() : missing(res);
  }));
}

app.use((err, req, res, next) => {
  console.error(err);
  fail(res, err.status || 500, err.status ? 'Bad request' : 'Server error');
});

db.query(fs.readFileSync(path.join(__dirname, 'schema.sql'), 'utf8'))
  .then(() => app.listen(PORT, () => console.log(`Running on port ${PORT}`)))
  .catch(err => { console.error(err); process.exit(1); });
