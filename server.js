/**
 * Minimal backend server for vovking day journal (MySQL)
 * - JWT auth via httpOnly cookie
 * - MySQL (mysql2/promise)
 * - image uploads saved to UPLOAD_DIR, compressed with sharp
 *
 * IMPORTANT: This is a minimal, readable starter implementation.
 * Review and harden before production use.
 */

require('dotenv').config();
const express = require('express');
const path = require('path');
const fs = require('fs');
const bcrypt = require('bcrypt');
const jwt = require('jsonwebtoken');
const multer = require('multer');
const sharp = require('sharp');
const helmet = require('helmet');
const rateLimit = require('express-rate-limit');
const cookieParser = require('cookie-parser');
const cors = require('cors');
const mysql = require('mysql2/promise');

const PORT = process.env.PORT || 3000;
const JWT_SECRET = process.env.JWT_SECRET || 'replace_this';
const UPLOAD_DIR = process.env.UPLOAD_DIR || path.join(__dirname, 'uploads');
const CLIENT_ORIGIN = process.env.CLIENT_ORIGIN || 'https://day.vovking.ru';

if (!fs.existsSync(UPLOAD_DIR)) fs.mkdirSync(UPLOAD_DIR, { recursive: true });

// MySQL pool
const pool = mysql.createPool({
  host: process.env.MYSQL_HOST || 'localhost',
  port: process.env.MYSQL_PORT || 3306,
  user: process.env.MYSQL_USER || 'daybook_user',
  password: process.env.MYSQL_PASSWORD || 'change_me',
  database: process.env.MYSQL_DATABASE || 'daybook_db',
  waitForConnections: true,
  connectionLimit: 10,
  queueLimit: 0
});

const app = express();
app.use(helmet());
app.use(express.json({ limit: '2mb' }));
app.use(cookieParser());
app.use(cors({ origin: CLIENT_ORIGIN, credentials: true }));
app.use(rateLimit({ windowMs: 60*1000, max: 120 }));

const storage = multer.memoryStorage();
const upload = multer({ storage, limits: { fileSize: 6 * 1024 * 1024 } }); // 6 MB max

function authMiddleware(req, res, next) {
  const token = req.cookies && req.cookies.token;
  if (!token) return res.status(401).json({ error: 'Unauthorized' });
  try {
    const payload = jwt.verify(token, JWT_SECRET);
    req.user = payload;
    next();
  } catch (e) {
    return res.status(401).json({ error: 'Unauthorized' });
  }
}

// Register
app.post('/api/auth/register', async (req, res) => {
  const { email, password, username } = req.body;
  if (!email || !password) return res.status(400).json({ error: 'Email and password required' });
  const conn = await pool.getConnection();
  try {
    const [rows] = await conn.query('SELECT id FROM users WHERE email = ?', [email]);
    if (rows.length) return res.status(400).json({ error: 'Email already in use' });
    const hash = await bcrypt.hash(password, 10);
    const [result] = await conn.query('INSERT INTO users (email, username, password_hash) VALUES (?, ?, ?)', [email, username || null, hash]);
    const id = result.insertId;
    const token = jwt.sign({ id, email }, JWT_SECRET, { expiresIn: '7d' });
    res.cookie('token', token, { httpOnly: true, sameSite: 'Lax', secure: true });
    res.json({ id, email });
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: 'DB error' });
  } finally {
    conn.release();
  }
});

// Login
app.post('/api/auth/login', async (req, res) => {
  const { email, password } = req.body;
  if (!email || !password) return res.status(400).json({ error: 'Email and password required' });
  const conn = await pool.getConnection();
  try {
    const [rows] = await conn.query('SELECT id, password_hash FROM users WHERE email = ?', [email]);
    if (!rows.length) return res.status(401).json({ error: 'Invalid credentials' });
    const user = rows[0];
    const ok = await bcrypt.compare(password, user.password_hash);
    if (!ok) return res.status(401).json({ error: 'Invalid credentials' });
    const token = jwt.sign({ id: user.id, email }, JWT_SECRET, { expiresIn: '7d' });
    res.cookie('token', token, { httpOnly: true, sameSite: 'Lax', secure: true });
    res.json({ id: user.id, email });
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: 'DB error' });
  } finally {
    conn.release();
  }
});

// Logout
app.post('/api/auth/logout', (req, res) => {
  res.clearCookie('token');
  res.json({ ok: true });
});

// Create entry
app.post('/api/entries', authMiddleware, upload.array('images', 6), async (req, res) => {
  const { title = '', content = '', mood = '' } = req.body;
  const conn = await pool.getConnection();
  try {
    const [result] = await conn.query('INSERT INTO entries (user_id, title, content, mood) VALUES (?, ?, ?, ?)', [req.user.id, title, content, mood]);
    const entryId = result.insertId;
    const images = [];
    if (req.files && req.files.length) {
      for (const file of req.files) {
        const safeName = `${Date.now()}-${Math.random().toString(36).slice(2,8)}.jpg`;
        const outPath = path.join(UPLOAD_DIR, safeName);
        await sharp(file.buffer).resize({ width: 1600, withoutEnlargement: true }).jpeg({ quality: 78 }).toFile(outPath);
        const thumbName = 'thumb-' + safeName;
        await sharp(file.buffer).resize({ width: 400 }).jpeg({ quality: 60 }).toFile(path.join(UPLOAD_DIR, thumbName));
        await conn.query('INSERT INTO images (entry_id, filename, thumb) VALUES (?, ?, ?)', [entryId, safeName, thumbName]);
        images.push({ filename: safeName, thumb: thumbName });
      }
    }
    res.json({ id: entryId, title, content, images });
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: 'DB error' });
  } finally {
    conn.release();
  }
});

// Get list entries with basic search, filter, pagination
app.get('/api/entries', authMiddleware, async (req, res) => {
  const userId = req.user.id;
  const q = (req.query.q || '').trim();
  const page = Math.max(1, Number(req.query.page) || 1);
  const limit = Math.min(50, Number(req.query.limit) || 10);
  const offset = (page - 1) * limit;
  const sort = req.query.sort === 'old' ? 'created_at ASC' : 'created_at DESC';
  const mood = req.query.mood || null;
  const from = req.query.from || null;
  const to = req.query.to || null;

  const conn = await pool.getConnection();
  try {
    let rows;
    if (q) {
      // simple fulltext search
      const [r] = await conn.query("SELECT e.* FROM entries e WHERE e.user_id = ? AND MATCH(title, content) AGAINST (? IN NATURAL LANGUAGE MODE) ORDER BY " + sort + " LIMIT ? OFFSET ?", [userId, q, limit, offset]);
      rows = r;
    } else {
      let sql = 'SELECT * FROM entries WHERE user_id = ?';
      const params = [userId];
      if (mood) { sql += ' AND mood = ?'; params.push(mood); }
      if (from) { sql += ' AND date(created_at) >= date(?)'; params.push(from); }
      if (to) { sql += ' AND date(created_at) <= date(?)'; params.push(to); }
      sql += ` ORDER BY ${sort} LIMIT ? OFFSET ?`;
      params.push(limit, offset);
      const [r] = await conn.query(sql, params);
      rows = r;
    }
    // attach images
    for (const row of rows) {
      const [imgs] = await conn.query('SELECT filename, thumb FROM images WHERE entry_id = ?', [row.id]);
      row.images = imgs;
    }
    res.json({ page, limit, entries: rows });
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: 'DB error' });
  } finally {
    conn.release();
  }
});

// Get single entry
app.get('/api/entries/:id', authMiddleware, async (req, res) => {
  const id = Number(req.params.id);
  const conn = await pool.getConnection();
  try {
    const [rows] = await conn.query('SELECT * FROM entries WHERE id = ? AND user_id = ?', [id, req.user.id]);
    if (!rows.length) return res.status(404).json({ error: 'Not found' });
    const entry = rows[0];
    const [imgs] = await conn.query('SELECT filename, thumb FROM images WHERE entry_id = ?', [id]);
    entry.images = imgs;
    res.json(entry);
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: 'DB error' });
  } finally {
    conn.release();
  }
});

// Update entry (simple)
app.put('/api/entries/:id', authMiddleware, upload.array('images', 6), async (req, res) => {
  const id = Number(req.params.id);
  const { title, content, mood } = req.body;
  const conn = await pool.getConnection();
  try {
    const [rows] = await conn.query('SELECT * FROM entries WHERE id = ? AND user_id = ?', [id, req.user.id]);
    if (!rows.length) return res.status(404).json({ error: 'Not found' });
    await conn.query('UPDATE entries SET title = ?, content = ?, mood = ? WHERE id = ?', [title || rows[0].title, content || rows[0].content, mood || rows[0].mood, id]);
    // handle new images same as create
    if (req.files && req.files.length) {
      for (const file of req.files) {
        const safeName = `${Date.now()}-${Math.random().toString(36).slice(2,8)}.jpg`;
        await sharp(file.buffer).resize({ width: 1600, withoutEnlargement: true }).jpeg({ quality: 78 }).toFile(path.join(UPLOAD_DIR, safeName));
        const thumbName = 'thumb-' + safeName;
        await sharp(file.buffer).resize({ width: 400 }).jpeg({ quality: 60 }).toFile(path.join(UPLOAD_DIR, thumbName));
        await conn.query('INSERT INTO images (entry_id, filename, thumb) VALUES (?, ?, ?)', [id, safeName, thumbName]);
      }
    }
    res.json({ ok: true });
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: 'DB error' });
  } finally {
    conn.release();
  }
});

// Delete entry
app.delete('/api/entries/:id', authMiddleware, async (req, res) => {
  const id = Number(req.params.id);
  const conn = await pool.getConnection();
  try {
    await conn.query('DELETE FROM entries WHERE id = ? AND user_id = ?', [id, req.user.id]);
    res.json({ ok: true });
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: 'DB error' });
  } finally {
    conn.release();
  }
});

// serve uploads
app.use('/uploads', express.static(UPLOAD_DIR, { maxAge: '1d' }));

// fallback for client (if you build frontend to client/dist)
app.use(express.static(path.join(__dirname, '..', 'frontend', 'dist')));
app.get('*', (req, res) => {
  res.sendFile(path.join(__dirname, '..', 'frontend', 'dist', 'index.html'));
});

app.listen(PORT, () => console.log('Server started on', PORT));
