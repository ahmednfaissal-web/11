require('dotenv').config();
const express = require('express');
const cors = require('cors');
const jwt = require('jsonwebtoken');
const bcrypt = require('bcryptjs');
const sqlite3 = require('sqlite3').verbose();
const path = require('path');

const app = express();
app.use(cors());
app.use(express.json());

const PORT = process.env.PORT || 8000;
const JWT_SECRET = process.env.JWT_SECRET || 'super_secret_national_key_123';

// ── Database Setup ──────────────────────────────────────────
const dbPaths = {
    identity: './identity.db',
    finance: './finance.db',
    alliance: './alliance.db',
    mobility: './mobility.db',
    commerce: './commerce.db'
};

const dbs = {};

const initDb = (name, sqlStatements) => {
    const db = new sqlite3.Database(dbPaths[name]);
    return new Promise((resolve) => {
        db.serialize(() => {
            sqlStatements.forEach(sql => db.run(sql));
            resolve({
                get: (sql, params = []) => new Promise((res, rej) => db.get(sql, params, (err, row) => err ? rej(err) : res(row))),
                all: (sql, params = []) => new Promise((res, rej) => db.all(sql, params, (err, rows) => err ? rej(err) : res(rows))),
                run: (sql, params = []) => new Promise((res, rej) => db.run(sql, params, function(err) { err ? rej(err) : res(this); }))
            });
        });
    });
};

async function startAll() {
    dbs.identity = await initDb('identity', [
        `CREATE TABLE IF NOT EXISTS users (id INTEGER PRIMARY KEY AUTOINCREMENT, email TEXT UNIQUE, password_hash TEXT, full_name TEXT, role TEXT DEFAULT "rider")`,
        `CREATE TABLE IF NOT EXISTS trust_scores (user_id INTEGER PRIMARY KEY, score INTEGER DEFAULT 100)`,
        `INSERT OR IGNORE INTO users (email, password_hash, full_name, role) VALUES ('admin@transport.eg', '${bcrypt.hashSync('admin123', 10)}', 'System Admin', 'admin')`
    ]);

    dbs.finance = await initDb('finance', [
        `CREATE TABLE IF NOT EXISTS wallets (user_id INTEGER PRIMARY KEY, balance REAL DEFAULT 0.0)`,
        `CREATE TABLE IF NOT EXISTS ledger (id INTEGER PRIMARY KEY AUTOINCREMENT, user_id INTEGER, amount REAL, type TEXT, description TEXT, created_at DATETIME DEFAULT CURRENT_TIMESTAMP)`
    ]);

    dbs.alliance = await initDb('alliance', [
        `CREATE TABLE IF NOT EXISTS alliances (id TEXT PRIMARY KEY, name TEXT, total_budget REAL, status TEXT DEFAULT "active")`,
        `INSERT OR IGNORE INTO alliances (id, name, total_budget) VALUES ('AL-999', 'National Delivery Grid Phase 1', 1500000)`,
        `CREATE TABLE IF NOT EXISTS alliance_messages (id INTEGER PRIMARY KEY AUTOINCREMENT, alliance_id TEXT, sender_user_id INTEGER, message TEXT, created_at DATETIME DEFAULT CURRENT_TIMESTAMP)`
    ]);

    dbs.mobility = await initDb('mobility', [
        `CREATE TABLE IF NOT EXISTS routes (id TEXT PRIMARY KEY, name TEXT, description TEXT, base_fare REAL)`,
        `INSERT OR IGNORE INTO routes (id, name, description, base_fare) VALUES ('route-101', 'Line 1: Cairo Central - New Capital', 'Direct express line', 5.0)`,
        `CREATE TABLE IF NOT EXISTS stops (id TEXT PRIMARY KEY, route_id TEXT, name TEXT, stop_order INTEGER)`,
        `INSERT OR IGNORE INTO stops (id, route_id, name, stop_order) VALUES ('stop-1', 'route-101', 'Ramses Station', 1)`,
        `CREATE TABLE IF NOT EXISTS tickets (id INTEGER PRIMARY KEY AUTOINCREMENT, user_id INTEGER, route_id TEXT, issued_at DATETIME DEFAULT CURRENT_TIMESTAMP)`
    ]);

    dbs.commerce = await initDb('commerce', [
        `CREATE TABLE IF NOT EXISTS contracts (id TEXT PRIMARY KEY, buyer_id INTEGER, seller_id INTEGER, title TEXT, amount REAL, status TEXT DEFAULT "funded", created_at DATETIME DEFAULT CURRENT_TIMESTAMP)`,
        `INSERT OR IGNORE INTO contracts (id, buyer_id, seller_id, title, amount) VALUES ('CON-001', 1, 101, 'Secure Hardware Delivery', 250000.00)`
    ]);

    console.log("✅ Unified Database Core Online.");

    // ── Middleware ───────────────────────────────────────────
    const authenticate = (req, res, next) => {
        if (req.path === '/api/auth/login' || req.path === '/api/auth/register' || req.path === '/api/health') return next();
        const authHeader = req.headers.authorization;
        if (authHeader && authHeader.startsWith('Bearer ')) {
            try {
                const decoded = jwt.verify(authHeader.split(' ')[1], JWT_SECRET);
                req.user = decoded;
                req.headers['x-user-id'] = decoded.id;
                return next();
            } catch(e) { return res.status(401).json({ error: 'Auth failed' }); }
        }
        res.status(401).json({ error: 'Missing token' });
    };

    // ── Routes ───────────────────────────────────────────────
    app.get('/api/health', (req, res) => res.json({ status: 'Unified OS OK' }));

    app.post('/api/auth/register', async (req, res) => {
        const { email, password, fullName } = req.body;
        const exists = await dbs.identity.get('SELECT id FROM users WHERE email = ?', [email]);
        if (exists) return res.status(400).json({ error: 'Already exists' });
        await dbs.identity.run('INSERT INTO users (email, password_hash, full_name) VALUES (?, ?, ?)', [email, bcrypt.hashSync(password, 10), fullName]);
        const user = await dbs.identity.get('SELECT * FROM users WHERE email = ?', [email]);
        const token = jwt.sign({ id: user.id, email: user.email, role: user.role }, JWT_SECRET);
        res.status(201).json({ token, user: { id: user.id, fullName: user.full_name } });
    });

    app.post('/api/auth/login', async (req, res) => {
        const { email, password } = req.body;
        const user = await dbs.identity.get('SELECT * FROM users WHERE email = ?', [email]);
        if (!user || !bcrypt.compareSync(password, user.password_hash)) return res.status(401).json({ error: 'Invalid credentials' });
        const token = jwt.sign({ id: user.id, email: user.email, role: user.role }, JWT_SECRET);
        res.json({ token, user: { id: user.id, full_name: user.full_name, role: user.role } });
    });

    app.get('/api/auth/profile', authenticate, async (req, res) => {
        const user = await dbs.identity.get('SELECT id, email, full_name, role FROM users WHERE id = ?', [req.user.id]);
        res.json({ user, trustDetails: { score: 100 } });
    });

    app.get('/api/mobility/routes', authenticate, async (req, res) => {
        const routes = await dbs.mobility.all('SELECT * FROM routes');
        res.json({ routes });
    });

    app.get('/api/mobility/tickets/my', authenticate, async (req, res) => {
        const tickets = await dbs.mobility.all('SELECT t.*, r.name as route_name FROM tickets t JOIN routes r ON t.route_id = r.id WHERE t.user_id = ?', [req.user.id]);
        res.json({ tickets });
    });

    app.get('/api/business/', authenticate, async (req, res) => {
        const alliances = await dbs.alliance.all('SELECT * FROM alliances');
        res.json({ alliances });
    });

    app.get('/api/commerce/contracts', authenticate, async (req, res) => {
        const contracts = await dbs.commerce.all('SELECT * FROM contracts WHERE buyer_id = ? OR seller_id = ?', [req.user.id, req.user.id]);
        res.json({ contracts });
    });

    app.listen(PORT, '0.0.0.0', () => console.log(`🚀 Unified OS live on port ${PORT}`));
}

startAll().catch(console.error);
