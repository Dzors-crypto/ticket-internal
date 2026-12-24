/**
 * Server Sinkronisasi Multi-User — IT Support Ticketing & Asset Management
 * Zero-dependency (hanya modul bawaan Node.js 20/22/24 LTS)
 */
const http = require('http');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

// Konfigurasi (bisa diubah via Environment Variable)
const PORT = Number(process.env.PORT || 3000);
const HOST = process.env.HOST || '0.0.0.0';
const PUBLIC_DIR = path.join(__dirname, 'public');
const DATA_DIR = process.env.DATA_DIR || path.join(__dirname, 'data');
const BACKUP_DIR = path.join(DATA_DIR, 'backups');
const DB_FILE = path.join(DATA_DIR, 'database.json');
const SESSION_FILE = path.join(DATA_DIR, 'sessions.json');
const ALLOWED_ORIGIN = process.env.ALLOWED_ORIGIN || '';
const COOKIE_SECURE = process.env.COOKIE_SECURE === 'true';
const MAX_BODY_BYTES = 12 * 1024 * 1024; // 12 MB (cukup untuk TTD canvas Base64)

const ALL_PERM_KEYS = [
    'dash_view',
    'ticket_view', 'ticket_create', 'ticket_edit', 'ticket_delete', 'excel_export',
    'mut_view', 'mut_add', 'mut_edit', 'mut_bast', 'mut_delete',
    'req_view', 'req_add', 'req_edit', 'req_approve', 'req_delete',
    'stock_view', 'stock_add', 'stock_edit', 'stock_delete',
    'ho_view', 'ho_add', 'ho_edit', 'ho_bast', 'ho_delete',
    'loan_view', 'loan_add', 'loan_edit', 'loan_approve', 'loan_delete',
    'daily_view', 'daily_add', 'daily_edit', 'daily_delete',
    'user_view', 'user_add', 'user_edit', 'user_delete', 'role_manage',
    'dept_view', 'dept_manage', 'cat_view', 'cat_manage', 'settings_manage'
];

const COLLECTIONS = [
    'roles', 'users', 'departments', 'categories', 'tickets',
    'mutations', 'itemRequests', 'stocks', 'handovers', 'loans',
    'dailyReports', 'dailyMonthlyTemplates'
];

// Matriks izin RBAC di sisi server
const COLLECTION_PERMS = {
    tickets: { add: ['ticket_create'], edit: ['ticket_edit'], del: ['ticket_delete'] },
    mutations: { add: ['mut_add'], edit: ['mut_edit', 'mut_bast'], del: ['mut_delete'] },
    itemRequests: { add: ['req_add'], edit: ['req_edit', 'req_approve'], del: ['req_delete'] },
    stocks: { add: ['stock_add'], edit: ['stock_edit'], del: ['stock_delete'] },
    handovers: { add: ['ho_add'], edit: ['ho_edit', 'ho_bast'], del: ['ho_delete'] },
    loans: { add: ['loan_add'], edit: ['loan_edit', 'loan_approve'], del: ['loan_delete'] },
    dailyReports: { add: ['daily_add'], edit: ['daily_edit'], del: ['daily_delete'] },
    dailyMonthlyTemplates: { add: ['daily_add', 'daily_edit'], edit: ['daily_add', 'daily_edit'], del: ['daily_add', 'daily_edit', 'daily_delete'] },
    departments: { add: ['dept_manage'], edit: ['dept_manage'], del: ['dept_manage'] },
    categories: { add: ['cat_manage'], edit: ['cat_manage'], del: ['cat_manage'] },
    users: { add: ['user_add'], edit: ['user_edit'], del: ['user_delete'] },
    roles: { add: ['role_manage'], edit: ['role_manage'], del: ['role_manage'] }
};

/* ---------- Helper Hash Password (scrypt bawaan Node.js) ---------- */
function isHashedPassword(val) {
    return typeof val === 'string' && val.startsWith('scrypt$') && val.split('$').length === 3;
}
function hashPassword(plain) {
    const salt = crypto.randomBytes(16).toString('hex');
    const derived = crypto.scryptSync(String(plain), salt, 64).toString('hex');
    return `scrypt$${salt}$${derived}`;
}
function verifyPassword(plain, stored) {
    if (!plain || !stored) return false;
    if (!isHashedPassword(stored)) {
        // Fallback aman hanya bila file lama belum termigrasi
        const a = Buffer.from(String(plain));
        const b = Buffer.from(String(stored));
        return a.length === b.length && crypto.timingSafeEqual(a, b);
    }
    const [, salt, hexHash] = stored.split('$');
    const derived = crypto.scryptSync(String(plain), salt, 64);
    const expected = Buffer.from(hexHash, 'hex');
    return derived.length === expected.length && crypto.timingSafeEqual(derived, expected);
}

/* ---------- Helper Tanggal & ID ---------- */
function todayStr() {
    const d = new Date();
    const y = d.getFullYear();
    const m = String(d.getMonth() + 1).padStart(2, '0');
    const day = String(d.getDate()).padStart(2, '0');
    return `${y}-${m}-${day}`;
}

function ensureUniqueId(list, desiredId) {
    const existing = new Set((list || []).map(x => x && x.id));
    if (!existing.has(desiredId)) return desiredId;

    const match = String(desiredId).match(/^(.*?)(\d+)$/);
    if (match) {
        const prefix = match[1];
        const padLen = match[2].length;
        let maxNum = 0;
        existing.forEach(id => {
            if (typeof id === 'string' && id.startsWith(prefix)) {
                const num = parseInt(id.slice(prefix.length).replace(/\D/g, ''), 10);
                if (!Number.isNaN(num) && num > maxNum) maxNum = num;
            }
        });
        let next = maxNum + 1;
        let candidate = `${prefix}${String(next).padStart(padLen, '0')}`;
        while (existing.has(candidate)) {
            next += 1;
            candidate = `${prefix}${String(next).padStart(padLen, '0')}`;
        }
        return candidate;
    }
    return `${desiredId}-${crypto.randomBytes(2).toString('hex')}`;
}

/* ---------- Helper Penyimpanan Atomic + Backup Harian ---------- */
function ensureDirs() {
    fs.mkdirSync(DATA_DIR, { recursive: true });
    fs.mkdirSync(BACKUP_DIR, { recursive: true });
}
function atomicWriteJson(filePath, obj) {
    const tmp = `${filePath}.tmp`;
    fs.writeFileSync(tmp, JSON.stringify(obj, null, 2), 'utf8');
    fs.renameSync(tmp, filePath);
}

function getInitialDb() {
    const today = todayStr();
    return {
        revision: 1,
        updatedAt: new Date().toISOString(),
        state: {
            roles: [
                { id: 'ROLE-ADMIN', name: 'IT Admin', desc: 'Akses penuh seluruh modul & pengaturan sistem.', permissions: [...ALL_PERM_KEYS] },
                {
                    id: 'ROLE-SUPPORT',
                    name: 'IT Support',
                    desc: 'Penanganan tiket, asset, mutasi, peminjaman & laporan daily.',
                    permissions: [
                        'dash_view', 'ticket_view', 'ticket_create', 'ticket_edit', 'excel_export',
                        'mut_view', 'mut_add', 'mut_edit', 'mut_bast',
                        'req_view', 'req_add', 'req_edit', 'req_approve',
                        'stock_view', 'stock_add', 'stock_edit',
                        'ho_view', 'ho_add', 'ho_edit', 'ho_bast',
                        'loan_view', 'loan_add', 'loan_edit', 'loan_approve',
                        'daily_view', 'daily_add', 'daily_edit', 'daily_delete',
                        'dept_view', 'cat_view'
                    ]
                },
                {
                    id: 'ROLE-USER',
                    name: 'Staff User',
                    desc: 'Buat tiket, ajukan permintaan barang & peminjaman asset.',
                    permissions: ['dash_view', 'ticket_view', 'ticket_create', 'req_view', 'req_add', 'loan_view', 'loan_add']
                }
            ],
            users: [
                { id: 'USR-001', name: 'Ahdan', username: 'ahdan', email: 'ahdan@company.co.id', password: hashPassword('12345678'), dept: 'IT Department', roleId: 'ROLE-ADMIN', active: true },
                { id: 'USR-002', name: 'Bagas Pratama', username: 'bagas.it', email: 'bagas@company.co.id', password: hashPassword('12345678'), dept: 'IT Department', roleId: 'ROLE-SUPPORT', active: true },
                { id: 'USR-003', name: 'Dina Rahmawati', username: 'dina.hr', email: 'dina@company.co.id', password: hashPassword('12345678'), dept: 'Human Resources (HR)', roleId: 'ROLE-USER', active: true }
            ],
            departments: [
                { id: 'DEPT-01', name: 'IT Department', location: 'Gedung A - Lt 3' },
                { id: 'DEPT-02', name: 'Human Resources (HR)', location: 'Gedung A - Lt 2' },
                { id: 'DEPT-03', name: 'Finance & Accounting', location: 'Gedung A - Lt 2' },
                { id: 'DEPT-04', name: 'Marketing & Sales', location: 'Gedung B - Lt 1' },
                { id: 'DEPT-05', name: 'Operational / P3K', location: 'Gedung B - Lt 2' }
            ],
            categories: [
                { id: 'CAT-01', name: 'Hardware & Laptop', desc: 'PC, laptop, monitor, keyboard, mouse.' },
                { id: 'CAT-02', name: 'Printer & Scanner', desc: 'Printer macet, refill tinta, toner, sharing.' },
                { id: 'CAT-03', name: 'Jaringan & Internet', desc: 'WiFi, LAN, VPN, server, shared folder.' },
                { id: 'CAT-04', name: 'Software & Aplikasi', desc: 'Email, Office, Zoom, ERP, installasi.' },
                { id: 'CAT-05', name: 'Akses & Server', desc: 'Backup data, hak akses folder, akun user.' }
            ],
            tickets: [
                { id: 'TKT-2026-001', date: today, reporter: 'Reni', dept: 'Operational / P3K', category: 'Printer & Scanner', priority: 'High', status: 'Resolved', pic: 'Ahdan', asset: 'Printer Epson L3210', location: 'Gedung B - Lt 2', subject: 'Printer Epson L3210 tidak menyala', desc: 'Saat tombol power ditekan indikator mati total.', resolution: 'Kabel power & adaptor diganti unit cadangan, tes cetak normal.' }
            ],
            mutations: [],
            itemRequests: [],
            stocks: [],
            handovers: [],
            loans: [],
            dailyReports: [],
            dailyMonthlyTemplates: [
                { id: 'TPL-01', activity: 'Maintenance Backup Data Bulanan', progress: null, notes: '' },
                { id: 'TPL-02', activity: 'Monitoring Server & Shared Folder', progress: null, notes: '' },
                { id: 'TPL-03', activity: 'Pengecekan Koneksi Internet & Jaringan', progress: null, notes: '' },
                { id: 'TPL-04', activity: 'Cek Printer, Refill Tinta & Toner', progress: null, notes: '' },
                { id: 'TPL-05', activity: 'Update Antivirus & Patch Sistem', progress: null, notes: '' },
                { id: 'TPL-06', activity: 'Support & Troubleshooting User Helpdesk', progress: null, notes: '' }
            ],
            settings: { emailNotif: true }
        }
    };
}

let db = null;
let sessions = {};
let lastBackupDate = '';
const sseClients = new Set();

function loadDbAndSessions() {
    ensureDirs();
    if (!fs.existsSync(DB_FILE)) {
        db = getInitialDb();
        atomicWriteJson(DB_FILE, db);
        console.log('[INIT] Database awal dibuat. Segera ganti password default (ahdan / bagas.it / dina.hr: 12345678) setelah login!');
    } else {
        db = JSON.parse(fs.readFileSync(DB_FILE, 'utf8'));
        let migrated = false;
        (db.state.users || []).forEach(u => {
            if (u.password && !isHashedPassword(u.password)) {
                u.password = hashPassword(u.password);
                migrated = true;
            }
        });
        if (migrated) atomicWriteJson(DB_FILE, db);
    }

    if (fs.existsSync(SESSION_FILE)) {
        try {
            sessions = JSON.parse(fs.readFileSync(SESSION_FILE, 'utf8')) || {};
        } catch (_) {
            sessions = {};
        }
    }
    pruneExpiredSessions();
}

function saveDb(forceBackup = false) {
    db.updatedAt = new Date().toISOString();
    atomicWriteJson(DB_FILE, db);

    const today = todayStr();
    if (forceBackup || lastBackupDate !== today) {
        try {
            const stamp = forceBackup ? `${today}_${Date.now()}` : today;
            const target = path.join(BACKUP_DIR, `db-${stamp}.json`);
            if (!fs.existsSync(target)) {
                atomicWriteJson(target, db);
                lastBackupDate = today;
                // Bersihkan backup lama (simpan 20 snapshot terbaru)
                const files = fs.readdirSync(BACKUP_DIR).filter(f => f.startsWith('db-') && f.endsWith('.json')).sort();
                while (files.length > 20) {
                    const oldest = files.shift();
                    fs.unlinkSync(path.join(BACKUP_DIR, oldest));
                }
            }
        } catch (err) {
            console.warn('[BACKUP] Gagal membuat backup otomatis:', err.message);
        }
    }
}

function saveSessions() {
    pruneExpiredSessions();
    atomicWriteJson(SESSION_FILE, sessions);
}
function pruneExpiredSessions() {
    const now = Date.now();
    Object.keys(sessions).forEach(tok => {
        if (!sessions[tok] || sessions[tok].expiresAt < now) delete sessions[tok];
    });
}

/* ---------- Helper RBAC & Sanitasi Data ---------- */
function getRoleById(roleId) {
    return (db.state.roles || []).find(r => r.id === roleId) || null;
}
function hasPerm(user, key) {
    if (!user) return false;
    const role = getRoleById(user.roleId);
    if (!role) return false;
    if (role.name === 'IT Admin') return true;
    return Array.isArray(role.permissions) && role.permissions.includes(key);
}
function hasAnyPerm(user, keys) {
    return keys.some(k => hasPerm(user, k));
}

function sanitizeUser(u, canSeePrivate) {
    if (!u) return null;
    if (canSeePrivate) {
        const copy = { ...u };
        delete copy.password;
        return copy;
    }
    return { id: u.id, name: u.name, dept: u.dept, roleId: u.roleId, active: u.active };
}

function sanitizeStateForUser(reqUser) {
    const canViewUsers = hasPerm(reqUser, 'user_view') || hasPerm(reqUser, 'role_manage');
    const out = {};
    COLLECTIONS.forEach(col => {
        if (col === 'users') {
            out.users = (db.state.users || []).map(u => sanitizeUser(u, canViewUsers || u.id === reqUser.id));
        } else {
            out[col] = db.state[col] || [];
        }
    });
    out.settings = db.state.settings || { emailNotif: true };
    return out;
}

/* ---------- Helper HTTP & SSE ---------- */
function setCorsHeaders(req, res) {
    const origin = req.headers.origin;
    if (!origin) return;
    if (ALLOWED_ORIGIN) {
        if (ALLOWED_ORIGIN === '*' || origin === ALLOWED_ORIGIN) {
            res.setHeader('Access-Control-Allow-Origin', origin);
        }
    }
    res.setHeader('Vary', 'Origin');
    res.setHeader('Access-Control-Allow-Headers', 'Content-Type, Authorization');
    res.setHeader('Access-Control-Allow-Methods', 'GET, POST, OPTIONS');
}

function sendJson(res, status, obj, extraHeaders = {}) {
    res.writeHead(status, {
        'Content-Type': 'application/json; charset=utf-8',
        'Cache-Control': 'no-store',
        ...extraHeaders
    });
    res.end(JSON.stringify(obj));
}

function parseCookies(req) {
    const out = {};
    const header = req.headers.cookie || '';
    header.split(';').forEach(pair => {
        const idx = pair.indexOf('=');
        if (idx === -1) return;
        const k = pair.slice(0, idx).trim();
        const v = decodeURIComponent(pair.slice(idx + 1).trim());
        out[k] = v;
    });
    return out;
}

function extractToken(req, parsedUrl) {
    const auth = req.headers.authorization || '';
    if (auth.startsWith('Bearer ')) return auth.slice(7).trim();
    const cookies = parseCookies(req);
    if (cookies.it_sync_token) return cookies.it_sync_token;
    if (parsedUrl.pathname === '/api/events') {
        return parsedUrl.searchParams.get('token') || '';
    }
    return '';
}

function getAuthenticatedUser(req, parsedUrl) {
    const token = extractToken(req, parsedUrl);
    if (!token || !sessions[token]) return null;
    const sess = sessions[token];
    if (sess.expiresAt < Date.now()) {
        delete sessions[token];
        saveSessions();
        return null;
    }
    const user = (db.state.users || []).find(u => u.id === sess.userId && u.active !== false);
    if (!user) return null;
    return { user, token };
}

function readJsonBody(req) {
    return new Promise((resolve, reject) => {
        let size = 0;
        const chunks = [];
        req.on('data', chunk => {
            size += chunk.length;
            if (size > MAX_BODY_BYTES) {
                reject(new Error('PAYLOAD_TOO_LARGE'));
                req.destroy();
                return;
            }
            chunks.push(chunk);
        });
        req.on('end', () => {
            if (!chunks.length) return resolve({});
            try {
                resolve(JSON.parse(Buffer.concat(chunks).toString('utf8')));
            } catch (_) {
                reject(new Error('INVALID_JSON'));
            }
        });
        req.on('error', reject);
    });
}

function broadcastSync(revision, collections, byName) {
    const payload = `event: sync\ndata: ${JSON.stringify({ revision, collections, by: byName })}\n\n`;
    sseClients.forEach(client => {
        try { client.write(payload); } catch (_) { sseClients.delete(client); }
    });
}

/* ---------- Router Utama ---------- */
const server = http.createServer(async (req, res) => {
    setCorsHeaders(req, res);
    if (req.method === 'OPTIONS') {
        res.writeHead(204);
        return res.end();
    }

    const parsedUrl = new URL(req.url || '/', `http://${req.headers.host || 'localhost'}`);
    const pathname = parsedUrl.pathname;

    try {
        // 1. Health Check (dipakai index.html untuk auto-detect VPS)
        if (pathname === '/api/health' && req.method === 'GET') {
            return sendJson(res, 200, {
                ok: true,
                app: 'it-support-sync',
                revision: db.revision,
                serverTime: new Date().toISOString()
            });
        }

        // 2. Login
        if (pathname === '/api/auth/login' && req.method === 'POST') {
            const body = await readJsonBody(req);
            const username = String(body.username || '').trim().toLowerCase();
            const password = String(body.password || '');
            const remember = Boolean(body.remember);

            const user = (db.state.users || []).find(u => String(u.username || '').toLowerCase() === username);
            if (!user || !verifyPassword(password, user.password)) {
                return sendJson(res, 401, { error: 'Username atau password salah.' });
            }
            if (user.active === false) {
                return sendJson(res, 403, { error: 'Akun ini sedang dinonaktifkan oleh Admin.' });
            }

            const token = crypto.randomBytes(32).toString('hex');
            const ttlMs = remember ? (7 * 24 * 60 * 60 * 1000) : (12 * 60 * 60 * 1000);
            sessions[token] = { userId: user.id, expiresAt: Date.now() + ttlMs };
            saveSessions();

            const cookieFlags = `HttpOnly; SameSite=Lax; Path=/; Max-Age=${Math.floor(ttlMs / 1000)}${COOKIE_SECURE ? '; Secure' : ''}`;
            return sendJson(res, 200, {
                token,
                user: sanitizeUser(user, true),
                revision: db.revision
            }, { 'Set-Cookie': `it_sync_token=${encodeURIComponent(token)}; ${cookieFlags}` });
        }

        // 3. Logout
        if (pathname === '/api/auth/logout' && req.method === 'POST') {
            const tok = extractToken(req, parsedUrl);
            if (tok && sessions[tok]) {
                delete sessions[tok];
                saveSessions();
            }
            return sendJson(res, 200, { ok: true }, {
                'Set-Cookie': `it_sync_token=; HttpOnly; SameSite=Lax; Path=/; Max-Age=0${COOKIE_SECURE ? '; Secure' : ''}`
            });
        }

        // Semua route /api/* berikutnya wajib autentikasi
        if (pathname.startsWith('/api/')) {
            const auth = getAuthenticatedUser(req, parsedUrl);
            if (!auth) {
                return sendJson(res, 401, { error: 'Sesi tidak valid atau sudah berakhir.' });
            }
            const reqUser = auth.user;

            if (pathname === '/api/auth/me' && req.method === 'GET') {
                return sendJson(res, 200, { user: sanitizeUser(reqUser, true), revision: db.revision });
            }

            if (pathname === '/api/revision' && req.method === 'GET') {
                return sendJson(res, 200, { revision: db.revision, serverTime: new Date().toISOString() });
            }

            if (pathname === '/api/state' && req.method === 'GET') {
                return sendJson(res, 200, { revision: db.revision, state: sanitizeStateForUser(reqUser) });
            }

            // Stream Real-Time SSE
            if (pathname === '/api/events' && req.method === 'GET') {
                res.writeHead(200, {
                    'Content-Type': 'text/event-stream',
                    'Cache-Control': 'no-cache, no-transform',
                    'Connection': 'keep-alive',
                    'X-Accel-Buffering': 'no' // Wajib agar Nginx tidak menahan event
                });
                res.write(`event: ready\ndata: ${JSON.stringify({ revision: db.revision })}\n\n`);
                sseClients.add(res);
                req.on('close', () => sseClients.delete(res));
                return;
            }

            // Delta Sync (merge per record + cek RBAC + resolusi tabrakan ID)
            if (pathname === '/api/sync/delta' && req.method === 'POST') {
                const body = await readJsonBody(req);
                const changes = body.changes || {};
                const remapped = {};
                const touchedCollections = [];

                // Validasi seluruh izin terlebih dahulu sebelum mengubah DB
                for (const colName of Object.keys(changes)) {
                    if (!COLLECTIONS.includes(colName)) continue;
                    const rules = COLLECTION_PERMS[colName];
                    const ch = changes[colName] || {};
                    const upserts = Array.isArray(ch.upserts) ? ch.upserts : [];
                    const newIds = new Set(Array.isArray(ch.newIds) ? ch.newIds : []);
                    const deletes = Array.isArray(ch.deletes) ? ch.deletes : [];

                    for (const item of upserts) {
                        if (!item || !item.id) continue;
                        const isNew = newIds.has(item.id);
                        const reqKeys = isNew ? rules.add : rules.edit;
                        if (!hasAnyPerm(reqUser, reqKeys)) {
                            return sendJson(res, 403, { error: `Akses ditolak untuk mengubah data ${colName}.` });
                        }
                    }
                    if (deletes.length > 0 && !hasAnyPerm(reqUser, rules.del)) {
                        return sendJson(res, 403, { error: `Akses ditolak untuk menghapus data ${colName}.` });
                    }
                }
                if (body.settings !== undefined && !hasPerm(reqUser, 'settings_manage')) {
                    return sendJson(res, 403, { error: 'Akses ditolak untuk mengubah pengaturan sistem.' });
                }

                // Terapkan perubahan dengan aman
                for (const colName of Object.keys(changes)) {
                    if (!COLLECTIONS.includes(colName)) continue;
                    const ch = changes[colName] || {};
                    const list = Array.isArray(db.state[colName]) ? db.state[colName] : (db.state[colName] = []);
                    const newIds = new Set(Array.isArray(ch.newIds) ? ch.newIds : []);
                    const upserts = Array.isArray(ch.upserts) ? ch.upserts : [];
                    const deletes = Array.isArray(ch.deletes) ? ch.deletes : [];

                    // Proses deletes
                    deletes.forEach(delId => {
                        if (colName === 'users' && delId === reqUser.id) return; // cegah hapus diri sendiri
                        if (colName === 'roles') {
                            const r = list.find(x => x.id === delId);
                            if (r && r.name === 'IT Admin') return;
                        }
                        const idx = list.findIndex(x => x && x.id === delId);
                        if (idx !== -1) list.splice(idx, 1);
                    });

                    // Proses upserts
                    upserts.forEach(rawItem => {
                        if (!rawItem || !rawItem.id) return;
                        const item = { ...rawItem };

                        // Lindungi password user
                        if (colName === 'users') {
                            const existing = list.find(x => x && x.id === item.id);
                            if (item.password && String(item.password).trim()) {
                                item.password = isHashedPassword(item.password)
                                    ? item.password
                                    : hashPassword(item.password);
                            } else if (existing) {
                                item.password = existing.password;
                            } else {
                                return; // tolak user baru tanpa password
                            }
                            if (item.username) item.username = String(item.username).trim().toLowerCase();
                        }

                        // Pastikan role IT Admin tetap punya izin penuh
                        if (colName === 'roles' && item.name === 'IT Admin') {
                            item.permissions = [...ALL_PERM_KEYS];
                        }

                        if (newIds.has(item.id)) {
                            const finalId = ensureUniqueId(list, item.id);
                            if (finalId !== item.id) {
                                if (!remapped[colName]) remapped[colName] = {};
                                remapped[colName][item.id] = finalId;
                                item.id = finalId;
                            }
                            list.push(item);
                        } else {
                            const idx = list.findIndex(x => x && x.id === item.id);
                            if (idx !== -1) list[idx] = { ...list[idx], ...item };
                            else list.push(item);
                        }
                    });

                    touchedCollections.push(colName);
                }

                if (body.settings && typeof body.settings === 'object') {
                    db.state.settings = { ...db.state.settings, ...body.settings };
                    touchedCollections.push('settings');
                }

                if (touchedCollections.length > 0) {
                    db.revision += 1;
                    saveDb(false);
                    broadcastSync(db.revision, touchedCollections, reqUser.name);
                }

                return sendJson(res, 200, {
                    ok: true,
                    revision: db.revision,
                    remapped,
                    state: sanitizeStateForUser(reqUser)
                });
            }

            // Replace seluruh database (khusus Admin: Migrasi Awal / Restore JSON / Reset Default)
            if (pathname === '/api/sync/replace' && req.method === 'POST') {
                if (!hasPerm(reqUser, 'settings_manage')) {
                    return sendJson(res, 403, { error: 'Hanya IT Admin yang dapat mengganti seluruh database.' });
                }
                const body = await readJsonBody(req);
                const incoming = body.state;
                if (!incoming || !Array.isArray(incoming.users) || !Array.isArray(incoming.roles)) {
                    return sendJson(res, 400, { error: 'Struktur data backup tidak valid.' });
                }

                // Backup snapshot lama sebelum ditimpa
                saveDb(true);

                const oldUsersById = new Map((db.state.users || []).map(u => [u.id, u]));
                const processedUsers = incoming.users.map(u => {
                    const copy = { ...u };
                    if (copy.username) copy.username = String(copy.username).trim().toLowerCase();
                    if (copy.password && String(copy.password).trim()) {
                        copy.password = isHashedPassword(copy.password)
                            ? copy.password
                            : hashPassword(copy.password);
                    } else if (oldUsersById.has(copy.id)) {
                        copy.password = oldUsersById.get(copy.id).password;
                    } else {
                        copy.password = hashPassword('12345678');
                    }
                    return copy;
                });

                const processedRoles = incoming.roles.map(r => {
                    if (r.name === 'IT Admin') return { ...r, permissions: [...ALL_PERM_KEYS] };
                    return r;
                });

                db.state = {
                    roles: processedRoles,
                    users: processedUsers,
                    departments: Array.isArray(incoming.departments) ? incoming.departments : [],
                    categories: Array.isArray(incoming.categories) ? incoming.categories : [],
                    tickets: Array.isArray(incoming.tickets) ? incoming.tickets : [],
                    mutations: Array.isArray(incoming.mutations) ? incoming.mutations : [],
                    itemRequests: Array.isArray(incoming.itemRequests) ? incoming.itemRequests : [],
                    stocks: Array.isArray(incoming.stocks) ? incoming.stocks : [],
                    handovers: Array.isArray(incoming.handovers) ? incoming.handovers : [],
                    loans: Array.isArray(incoming.loans) ? incoming.loans : [],
                    dailyReports: Array.isArray(incoming.dailyReports) ? incoming.dailyReports : [],
                    dailyMonthlyTemplates: Array.isArray(incoming.dailyMonthlyTemplates) ? incoming.dailyMonthlyTemplates : [],
                    settings: incoming.settings || { emailNotif: true }
                };

                db.revision += 1;
                saveDb(false);
                broadcastSync(db.revision, COLLECTIONS, reqUser.name);

                return sendJson(res, 200, {
                    ok: true,
                    revision: db.revision,
                    state: sanitizeStateForUser(reqUser)
                });
            }

            // Unduh Backup JSON (tanpa hash password)
            if (pathname === '/api/admin/backup' && req.method === 'GET') {
                if (!hasPerm(reqUser, 'settings_manage')) {
                    return sendJson(res, 403, { error: 'Akses ditolak.' });
                }
                const payload = {
                    exportedAt: new Date().toISOString(),
                    revision: db.revision,
                    ...sanitizeStateForUser(reqUser)
                };
                return sendJson(res, 200, payload);
            }

            return sendJson(res, 404, { error: 'Endpoint API tidak ditemukan.' });
        }

        // Static file serving: public/index.html
        const indexPath = path.join(PUBLIC_DIR, 'index.html');
        if (fs.existsSync(indexPath)) {
            res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
            return fs.createReadStream(indexPath).pipe(res);
        }
        res.writeHead(404, { 'Content-Type': 'text/plain; charset=utf-8' });
        res.end('File public/index.html belum ditemukan.');
    } catch (err) {
        if (err && err.message === 'PAYLOAD_TOO_LARGE') {
            return sendJson(res, 413, { error: 'Ukuran data terlalu besar (maks 12 MB).' });
        }
        if (err && err.message === 'INVALID_JSON') {
            return sendJson(res, 400, { error: 'Format JSON tidak valid.' });
        }
        console.error('[SERVER ERROR]', err);
        return sendJson(res, 500, { error: 'Terjadi kesalahan internal pada server.' });
    }
});

// Heartbeat SSE setiap 25 detik agar koneksi tidak diputus proxy/Nginx
setInterval(() => {
    sseClients.forEach(client => {
        try { client.write(': ping\n\n'); } catch (_) { sseClients.delete(client); }
    });
}, 25000);

loadDbAndSessions();
server.listen(PORT, HOST, () => {
    console.log(`IT Support Sync Server berjalan di http://${HOST}:${PORT}`);
    console.log(`Data tersimpan di: ${DATA_DIR}`);
});