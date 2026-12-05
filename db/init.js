const fs = require('fs');
const path = require('path');
const Database = require('better-sqlite3');
const bcrypt = require('bcrypt');
const { ROLE, BCRYPT_ROUNDS } = require('../constants');

const DATA_DIR = path.join(__dirname, '..', 'data');
const DB_PATH = path.join(DATA_DIR, 'database.db');
const HIGH_SECURITY_DIR = path.join(DATA_DIR, 'high-security');
/* 高墙文件配图：文件名与 data/high-security/<编号>.md 一一对应（A2.md → A2.webp） */
const PLAYWALL_IMG_DIR = path.join(DATA_DIR, 'playwallimg');

if (!fs.existsSync(DATA_DIR)) {
    fs.mkdirSync(DATA_DIR);
}
if (!fs.existsSync(PLAYWALL_IMG_DIR)) {
    fs.mkdirSync(PLAYWALL_IMG_DIR, { recursive: true });
}

const db = new Database(DB_PATH);
db.pragma('journal_mode = WAL');
db.pragma('foreign_keys = ON');

if (!fs.existsSync(HIGH_SECURITY_DIR)) {
    fs.mkdirSync(HIGH_SECURITY_DIR, { recursive: true });
    fs.writeFileSync(
        path.join(HIGH_SECURITY_DIR, 'welcome.md'),
        '# 欢迎访问高墙数据库\n\n此区域存放绝密档案。\n\n- 请遵守保密协议\n- 违者将被抹除'
    );
}

db.exec(`CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY,
    username TEXT UNIQUE,
    password TEXT,
    password_hash TEXT,
    name TEXT,
    is_admin INTEGER,
    role INTEGER DEFAULT 0,
    email TEXT,
    email_verified INTEGER DEFAULT 0,
    created_at INTEGER
)`);

db.exec(`CREATE TABLE IF NOT EXISTS characters (
    id TEXT PRIMARY KEY,
    user_id INTEGER,
    data TEXT,
    created_at INTEGER,
    FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE
)`);

db.exec(`CREATE TABLE IF NOT EXISTS system_config (
    key TEXT PRIMARY KEY,
    value TEXT
)`);

db.exec(`CREATE TABLE IF NOT EXISTS verification_codes (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    email TEXT,
    code TEXT,
    type TEXT,
    expires_at INTEGER,
    used INTEGER DEFAULT 0
)`);

db.exec(`CREATE TABLE IF NOT EXISTS character_authorizations (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    character_id TEXT,
    manager_id INTEGER,
    auth_code TEXT UNIQUE,
    created_at INTEGER,
    FOREIGN KEY(character_id) REFERENCES characters(id) ON DELETE CASCADE,
    FOREIGN KEY(manager_id) REFERENCES users(id) ON DELETE CASCADE
)`);

db.exec(`CREATE TABLE IF NOT EXISTS character_shares (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    character_id TEXT,
    share_code TEXT UNIQUE,
    password_hash TEXT,
    created_at INTEGER,
    expires_at INTEGER,
    FOREIGN KEY(character_id) REFERENCES characters(id) ON DELETE CASCADE
)`);
db.exec(`CREATE TABLE IF NOT EXISTS document_permissions (
    user_id INTEGER,
    filename TEXT,
    granted_at INTEGER,
    PRIMARY KEY (user_id, filename),
    FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE
)`);

db.exec(`CREATE TABLE IF NOT EXISTS character_document_permissions (
    character_id TEXT,
    filename TEXT,
    granted_at INTEGER,
    PRIMARY KEY (character_id, filename),
    FOREIGN KEY(character_id) REFERENCES characters(id) ON DELETE CASCADE
)`);

db.exec(`CREATE TABLE IF NOT EXISTS character_messages (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    character_id TEXT,
    sender_id INTEGER,
    sender_name TEXT,
    subject TEXT,
    content TEXT,
    message_type TEXT DEFAULT 'mail',
    hw_filename TEXT,
    read INTEGER DEFAULT 0,
    created_at INTEGER,
    FOREIGN KEY(character_id) REFERENCES characters(id) ON DELETE CASCADE,
    FOREIGN KEY(sender_id) REFERENCES users(id) ON DELETE SET NULL
)`);

db.exec(`CREATE TABLE IF NOT EXISTS field_missions (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    description TEXT,
    status TEXT DEFAULT 'active',
    created_by INTEGER,
    created_at INTEGER,
    updated_at INTEGER,
    FOREIGN KEY(created_by) REFERENCES users(id) ON DELETE SET NULL
)`);

db.exec(`CREATE TABLE IF NOT EXISTS field_mission_members (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    mission_id TEXT NOT NULL,
    character_id TEXT NOT NULL,
    member_status TEXT DEFAULT '待命',
    joined_at INTEGER,
    FOREIGN KEY(mission_id) REFERENCES field_missions(id) ON DELETE CASCADE,
    FOREIGN KEY(character_id) REFERENCES characters(id) ON DELETE CASCADE,
    UNIQUE(mission_id, character_id)
)`);

db.exec(`CREATE TABLE IF NOT EXISTS manager_inbox (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    manager_id INTEGER NOT NULL,
    sender_character_id TEXT,
    sender_name TEXT,
    subject TEXT,
    content TEXT,
    message_type TEXT DEFAULT 'mail',
    report_data TEXT,
    read INTEGER DEFAULT 0,
    created_at INTEGER,
    FOREIGN KEY(manager_id) REFERENCES users(id) ON DELETE CASCADE,
    FOREIGN KEY(sender_character_id) REFERENCES characters(id) ON DELETE SET NULL
)`);

db.exec(`CREATE TABLE IF NOT EXISTS branches (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    description TEXT,
    created_by INTEGER,
    created_at INTEGER,
    updated_at INTEGER,
    FOREIGN KEY(created_by) REFERENCES users(id) ON DELETE SET NULL
)`);

db.exec(`CREATE TABLE IF NOT EXISTS requisitions (
    id TEXT PRIMARY KEY,
    manager_id INTEGER NOT NULL,
    name TEXT NOT NULL,
    pd TEXT,
    effect TEXT,
    type TEXT DEFAULT 'basic',
    price INTEGER DEFAULT 0,
    prices TEXT,
    created_at INTEGER,
    FOREIGN KEY(manager_id) REFERENCES users(id) ON DELETE CASCADE
)`);

const requisitionsColumns = db.pragma('table_info(requisitions)');
const hasType = requisitionsColumns.some(col => col.name === 'type');
const hasPrice = requisitionsColumns.some(col => col.name === 'price');
const hasOnce = requisitionsColumns.some(col => col.name === 'once');

if (!hasType) {
    console.log('正在添加 type 字段到 requisitions 表...');
    try {
        db.exec("ALTER TABLE requisitions ADD COLUMN type TEXT DEFAULT 'basic'");
        console.log('✓ type 字段添加成功');
    } catch (err) {
        console.error('添加 type 字段失败:', err);
    }
}

if (!hasPrice) {
    console.log('正在添加 price 字段到 requisitions 表...');
    try {
        db.exec('ALTER TABLE requisitions ADD COLUMN price INTEGER DEFAULT 0');
        console.log('✓ price 字段添加成功');
    } catch (err) {
        console.error('添加 price 字段失败:', err);
    }
}

if (!hasOnce) {
    console.log('正在添加 once 字段到 requisitions 表...');
    try {
        db.exec('ALTER TABLE requisitions ADD COLUMN once INTEGER DEFAULT 0');
        console.log('✓ once 字段添加成功');
    } catch (err) {
        console.error('添加 once 字段失败:', err);
    }
}

// 一次性申领物使用标记（购买记录已使用=1）
const purchaseCols = db.pragma('table_info(requisition_purchases)');
const hasUsed = purchaseCols.some(col => col.name === 'used');
if (!hasUsed) {
    console.log('正在添加 used 字段到 requisition_purchases 表...');
    try {
        db.exec('ALTER TABLE requisition_purchases ADD COLUMN used INTEGER DEFAULT 0');
        console.log('✓ used 字段添加成功');
    } catch (err) {
        console.error('添加 used 字段失败:', err);
    }
}

// 分部图标与介绍短语（分部管理）
['icon', 'intro'].forEach(col => {
    const has = db.pragma('table_info(branches)').some(c => c.name === col);
    if (!has) {
        console.log(`正在添加 ${col} 字段到 branches 表...`);
        try {
            db.exec(`ALTER TABLE branches ADD COLUMN ${col} TEXT DEFAULT ''`);
            console.log(`✓ ${col} 字段添加成功`);
        } catch (err) {
            console.error(`添加 ${col} 字段失败:`, err);
        }
    }
});

db.exec(`CREATE TABLE IF NOT EXISTS requisition_purchases (
    id TEXT PRIMARY KEY,
    character_id TEXT NOT NULL,
    requisition_id TEXT NOT NULL,
    price INTEGER NOT NULL,
    purchased_at INTEGER,
    FOREIGN KEY(character_id) REFERENCES characters(id) ON DELETE CASCADE,
    FOREIGN KEY(requisition_id) REFERENCES requisitions(id) ON DELETE CASCADE
)`);

db.exec(`CREATE TABLE IF NOT EXISTS user_requisition_permissions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL,
    requisition_id TEXT NOT NULL,
    granted_at INTEGER,
    UNIQUE(user_id, requisition_id),
    FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE,
    FOREIGN KEY(requisition_id) REFERENCES requisitions(id) ON DELETE CASCADE
)`);

db.exec(`CREATE TABLE IF NOT EXISTS branch_managers (
    branch_id TEXT NOT NULL,
    manager_id INTEGER NOT NULL,
    assigned_at INTEGER,
    PRIMARY KEY(branch_id, manager_id),
    FOREIGN KEY(branch_id) REFERENCES branches(id) ON DELETE CASCADE,
    FOREIGN KEY(manager_id) REFERENCES users(id) ON DELETE CASCADE
)`);

db.exec(`CREATE TABLE IF NOT EXISTS mission_reports (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    mission_id TEXT NOT NULL,
    submitted_by TEXT,
    original_data TEXT,
    revised_data TEXT,
    annotations TEXT,
    rating TEXT,
    scatter_value INTEGER DEFAULT 0,
    status TEXT DEFAULT 'submitted',
    submitted_at INTEGER,
    reviewed_at INTEGER,
    sent_at INTEGER,
    FOREIGN KEY(mission_id) REFERENCES field_missions(id) ON DELETE CASCADE,
    FOREIGN KEY(submitted_by) REFERENCES characters(id) ON DELETE SET NULL
)`);

db.exec(`CREATE TABLE IF NOT EXISTS mission_inbox (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    mission_id TEXT NOT NULL,
    sender_character_id TEXT,
    sender_name TEXT,
    subject TEXT,
    content TEXT,
    message_type TEXT DEFAULT 'mail',
    report_id INTEGER,
    read INTEGER DEFAULT 0,
    created_at INTEGER,
    FOREIGN KEY(mission_id) REFERENCES field_missions(id) ON DELETE CASCADE,
    FOREIGN KEY(sender_character_id) REFERENCES characters(id) ON DELETE SET NULL,
    FOREIGN KEY(report_id) REFERENCES mission_reports(id) ON DELETE SET NULL
)`);

const fieldMissionsColumns = db.pragma('table_info(field_missions)');
const fieldMissionsColNames = fieldMissionsColumns.map(c => c.name);
if (!fieldMissionsColNames.includes('mission_type')) {
    db.exec("ALTER TABLE field_missions ADD COLUMN mission_type TEXT DEFAULT 'containment'");
}
if (!fieldMissionsColNames.includes('chaos_value')) {
    db.exec('ALTER TABLE field_missions ADD COLUMN chaos_value INTEGER DEFAULT 0');
}
if (!fieldMissionsColNames.includes('scatter_value')) {
    db.exec('ALTER TABLE field_missions ADD COLUMN scatter_value INTEGER DEFAULT 0');
}
if (!fieldMissionsColNames.includes('branch_id')) {
    db.exec('ALTER TABLE field_missions ADD COLUMN branch_id TEXT');
}
if (!fieldMissionsColNames.includes('report_status')) {
    db.exec("ALTER TABLE field_missions ADD COLUMN report_status TEXT DEFAULT 'none'");
}
if (!fieldMissionsColNames.includes('weather')) {
    db.exec('ALTER TABLE field_missions ADD COLUMN weather TEXT DEFAULT ""');
}

const charMessagesColumns = db.pragma('table_info(character_messages)');
const charMessagesColNames = charMessagesColumns.map(c => c.name);
if (!charMessagesColNames.includes('message_type')) {
    db.exec("ALTER TABLE character_messages ADD COLUMN message_type TEXT DEFAULT 'mail'");
}
if (!charMessagesColNames.includes('hw_filename')) {
    db.exec('ALTER TABLE character_messages ADD COLUMN hw_filename TEXT');
}
if (!charMessagesColNames.includes('from_character_id')) {
    db.exec('ALTER TABLE character_messages ADD COLUMN from_character_id TEXT');
}
if (!charMessagesColNames.includes('recipient_name')) {
    db.exec('ALTER TABLE character_messages ADD COLUMN recipient_name TEXT');
}

const defaultConfigs = [
    ['registration_enabled', 'true'],
    ['email_registration_enabled', 'false'],
    ['smtp_host', ''],
    ['smtp_port', '587'],
    ['smtp_user', ''],
    ['smtp_pass', ''],
    ['smtp_from', ''],
    ['smtp_secure', 'false'],
    ['cos_enabled', 'false'],
    ['cos_secret_id', ''],
    ['cos_secret_key', ''],
    ['cos_bucket', ''],
    ['cos_region', ''],
    ['cos_domain', ''],
];

defaultConfigs.forEach(([key, value]) => {
    db.prepare('INSERT OR IGNORE INTO system_config (key, value) VALUES (?, ?)').run(key, value);
});

const usersColumns = db.pragma('table_info(users)');
const usersColNames = usersColumns.map(c => c.name);

if (!usersColNames.includes('password_hash')) {
    db.exec('ALTER TABLE users ADD COLUMN password_hash TEXT');
}
if (!usersColNames.includes('role')) {
    db.exec('ALTER TABLE users ADD COLUMN role INTEGER DEFAULT 0');
}
if (!usersColNames.includes('email')) {
    db.exec('ALTER TABLE users ADD COLUMN email TEXT');
}
if (!usersColNames.includes('email_verified')) {
    db.exec('ALTER TABLE users ADD COLUMN email_verified INTEGER DEFAULT 0');
}
if (!usersColNames.includes('created_at')) {
    db.exec('ALTER TABLE users ADD COLUMN created_at INTEGER');
}

const plainPasswordUsers = db
    .prepare(
        'SELECT id, password, password_hash, is_admin, role FROM users WHERE password_hash IS NULL AND password IS NOT NULL'
    )
    .all();
if (plainPasswordUsers) {
    for (const user of plainPasswordUsers) {
        try {
            const hash = bcrypt.hashSync(user.password, BCRYPT_ROUNDS);
            const newRole = user.is_admin ? ROLE.SUPER_ADMIN : user.role || ROLE.PLAYER;
            db.prepare('UPDATE users SET password_hash = ?, role = ? WHERE id = ?').run(hash, newRole, user.id);
        } catch (e) {
            console.error('密码迁移失败:', e);
        }
    }
}

db.exec(`CREATE TABLE IF NOT EXISTS siphon_products (
    id TEXT PRIMARY KEY,
    manager_id INTEGER NOT NULL,
    name TEXT NOT NULL,
    description TEXT,
    price INTEGER NOT NULL DEFAULT 0,
    created_at INTEGER,
    FOREIGN KEY(manager_id) REFERENCES users(id) ON DELETE CASCADE
)`);

db.exec(`CREATE TABLE IF NOT EXISTS siphon_purchases (
    id TEXT PRIMARY KEY,
    character_id TEXT NOT NULL,
    product_id TEXT NOT NULL,
    price INTEGER NOT NULL,
    purchased_at INTEGER,
    FOREIGN KEY(character_id) REFERENCES characters(id) ON DELETE CASCADE,
    FOREIGN KEY(product_id) REFERENCES siphon_products(id) ON DELETE CASCADE
)`);

const NEW_ADMIN_USERNAME = 'jiuzhoulu';
const NEW_ADMIN_PASSWORD = 'jiuzhoulu888';

const adminRow = db.prepare('SELECT * FROM users WHERE username = ?').get(NEW_ADMIN_USERNAME);
if (!adminRow) {
    const adminHash = bcrypt.hashSync(NEW_ADMIN_PASSWORD, BCRYPT_ROUNDS);
    const testHash = bcrypt.hashSync('111', BCRYPT_ROUNDS);
    /* 显式列名：users 表经迁移追加过登录记忆列，按位置的 VALUES 会因列数不符出错 */
    db.prepare(`INSERT OR IGNORE INTO users (id, username, password, password_hash, name, is_admin, role, email, email_verified, created_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`).run(
        999,
        NEW_ADMIN_USERNAME,
        NEW_ADMIN_PASSWORD,
        adminHash,
        '管理员',
        1,
        ROLE.SUPER_ADMIN,
        null,
        0,
        Date.now()
    );
    db.prepare(`INSERT OR IGNORE INTO users (id, username, password, password_hash, name, is_admin, role, email, email_verified, created_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`).run(
        1,
        '111',
        '111',
        testHash,
        '测试员',
        0,
        ROLE.PLAYER,
        null,
        0,
        Date.now()
    );
}

db.exec(`CREATE TABLE IF NOT EXISTS user_branches (
    user_id INTEGER NOT NULL,
    branch_id TEXT NOT NULL,
    assigned_at INTEGER,
    PRIMARY KEY(user_id, branch_id),
    FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE,
    FOREIGN KEY(branch_id) REFERENCES branches(id) ON DELETE CASCADE
)`);

const BRANCH_MIGRATION_KEY = 'branch_migration_v2';
const branchMigrationRow = db.prepare('SELECT value FROM system_config WHERE key = ?').get(BRANCH_MIGRATION_KEY);
if (!branchMigrationRow) {
    console.log('=== 开始分部系统迁移 ===');
    const HEADQUARTERS_ID = 'hq-sanlian';
    const now = Date.now();

    const addBranchColumns = table => {
        const columns = db.pragma(`table_info(${table})`);
        const names = columns.map(c => c.name);
        if (!names.includes('branch_id')) {
            try {
                db.exec(`ALTER TABLE ${table} ADD COLUMN branch_id TEXT`);
            } catch (err) {
                if (!err.message.includes('duplicate')) console.error(`添加 ${table}.branch_id 失败:`, err);
            }
        }
    };

    addBranchColumns('characters');
    addBranchColumns('requisitions');
    addBranchColumns('siphon_products');
    addBranchColumns('manager_inbox');

    try {
        db.prepare(
            `INSERT OR IGNORE INTO branches (id, name, description, created_by, created_at, updated_at)
            VALUES (?, '三联城本部', '系统默认分部，迁移自原有数据', 999, ?, ?)`
        ).run(HEADQUARTERS_ID, now, now);
    } catch (err) {
        console.error('创建本部分部失败:', err);
    }

    db.prepare('UPDATE characters SET branch_id = ? WHERE branch_id IS NULL').run(HEADQUARTERS_ID);
    db.prepare('UPDATE requisitions SET branch_id = ? WHERE branch_id IS NULL').run(HEADQUARTERS_ID);
    db.prepare('UPDATE siphon_products SET branch_id = ? WHERE branch_id IS NULL').run(HEADQUARTERS_ID);
    db.prepare('UPDATE field_missions SET branch_id = ? WHERE branch_id IS NULL').run(HEADQUARTERS_ID);
    db.prepare('UPDATE manager_inbox SET branch_id = ? WHERE branch_id IS NULL').run(HEADQUARTERS_ID);

    const allUsers = db.prepare('SELECT id FROM users').all();
    if (allUsers) {
        const insertUserBranch = db.prepare(
            'INSERT OR IGNORE INTO user_branches (user_id, branch_id, assigned_at) VALUES (?, ?, ?)'
        );
        for (const u of allUsers) insertUserBranch.run(u.id, HEADQUARTERS_ID, now);
    }

    const allAuths = db.prepare('SELECT DISTINCT manager_id FROM character_authorizations').all();
    if (allAuths) {
        const insertAuthBranch = db.prepare(
            'INSERT OR IGNORE INTO user_branches (user_id, branch_id, assigned_at) VALUES (?, ?, ?)'
        );
        for (const a of allAuths) insertAuthBranch.run(a.manager_id, HEADQUARTERS_ID, now);
    }

    db.prepare(`INSERT OR IGNORE INTO system_config (key, value) VALUES (?, ?)`).run(BRANCH_MIGRATION_KEY, String(now));
    console.log('✓ 分部系统迁移完成：三联城本部已创建，所有数据已归入');
}

db.exec(`CREATE TABLE IF NOT EXISTS branch_applications (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL,
    branch_id TEXT NOT NULL,
    status TEXT DEFAULT 'pending',
    created_at INTEGER NOT NULL,
    reviewed_at INTEGER,
    reviewed_by INTEGER,
    FOREIGN KEY (branch_id) REFERENCES branches(id) ON DELETE CASCADE
)`);

// 注册邀请码：经理/超管生成，注册时必填，一次性使用
db.exec(`CREATE TABLE IF NOT EXISTS invite_codes (
    code TEXT PRIMARY KEY,
    created_by INTEGER NOT NULL,
    created_at INTEGER NOT NULL,
    used_by INTEGER,
    used_at INTEGER
)`);

db.exec(`CREATE TABLE IF NOT EXISTS anomaly_templates (
    id TEXT PRIMARY KEY,
    branch_id TEXT NOT NULL,
    name TEXT NOT NULL,
    trig TEXT DEFAULT '',
    qual TEXT DEFAULT '',
    succ TEXT DEFAULT '',
    fail TEXT DEFAULT '',
    passive INTEGER DEFAULT 0,
    chk INTEGER DEFAULT 0,
    tdesc TEXT DEFAULT '',
    t1 TEXT DEFAULT '',
    t1v TEXT DEFAULT '',
    t2 TEXT DEFAULT '',
    t2v TEXT DEFAULT '',
    t3 TEXT DEFAULT '',
    t3v TEXT DEFAULT '',
    p1 TEXT DEFAULT '[]',
    p2 TEXT DEFAULT '[]',
    p3 TEXT DEFAULT '[]',
    sub_on INTEGER DEFAULT 0,
    sub TEXT DEFAULT '',
    list_on INTEGER DEFAULT 0,
    alist_name TEXT DEFAULT '',
    alist TEXT DEFAULT '[]',
    doc_filename TEXT DEFAULT '',
    created_at INTEGER,
    FOREIGN KEY (branch_id) REFERENCES branches(id) ON DELETE CASCADE
)`);

// 旧库迁移：anomaly_templates 加 passive / t3 / t3v / p3 列
try {
    const anomTplCols = db.pragma('table_info(anomaly_templates)').map(c => c.name);
    if (!anomTplCols.includes('passive')) {
        db.exec('ALTER TABLE anomaly_templates ADD COLUMN passive INTEGER DEFAULT 0');
    }
    if (!anomTplCols.includes('t3')) {
        db.exec('ALTER TABLE anomaly_templates ADD COLUMN t3 TEXT DEFAULT ""');
    }
    if (!anomTplCols.includes('t3v')) {
        db.exec('ALTER TABLE anomaly_templates ADD COLUMN t3v TEXT DEFAULT ""');
    }
    if (!anomTplCols.includes('p3')) {
        db.exec("ALTER TABLE anomaly_templates ADD COLUMN p3 TEXT DEFAULT '[]'");
    }
    if (!anomTplCols.includes('sub_on')) {
        db.exec('ALTER TABLE anomaly_templates ADD COLUMN sub_on INTEGER DEFAULT 0');
    }
    if (!anomTplCols.includes('sub')) {
        db.exec('ALTER TABLE anomaly_templates ADD COLUMN sub TEXT DEFAULT ""');
    }
    if (!anomTplCols.includes('list_on')) {
        db.exec('ALTER TABLE anomaly_templates ADD COLUMN list_on INTEGER DEFAULT 0');
    }
    if (!anomTplCols.includes('alist')) {
        db.exec("ALTER TABLE anomaly_templates ADD COLUMN alist TEXT DEFAULT '[]'");
    }
    if (!anomTplCols.includes('alist_name')) {
        db.exec("ALTER TABLE anomaly_templates ADD COLUMN alist_name TEXT DEFAULT ''");
    }
} catch (e) {}


db.exec(`CREATE TABLE IF NOT EXISTS npc_templates (
    id TEXT PRIMARY KEY,
    branch_id TEXT NOT NULL,
    name TEXT NOT NULL,
    actor TEXT DEFAULT '',
    description TEXT DEFAULT '',
    conn TEXT DEFAULT '',
    lvl INTEGER DEFAULT 0,
    act INTEGER DEFAULT 0,
    created_at INTEGER,
    FOREIGN KEY (branch_id) REFERENCES branches(id) ON DELETE CASCADE
)`);

db.exec(`CREATE TABLE IF NOT EXISTS image_library (
    id TEXT PRIMARY KEY,
    filename TEXT NOT NULL,
    original_name TEXT DEFAULT '',
    category TEXT DEFAULT 'npc',
    uploaded_by INTEGER,
    created_at INTEGER
)`);

try {
    db.exec(`ALTER TABLE image_library ADD COLUMN folder TEXT DEFAULT '默认'`);
} catch {}

db.exec(`CREATE TABLE IF NOT EXISTS mission_boards (
    id TEXT PRIMARY KEY,
    mission_id TEXT NOT NULL,
    name TEXT DEFAULT '',
    show_connections INTEGER DEFAULT 1,
    created_at INTEGER
)`);

db.exec(`CREATE TABLE IF NOT EXISTS board_images (
    id TEXT PRIMARY KEY,
    board_id TEXT NOT NULL,
    image_lib_id TEXT NOT NULL,
    name TEXT DEFAULT '',
    m_x REAL DEFAULT 100,
    m_y REAL DEFAULT 100,
    m_w REAL DEFAULT 120,
    m_h REAL DEFAULT 120,
    p_x REAL DEFAULT 100,
    p_y REAL DEFAULT 100,
    p_w REAL DEFAULT 120,
    p_h REAL DEFAULT 120,
    is_map_node INTEGER DEFAULT 0,
    z_index INTEGER DEFAULT 0,
    created_at INTEGER,
    FOREIGN KEY (board_id) REFERENCES mission_boards(id) ON DELETE CASCADE
)`);

db.exec(`CREATE TABLE IF NOT EXISTS board_connections (
    id TEXT PRIMARY KEY,
    board_id TEXT NOT NULL,
    node_a TEXT NOT NULL,
    node_b TEXT NOT NULL,
    label TEXT DEFAULT '',
    created_at INTEGER,
    FOREIGN KEY (board_id) REFERENCES mission_boards(id) ON DELETE CASCADE
)`);

db.exec(`CREATE TABLE IF NOT EXISTS player_npc_connections (
    id TEXT PRIMARY KEY,
    board_id TEXT NOT NULL,
    node_a TEXT NOT NULL,
    node_b TEXT NOT NULL,
    conn_type TEXT DEFAULT 'neutral',
    label TEXT DEFAULT '',
    created_at INTEGER,
    FOREIGN KEY (board_id) REFERENCES mission_boards(id) ON DELETE CASCADE
)`);

/* 白板便签贴纸：kind = note 便签 / clock 时钟 / slider 滑动条 / text 文本块 / counter 计数器；
   visibility = all 全员 / manager 仅经理 / self 仅自己；locked = 1 他人只读；pinned = 1 置顶；
   hidden = 1 隐藏（仅经理可设，玩家不可见）；self_user_id = 设为「仅自己可见」的操作者 */
db.exec(`CREATE TABLE IF NOT EXISTS board_notes (
    id TEXT PRIMARY KEY,
    board_id TEXT NOT NULL,
    user_id INTEGER NOT NULL,
    kind TEXT NOT NULL DEFAULT 'note',
    title TEXT DEFAULT '',
    data TEXT DEFAULT '{}',
    visibility TEXT NOT NULL DEFAULT 'all',
    locked INTEGER NOT NULL DEFAULT 0,
    pinned INTEGER NOT NULL DEFAULT 0,
    hidden INTEGER NOT NULL DEFAULT 0,
    self_user_id INTEGER,
    x REAL NOT NULL DEFAULT 160,
    y REAL NOT NULL DEFAULT 160,
    z_order INTEGER NOT NULL DEFAULT 0,
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL,
    FOREIGN KEY (board_id) REFERENCES mission_boards(id) ON DELETE CASCADE
)`);

/* 迁移：旧库补 hidden / self_user_id 列 */
(function migrateBoardNotes() {
    try {
        const cols = db.prepare('PRAGMA table_info(board_notes)').all().map(c => c.name);
        if (cols.length && !cols.includes('hidden')) {
            db.exec('ALTER TABLE board_notes ADD COLUMN hidden INTEGER NOT NULL DEFAULT 0');
        }
        if (cols.length && !cols.includes('self_user_id')) {
            db.exec('ALTER TABLE board_notes ADD COLUMN self_user_id INTEGER');
        }
    } catch (e) {}
})();

db.exec(`CREATE TABLE IF NOT EXISTS destruction_tracks (
    branch_id TEXT NOT NULL,
    cell_index INTEGER NOT NULL,
    marked_at INTEGER,
    PRIMARY KEY (branch_id, cell_index)
)`);

/* 迁移：users 补跨设备登录记忆列
   last_char_id / last_branch_id = 上次激活角色与分部（登录时下发，跨设备恢复）
   ask_char_on_login = 每次登录弹出角色选择界面的开关（0 关 / 1 开） */
(function migrateUserLoginPrefs() {
    try {
        const cols = db.prepare('PRAGMA table_info(users)').all().map(c => c.name);
        if (cols.length && !cols.includes('last_char_id')) {
            db.exec('ALTER TABLE users ADD COLUMN last_char_id TEXT');
        }
        if (cols.length && !cols.includes('last_branch_id')) {
            db.exec('ALTER TABLE users ADD COLUMN last_branch_id TEXT');
        }
        if (cols.length && !cols.includes('ask_char_on_login')) {
            db.exec('ALTER TABLE users ADD COLUMN ask_char_on_login INTEGER NOT NULL DEFAULT 0');
        }
    } catch (e) {
        console.error('users 登录记忆列迁移失败:', e);
    }
})();

module.exports = { db, DATA_DIR, HIGH_SECURITY_DIR, PLAYWALL_IMG_DIR };
