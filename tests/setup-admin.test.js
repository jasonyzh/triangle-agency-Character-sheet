const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { randomBytes } = require('node:crypto');
const { spawnSync } = require('node:child_process');
const Database = require('better-sqlite3');
const bcrypt = require('bcrypt');

// 复制初始化代码，在独立的 data/ 目录执行，禁止直接加载项目的数据库。
function fixture(t) {
    const temp = fs.mkdtempDisposableSync(path.join(os.tmpdir(), 'ta-setup-'));
    const root = path.resolve(__dirname, '..');
    for (const file of ['constants.js', 'db/init.js', 'scripts/setup-admin.js']) {
        const dest = path.join(temp.path, file);
        fs.mkdirSync(path.dirname(dest), { recursive: true });
        fs.copyFileSync(path.join(root, file), dest);
    }
    const env = { ...process.env, NODE_PATH: path.join(root, 'node_modules') };
    delete env.TA_ADMIN_USERNAME;
    delete env.TA_ADMIN_PASSWORD;
    delete env.JWT_SECRET;
    const run = (credentials = {}, expected = 0) => {
        const result = spawnSync(process.execPath, ['scripts/setup-admin.js'], {
            cwd: temp.path, env: { ...env, ...credentials }, encoding: 'utf8', timeout: 15000
        });
        const output = result.stdout + result.stderr;
        if (credentials.TA_ADMIN_PASSWORD) assert.ok(!output.includes(credentials.TA_ADMIN_PASSWORD));
        assert.equal(result.status, expected, output);
        return output;
    };
    const data = path.join(temp.path, 'data');
    fs.mkdirSync(data);
    const db = new Database(path.join(data, 'database.db'));
    t.after(() => {
        db.close();
        temp.remove();
    });
    return { run, db, key: path.join(data, '.jwt-secret') };
}

function credentials() {
    return { TA_ADMIN_USERNAME: randomBytes(8).toString('hex'), TA_ADMIN_PASSWORD: randomBytes(24).toString('base64url') };
}

test('无交互输入时不创建默认用户，拒绝缺失、过短和超出 bcrypt 限制的密码', t => {
    const { run, db } = fixture(t);
    assert.match(run({}, 1), /setup:admin/);
    const account = credentials();
    run({ TA_ADMIN_USERNAME: account.TA_ADMIN_USERNAME }, 1);
    run({ ...account, TA_ADMIN_PASSWORD: account.TA_ADMIN_PASSWORD.slice(0, 8) }, 1);
    run({ ...account, TA_ADMIN_PASSWORD: account.TA_ADMIN_PASSWORD.repeat(3) }, 1);
    assert.equal(db.prepare('SELECT count(*) n FROM users').get().n, 0);
    assert.equal(db.pragma('foreign_key_check').length, 0);
});

test('首位管理员加入本部，只保存哈希。再次执行不覆盖账户或签名密钥', t => {
    const { run, db, key } = fixture(t);
    const account = credentials();
    run(account);
    const secret = fs.readFileSync(key, 'utf8');
    assert.ok(secret.length > 0);
    run(credentials());
    run();
    assert.equal(fs.readFileSync(key, 'utf8'), secret);
    const users = db.prepare('SELECT * FROM users').all();
    assert.equal(users.length, 1);
    const [admin] = users;
    assert.equal(admin.role, 2);
    assert.equal(admin.is_admin, 1);
    assert.equal(admin.username, account.TA_ADMIN_USERNAME);
    assert.equal(admin.password, null);
    assert.ok(bcrypt.compareSync(account.TA_ADMIN_PASSWORD, admin.password_hash));
    assert.ok(db.prepare('SELECT 1 FROM branches b JOIN user_branches u ON b.id = u.branch_id WHERE u.user_id = ? AND b.created_by = ?').get(admin.id, admin.id));
    assert.equal(db.pragma('foreign_key_check').length, 0);
});

test('迁移旧密码并保留新哈希，不覆盖同名普通用户', t => {
    const { run, db, key } = fixture(t);
    const user = credentials();
    const external = { JWT_SECRET: randomBytes(32).toString('hex') };
    run(external, 1);
    db.prepare('INSERT INTO users (username, password, role) VALUES (?, ?, 0)').run(user.TA_ADMIN_USERNAME, user.TA_ADMIN_PASSWORD);
    assert.match(run({ ...external, ...user }, 1), /已被占用/);
    const player = db.prepare('SELECT * FROM users').get();
    assert.equal(player.role, 0);
    assert.equal(player.password, null);
    assert.ok(bcrypt.compareSync(user.TA_ADMIN_PASSWORD, player.password_hash));
    run({ ...external, ...credentials() });
    const adminHash = db.prepare('SELECT password_hash FROM users WHERE role = 2').get().password_hash;
    db.prepare('UPDATE users SET password = ? WHERE role = 2').run(user.TA_ADMIN_PASSWORD);
    run(external);
    assert.equal(db.prepare('SELECT password_hash FROM users WHERE role = 2').get().password_hash, adminHash);
    assert.equal(db.prepare('SELECT count(*) n FROM users WHERE password IS NOT NULL').get().n, 0);
    assert.ok(!fs.existsSync(key));
});
