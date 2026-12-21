const { createInterface } = require('node:readline/promises');
const { Writable } = require('node:stream');
const bcrypt = require('bcrypt');
const { ROLE, BCRYPT_ROUNDS } = require('../constants');
const { db, HEADQUARTERS_ID } = require('../db/init');

function hasAdmin() {
    return !!db.prepare('SELECT 1 FROM users WHERE role = ? LIMIT 1').get(ROLE.SUPER_ADMIN);
}

async function readCredentials() {
    if (process.env.TA_ADMIN_USERNAME || process.env.TA_ADMIN_PASSWORD) {
        const username = process.env.TA_ADMIN_USERNAME || '';
        const password = process.env.TA_ADMIN_PASSWORD || '';
        delete process.env.TA_ADMIN_USERNAME;
        delete process.env.TA_ADMIN_PASSWORD;
        return { username, password };
    }
    if (!process.stdin.isTTY || !process.stdout.isTTY) {
        throw new Error('尚未创建超级管理员。请在服务器终端执行 npm run setup:admin，或同时设置 TA_ADMIN_USERNAME 和 TA_ADMIN_PASSWORD。');
    }

    // 使用 readline 的终端编辑功能，密码不回显，也不进入输入历史。
    let hidden = false;
    const output = new Writable({
        write(chunk, encoding, done) {
            if (!hidden) process.stdout.write(chunk);
            done();
        }
    });
    const rl = createInterface({ input: process.stdin, output, terminal: true, historySize: 0 });
    const controller = new AbortController();
    const options = { signal: controller.signal };
    rl.on('SIGINT', () => controller.abort());
    rl.on('close', () => controller.abort());
    try {
        console.log('首次部署，请创建超级管理员。密码至少 12 个字符，最多 72 个 UTF-8 字节。');
        const username = await rl.question('登录账号：', options);
        hidden = true;
        process.stdout.write('登录密码（输入时不显示）：');
        const password = await rl.question('', options);
        process.stdout.write('\n再次输入密码：');
        const confirm = await rl.question('', options);
        if (password !== confirm) throw new Error('两次输入的密码不一致');
        return { username, password };
    } catch (error) {
        if (error.name === 'AbortError') throw new Error('已取消创建超级管理员');
        throw error;
    } finally {
        rl.close();
        process.stdout.write('\n');
    }
}

async function ensureSuperAdmin() {
    if (hasAdmin()) return false;
    const credentials = await readCredentials();
    const username = credentials.username.trim();
    const password = credentials.password;
    if (!username || username.length > 64 || /[\r\n]/.test(username)) {
        throw new Error('请设置有效的登录账号，最长 64 个字符');
    }
    if (Array.from(password.trim()).length < 12 || Buffer.byteLength(password) > 72 || /[\r\n]/.test(password)) {
        throw new Error('密码至少 12 个非首尾空白字符，最多 72 个 UTF-8 字节，不能包含换行');
    }
    const hash = await bcrypt.hash(password, BCRYPT_ROUNDS);
    // 多个服务进程同时初始化时，拿到写锁后再次检查。
    return db.transaction(() => {
        if (hasAdmin()) return false;
        if (db.prepare('SELECT 1 FROM users WHERE username = ?').get(username)) {
            throw new Error('该账号已被占用，请选择新账号。已有用户不会被自动提权。');
        }
        const now = Date.now();
        const { lastInsertRowid } = db.prepare(`
            INSERT INTO users (username, password_hash, name, is_admin, role, created_at)
            VALUES (?, ?, ?, 1, ?, ?)
        `).run(username, hash, username, ROLE.SUPER_ADMIN, now);
        db.prepare('UPDATE branches SET created_by = ? WHERE id = ? AND created_by IS NULL')
            .run(lastInsertRowid, HEADQUARTERS_ID);
        db.prepare(`INSERT INTO user_branches (user_id, branch_id, assigned_at)
            SELECT ?, id, ? FROM branches WHERE id = ?`).run(lastInsertRowid, now, HEADQUARTERS_ID);
        return true;
    }).immediate();
}

if (require.main === module) {
    ensureSuperAdmin()
        .then(created => console.log(created ? '超级管理员已创建，可执行 npm start 启动服务。' : '已有超级管理员，未修改任何账号。'))
        .catch(error => {
            console.error('初始化失败：' + error.message);
            process.exitCode = 1;
        })
        .finally(() => db.close());
}

module.exports = { ensureSuperAdmin };
