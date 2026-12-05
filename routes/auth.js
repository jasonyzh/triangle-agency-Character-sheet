const express = require('express');
const router = express.Router();
const bcrypt = require('bcrypt');
const { db } = require('../db/init');
const { ROLE, BCRYPT_ROUNDS, JWT_SECRET } = require('../constants');
const { getConfig, getAllConfig, generateVerificationCode, sendVerificationEmail } = require('../utils');
const jwt = require('jsonwebtoken');

router.get('/api/register/status', async (req, res) => {
    try {
        const regEnabled = await getConfig('registration_enabled');
        const emailEnabled = await getConfig('email_registration_enabled');
        res.json({
            registrationEnabled: regEnabled === 'true',
            emailRequired: emailEnabled === 'true'
        });
    } catch (e) {
        res.json({ registrationEnabled: false, emailRequired: false });
    }
});

router.post('/api/register/send-code', async (req, res) => {
    try {
        const { email } = req.body;
        if (!email) {
            return res.status(400).json({ success: false, message: '邮箱不能为空' });
        }

        const emailEnabled = await getConfig('email_registration_enabled');
        if (emailEnabled !== 'true') {
            return res.status(400).json({ success: false, message: '邮箱注册未启用' });
        }

        const existingUser = db.prepare('SELECT id FROM users WHERE email = ?').get(email);

        if (existingUser) {
            return res.status(400).json({ success: false, message: '该邮箱已被注册' });
        }

        const code = generateVerificationCode();
        const expiresAt = Date.now() + 5 * 60 * 1000;

        db.prepare('INSERT INTO verification_codes (email, code, type, expires_at) VALUES (?, ?, ?, ?)')
            .run(email, code, 'register', expiresAt);

        await sendVerificationEmail(email, code, 'register');

        res.json({ success: true, message: '验证码已发送' });
    } catch (e) {
        console.error('发送验证码失败:', e);
        res.status(500).json({ success: false, message: '发送失败: ' + e.message });
    }
});

router.post('/api/register/verify', async (req, res) => {
    try {
        const { username, password, name, email, code } = req.body;

        if (!username || !password) {
            return res.status(400).json({ success: false, message: '账号和密码必填' });
        }

        const regEnabled = await getConfig('registration_enabled');
        if (regEnabled !== 'true') {
            return res.status(400).json({ success: false, message: '注册功能已关闭' });
        }

        const emailEnabled = await getConfig('email_registration_enabled');

        /* 邀请码必填：无效/已用直接拦截（在验证码消耗之前，避免浪费邮箱验证码） */
        const invite = String(req.body.invite || '').trim();
        if (!invite) return res.status(400).json({ success: false, message: '需要邀请码才能注册' });
        const inviteRow = db.prepare('SELECT code, used_by FROM invite_codes WHERE code = ?').get(invite);
        if (!inviteRow) return res.status(400).json({ success: false, message: '邀请码无效' });
        if (inviteRow.used_by) return res.status(400).json({ success: false, message: '邀请码已被使用' });

        /* 用户名查重放在验证码消耗之前：撞车重试时不必重新收验证码 */
        const existingUser = db.prepare('SELECT id FROM users WHERE username = ?').get(username);
        if (existingUser) {
            return res.status(400).json({ success: false, message: '账号已存在' });
        }

        if (emailEnabled === 'true') {
            if (!email || !code) {
                return res.status(400).json({ success: false, message: '邮箱和验证码必填' });
            }

            const validCode = db.prepare('SELECT * FROM verification_codes WHERE email = ? AND code = ? AND type = ? AND used = 0 AND expires_at > ?')
                .get(email, code, 'register', Date.now());

            if (!validCode) {
                return res.status(400).json({ success: false, message: '验证码无效或已过期' });
            }

            db.prepare('UPDATE verification_codes SET used = 1 WHERE id = ?').run(validCode.id);
        }

        const passwordHash = await bcrypt.hash(password, BCRYPT_ROUNDS);
        const userId = Date.now();

        try {
            db.prepare('INSERT INTO users (id, username, password_hash, name, is_admin, role, email, email_verified, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)')
                .run(userId, username, passwordHash, name || '新职员', 0, ROLE.PLAYER, email || null, emailEnabled === 'true' ? 1 : 0, Date.now());
        } catch (err) {
            return res.status(500).json({ success: false, message: '注册失败' });
        }

        /* 消耗邀请码（带 used_by IS NULL 条件防并发重复消耗） */
        const consumed = db.prepare('UPDATE invite_codes SET used_by = ?, used_at = ? WHERE code = ? AND used_by IS NULL')
            .run(userId, Date.now(), inviteRow.code);
        if (consumed.changes !== 1) {
            db.prepare('DELETE FROM users WHERE id = ?').run(userId);
            return res.status(400).json({ success: false, message: '邀请码已被使用' });
        }

        res.json({ success: true, message: '注册成功' });
    } catch (e) {
        console.error('注册失败:', e);
        res.status(500).json({ success: false, message: '注册失败: ' + e.message });
    }
});

/* 用户是否可进入某分部：超管任意分部，其余按 user_branches 成员判定 */
function userCanAccessBranch(userId, role, branchId) {
    if (!branchId) return false;
    if (role >= ROLE.SUPER_ADMIN) {
        return !!db.prepare('SELECT id FROM branches WHERE id = ?').get(branchId);
    }
    return !!db.prepare('SELECT branch_id FROM user_branches WHERE user_id = ? AND branch_id = ?').get(userId, branchId);
}

/* 计算登录时下发的记忆状态：上次角色/分部（越权或已删则丢弃；分部失效时尝试从角色反推） */
function resolveLoginPrefs(user, role) {
    let lastCharId = user.last_char_id || null;
    if (lastCharId) {
        const c = db.prepare('SELECT user_id FROM characters WHERE id = ?').get(lastCharId);
        if (!c || c.user_id !== user.id) lastCharId = null;
    }
    let lastBranchId = user.last_branch_id || null;
    if (lastBranchId && !userCanAccessBranch(user.id, role, lastBranchId)) lastBranchId = null;
    if (!lastBranchId && lastCharId) {
        const c = db.prepare('SELECT branch_id FROM characters WHERE id = ?').get(lastCharId);
        if (c && c.branch_id && userCanAccessBranch(user.id, role, c.branch_id)) lastBranchId = c.branch_id;
    }
    return { lastCharId, lastBranchId, askCharOnLogin: !!user.ask_char_on_login };
}

router.post('/api/login', async (req, res) => {
    try {
        const { username, password } = req.body;

        const user = db.prepare('SELECT * FROM users WHERE username = ?').get(username);

        if (!user) {
            return res.status(401).json({ success: false, message: '账号或密码错误' });
        }

        let validPassword = false;
        if (user.password_hash) {
            validPassword = await bcrypt.compare(password, user.password_hash);
        } else if (user.password === password) {
            validPassword = true;
            const hash = await bcrypt.hash(password, BCRYPT_ROUNDS);
            db.prepare('UPDATE users SET password_hash = ? WHERE id = ?').run(hash, user.id);
        }

        if (!validPassword) {
            return res.status(401).json({ success: false, message: '账号或密码错误' });
        }

        const role = user.role !== undefined ? user.role : (user.is_admin ? ROLE.SUPER_ADMIN : ROLE.PLAYER);

        const token = jwt.sign(
            { userId: user.id, username: user.username, role: role },
            JWT_SECRET,
            { expiresIn: '24h' }
        );

        const branches = db.prepare(`SELECT b.* FROM user_branches ub JOIN branches b ON ub.branch_id = b.id WHERE ub.user_id = ?`).all(user.id);
        const prefs = resolveLoginPrefs(user, role);
        res.json({
            success: true,
            userId: user.id,
            isAdmin: role >= ROLE.SUPER_ADMIN,
            isManager: role >= ROLE.MANAGER,
            role: role,
            token: token,
            branches: branches || [],
            lastCharId: prefs.lastCharId,
            lastBranchId: prefs.lastBranchId,
            askCharOnLogin: prefs.askCharOnLogin
        });
    } catch (e) {
        console.error('登录失败:', e);
        res.status(500).json({ success: false, message: '服务器错误' });
    }
});

/* 保存跨设备登录记忆（前端 fire-and-forget 上报）：
   charId — 本人角色，服务端同时按角色所属分部推导 last_branch_id，保证两者一致；
   branchId — 可进入的分部；askCharOnLogin — 每次登录弹角色选择开关。均支持部分更新。 */
router.post('/api/user/login-prefs', require('../middleware/auth').authenticateToken, (req, res) => {
    try {
        const { charId, branchId, askCharOnLogin } = req.body;
        const user = db.prepare('SELECT id, role FROM users WHERE id = ?').get(req.user.userId);
        if (!user) return res.status(404).json({ success: false, message: '用户不存在' });

        const sets = [];
        const params = [];
        if (charId !== undefined) {
            if (charId === null || charId === '') {
                sets.push('last_char_id = NULL');
            } else {
                const c = db.prepare('SELECT user_id, branch_id FROM characters WHERE id = ?').get(String(charId));
                if (!c || c.user_id !== user.id) return res.status(403).json({ success: false, message: '无权设置该角色' });
                sets.push('last_char_id = ?');
                params.push(String(charId));
                if (c.branch_id) {
                    sets.push('last_branch_id = ?');
                    params.push(c.branch_id);
                }
            }
        }
        if (branchId !== undefined) {
            if (branchId === null || branchId === '') {
                sets.push('last_branch_id = NULL');
            } else {
                if (!userCanAccessBranch(user.id, user.role, String(branchId))) return res.status(403).json({ success: false, message: '无权设置该分部' });
                sets.push('last_branch_id = ?');
                params.push(String(branchId));
            }
        }
        if (askCharOnLogin !== undefined) {
            sets.push('ask_char_on_login = ?');
            params.push(askCharOnLogin ? 1 : 0);
        }
        if (sets.length) {
            params.push(user.id);
            db.prepare('UPDATE users SET ' + sets.join(', ') + ' WHERE id = ?').run(...params);
        }
        res.json({ success: true });
    } catch (e) {
        console.error('保存登录偏好失败:', e);
        res.status(500).json({ success: false, message: '保存失败' });
    }
});

router.get('/api/verify-token', require('../middleware/auth').authenticateToken, (req, res) => {
    res.json({
        valid: true,
        userId: req.user.userId,
        username: req.user.username,
        role: req.user.role
    });
});

module.exports = router;
