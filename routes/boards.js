const express = require('express');
const router = express.Router();
const { db } = require('../db/init');
const { ROLE } = require('../constants');
const { authenticateToken, requireRole } = require('../middleware/auth');
const { v4: uuidv4 } = require('uuid');

function getOrCreateBoard(missionId) {
    let board = db.prepare('SELECT * FROM mission_boards WHERE mission_id = ?').get(missionId);
    if (board) return board;
    const id = uuidv4();
    db.prepare('INSERT INTO mission_boards (id, mission_id, name, created_at) VALUES (?, ?, ?, ?)')
        .run(id, missionId, '默认画板', Date.now());
    return { id, mission_id: missionId, name: '默认画板', show_connections: 1 };
}

router.get('/api/board/:missionId', authenticateToken, (req, res) => {
    try {
        const board = getOrCreateBoard(req.params.missionId);
        const images = db.prepare(`SELECT bi.*, il.filename as image_lib_filename
            FROM board_images bi
            LEFT JOIN image_library il ON bi.image_lib_id = il.id
            WHERE bi.board_id = ? ORDER BY bi.z_index`).all(board.id);
        const connections = db.prepare('SELECT * FROM board_connections WHERE board_id = ?').all(board.id);
        const mission = db.prepare('SELECT weather FROM field_missions WHERE id = ?').get(req.params.missionId);
        res.json({ success: true, board, images: images || [], connections: connections || [], weather: (mission && mission.weather) || '' });
    } catch (err) {
        res.status(500).json({ success: false, message: err.message });
    }
});

router.post('/api/board/:missionId/image', authenticateToken, requireRole(ROLE.MANAGER), (req, res) => {
    try {
        const { imageLibId, name, x, y, w, h, isMapNode } = req.body;
        if (!imageLibId) return res.status(400).json({ success: false, message: '缺少图片ID' });
        const board = getOrCreateBoard(req.params.missionId);
        const id = uuidv4();
        const nx = x || 100, ny = y || 100, nw = w || 120, nh = h || 120;
        db.prepare(`INSERT INTO board_images (id, board_id, image_lib_id, name, m_x, m_y, m_w, m_h, p_x, p_y, p_w, p_h, is_map_node, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`)
            .run(id, board.id, imageLibId, name || '', nx, ny, nw, nh, nx, ny, nw, nh, isMapNode ? 1 : 0, Date.now());
        const lib = db.prepare('SELECT filename FROM image_library WHERE id = ?').get(imageLibId);
        res.json({ success: true, id, imageLibId, imageFile: lib ? lib.filename : '', name: name || '', m_x: nx, m_y: ny, m_w: nw, m_h: nh, p_x: nx, p_y: ny, p_w: nw, p_h: nh, is_map_node: isMapNode ? 1 : 0 });
    } catch (err) {
        res.status(500).json({ success: false, message: err.message });
    }
});

router.put('/api/board/:missionId/image/:imageId', authenticateToken, (req, res) => {
    try {
        const { x, y, w, h, name, role } = req.body;
        const updates = [], params = [];
        if (role === 'player') {
            if (x !== undefined) { updates.push('p_x = ?'); params.push(x); }
            if (y !== undefined) { updates.push('p_y = ?'); params.push(y); }
            if (w !== undefined) { updates.push('p_w = ?'); params.push(w); }
            if (h !== undefined) { updates.push('p_h = ?'); params.push(h); }
        } else {
            if (x !== undefined) { updates.push('m_x = ?'); params.push(x); }
            if (y !== undefined) { updates.push('m_y = ?'); params.push(y); }
            if (w !== undefined) { updates.push('m_w = ?'); params.push(w); }
            if (h !== undefined) { updates.push('m_h = ?'); params.push(h); }
        }
        if (name !== undefined) { updates.push('name = ?'); params.push(name); }
        if (!updates.length) return res.json({ success: true });
        params.push(req.params.imageId);
        db.prepare(`UPDATE board_images SET ${updates.join(', ')} WHERE id = ?`).run(...params);
        res.json({ success: true });
    } catch (err) {
        res.status(500).json({ success: false, message: err.message });
    }
});

router.delete('/api/board/:missionId/image/:imageId', authenticateToken, requireRole(ROLE.MANAGER), (req, res) => {
    try {
        db.prepare('DELETE FROM board_connections WHERE node_a = ? OR node_b = ?').run(req.params.imageId, req.params.imageId);
        db.prepare('DELETE FROM board_images WHERE id = ?').run(req.params.imageId);
        res.json({ success: true });
    } catch (err) {
        res.status(500).json({ success: false, message: err.message });
    }
});

router.post('/api/board/:missionId/connection', authenticateToken, requireRole(ROLE.MANAGER), (req, res) => {
    try {
        const { nodeA, nodeB, label } = req.body;
        if (!nodeA || !nodeB) return res.status(400).json({ success: false, message: '缺少节点' });
        const board = getOrCreateBoard(req.params.missionId);
        const id = uuidv4();
        db.prepare('INSERT INTO board_connections (id, board_id, node_a, node_b, label, created_at) VALUES (?, ?, ?, ?, ?, ?)')
            .run(id, board.id, nodeA, nodeB, label || '', Date.now());
        res.json({ success: true, id, nodeA, nodeB, label: label || '' });
    } catch (err) {
        res.status(500).json({ success: false, message: err.message });
    }
});

router.delete('/api/board/:missionId/connection/:connId', authenticateToken, requireRole(ROLE.MANAGER), (req, res) => {
    try {
        db.prepare('DELETE FROM board_connections WHERE id = ?').run(req.params.connId);
        res.json({ success: true });
    } catch (err) {
        res.status(500).json({ success: false, message: err.message });
    }
});

router.put('/api/board/:missionId/connections-toggle', authenticateToken, requireRole(ROLE.MANAGER), (req, res) => {
    try {
        const board = getOrCreateBoard(req.params.missionId);
        const newVal = board.show_connections ? 0 : 1;
        db.prepare('UPDATE mission_boards SET show_connections = ? WHERE id = ?').run(newVal, board.id);
        res.json({ success: true, showConnections: !!newVal });
    } catch (err) {
        res.status(500).json({ success: false });
    }
});

router.get('/api/character/:charId/mission-boards', authenticateToken, (req, res) => {
    try {
        const rows = db.prepare(`SELECT DISTINCT fm.id as mission_id, fm.name as mission_name, mb.id as board_id
            FROM field_mission_members fmm
            JOIN field_missions fm ON fmm.mission_id = fm.id
            LEFT JOIN mission_boards mb ON mb.mission_id = fm.id
            WHERE fmm.character_id = ? AND fm.status = 'active'
            ORDER BY fm.created_at DESC`).all(req.params.charId);
        res.json(rows || []);
    } catch (err) {
        res.status(500).json({ success: false });
    }
});

router.get('/api/board/:missionId/npc-connections', authenticateToken, (req, res) => {
    try {
        const board = getOrCreateBoard(req.params.missionId);
        const rows = db.prepare('SELECT * FROM player_npc_connections WHERE board_id = ?').all(board.id);
        res.json(rows || []);
    } catch (err) {
        res.status(500).json({ success: false });
    }
});

router.post('/api/board/:missionId/npc-connection', authenticateToken, (req, res) => {
    try {
        const { nodeA, nodeB, connType, label } = req.body;
        if (!nodeA || !nodeB) return res.status(400).json({ success: false, message: '缺少节点' });
        const board = getOrCreateBoard(req.params.missionId);
        const id = uuidv4();
        db.prepare('INSERT INTO player_npc_connections (id, board_id, node_a, node_b, conn_type, label, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)')
            .run(id, board.id, nodeA, nodeB, connType || 'neutral', label || '', Date.now());
        res.json({ success: true, id, nodeA, nodeB, connType: connType || 'neutral', label: label || '' });
    } catch (err) {
        res.status(500).json({ success: false, message: err.message });
    }
});

router.delete('/api/board/:missionId/npc-connection/:id', authenticateToken, (req, res) => {
    try {
        db.prepare('DELETE FROM player_npc_connections WHERE id = ?').run(req.params.id);
        res.json({ success: true });
    } catch (err) {
        res.status(500).json({ success: false, message: err.message });
    }
});

router.put('/api/board/:missionId/npc-connection/:id', authenticateToken, (req, res) => {
    try {
        const { label, connType } = req.body;
        const updates = [], params = [];
        if (label !== undefined) { updates.push('label = ?'); params.push(label); }
        if (connType !== undefined) { updates.push('conn_type = ?'); params.push(connType); }
        if (!updates.length) return res.json({ success: true });
        params.push(req.params.id);
        db.prepare('UPDATE player_npc_connections SET ' + updates.join(', ') + ' WHERE id = ?').run(...params);
        res.json({ success: true });
    } catch (err) {
        res.status(500).json({ success: false, message: err.message });
    }
});

/* ========== 白板便签贴纸（note / timer / counter，贴在外勤OS画布上） ========== */

function serializeNote(row) {
    let data = {};
    try { data = JSON.parse(row.data || '{}'); } catch (e) { data = {}; }
    return {
        id: row.id, kind: row.kind, title: row.title || '', data,
        visibility: row.visibility, locked: !!row.locked, pinned: !!row.pinned, hidden: !!row.hidden,
        x: row.x, y: row.y, zOrder: row.z_order,
        userId: row.user_id, creatorName: row.creator_name || '',
        /* 仅自己可见的操作者：旧数据回落到创建者 */
        selfUserId: (row.self_user_id != null) ? row.self_user_id : row.user_id,
        createdAt: row.created_at
    };
}

/* 可见性过滤：经理/超管看全部（含隐藏，带 hidden 标记），但看不到他人设置的「仅自己可见」；
   玩家看 全员可见 + 自己设置的仅自己可见；隐藏的一律不可见 */
router.get('/api/board/:missionId/notes', authenticateToken, (req, res) => {
    try {
        const board = getOrCreateBoard(req.params.missionId);
        const rows = db.prepare(`SELECT bn.*, u.name as creator_name, u.username as creator_username
            FROM board_notes bn LEFT JOIN users u ON bn.user_id = u.id
            WHERE bn.board_id = ? ORDER BY bn.pinned DESC, bn.z_order ASC, bn.created_at ASC`).all(board.id);
        const role = req.user.role;
        const list = (rows || []).filter(n => {
            const selfOwner = (n.self_user_id != null) ? n.self_user_id : n.user_id;
            if (n.visibility === 'self' && selfOwner !== req.user.userId) return false;   /* 仅设置者可见，含经理 */
            if (role >= ROLE.MANAGER) return true;
            if (n.hidden) return false;
            if (n.visibility === 'all') return true;
            if (n.visibility === 'self') return true;   /* 自己的仅自己可见 */
            return false;   /* manager 可见的便签对玩家隐藏 */
        }).map(serializeNote);
        res.json({ success: true, notes: list });
    } catch (err) {
        res.status(500).json({ success: false, message: err.message });
    }
});

router.post('/api/board/:missionId/notes', authenticateToken, (req, res) => {
    try {
        const board = getOrCreateBoard(req.params.missionId);
        const { kind, title, data, visibility } = req.body;
        const k = ['note', 'counter', 'clock', 'slider', 'text', 'avatar'].includes(kind) ? kind : 'note';
        let vis = ['all', 'manager', 'self'].includes(visibility) ? visibility : 'all';
        /* 玩家只能设置 全员可见 / 仅自己可见，经理/超管三档全可选；隐藏仅经理可设 */
        if (req.user.role < ROLE.MANAGER && vis === 'manager') vis = 'all';
        const hidden = (req.user.role >= ROLE.MANAGER && req.body.hidden) ? 1 : 0;
        const selfUserId = (vis === 'self') ? req.user.userId : null;
        const d = (data && typeof data === 'object') ? JSON.stringify(data) : '{}';
        const now = Date.now();
        const z = (db.prepare('SELECT COALESCE(MAX(z_order), 0) AS m FROM board_notes WHERE board_id = ?').get(board.id).m || 0) + 1;
        const id = uuidv4();
        db.prepare(`INSERT INTO board_notes (id, board_id, user_id, kind, title, data, visibility, locked, pinned, hidden, self_user_id, x, y, z_order, created_at, updated_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, 0, 0, ?, ?, 180, 160, ?, ?, ?)`)
            .run(id, board.id, req.user.userId, k, title || '', d, vis, hidden, selfUserId, z, now, now);
        const row = db.prepare(`SELECT bn.*, u.name as creator_name, u.username as creator_username
            FROM board_notes bn LEFT JOIN users u ON bn.user_id = u.id WHERE bn.id = ?`).get(id);
        res.json({ success: true, note: serializeNote(row) });
    } catch (err) {
        res.status(500).json({ success: false, message: err.message });
    }
});

/* 权限：
   - 仅自己可见 → 只有「设置者」可操作（其他人包括经理/创建者均不可改不可删，但经理可见）
   - 其余 → 本人或经理可操作
   - 未锁定且非仅自己的便签，任何成员可拖动位置（x/y/zOrder 纯位置更新）
   - hidden 只有经理可设置 */
router.put('/api/board/:missionId/notes/:noteId', authenticateToken, (req, res) => {
    try {
        const row = db.prepare('SELECT * FROM board_notes WHERE id = ?').get(req.params.noteId);
        if (!row) return res.status(404).json({ success: false, message: '便签不存在' });
        const { title, data, visibility, locked, pinned, hidden, x, y, zOrder } = req.body;
        const posOnly = (title === undefined && data === undefined && visibility === undefined && locked === undefined && pinned === undefined && hidden === undefined)
            && (x !== undefined || y !== undefined || zOrder !== undefined);
        const selfOwner = (row.self_user_id != null) ? row.self_user_id : row.user_id;
        const isSelfVis = row.visibility === 'self';
        const isMgrVis = row.visibility === 'manager';
        /* 权限矩阵：
           manager 可见 → 仅经理可操作（创建者玩家也不可）；
           self 可见 → 仅设置者可操作；
           all 可见 → 创建者或经理可操作；未锁定的 all 便签任何成员可拖动位置 */
        let canManage = false;
        if (isSelfVis) canManage = (selfOwner === req.user.userId);
        else if (isMgrVis) canManage = (req.user.role >= ROLE.MANAGER);
        else canManage = (req.user.role >= ROLE.MANAGER || row.user_id === req.user.userId);
        const allowed = canManage || (posOnly && !row.locked && !isSelfVis && !isMgrVis);
        if (!allowed) {
            const msg = isSelfVis ? '该便签仅设置者可见，无法操作'
                : (isMgrVis ? '该便签仅经理可操作' : (row.locked ? '便签已锁定（他人只读）' : '无权修改此便签'));
            return res.status(403).json({ success: false, message: msg });
        }
        if (hidden === true && req.user.role < ROLE.MANAGER) {
            return res.status(403).json({ success: false, message: '仅经理可设置隐藏' });
        }
        const updates = [], params = [];
        if (title !== undefined) { updates.push('title = ?'); params.push(title); }
        if (data !== undefined) { updates.push('data = ?'); params.push(typeof data === 'object' ? JSON.stringify(data) : String(data)); }
        if (visibility !== undefined && ['all', 'manager', 'self'].includes(visibility)) {
            /* 玩家只能设置 全员可见 / 仅自己可见 */
            if (visibility === 'manager' && req.user.role < ROLE.MANAGER) {
                return res.status(403).json({ success: false, message: '仅经理可设置「仅经理可见」' });
            }
            updates.push('visibility = ?'); params.push(visibility);
            /* 记录「仅自己可见」的设置者；切走时清除 */
            updates.push('self_user_id = ?'); params.push(visibility === 'self' ? req.user.userId : null);
        }
        if (locked !== undefined) { updates.push('locked = ?'); params.push(locked ? 1 : 0); }
        if (pinned !== undefined) { updates.push('pinned = ?'); params.push(pinned ? 1 : 0); }
        if (hidden !== undefined) { updates.push('hidden = ?'); params.push(hidden ? 1 : 0); }
        if (x !== undefined && x !== null && isFinite(x)) { updates.push('x = ?'); params.push(x); }
        if (y !== undefined && y !== null && isFinite(y)) { updates.push('y = ?'); params.push(y); }
        if (zOrder !== undefined && zOrder !== null && isFinite(zOrder)) { updates.push('z_order = ?'); params.push(zOrder); }
        if (!updates.length) return res.json({ success: true });
        updates.push('updated_at = ?'); params.push(Date.now());
        params.push(req.params.noteId);
        db.prepare(`UPDATE board_notes SET ${updates.join(', ')} WHERE id = ?`).run(...params);
        const fresh = db.prepare(`SELECT bn.*, u.name as creator_name, u.username as creator_username
            FROM board_notes bn LEFT JOIN users u ON bn.user_id = u.id WHERE bn.id = ?`).get(req.params.noteId);
        res.json({ success: true, note: serializeNote(fresh) });
    } catch (err) {
        console.error('[board-notes PUT] 500:', err.message, '| body:', JSON.stringify(req.body || {}), '| noteId:', req.params.noteId);
        res.status(500).json({ success: false, message: err.message });
    }
});

router.delete('/api/board/:missionId/notes/:noteId', authenticateToken, (req, res) => {
    try {
        const row = db.prepare('SELECT * FROM board_notes WHERE id = ?').get(req.params.noteId);
        if (!row) return res.status(404).json({ success: false, message: '便签不存在' });
        /* 权限矩阵：manager 可见 → 仅经理可删；self → 仅设置者可删；all → 创建者或经理可删 */
        let allowed;
        if (row.visibility === 'manager') {
            allowed = (req.user.role >= ROLE.MANAGER);
        } else if (row.visibility === 'self') {
            const selfOwner = (row.self_user_id != null) ? row.self_user_id : row.user_id;
            allowed = (selfOwner === req.user.userId);
        } else {
            allowed = (req.user.role >= ROLE.MANAGER || row.user_id === req.user.userId);
        }
        if (!allowed) {
            return res.status(403).json({ success: false, message: row.visibility === 'self' ? '该便签仅设置者可见，无法删除' : (row.visibility === 'manager' ? '该便签仅经理可删除' : '无权删除此便签') });
        }
        db.prepare('DELETE FROM board_notes WHERE id = ?').run(req.params.noteId);
        res.json({ success: true });
    } catch (err) {
        res.status(500).json({ success: false, message: err.message });
    }
});

module.exports = router;
