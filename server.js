const express = require('express');
const bodyParser = require('body-parser');
const path = require('path');
const cors = require('cors');
const http = require('http');
const { Server } = require('socket.io');
const jwt = require('jsonwebtoken');
const { JWT_SECRET } = require('./constants');
const { PLAYWALL_IMG_DIR, highwallImagesEnabled } = require('./utils');

const app = express();
app.use(cors());

const PORT = 3333;

const server = http.createServer(app);
const io = new Server(server, { cors: { origin: '*' } });
global.io = io; // 暴露给路由使用（邮件通知等）

// JWT auth middleware for Socket.IO
io.use((socket, next) => {
    const token = socket.handshake.auth.token;
    if (!token) return next(new Error('未授权'));
    try {
        const decoded = jwt.verify(token, JWT_SECRET);
        socket.userId = decoded.userId;
        socket.userRole = decoded.role || 0;
        next();
    } catch (e) {
        next(new Error('令牌无效'));
    }
});

// 原图开关同时约束正文和直链，关闭时不提供文件，也不回退到其他静态目录。
app.use('/playwallimg', (req, res, next) => {
    res.set('Cache-Control', 'private, no-store');
    if (!highwallImagesEnabled() || !req.path.endsWith('.webp')) return res.sendStatus(404);
    next();
}, express.static(PLAYWALL_IMG_DIR, { cacheControl: false, redirect: false }), (req, res) => res.sendStatus(404));

app.use(express.static(path.join(__dirname, 'public')));
app.use(express.static(path.join(__dirname, 'data', 'uploads')));
app.use(bodyParser.json());

const { ensureSuperAdmin } = require('./scripts/setup-admin');

app.use(require('./routes/options'));
app.use(require('./routes/auth'));
app.use(require('./routes/admin'));
app.use(require('./routes/monitor'));
app.use(require('./routes/characters'));
app.use(require('./routes/records'));
app.use(require('./routes/shares'));
app.use(require('./routes/items'));
app.use(require('./routes/documents'));
app.use(require('./routes/messages'));
app.use(require('./routes/missions'));
app.use(require('./routes/mail'));
app.use(require('./routes/manager-inbox'));
app.use(require('./routes/branches'));
app.use(require('./routes/siphon'));
app.use(require('./routes/anomaly-templates'));
app.use(require('./routes/npc-templates'));
app.use(require('./routes/image-library'));
app.use(require('./routes/boards'));
app.use(require('./routes/destruction-tracks'));

app.get('/', (req, res) => res.redirect('/desktop.html'));   // 默认进桌面终端（未登录时 desktop 自带登录层）

io.on('connection', socket => {
    console.log(`Socket连接: user ${socket.userId} (role ${socket.userRole})`);

    socket.join('user-' + socket.userId);

    socket.on('join-board', ({ missionId, role }) => {
        const room = `mission-${missionId}-${role}`;
        socket.join(room);
        socket.currentBoardRoom = room;
        socket.currentMissionId = missionId;
    });

    socket.on('leave-board', () => {
        if (socket.currentBoardRoom) {
            socket.leave(socket.currentBoardRoom);
        }
    });

    socket.on('board:image-move', data => {
        const mId = (data && data.missionId) || socket.currentMissionId;
        if (mId) {
            socket.to('mission-' + mId + '-mgr').emit('board:image-move', data);
            socket.to('mission-' + mId + '-ply').emit('board:image-move', data);
        }
    });

    socket.on('board:image-resize', data => {
        const mId = (data && data.missionId) || socket.currentMissionId;
        if (mId) {
            socket.to('mission-' + mId + '-mgr').emit('board:image-resize', data);
            socket.to('mission-' + mId + '-ply').emit('board:image-resize', data);
        }
    });

    socket.on('board:image-add', data => {
        if (socket.currentBoardRoom) {
            socket.to(socket.currentBoardRoom).emit('board:image-add', data);
            // Also notify player room so they see new images
            socket.to(`mission-${socket.currentMissionId}-ply`).emit('board:image-add', data);
        }
    });

    socket.on('board:image-remove', data => {
        if (socket.currentBoardRoom) {
            socket.to(socket.currentBoardRoom).emit('board:image-remove', data);
            socket.to(`mission-${socket.currentMissionId}-ply`).emit('board:image-remove', data);
        }
    });

    socket.on('board:image-rename', data => {
        const mId = (data && data.missionId) || socket.currentMissionId;
        if (mId) {
            socket.to('mission-' + mId + '-mgr').emit('board:image-rename', data);
            socket.to('mission-' + mId + '-ply').emit('board:image-rename', data);
        }
    });

    socket.on('board:connection-add', data => {
        if (socket.currentBoardRoom) {
            socket.to(socket.currentBoardRoom).emit('board:connection-add', data);
            socket.to('mission-' + socket.currentMissionId + '-ply').emit('board:connection-add', data);
        }
    });

    socket.on('board:connection-remove', data => {
        if (socket.currentBoardRoom) {
            socket.to(socket.currentBoardRoom).emit('board:connection-remove', data);
            socket.to('mission-' + socket.currentMissionId + '-ply').emit('board:connection-remove', data);
        }
    });

    // 白板便签：更新/删除广播给任务的两个房间（经理与玩家同步）
    socket.on('board:note-update', data => {
        const mId = (data && data.missionId) || socket.currentMissionId;
        if (mId) {
            socket.to('mission-' + mId + '-mgr').emit('board:note-update', data);
            socket.to('mission-' + mId + '-ply').emit('board:note-update', data);
        }
    });

    socket.on('board:note-remove', data => {
        const mId = (data && data.missionId) || socket.currentMissionId;
        if (mId) {
            socket.to('mission-' + mId + '-mgr').emit('board:note-remove', data);
            socket.to('mission-' + mId + '-ply').emit('board:note-remove', data);
        }
    });

    // 天气卡更新：广播给该任务的玩家端房间
    socket.on('weather:update', data => {
        const mId = (data && data.missionId) || socket.currentMissionId;
        if (mId) {
            socket.to('mission-' + mId + '-ply').emit('weather:update', data);
        }
    });

    socket.on('dice:roll', data => {
        if (data.missionId) {
            socket.to('mission-' + data.missionId + '-mgr').emit('dice:roll', data);
            socket.to('mission-' + data.missionId + '-ply').emit('dice:roll', data);
        }
    });

    socket.on('mail:notify', data => {
        if (data.userId) {
            socket.to('user-' + data.userId).emit('mail:new', {});
        }
    });

    socket.on('disconnect', () => {
        console.log(`Socket断开: user ${socket.userId}`);
    });
});

// 只在部署端完成初始化，首位管理员就绪后再接受网络请求。
ensureSuperAdmin().then(created => {
    if (created) console.log('超级管理员已创建。');
    server.listen(PORT, () => {
        console.log(`服务器运行中: http://localhost:${PORT}`);
        console.log(`数据目录: ${path.join(__dirname, 'data')}`);
    });
}).catch(error => {
    console.error('服务未启动：' + error.message);
    process.exitCode = 1;
});
