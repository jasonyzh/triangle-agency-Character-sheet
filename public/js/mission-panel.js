const token = localStorage.getItem('ta_token');
const role = parseInt(localStorage.getItem('ta_role') || '0');
if (!token || role < 1) window.location.href = 'desktop.html';

const params = new URLSearchParams(window.location.search);
const missionId = params.get('missionId');
if (!missionId) { showMissionPicker(); }

/* 总经理终端：未带任务ID时选择激活任务（选定后跳转到带ID地址） */
async function showMissionPicker() {
    const wrap = document.createElement('div');
    wrap.id = 'mpPicker';
    wrap.className = 'mp-picker';
    wrap.innerHTML = '<div class="mp-picker-box"><div class="mp-picker-head"><b>选择任务</b><span>总经理终端 · 选择一个激活任务进入</span>' + (missionId ? '<button type="button" class="mp-picker-close" title="关闭">×</button>' : '') + '</div><div class="mp-picker-list" id="mpPickerList"><div class="mp-picker-loading">加载任务中…</div></div></div>';
    document.body.appendChild(wrap);
    /* 已进入任务后的切换弹窗：点遮罩 / × / Esc 关闭；未带任务ID的主选择页不可关闭 */
    function hidePicker() { const el = document.getElementById('mpPicker'); if (el) el.remove(); }
    if (missionId) {
        const close = wrap.querySelector('.mp-picker-close');
        if (close) close.addEventListener('click', hidePicker);
        wrap.addEventListener('click', function (e) { if (e.target === wrap) hidePicker(); });
        document.addEventListener('keydown', function (e) { if (e.key === 'Escape') hidePicker(); });
    }
    try {
        const res = await fetch('/api/manager/missions?status=active', { headers: getAuthHeaders() });
        const list = await res.json();
        const arr = list || [];
        const box = document.getElementById('mpPickerList');
        if (!arr.length) { box.innerHTML = '<div class="mp-picker-empty">暂无进行中的任务</div>'; return; }
        box.innerHTML = arr.map(function (t) {
            return '<div class="mp-picker-item" data-id="' + t.id + '">'
                + '<b>' + esc(t.name || '未命名任务') + '</b>'
                + '<span class="mp-picker-meta">' + (t.mission_type === 'sweep' ? '清扫' : '收容') + ' · ' + (t.members ? t.members.length : 0) + ' 名特工</span></div>';
        }).join('');
        box.querySelectorAll('.mp-picker-item').forEach(function (it) {
            it.addEventListener('click', function () {
                location.href = 'mission-panel.html?missionId=' + encodeURIComponent(it.dataset.id);
            });
        });
    } catch (e) {
        const box = document.getElementById('mpPickerList');
        if (box) box.innerHTML = '<div class="mp-picker-empty">加载失败，请刷新重试</div>';
    }
}

let missionData = null;
let charactersData = [];
let socket = null;
let gmBoard = null;
let gmNotesCtl = null;
let currentPanelTab = 'overview';
let currentLibCategory = 'npc';
let currentLibFolder = '';
let imageLib = [];
let libFolders = [];
let boardData = null;
let connectMode = false;
let connectSourceId = null;
let tianqiList = [];
let weatherSelected = []; // 已勾选天气卡的 id 数组（弹窗内编辑态）

async function init() {
    try {
        const res = await fetch(`/api/manager/mission/${missionId}/characters-full`, { headers: getAuthHeaders() });
        if (res.status === 401) { window.location.href = 'login.html'; return; }
        const data = await res.json();
        if (!data.success) { showToast(data.message || '加载失败'); return; }

        missionData = data.mission;
        charactersData = data.characters;

        document.title = missionData.name + ' · 总经理终端';
        document.getElementById('mpMissionName').textContent = missionData.name;
        document.getElementById('mpMissionStatus').textContent = missionData.status === 'active' ? '进行中' : '已归档';
        document.getElementById('mpMissionStatus').className = 'mp-status' + (missionData.status === 'archived' ? ' archived' : '');
        document.getElementById('mpChaosValue').textContent = missionData.chaos_value;
        document.getElementById('mpScatterValue').textContent = missionData.scatter_value;

        renderAgents();
        await loadTianqiOptions();
        renderWeatherCount();

        initSocket();
        await loadImageLibrary();
        renderAvatarBar();
        /* 标签页持久化：刷新后恢复上次所在的标签（NPC/地图 等） */
        if (localStorage.getItem('mp_tab') === 'board' && currentPanelTab !== 'board') {
            switchPanelTab('board');
        }
    } catch(e) { showToast('加载失败'); console.error(e); }
}

function initSocket() {
    socket = io({ auth: { token } });
    socket.on('connect', () => {
        console.log('Board socket connected');
        // 重连后若当前在画板 tab，自动重新加入房间，保证广播正常
        if (currentPanelTab === 'board') joinBoardRoom('mgr');
    });
    // 始终监听骰子事件（不管在哪个tab）
    socket.on('dice:roll', function(d) {
        var detail = '(' + (d.results || []).map(function(r, i) {
            var isCheck3 = d.type === 'check' && r === 3;
            return '<span' + (isCheck3 ? ' style="color:#ff6b6b;font-weight:900;"' : '') + '>' + r + (i < d.results.length-1 ? ' ' : '') + '</span>';
        }).join('') + ')';
        var html = '<span class="dice-char">[' + d.charName + ']</span> <span class="dice-label">' + d.label + '</span> <span class="dice-total">' + d.total + '</span> <span class="dice-detail">' + detail + '</span>';
        // 存入历史
        var gmDiceHistory = JSON.parse(localStorage.getItem('ta_gm_dice_history') || '[]');
        gmDiceHistory.unshift({ time: new Date().toLocaleTimeString(), html: html });
        if (gmDiceHistory.length > 50) gmDiceHistory.pop();
        try { localStorage.setItem('ta_gm_dice_history', JSON.stringify(gmDiceHistory)); } catch(e) {}
        // 在当前页面显示
        var container = document.getElementById('gmDiceResults');
        if (container) {
            var el = document.createElement('div');
            el.className = 'dice-entry';
            el.innerHTML = html;
            el.style.cssText = 'background:rgba(26,37,47,0.85);color:white;padding:4px 8px;border-radius:4px;font-size:11px;font-weight:700;font-family:monospace;animation:diceFadeIn 0.2s ease;opacity:1;transition:opacity 0.5s;';
            container.appendChild(el);
            setTimeout(function() { el.style.opacity = '0'; }, 4500);
            setTimeout(function() { if (el.parentNode) el.remove(); }, 5200);
            var entries = container.querySelectorAll('.dice-entry');
            if (entries.length > 20) entries[0].remove();
        }
    });
}

function joinBoardRoom(bRole) {
    if (socket && socket.connected) socket.emit('join-board', { missionId, role: bRole });
}

function leaveBoardRoom() {
    if (socket) socket.emit('leave-board');
}

function switchPanelTab(tab) {
    currentPanelTab = tab;
    localStorage.setItem('mp_tab', tab);
    document.querySelectorAll('.mp-tab').forEach(button => {
        const selected = button.dataset.view === tab;
        button.classList.toggle('active', selected);
        button.setAttribute('aria-pressed', selected);
    });
    document.getElementById('mpRoster').hidden = tab !== 'overview' || !charactersData.length;
    document.querySelectorAll('.mp-tab-content').forEach(c => c.classList.remove('active'));
    document.getElementById('mpTab' + (tab === 'overview' ? 'Overview' : 'Board')).classList.add('active');

    leaveBoardRoom();
    if (tab === 'board') {
        joinBoardRoom('mgr');
        initBoardView();
    }
}

function switchLibCategory(cat) {
    currentLibCategory = cat;
    document.querySelectorAll('.lib-cat-btn').forEach(b => b.classList.remove('active'));
    document.querySelector('.lib-cat-btn[data-cat="' + cat + '"]').classList.add('active');
    renderImageLibrary();
}

async function loadImageLibrary() {
    try {
        const folderParam = currentLibFolder ? '?folder=' + encodeURIComponent(currentLibFolder) : '';
        const res = await fetch('/api/image-library' + folderParam, { headers: getAuthHeaders() });
        imageLib = await res.json();
        await loadLibFolders();
        renderImageLibrary();
    } catch(e) {}
}

async function loadLibFolders() {
    try {
        const res = await fetch('/api/image-library/folders', { headers: getAuthHeaders() });
        libFolders = await res.json();
        var sel = document.getElementById('libFolderSelect');
        if (sel) { sel.innerHTML = '<option value="">全部</option>'; libFolders.forEach(function(f) { sel.innerHTML += '<option value="' + f + '"' + (f===currentLibFolder?' selected':'') + '>' + f + '</option>'; }); }
    } catch(e) {}
}

function switchLibFolder() { currentLibFolder = document.getElementById('libFolderSelect').value; loadImageLibrary(); }
function createLibFolder() {
    var overlay = document.createElement('div');
    overlay.style.cssText = 'position:fixed;top:0;left:0;width:100%;height:100%;background:rgba(0,0,0,0.5);z-index:20000;display:flex;align-items:center;justify-content:center;';
    overlay.innerHTML = '<div style="background:white;border-radius:8px;padding:20px;min-width:260px;box-shadow:0 8px 32px rgba(0,0,0,0.2);">' +
        '<h3 style="margin:0 0 12px;font-size:14px;font-weight:700;color:#333;"><i class="fas fa-folder-plus"></i> 新建文件夹</h3>' +
        '<input type="text" placeholder="文件夹名称" style="width:100%;padding:8px;border:1px solid #d0d5dd;border-radius:4px;font-size:13px;color:#333;box-sizing:border-box;">' +
        '<div style="display:flex;gap:8px;margin-top:12px;">' +
        '<button class="fld-cancel" style="flex:1;padding:6px;background:#eee;border:none;border-radius:4px;cursor:pointer;font-size:12px;color:#666;">取消</button>' +
        '<button class="fld-ok" style="flex:1;padding:6px;background:#3498db;color:white;border:none;border-radius:4px;cursor:pointer;font-size:12px;font-weight:700;">确定</button>' +
        '</div></div>';
    document.body.appendChild(overlay);
    var input = overlay.querySelector('input');
    overlay.querySelector('.fld-cancel').onclick = function() { overlay.remove(); };
    overlay.querySelector('.fld-ok').onclick = async function() {
        var name = input.value.trim();
        if (!name) return;
        try {
            const res = await fetch('/api/image-library/folders', {
                method: 'POST', headers: getAuthHeaders(),
                body: JSON.stringify({ name })
            });
            const d = await res.json();
            if (d.success) {
                currentLibFolder = d.name;
                overlay.remove();
                await loadImageLibrary();
                showToast('文件夹 "' + d.name + '" 已创建', 'success');
            } else {
                showToast(d.message || '创建失败', 'error');
            }
        } catch(e) { showToast('创建失败', 'error'); }
    };
    overlay.onclick = function(e) { if (e.target === overlay) overlay.remove(); };
    setTimeout(function() { input.focus(); }, 100);
}

function renderImageLibrary() {
    const list = document.getElementById('imageLibList');
    if (!list) return;
    const filtered = imageLib.filter(img => img.category === currentLibCategory);
    const html = !filtered.length
        ? '<div class="lib-empty">暂无' + (currentLibCategory === 'npc' ? 'NPC' : '地图') + '图片</div>'
        : filtered.map(img => '<div class="lib-item" draggable="true" ondragstart="onLibDrag(event,\'' + img.id + '\',\'' + img.filename + '\',\'' + (img.original_name||img.filename).replace(/'/g,"\\'") + '\',\'' + img.category + '\')" ondblclick="renameLibImage(\'' + img.id + '\',\'' + (img.original_name||img.filename).replace(/'/g,"\\'") + '\')" oncontextmenu="event.preventDefault();showLibItemMenu(event,\'' + img.id + '\',\'' + (img.original_name||img.filename).replace(/'/g,"\\'") + '\')"><img src="' + (img.filename && img.filename.indexOf('http') === 0 ? img.filename : '/' + img.filename) + '" title="双击改名｜右键删除"><span>' + (img.original_name||img.filename).substring(0, 10) + '</span></div>').join('');
    list.innerHTML = html;
}

function onLibDrag(e, id, filename, name, cat) {
    e.dataTransfer.setData('text/plain', JSON.stringify({ id, filename, name, category: cat }));
}

async function uploadImageToLib(e) {
    const file = e.target.files[0];
    if (!file) return;
    const form = new FormData();
    form.append('folder', currentLibFolder || '默认');
    form.append('category', currentLibCategory);
    form.append('image', file);
    try {
        const res = await fetch('/api/image-library/upload?folder=' + encodeURIComponent(currentLibFolder || '默认') + '&category=' + currentLibCategory, { method: 'POST', headers: { 'Authorization': 'Bearer ' + token }, body: form });
        const data = await res.json();
        if (data.success) { showToast('上传成功', 'success'); await loadImageLibrary(); }
        else showToast(data.message || '上传失败');
    } catch(e) { showToast('上传失败'); }
    e.target.value = '';
}

async function renameLibImage(imgId, oldName) {
    const overlay = document.createElement('div');
    overlay.style.cssText = 'position:fixed;top:0;left:0;width:100%;height:100%;background:rgba(0,0,0,0.5);z-index:20000;display:flex;align-items:center;justify-content:center;';
    overlay.innerHTML = '<div style="background:white;border-radius:8px;padding:20px;min-width:280px;box-shadow:0 8px 32px rgba(0,0,0,0.2);">' +
        '<h3 style="margin:0 0 12px;font-size:14px;font-weight:700;color:#333;"><i class="fas fa-pen"></i> 重命名图库文件</h3>' +
        '<input type="text" value="' + (oldName || '') + '" placeholder="文件名称" style="width:100%;padding:8px;border:1px solid #d0d5dd;border-radius:4px;font-size:13px;color:#333;box-sizing:border-box;">' +
        '<div style="display:flex;gap:8px;margin-top:12px;">' +
        '<button class="rn-cancel" style="flex:1;padding:6px;background:#eee;border:none;border-radius:4px;cursor:pointer;font-size:12px;color:#666;">取消</button>' +
        '<button class="rn-ok" style="flex:1;padding:6px;background:#3498db;color:white;border:none;border-radius:4px;cursor:pointer;font-size:12px;font-weight:700;">确定</button>' +
        '</div></div>';
    document.body.appendChild(overlay);
    const input = overlay.querySelector('input');
    overlay.querySelector('.rn-cancel').onclick = function() { overlay.remove(); };
    overlay.querySelector('.rn-ok').onclick = async function() {
        const name = input.value.trim();
        overlay.remove();
        if (!name || name === oldName) return;
        try {
            await fetch('/api/image-library/' + imgId, {
                method: 'PUT', headers: getAuthHeaders(),
                body: JSON.stringify({ name })
            });
            const img = imageLib.find(i => i.id === imgId);
            if (img) { img.original_name = name; renderImageLibrary(); }
            showToast('已改名', 'success');
        } catch(e) { showToast('改名失败'); }
    };
    overlay.onclick = function(e) { if (e.target === overlay) overlay.remove(); };
    setTimeout(() => input.focus(), 100);
}

async function deleteLibImage(imgId) {
    if (!confirm('删除此图库文件？')) return;
    try {
        await fetch('/api/image-library/' + imgId, { method: 'DELETE', headers: getAuthHeaders() });
        await loadImageLibrary();
        showToast('已删除', 'success');
    } catch(e) { showToast('删除失败'); }
}

function showLibItemMenu(e, imgId, name) {
    var ex = document.querySelector('.lib-ctx-menu');
    if (ex) ex.remove();
    var m = document.createElement('div');
    m.className = 'lib-ctx-menu';
    m.style.cssText = 'position:fixed;left:' + e.clientX + 'px;top:' + e.clientY + 'px;z-index:99999;background:white;border:1px solid #e0e0e0;border-radius:4px;box-shadow:0 2px 12px rgba(0,0,0,0.12);padding:4px 0;min-width:120px;';
    m.innerHTML = '<div style="position:absolute;top:-7px;left:12px;width:0;height:0;border-left:7px solid transparent;border-right:7px solid transparent;border-bottom:8px solid #c0392b;"></div>' +
        '<div class="ctx-item" onclick="var p=this.closest(\'.lib-ctx-menu\');if(p)p.remove();renameLibImage(\'' + imgId + '\',\'' + name.replace(/'/g,"\\'") + '\')"><i class="fas fa-pen" style="color:#666;"></i> 重命名</div>' +
        '<div class="ctx-item" onclick="var p=this.closest(\'.lib-ctx-menu\');if(p)p.remove();deleteLibImage(\'' + imgId + '\')"><i class="fas fa-trash" style="color:#c0392b;"></i> 删除</div>';
    m.addEventListener('pointerdown', function(ev) { ev.stopPropagation(); });
    document.body.appendChild(m);
    setTimeout(function() { document.addEventListener('mousedown', function close(ev) { if (!m.contains(ev.target)) { m.remove(); document.removeEventListener('mousedown', close); } }); }, 0);
}

// ===== 统一画板 =====

async function initBoardView() {
    const canvasEl = document.getElementById('boardCanvas');
    if (!canvasEl) return;
    try {
        const res = await fetch('/api/board/' + missionId, { headers: getAuthHeaders() });
        const data = await res.json();
        if (!data.success) return;
        boardData = data;

        /* 清空画布内容（保留浮层） */
        Array.prototype.slice.call(canvasEl.children).forEach(function (c) {
            if (c.id !== 'mpNoteToolbar') c.remove();
        });

        /* 缩放层：全部画布内容（图片/连线/便签/头像贴纸）挂在该层，transform scale 实现地图缩放（纯视觉，数据不变） */
        const zoomLayer = document.createElement('div');
        zoomLayer.id = 'mpZoomLayer';
        zoomLayer.className = 'board-zoom-layer';
        mpZoomLevel = 1;
        zoomLayer.style.transform = 'scale(1)';
        canvasEl.appendChild(zoomLayer);

        gmBoard = new BoardCore(zoomLayer, {
            editable: true, role: 'manager', imageBaseUrl: '/',
            onImageMove: function(id, x, y) { saveImagePos(id, x, y); },
            onImageResize: function(id, w, h) { saveImageSize(id, w, h); },
            onImageClick: function(id) {
                if (connectMode) {
                    if (!connectSourceId) {
                        connectSourceId = id;
                        gmBoard.clearHighlight();
                        gmBoard.highlightImage(id);
                        showToast('已选起点，点击目标图片完成连线');
                    } else if (connectSourceId !== id) {
                        createConnection(connectSourceId, id);
                        gmBoard.clearHighlight();
                        connectSourceId = null;
                    }
                }
            },
            onImageRightClick: function(id, x, y) {
                showBoardContextMenu(id, x, y);
            },
            onMapLineRightClick: function(connId, x, y) {
                showMapLineCtxMenu(connId, x, y);
            }
        });
        gmBoard.zoom = 1;

        gmBoard.onRename = function(id) {
            promptRename(id);
        };

        // Single drop handler - no duplicate!
        canvasEl.ondragover = function(e) { e.preventDefault(); };
        canvasEl.ondrop = async function(e) {
            e.preventDefault();
            try {
                const info = JSON.parse(e.dataTransfer.getData('text/plain'));
                const rect = canvasEl.getBoundingClientRect();
                /* 视口坐标 → 画布内容（存储）坐标：加上当前滚动偏移（addImage 内部再按无限画布原点平移） */
                const x = Math.max(0, canvasEl.scrollLeft + e.clientX - rect.left - 60);
                const y = Math.max(0, canvasEl.scrollTop + e.clientY - rect.top - 10);
                const isMapNode = info.category === 'map';
                const res2 = await fetch('/api/board/' + missionId + '/image', {
                    method: 'POST', headers: getAuthHeaders(),
                    body: JSON.stringify({ imageLibId: info.id, name: info.name, x, y, w: 120, h: 120, isMapNode })
                });
                const d2 = await res2.json();
                if (d2.success) {
                    gmBoard.addImage({ id: d2.id, imageFile: d2.imageFile, x: d2.m_x, y: d2.m_y, w: d2.m_w, h: d2.m_h, name: d2.name, isMapNode: d2.is_map_node });
                    socket.emit('board:image-add', d2);
                }
            } catch(e2) {}
        };

        gmBoard.loadImages(data.images);
        gmBoard.setConnections(boardData.board.show_connections ? data.connections : []);
        gmBoard.enablePan(canvasEl);   /* 画布平移：按住空白处拖动挪动整个白板视口 */
        document.getElementById('btnToggleConn').innerHTML = data.board.show_connections
            ? '<i class="fas fa-link"></i> 隐藏连线' : '<i class="fas fa-unlink"></i> 显示连线';

        socket.off('board:image-move').on('board:image-move', function(d) { if (gmBoard) { gmBoard.moveImage(d.imageId, d.x, d.y); gmBoard.drawAll(); } });
        socket.off('board:image-resize').on('board:image-resize', function(d) { if (gmBoard) { gmBoard.resizeImage(d.imageId, d.w, d.h); gmBoard.drawAll(); } });
        socket.off('board:image-add').on('board:image-add', function(d) { if (gmBoard) gmBoard.addImage({ id: d.id, imageFile: d.imageFile, x: d.m_x, y: d.m_y, w: d.m_w, h: d.m_h, name: d.name, isMapNode: d.is_map_node }); });
        socket.off('board:image-remove').on('board:image-remove', function(d) {
            if (gmBoard) {
                if (boardData && boardData.connections) {
                    boardData.connections = boardData.connections.filter(function(c) { return c.node_a !== d.imageId && c.node_b !== d.imageId; });
                }
                gmBoard.removeImage(d.imageId); gmBoard.drawAll();
            }
        });
        socket.off('board:image-rename').on('board:image-rename', function(d) { if (gmBoard) gmBoard.renameImage(d.imageId, d.name); });

        // 骰子结果容器
        var diceDiv = document.createElement('div');
        diceDiv.id = 'gmDiceResults';
        diceDiv.style.cssText = 'position:absolute;top:8px;left:8px;z-index:100;pointer-events:none;display:flex;flex-direction:column;gap:3px;';
        canvasEl.appendChild(diceDiv);

        socket.off('board:image-rename').on('board:image-rename', function(d) { if (gmBoard) gmBoard.renameImage(d.imageId, d.name); });

        // ===== 白板便签贴纸（与外勤OS 同一块白板，互相广播；共享模块 BoardNotes） =====
        gmNotesCtl = new BoardNotes({
            canvasEl: zoomLayer,
            offset: 5000,   /* 无限画布原点偏移（与 BoardCore 底纸一致） */
            missionId: function () { return missionId; },
            token: function () { return token; },
            myUid: function () { return parseInt(localStorage.getItem('ta_uid') || '0', 10); },
            myRole: function () { return role; },
            getZoom: function () { return mpZoomLevel; },
            showToast: function (m) { showToast(m); },
            onBroadcast: function (note) { if (socket && socket.connected) socket.emit('board:note-update', { missionId: missionId, note: note }); },
            onBroadcastRemove: function (noteId) { if (socket && socket.connected) socket.emit('board:note-remove', { missionId: missionId, noteId: noteId }); }
        });
        try {
            const notesRes = await fetch('/api/board/' + missionId + '/notes', { headers: getAuthHeaders() });
            const notesData = await notesRes.json();
            gmNotesCtl.loadNotes((notesData && notesData.notes) || []);
        } catch (e3) {}

        mpCenterView(zoomLayer, canvasEl);

        socket.off('board:note-update').on('board:note-update', function (d) {
            if (!d || d.missionId !== missionId) return;
            if (d.note && gmNotesCtl) gmNotesCtl.applyRemoteNote(d.note);
        });
        socket.off('board:note-remove').on('board:note-remove', function (d) {
            if (!d || d.missionId !== missionId) return;
            if (gmNotesCtl) gmNotesCtl.removeNoteLocal(d.noteId);
        });
    } catch(e) { console.error('Board init failed', e); }
}

/* ===== 白板左上角：任务参与成员头像条（拖动头像可放到白板成为圆形头像贴纸，无连线） ===== */
let mpZoomLevel = 1;
/* 地图缩放：− / ＋ 缩放画布全部内容（纯视觉缩放，位置数据不变） */
function mpZoomBoard(dir) {
    const next = Math.min(2.5, Math.max(0.4, mpZoomLevel * (dir > 0 ? 1.2 : 1 / 1.2)));
    if (Math.abs(next - mpZoomLevel) < 0.001) return;
    mpZoomLevel = next;
    const layer = document.getElementById('mpZoomLayer');
    if (layer) layer.style.transform = 'scale(' + next + ')';
    if (gmBoard) gmBoard.zoom = next;
    const zv = document.getElementById('mpZoomVal');
    if (zv) zv.textContent = Math.round(next * 100) + '%';
}
/* 全览/回到中央：视野滚动到覆盖全部内容（无内容居中原点），按缩放换算 */
function mpFitOverview() {
    const layer = document.getElementById('mpZoomLayer');
    const canvas = document.getElementById('boardCanvas');
    if (!layer || !canvas) return;
    const els = layer.querySelectorAll('.board-img, .bnote');
    const z = mpZoomLevel;
    if (!els.length) {
        canvas.scrollLeft = Math.max(0, 5000 * z - canvas.clientWidth / 2);
        canvas.scrollTop = Math.max(0, 5000 * z - canvas.clientHeight / 2);
        return;
    }
    let minX = Infinity, minY = Infinity, maxX = -Infinity, maxY = -Infinity;
    els.forEach(function (el) {
        minX = Math.min(minX, el.offsetLeft); minY = Math.min(minY, el.offsetTop);
        maxX = Math.max(maxX, el.offsetLeft + el.offsetWidth); maxY = Math.max(maxY, el.offsetTop + el.offsetHeight);
    });
    canvas.scrollLeft = Math.max(0, (minX + maxX) / 2 * z - canvas.clientWidth / 2);
    canvas.scrollTop = Math.max(0, (minY + maxY) / 2 * z - canvas.clientHeight / 2);
}
/* 加载后居中：有内容取内容中心，无内容居中原点 */
function mpCenterView(layer, canvas) {
    const els = layer.querySelectorAll('.board-img, .bnote');
    const z = mpZoomLevel;
    if (!els.length) {
        canvas.scrollLeft = Math.max(0, 5000 * z - canvas.clientWidth / 2);
        canvas.scrollTop = Math.max(0, 5000 * z - canvas.clientHeight / 2);
        return;
    }
    let minX = Infinity, minY = Infinity, maxX = -Infinity, maxY = -Infinity;
    els.forEach(function (el) {
        minX = Math.min(minX, el.offsetLeft); minY = Math.min(minY, el.offsetTop);
        maxX = Math.max(maxX, el.offsetLeft + el.offsetWidth); maxY = Math.max(maxY, el.offsetTop + el.offsetHeight);
    });
    canvas.scrollLeft = Math.max(0, (minX + maxX) / 2 * z - canvas.clientWidth / 2);
    canvas.scrollTop = Math.max(0, (minY + maxY) / 2 * z - canvas.clientHeight / 2);
}
/* 便签工具栏：缩放 / 全览 / 新增控件 */
function mpAddNoteFromBar(e) {
    const z = e.target.closest('[data-mpzoom]');
    if (z) { mpZoomBoard(parseInt(z.dataset.mpzoom, 10)); return; }
    if (e.target.closest('[data-mpfit]')) { mpFitOverview(); return; }
    const b = e.target.closest('[data-note]');
    if (b && gmNotesCtl) gmNotesCtl.addNote(b.dataset.note);
}

function renderAvatarBar() {
    const bar = document.getElementById('mpAvatarBar');
    if (!bar) return;
    bar.innerHTML = '';
    const members = (charactersData || []).filter(function (c) { return c.memberStatus !== 'left'; });
    if (!members.length) {
        bar.innerHTML = '<span class="mp-avatar-empty">无参与成员</span>';
        return;
    }
    members.forEach(function (c) {
        const d = c.data || {};
        const name = d.pName || '未命名特工';
        const ava = d.pAvatar || '';
        const chip = document.createElement('div');
        chip.className = 'mp-avatar-chip';
        chip.title = name + ' · 点击放到白板中央，或拖到白板指定位置';
        if (ava) {
            const img = document.createElement('img');
            img.src = ava.indexOf('http') === 0 ? ava : '/' + ava;
            img.alt = '';
            img.draggable = false;   /* 禁原生图片拖拽，避免 dragstart 掐断 pointer 流 */
            chip.appendChild(img);
        } else {
            const sp = document.createElement('span');
            sp.textContent = name;
            chip.appendChild(sp);
        }
        chip.addEventListener('pointerdown', function (e) {
            e.preventDefault();
            startAvatarDrag(c.characterId, name, ava, e.clientX, e.clientY);
        });
        bar.appendChild(chip);
    });
}

/* 头像拖动 ghost：拖到画布内松手 → 在该处创建 avatar 贴纸（存储坐标 = 视口映射 - 原点偏移）。
   仅移动超过 5px 才认定拖动（原地点击不创建）；done 标志防 pointerup+mouseup 双触发创建两张 */
function startAvatarDrag(charId, name, ava, sx, sy) {
    const ghost = document.createElement('div');
    ghost.className = 'mp-avatar-ghost';
    if (ava) ghost.innerHTML = '<img src="' + (ava.indexOf('http') === 0 ? ava : '/' + ava) + '" alt="" draggable="false">';
    else ghost.textContent = name;
    ghost.style.left = sx + 'px';
    ghost.style.top = sy + 'px';
    ghost.style.display = 'none';
    document.body.appendChild(ghost);
    let moved = false;
    let done = false;
    /* 拖拽期间拦截浏览器原生图拖（防止 pointercancel 中断拖动） */
    const noDrag = function (e) { e.preventDefault(); };
    document.addEventListener('dragstart', noDrag, true);
    const move = function (ev) {
        if (done) return;
        if (!moved) {
            /* 移动超过 5px 才认定拖动，避免原地点击误触发 */
            if (Math.abs(ev.clientX - sx) < 5 && Math.abs(ev.clientY - sy) < 5) return;
            moved = true;
            ghost.style.display = 'flex';
        }
        ghost.style.left = ev.clientX + 'px';
        ghost.style.top = ev.clientY + 'px';
    };
    const up = function (ev) {
        if (done) return;
        done = true;
        document.removeEventListener('pointermove', move);
        document.removeEventListener('mousemove', move);
        document.removeEventListener('pointerup', up);
        document.removeEventListener('mouseup', up);
        document.removeEventListener('dragstart', noDrag, true);
        ghost.remove();
        /* 原地点击（未拖动）：放置到当前视野中央，保证用户一定能看到 */
        if (!moved) {
            if (gmNotesCtl) gmNotesCtl.addNote('avatar', undefined, undefined, { title: name, data: { charId: charId, name: name, avatar: ava } });
            return;
        }
        const canvas = document.getElementById('boardCanvas');
        if (!canvas || !gmNotesCtl) return;
        const r = canvas.getBoundingClientRect();
        if (ev.clientX < r.left || ev.clientX > r.right || ev.clientY < r.top || ev.clientY > r.bottom) return;
        /* 画布内容坐标：视口坐标 → 内容坐标（含滚动，按缩放换算）→ 存储坐标（减无限画布原点偏移 5000） */
        const x = (canvas.scrollLeft + (ev.clientX - r.left)) / mpZoomLevel - 5000;
        const y = (canvas.scrollTop + (ev.clientY - r.top)) / mpZoomLevel - 5000;
        gmNotesCtl.addNote('avatar', x, y, { exact: true, title: name, data: { charId: charId, name: name, avatar: ava } });
    };
    document.addEventListener('pointermove', move);
    document.addEventListener('mousemove', move);
    document.addEventListener('pointerup', up);
    document.addEventListener('mouseup', up);
}

function showGmDiceHistory() {
    var existing = document.querySelector('.dice-hist-modal');
    if (existing) { existing.remove(); return; }
    var history = JSON.parse(localStorage.getItem('ta_gm_dice_history') || '[]');
    var overlay = document.createElement('div');
    overlay.className = 'dice-hist-modal';
    overlay.style.cssText = 'position:fixed;top:0;left:0;width:100%;height:100%;background:rgba(0,0,0,0.5);z-index:30000;display:flex;align-items:center;justify-content:center;';
    overlay.innerHTML = '<div style="background:#1a252f;border-radius:8px;max-width:400px;width:90%;max-height:80vh;display:flex;flex-direction:column;box-shadow:0 8px 32px rgba(0,0,0,0.4);">' +
        '<div style="display:flex;justify-content:space-between;align-items:center;padding:10px 14px;border-bottom:1px solid rgba(255,255,255,0.1);"><h3 style="margin:0;font-size:14px;color:white;"><i class="fas fa-history"></i> 骰子历史</h3><button onclick="this.closest(\'.dice-hist-modal\').remove()" style="background:none;border:none;color:#999;font-size:16px;cursor:pointer;">&times;</button></div>' +
        '<div style="flex:1;overflow-y:auto;padding:10px;display:flex;flex-direction:column;gap:4px;">' +
        (history.length ? history.map(function(h) { return '<div style="background:rgba(255,255,255,0.05);color:white;padding:4px 8px;border-radius:4px;font-size:11px;font-family:monospace;"><span style="color:#888;font-size:10px;">' + h.time + '</span> ' + h.html + '</div>'; }).join('') : '<div style="color:#888;text-align:center;padding:20px;">暂无记录</div>') +
        '</div>' +
        '<div style="padding:8px;border-top:1px solid rgba(255,255,255,0.1);text-align:center;"><button onclick="clearGmDiceHistory()" style="background:#c0392b;color:white;border:none;border-radius:4px;padding:4px 12px;font-size:10px;cursor:pointer;">清除历史</button></div>' +
        '</div>';
    document.body.appendChild(overlay);
    overlay.onclick = function(e) { if (e.target === overlay) overlay.remove(); };
}

function clearGmDiceHistory() {
    localStorage.setItem('ta_gm_dice_history', '[]');
    var modal = document.querySelector('.dice-hist-modal');
    if (modal) modal.remove();
}

function openMailModal() {
    if (!charactersData.length) { showToast('暂无任务参与者'); return; }
    var list = document.getElementById('mailRecipientList');
    list.innerHTML = charactersData.map(function(c, i) {
        var d = c.data || {};
        var name = d.pName || '未命名';
        return '<div style="display:flex;align-items:center;gap:6px;padding:3px 0;font-size:12px;color:#333;">' +
            '<input type="checkbox" class="mail-recipient" data-id="' + c.characterId + '" ' + (d._canEdit !== false ? 'checked' : '') + '>' +
            '<span>' + esc(name) + (c.ownerName ? ' (' + esc(c.ownerName) + ')' : '') + '</span></div>';
    }).join('');
    document.getElementById('mailSelectAll').checked = true;
    document.getElementById('mailModal').style.display = 'flex';
}

function closeMailModal() {
    document.getElementById('mailModal').style.display = 'none';
}

function toggleSelectAllRecipients() {
    var checked = document.getElementById('mailSelectAll').checked;
    document.querySelectorAll('.mail-recipient').forEach(function(cb) { cb.checked = checked; });
}

async function sendMail() {
    var checkedIds = [];
    document.querySelectorAll('.mail-recipient:checked').forEach(function(cb) { checkedIds.push(cb.dataset.id); });
    if (!checkedIds.length) { showToast('请选择收件人'); return; }
    var subject = document.getElementById('mailSubject').value.trim();
    var content = document.getElementById('mailContent').value.trim();
    if (!subject || !content) { showToast('标题和内容不能为空'); return; }
    try {
        var res = await fetch('/api/manager/send-mail', {
            method: 'POST', headers: getAuthHeaders(),
            body: JSON.stringify({ characterIds: checkedIds, subject: subject, content: content })
        });
        var data = await res.json();
        if (data.success) {
            showToast('已发送给 ' + data.sentCount + ' 个角色', 'success');
            // 通知 socket 各收件人
            if (socket && data.recipientIds) {
                data.recipientIds.forEach(function(uid) {
                    socket.emit('mail:notify', { userId: uid });
                });
            }
            closeMailModal();
            document.getElementById('mailSubject').value = '';
            document.getElementById('mailContent').value = '';
        } else showToast(data.message || '发送失败');
    } catch(e) { showToast('发送失败'); }
}

async function saveImagePos(imageId, x, y) {
    await fetch('/api/board/' + missionId + '/image/' + imageId, {
        method: 'PUT', headers: getAuthHeaders(),
        body: JSON.stringify({ x, y, role: 'manager' })
    });
    socket.emit('board:image-move', { imageId, x, y });
}

async function saveImageSize(imageId, w, h) {
    await fetch('/api/board/' + missionId + '/image/' + imageId, {
        method: 'PUT', headers: getAuthHeaders(),
        body: JSON.stringify({ w, h, role: 'manager' })
    });
    socket.emit('board:image-resize', { imageId, w, h });
}

async function saveImageName(imageId, name) {
    await fetch('/api/board/' + missionId + '/image/' + imageId, {
        method: 'PUT', headers: getAuthHeaders(),
        body: JSON.stringify({ name })
    });
    socket.emit('board:image-rename', { imageId, name });
}

async function deleteBoardImage(imageId) {
    if (!confirm('删除此图片？')) return;
    await fetch('/api/board/' + missionId + '/image/' + imageId, { method: 'DELETE', headers: getAuthHeaders() });
    socket.emit('board:image-remove', { imageId });
    if (boardData && boardData.connections) {
        boardData.connections = boardData.connections.filter(function(c) { return c.node_a !== imageId && c.node_b !== imageId; });
    }
    if (gmBoard) { gmBoard.removeImage(imageId); gmBoard.drawAll(); }
}

async function toggleConnections() {
    const res = await fetch('/api/board/' + missionId + '/connections-toggle', { method: 'PUT', headers: getAuthHeaders() });
    const d = await res.json();
    document.getElementById('btnToggleConn').innerHTML = d.showConnections
        ? '<i class="fas fa-link"></i> 隐藏' : '<i class="fas fa-unlink"></i> 显示';
    if (gmBoard && boardData) {
        boardData.board.show_connections = d.showConnections ? 1 : 0;
        gmBoard.setConnections(d.showConnections ? boardData.connections : []);
    }
}

function toggleConnectMode() {
    connectMode = !connectMode;
    connectSourceId = null;
    gmBoard.clearHighlight();
    const btn = document.getElementById('btnConnectMode');
    if (connectMode) {
        btn.innerHTML = '<i class="fas fa-check-circle"></i> 连线中';
        btn.style.background = '#e74c3c';
        btn.style.color = 'white';
        btn.style.borderColor = '#c0392b';
    } else {
        btn.innerHTML = '<i class="fas fa-project-diagram"></i> 连线';
        btn.style.background = '';
        btn.style.color = '';
        btn.style.borderColor = '';
    }
    showToast(connectMode ? '连线模式：依次点击两个图片' : '连线模式已关闭');
}

async function createConnection(nodeA, nodeB) {
    try {
        const res = await fetch('/api/board/' + missionId + '/connection', {
            method: 'POST', headers: getAuthHeaders(),
            body: JSON.stringify({ nodeA, nodeB })
        });
        const d = await res.json();
        if (d.success) {
            if (!boardData.connections) boardData.connections = [];
            boardData.connections.push({ id: d.id, node_a: d.nodeA, node_b: d.nodeB, label: d.label || '' });
            gmBoard.setConnections(boardData.connections);
            socket.emit('board:connection-add', d);
            showToast('连线已创建', 'success');
        } else showToast(d.message || '连线失败');
    } catch(e) { showToast('连线失败'); }
}

let ctxMenuEl = null;
function showBoardContextMenu(imageId, x, y) {
    if (ctxMenuEl) ctxMenuEl.remove();
    ctxMenuEl = document.createElement('div');
    ctxMenuEl.style.cssText = 'position:fixed;left:' + x + 'px;top:' + y + 'px;z-index:99999;background:white;border:1px solid #e0e0e0;border-radius:4px;box-shadow:0 2px 12px rgba(0,0,0,0.12);padding:4px 0;min-width:130px;';
    ctxMenuEl.innerHTML =
        '<div style="position:absolute;top:-7px;left:12px;width:0;height:0;border-left:7px solid transparent;border-right:7px solid transparent;border-bottom:8px solid #c0392b;"></div>' +
        '<div class="ctx-item" onclick="hideBoardContextMenu();promptRename(\'' + imageId + '\')"><i class="fas fa-pen" style="color:#666;"></i> 重命名</div>' +
        '<div class="ctx-item" onclick="hideBoardContextMenu();startConnectFrom(\'' + imageId + '\')"><i class="fas fa-link" style="color:#c0392b;"></i> 添加连线</div>' +
        '<div class="ctx-item" onclick="hideBoardContextMenu();deleteBoardImage(\'' + imageId + '\')"><i class="fas fa-trash" style="color:#c0392b;"></i> 删除</div>';
    ctxMenuEl.addEventListener('touchstart', function(e) { e.stopPropagation(); });
    ctxMenuEl.addEventListener('pointerdown', function(e) { e.stopPropagation(); });
    document.body.appendChild(ctxMenuEl);
    function close(e) { if (!ctxMenuEl || ctxMenuEl.contains(e.target)) return; hideBoardContextMenu(); document.removeEventListener('mousedown', close); }
    setTimeout(() => { document.addEventListener('mousedown', close); }, 0);
}

function hideBoardContextMenu() {
    if (ctxMenuEl) { ctxMenuEl.remove(); ctxMenuEl = null; }
}

let mapLineCtxEl = null;
function showMapLineCtxMenu(connId, x, y) {
    if (mapLineCtxEl) mapLineCtxEl.remove();
    mapLineCtxEl = document.createElement('div');
    mapLineCtxEl.style.cssText = 'position:fixed;left:' + x + 'px;top:' + y + 'px;z-index:99999;background:white;border:1px solid #e0e0e0;border-radius:4px;box-shadow:0 2px 12px rgba(0,0,0,0.12);padding:4px 0;min-width:110px;';
    mapLineCtxEl.innerHTML =
        '<div style="position:absolute;top:-7px;left:12px;width:0;height:0;border-left:7px solid transparent;border-right:7px solid transparent;border-bottom:8px solid #c0392b;"></div>' +
        '<div class="ctx-item" onclick="deleteMapConnection(\'' + connId + '\')"><i class="fas fa-trash" style="color:#c0392b;"></i> 删除连线</div>';
    mapLineCtxEl.addEventListener('touchstart', function(e) { e.stopPropagation(); });
    mapLineCtxEl.addEventListener('pointerdown', function(e) { e.stopPropagation(); });
    document.body.appendChild(mapLineCtxEl);
    function close(e) { if (!mapLineCtxEl || mapLineCtxEl.contains(e.target)) return; mapLineCtxEl.remove(); mapLineCtxEl = null; document.removeEventListener('mousedown', close); }
    setTimeout(() => document.addEventListener('mousedown', close), 0);
}

async function deleteMapConnection(connId) {
    try {
        await fetch('/api/board/' + missionId + '/connection/' + connId, { method: 'DELETE', headers: getAuthHeaders() });
        boardData.connections = (boardData.connections || []).filter(c => c.id !== connId);
        gmBoard.setConnections(boardData.connections);
        socket.emit('board:connection-remove', { connId });
        showToast('连线已删除', 'success');
    } catch(e) { showToast('删除失败'); }
}

function startConnectFrom(imageId) {
    toggleConnectMode();
    connectSourceId = imageId;
    gmBoard.clearHighlight();
    gmBoard.highlightImage(imageId);
    showToast('已选起点，点击目标图片完成连线');
}

function promptRename(imageId) {
    const el = gmBoard.images[imageId];
    if (!el) return;
    const oldName = el.querySelector('.board-img-label').textContent;
    const overlay = document.createElement('div');
    overlay.style.cssText = 'position:fixed;top:0;left:0;width:100%;height:100%;background:rgba(0,0,0,0.5);z-index:20000;display:flex;align-items:center;justify-content:center;';
    overlay.innerHTML = '<div style="background:white;border-radius:8px;padding:20px;min-width:280px;box-shadow:0 8px 32px rgba(0,0,0,0.2);">' +
        '<h3 style="margin:0 0 12px;font-size:14px;font-weight:700;color:#333;"><i class="fas fa-pen"></i> 重命名</h3>' +
        '<input type="text" value="' + (oldName || '') + '" placeholder="图片名称" style="width:100%;padding:8px;border:1px solid #d0d5dd;border-radius:4px;font-size:13px;color:#333;box-sizing:border-box;">' +
        '<div style="display:flex;gap:8px;margin-top:12px;">' +
        '<button class="rn-cancel" style="flex:1;padding:6px;background:#eee;border:none;border-radius:4px;cursor:pointer;font-size:12px;color:#666;">取消</button>' +
        '<button class="rn-ok" style="flex:1;padding:6px;background:#3498db;color:white;border:none;border-radius:4px;cursor:pointer;font-size:12px;font-weight:700;">确定</button>' +
        '</div></div>';
    document.body.appendChild(overlay);
    const input = overlay.querySelector('input');
    overlay.querySelector('.rn-cancel').onclick = function() { overlay.remove(); };
    overlay.querySelector('.rn-ok').onclick = function() {
        const name = input.value.trim();
        overlay.remove();
        if (name !== oldName) { saveImageName(imageId, name); gmBoard.renameImage(imageId, name); }
    };
    overlay.onclick = function(e) { if (e.target === overlay) overlay.remove(); };
    setTimeout(() => input.focus(), 100);
}

// ===== 特工总览 =====
function renderAgents() {
    const container = document.getElementById('mpAgents');
    const roster = document.getElementById('mpRoster');
    if (!charactersData.length) {
        container.innerHTML = '<div class="mp-empty">本次任务暂无特工</div>';
        return;
    }
    container.innerHTML = charactersData.map(renderAgent).join('');
    const files = [...container.querySelectorAll('.mp-file')];
    files.forEach((file, i) => {
        const avatar = charactersData[i].data?.pAvatar;
        if (!avatar) return;
        const img = new Image();
        img.alt = '';
        img.onerror = () => img.remove();
        img.src = /^https?:/i.test(avatar) ? avatar : '/' + avatar.replace(/^\/+/, '');
        file.querySelector('.mp-photo').append(img);
    });

    roster.hidden = currentPanelTab !== 'overview';
    roster.innerHTML = `<strong>任务成员 <b>${files.length}</b></strong>
        <nav aria-label="定位特工">${charactersData.map((c, i) =>
            `<button data-agent="${i}">${esc(c.data?.pName || '未命名')}</button>`).join('')}</nav>
        <button id="mpFold"></button>`;
    const fold = document.getElementById('mpFold');
    const updateFold = () => {
        const anyOpen = files.some(file => file.open);
        fold.innerHTML = `<i class="fas fa-angles-${anyOpen ? 'up' : 'down'}"></i> ${anyOpen ? '收起全部' : '展开全部'}`;
    };
    files.forEach(file => file.addEventListener('toggle', updateFold));
    updateFold();
    fold.onclick = () => {
        const open = !files.some(file => file.open);
        files.forEach(file => file.open = open);
        window.scrollTo(0, 0);
    };
    roster.querySelector('nav').onclick = event => {
        const target = event.target.closest('[data-agent]');
        if (!target) return;
        const file = files[target.dataset.agent];
        file.open = true;
        file.querySelector('summary').focus({ preventScroll: true });
        file.scrollIntoView({ block: 'start' });
    };
}

function renderAgent(c, index) {
    const d = c.data || {};
    const name = d.pName || '未命名';
    const identity = [
        ['bolt', '异常', d.pAnom], ['fingerprint', '现实', d.pReal], ['briefcase', '职能', d.pFunc]
    ].map(([icon, label, value]) =>
        `<span><i class="fas fa-${icon}"></i>${label}<b>${esc(value || '—')}</b></span>`).join('');
    const rules = [
        ['首要指令', d.pTrig3], ['过载解除', d.pTrig1], ['现实触发器', d.pTrig2]
    ].map(([label, value]) => renderRule(label, value)).join('');
    const perms = [1, 2, 3].map(n => {
        const text = d['perm' + n];
        if (!text) return '';
        return `<div class="mp-perm"><span>${n}</span>${esc(text)}
            <div class="mp-stepper">
                <button aria-label="减少许可 ${n}" onclick="adjustPerm(this,-1)">−</button>
                <output>0</output>
                <button aria-label="增加许可 ${n}" onclick="adjustPerm(this,1)">+</button>
            </div></div>`;
    }).join('');

    return `<details class="mp-file" open>
        <summary class="mp-identity">
            <span class="mp-index">${String(index + 1).padStart(2, '0')}</span>
            <span class="mp-photo">${esc(Array.from(name)[0])}</span>
            <strong>${esc(name)}${c.memberStatus === 'left' ? '<small>已离队</small>' : ''}</strong>
            <span class="mp-roles">${identity}</span>
            <span class="mp-awards">
                <span><i class="fas fa-medal"></i>嘉奖 <b>${esc(d.mvpCount) || 0}</b></span>
                <span><i class="fas fa-exclamation-triangle"></i>申诫 <b>${esc(d.watchCount) || 0}</b></span>
            </span>
            <i class="fas fa-chevron-down mp-chevron"></i>
        </summary>
        <div class="mp-file-body">
            <section class="mp-attributes">
                <h2><i class="fas fa-shapes"></i>资质保证</h2>
                <div class="mp-attr-grid">${Object.entries(d.attrs || {}).map(renderAttribute).join('') || '<p>暂无资质</p>'}</div>
            </section>
            <section class="mp-rules">
                ${rules || '<p>暂无指令与触发器</p>'}
                ${perms ? `<h2><i class="fas fa-key"></i>许可行为</h2>${perms}` : ''}
            </section>
            ${renderCollections(d)}
        </div>
    </details>`;
}

function renderAttribute([label, attr]) {
    const value = parseInt(attr.v, 10) || 0;
    const marks = attr.m || [];
    const track = Array.from({ length: 9 }, (_, i) =>
        `<i class="${marks.includes(i + 1) ? 'marked' : i < value ? 'filled' : ''}"></i>`).join('');
    return `<div class="mp-attr"><span>${esc(label)}</span><b>${value}</b>
        <span class="mp-track" role="img" aria-label="已标记 ${marks.length} 点" title="已标记 ${marks.length} 点">${track}</span></div>`;
}

function renderRule(label, value) {
    const text = stripHtmlText(value).trim();
    if (!text) return '';
    const body = text.length <= 76 ? esc(text) :
        `<details class="mp-long"><summary><span>${esc(text.slice(0, 60))}…</span><span>${esc(text)}</span><b>展开</b><b>收起</b></summary></details>`;
    return `<div class="mp-rule"><b>${label}</b><div>${body}</div></div>`;
}

function adjustPerm(button, delta) {
    const count = button.parentElement.querySelector('output');
    count.value = Math.max(0, Number(count.value) + delta);
}

function renderCollections(d) {
    const groups = [
        ['异常能力', 'bolt', d.anoms || [], renderAbility],
        ['关系网', 'link', d.reals || [], renderContact],
        ['申领物', 'box-open', d.items || [], renderItem]
    ];
    const selected = Math.max(0, groups.findIndex(group => group[2].length));
    const titles = groups.map(([label, icon, entries]) =>
        `<i class="fas fa-${icon}"></i>${label}<b>${entries.length}</b>`);
    return `<section class="mp-records">
        <div class="mp-categories">${titles.map((title, i) =>
            `<button aria-pressed="${i === selected}" onclick="selectCollection(this, ${i})">${title}</button>`).join('')}</div>
        ${groups.map(([label, , entries, render], i) => {
            const rows = render === renderItem ? groupItems(entries) : entries;
            return `<section class="mp-group${i === selected ? ' selected' : ''}" aria-label="${label}">
                <h2>${titles[i]}</h2>
                <div class="mp-list">${renderList(rows, render, label)}</div>
            </section>`;
        }).join('')}
    </section>`;
}

function renderList(rows, render, label) {
    if (!rows.length) return `<p>暂无${label}</p>`;
    const limit = 5;
    const preview = rows.slice(0, limit).map(render).join('');
    if (rows.length <= limit) return preview;
    return preview + `<details class="mp-more">
        <summary><span>展开余下 ${rows.length - limit} 项</span><span>收起清单</span><i class="fas fa-chevron-down mp-chevron"></i></summary>
        ${rows.slice(limit).map(render).join('')}
    </details>`;
}

function selectCollection(button, index) {
    const records = button.closest('.mp-records');
    records.querySelectorAll('button').forEach(b => b.setAttribute('aria-pressed', b === button));
    records.querySelectorAll('.mp-group').forEach((group, i) => group.classList.toggle('selected', i === index));
}

function recordRow(title, meta, body) {
    const line = `<strong>${esc(title || '未命名')}</strong>${meta}`;
    if (!body) return `<div class="mp-line">${line}</div>`;
    return `<details class="mp-record"><summary class="mp-line">${line}<i class="fas fa-chevron-down mp-chevron"></i></summary>
        <div class="mp-description">${body}</div></details>`;
}

function description(label, value) {
    const text = stripHtmlText(value).trim();
    return text ? `<div><b>${label}</b>${esc(text)}</div>` : '';
}

function renderAbility(a) {
    const meta = a.passive ? '<span class="mp-tag">被动</span>' : esc(a.trig);
    const body = description('触发', a.qual) + description(a.passive ? '描述' : '成功', a.succ)
        + (a.passive ? '' : description('失败', a.fail)) + description('问题', a.tdesc);
    return recordRow(a.name, meta, body);
}

function renderContact(r) {
    const level = Number(r.lvl) || 0;
    const dots = Array.from({ length: 9 }, (_, i) => `<i class="${i < level ? 'filled' : ''}"></i>`).join('');
    const perk = stripHtmlText(r.conn).trim().match(/^([^：:\n]{1,8})[：:]/);
    const meta = esc(r.actor || perk?.[1]) + (r.act ? '<span class="mp-tag">激活</span>' : '')
        + `<span class="mp-dots" role="img" title="连结 ${level} / 9" aria-label="连结 ${level} / 9">${dots}</span>`;
    return recordRow(r.name, meta, description('连结', r.conn) + description('描述', r.desc));
}

// 同名但效果、PD 或使用次数不同的物品仍分开显示。
function groupItems(items) {
    const result = new Map();
    for (const item of items) {
        const key = JSON.stringify([item.name || item.item, item.eff, item.pd, item.once]);
        if (!result.has(key)) result.set(key, { ...item, count: 0 });
        result.get(key).count++;
    }
    return [...result.values()];
}

function renderItem(item) {
    const meta = (item.count > 1 ? `<b>×${item.count}</b>` : '') +
        (item.once ? '<span class="mp-tag">一次性</span>' : '');
    return recordRow(item.name || item.item, meta, description('PD', item.pd) + description('效果', item.eff));
}

function esc(s) { if (!s) return ''; const d = document.createElement('div'); d.textContent = s; return d.innerHTML; }
function stripHtmlText(html) {
    if (!html) return '';
    const template = document.createElement('template');
    template.innerHTML = String(html).replace(/<br\s*\/?>|<\/(p|div|li)>/gi, '\n');
    return template.content.textContent || '';
}

// ===== 天气功能 =====
// 解析任务已保存的天气卡 id 数组
function getSavedWeatherIds() {
    if (!missionData || !missionData.weather) return [];
    try { const arr = JSON.parse(missionData.weather); return Array.isArray(arr) ? arr : []; } catch (e) { return []; }
}

async function loadTianqiOptions() {
    if (tianqiList.length) return;
    try {
        const res = await fetch('/api/options');
        const data = await res.json();
        tianqiList = Array.isArray(data.tianqi) ? data.tianqi : [];
    } catch (e) { tianqiList = []; }
}

// 递进展开：选了某 group 的 b，则补 a；选了 c，则补 a、b（同组低位自动生效）
function expandWeatherIds(ids) {
    const result = [];
    ids.forEach(id => {
        const card = tianqiList.find(c => c.id === id);
        if (!card) return;
        // 同 group 内，把所有比当前卡更低位（a<b<c）的也加进来
        const siblings = tianqiList.filter(c => c.group === card.group).sort((a, b) => a.id.localeCompare(b.id));
        const myIdx = siblings.findIndex(c => c.id === id);
        siblings.slice(0, myIdx + 1).forEach(c => { if (!result.includes(c.id)) result.push(c.id); });
    });
    // 按 group 排序，同 group 按 a/b/c 排序
    result.sort((a, b) => {
        const ca = tianqiList.find(c => c.id === a);
        const cb = tianqiList.find(c => c.id === b);
        if (ca.group !== cb.group) return ca.group - cb.group;
        return a.localeCompare(b);
    });
    return result;
}

function renderWeatherCount() {
    const ids = getSavedWeatherIds();
    const expanded = expandWeatherIds(ids);
    const namesEl = document.getElementById('mpWeatherNames');
    const tipEl = document.getElementById('mpWeatherTooltip');
    if (!namesEl) return;
    // bar 上显示天气名字（递进展开后，完整不省略）
    if (!expanded.length) {
        namesEl.textContent = '无';
    } else {
        const cards = expanded.map(id => tianqiList.find(c => c.id === id)).filter(Boolean);
        namesEl.textContent = cards.map(c => c.title).join('、');
    }
    // tooltip 显示每张卡的 id + 标题 + 详情（展开后全部）
    if (tipEl) {
        if (!expanded.length) {
            tipEl.innerHTML = '<div class="mp-weather-tip-empty">当前无生效天气</div>';
        } else {
            const cards = expanded.map(id => tianqiList.find(c => c.id === id)).filter(Boolean);
            tipEl.innerHTML = cards.map(c =>
                '<div class="mp-weather-tip-card">' +
                '<div class="mp-weather-tip-head"><span class="mp-weather-tip-id">' + esc(c.id) + '</span><span class="mp-weather-tip-title">' + esc(c.title) + '</span></div>' +
                '<div class="mp-weather-tip-text">' + esc(c.text) + '</div>' +
                '</div>'
            ).join('');
        }
    }
}

function openWeatherModal() {
    weatherSelected = getSavedWeatherIds().slice();
    renderWeatherCards();
    document.getElementById('weatherSearch').value = '';
    document.getElementById('weatherModal').style.display = 'flex';
}

function closeWeatherModal() {
    document.getElementById('weatherModal').style.display = 'none';
}

// 按 group 分组渲染全卡表，预勾选 weatherSelected
function renderWeatherCards() {
    const container = document.getElementById('weatherCardList');
    if (!tianqiList.length) { container.innerHTML = '<div style="text-align:center;color:#999;padding:20px;">天气卡数据加载中或为空</div>'; return; }
    // 按 group 聚合
    const groups = {};
    tianqiList.forEach(c => { (groups[c.group] = groups[c.group] || []).push(c); });
    const groupKeys = Object.keys(groups).map(Number).sort((a, b) => a - b);

    container.innerHTML = groupKeys.map(g => {
        const cards = groups[g];
        const cardHtml = cards.map(c => {
            const checked = weatherSelected.includes(c.id);
            return `<div class="weather-card${checked ? ' selected' : ''}" data-id="${c.id}" onclick="toggleWeatherCard('${c.id}')">
                <div class="weather-card-head">
                    <input type="checkbox" ${checked ? 'checked' : ''} aria-label="选择天气">
                    <span class="weather-card-id">${esc(c.id)}</span>
                    <span class="weather-card-title">${esc(c.title)}</span>
                </div>
                <div class="weather-card-text">${esc(c.text)}</div>
            </div>`;
        }).join('');
        return `<div class="weather-group"><div class="weather-group-label">第 ${g} 组</div><div class="weather-group-cards">${cardHtml}</div></div>`;
    }).join('');

    updateWeatherSelectedCount();
}

function updateWeatherSelectedCount() {
    const el = document.getElementById('weatherSelectedCount');
    if (el) el.textContent = weatherSelected.length ? '已选 ' + weatherSelected.length + ' 张' : '';
}

function toggleWeatherCard(id) {
    const idx = weatherSelected.indexOf(id);
    if (idx >= 0) weatherSelected.splice(idx, 1);
    else weatherSelected.push(id);
    // 更新该卡片视觉态
    const cardEl = document.querySelector('.weather-card[data-id="' + id + '"]');
    if (cardEl) {
        cardEl.classList.toggle('selected', weatherSelected.includes(id));
        const cb = cardEl.querySelector('input[type="checkbox"]');
        if (cb) cb.checked = weatherSelected.includes(id);
    }
    updateWeatherSelectedCount();
}

function filterWeatherCards(keyword) {
    const kw = (keyword || '').toLowerCase().trim();
    document.querySelectorAll('.weather-card').forEach(card => {
        if (!kw) { card.style.display = ''; return; }
        const text = (card.textContent || '').toLowerCase();
        card.style.display = text.includes(kw) ? '' : 'none';
    });
}

async function saveWeather() {
    if (!missionData) return;
    const weatherJson = JSON.stringify(weatherSelected);
    try {
        await fetch('/api/manager/mission/' + missionId, { method: 'PUT', headers: getAuthHeaders(), body: JSON.stringify({ weather: weatherJson }) });
        missionData.weather = weatherJson;
        renderWeatherCount();
        broadcastWeather();
        showToast('天气已保存并广播', 'success');
        closeWeatherModal();
    } catch (e) { showToast('保存失败'); }
}

async function clearWeather() {
    weatherSelected = [];
    renderWeatherCards();
    await saveWeather();
}

// 广播完整天气卡对象数组给玩家端
function broadcastWeather() {
    if (!socket || !socket.connected) return;
    const cards = weatherSelected.length
        ? weatherSelected.map(id => tianqiList.find(c => c.id === id)).filter(Boolean)
        : getSavedWeatherIds().map(id => tianqiList.find(c => c.id === id)).filter(Boolean);
    socket.emit('weather:update', { missionId, weather: cards });
}

async function adjustCounter(type, delta) {
    if (!missionData) return;
    const isC = type === 'chaos';
    const current = missionData[isC ? 'chaos_value' : 'scatter_value'] || 0;
    const newVal = isC ? Math.max(0, current + delta) : current + delta;
    missionData[isC ? 'chaos_value' : 'scatter_value'] = newVal;
    document.getElementById(isC ? 'mpChaosValue' : 'mpScatterValue').textContent = newVal;
    try { await fetch('/api/manager/mission/' + missionId, { method: 'PUT', headers: getAuthHeaders(), body: JSON.stringify({ [isC ? 'chaosValue' : 'scatterValue']: newVal }) }); } catch(e) { showToast('保存失败'); }
}

function goBack() { window.close(); if (!window.closed) window.location.href = 'desktop.html'; }
function goManagerEdit() { window.open('desktop.html', '_blank'); }
const topBar = document.querySelector('.mp-top');
new ResizeObserver(() => {
    document.documentElement.style.setProperty('--mp-top-height', topBar.offsetHeight + 'px');
}).observe(topBar);
if (missionId) init();

/* 切换任务：页内弹出任务选择层（不跳页，半透明遮罩可关闭） */
function goMissionPicker() {
    const old = document.getElementById('mpPicker');
    if (old) old.remove();
    showMissionPicker();
}
