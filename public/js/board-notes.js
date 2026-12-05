/* 白板便签贴纸共享模块：desktop 外勤OS 与 mission-panel 通用
   kind = note 便签 / clock 时钟（固定时长记录）/ slider 滑动条 / text 文本块 / counter 计数器
   visibility = all 全员 / manager 仅经理 / self 仅自己；hidden = 1 隐藏（仅经理可设，玩家不可见）
   权限：仅自己可见的贴纸只有本人可操作（经理也不可）；其余本人或经理可操作；
         未锁定的非仅自己贴纸任何成员可拖动位置。所有修改经 saveNote 持久化并广播。
   cfg: { canvasEl, missionId, myUid, myRole, getZoom, showToast, onBroadcast, onBroadcastRemove } */
(function () {
  'use strict';

  var NICO = {
    note: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M6 3 h8 l4 4 v14 H6 Z"/><path d="M14 3 v4 h4"/><path d="M9 12 h6 M9 16 h4"/></svg>',
    clock: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round"><circle cx="12" cy="12" r="8.5"/><path d="M12 7.5 V12 l3.2 2"/></svg>',
    slider: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round"><path d="M4 8 h16 M4 16 h16"/><circle cx="9" cy="8" r="2.6" fill="currentColor" stroke="none"/><circle cx="16" cy="16" r="2.6" fill="currentColor" stroke="none"/></svg>',
    text: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round"><path d="M5 7 h14 M5 12 h10 M5 17 h7"/></svg>',
    counter: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M5 12 h14 M12 5 v14"/><circle cx="12" cy="12" r="8.5"/></svg>',
    lock: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round"><rect x="5.5" y="10.5" width="13" height="9" rx="2"/><path d="M8.5 10.5 V8 a3.5 3.5 0 0 1 7 0 v2.5"/></svg>',
    pin: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M12 17 v5"/><path d="M9 10.76a2 2 0 0 1-1.11 1.79l-1.78.9A2 2 0 0 0 5 15.24V16a1 1 0 0 0 1 1h12a1 1 0 0 0 1-1v-.76a2 2 0 0 0-1.11-1.79l-1.78-.9A2 2 0 0 1 15 10.76V7a1 1 0 0 1 1-1 2 2 0 0 0 0-4H8a2 2 0 0 0 0 4 1 1 0 0 1 1 1z"/></svg>',
    globe: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round"><circle cx="12" cy="12" r="9"/><path d="M3 12 h18 M12 3 a14 14 0 0 1 0 18 M12 3 a14 14 0 0 0 0 18"/></svg>',
    crown: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M4 8 L8.5 13.5 L12 6.5 L15.5 13.5 L20 8 L17.5 19 H6.5 Z"/></svg>',
    user: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round"><circle cx="12" cy="8" r="3.6"/><path d="M5 20 a7 7 0 0 1 14 0"/></svg>',
    eyeoff: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M2.5 12 C5 7.5 8.2 5.5 12 5.5 C15.8 5.5 19 7.5 21.5 12 C19 16.5 15.8 18.5 12 18.5 C8.2 18.5 5 16.5 2.5 12 Z"/><path d="M4 4 L20 20"/></svg>',
    dots: '<svg viewBox="0 0 24 24" fill="currentColor"><circle cx="12" cy="5" r="1.8"/><circle cx="12" cy="12" r="1.8"/><circle cx="12" cy="19" r="1.8"/></svg>'
  };

  function esc(s) { return s == null ? '' : String(s).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;'); }
  function pad2(v) { return (v < 10 ? '0' : '') + v; }

  window.BoardNotes = function (cfg) {
    var self = this;
    this.cfg = cfg;
    this.notes = [];
    /* 无限画布原点偏移（与 BoardCore.paperSize 一致：原点在 5000,5000） */
    this.offset = cfg.offset || 0;
    this.missionId = function () { return cfg.missionId(); };
    this.myUid = function () { return cfg.myUid(); };
    this.myRole = function () { return cfg.myRole(); };
    this.showToast = function (m) { cfg.showToast(m); };
    this.isManager = function () { return self.myRole() >= 1; };
    /* 当前用户是否可见该贴纸：仅自己可见只对设置者可见（经理也看不到他人的仅自己） */
    this.canSeeNote = function (note) {
      var mgr = self.isManager();
      if (note.visibility === 'self' && note.selfUserId !== self.myUid()) return false;
      if (!mgr) {
        if (note.hidden) return false;
        if (note.visibility === 'manager') return false;
        return true;
      }
      return true;
    };

    /* 可见性选项：经理/超管四档（含隐藏），玩家仅 全员 / 仅自己 */
    this.visOpts = function () {
      return self.isManager()
        ? [['all', '全员可见', 'globe'], ['manager', '仅经理可见', 'crown'], ['self', '仅自己可见', 'user'], ['hidden', '隐藏（玩家不可见）', 'eyeoff']]
        : [['all', '全员可见', 'globe'], ['self', '仅自己可见', 'user']];
    };
    /* 右上角按钮图标：隐藏 > 可见性 */
    this.visIcon = function (n) {
      if (n.hidden) return NICO.eyeoff;
      return NICO[n.visibility] || NICO.globe;
    };
    /* 标题区标识：隐藏/仅经理/仅自己分别打标（全员可见无标） */
    this.badgeFor = function (n) {
      if (n.hidden) return { icon: NICO.eyeoff, title: '已隐藏（玩家不可见）' };
      if (n.visibility === 'manager') return { icon: NICO.crown, title: '仅经理可见' };
      if (n.visibility === 'self') return { icon: NICO.user, title: '仅自己可见' };
      return null;
    };

    /* 权限矩阵：
       all 可见 → 创建者或经理可操作，其他成员仅可拖动（未锁定）；
       manager 可见 → 仅经理可操作（创建者玩家也不可）；
       self 可见 → 仅设置者可操作（其他人包括经理不可见） */
    this.canEditNote = function (n) {
      if (n.visibility === 'self') return n.selfUserId === self.myUid();
      if (n.visibility === 'manager') return self.isManager();
      return self.isManager() || n.userId === self.myUid();
    };
    this.canMoveNote = function (n) {
      if (n.visibility === 'self') return n.selfUserId === self.myUid();
      if (n.visibility === 'manager') return self.isManager();
      if (self.canEditNote(n)) return true;
      return !n.locked;
    };
    this.noteZ = function (n) { return (n.pinned ? 1000 : 300) + (n.zOrder || 0); };
    this.noteApi = function (method, id, body) {
      var url = '/api/board/' + self.missionId() + '/notes' + (id ? '/' + encodeURIComponent(id) : '');
      return fetch(url, {
        method: method,
        headers: { 'Content-Type': 'application/json', 'Authorization': 'Bearer ' + (cfg.token ? cfg.token() : '') },
        body: body ? JSON.stringify(body) : undefined
      }).then(function (r) { return r.json(); });
    };
    this.broadcastNote = function (note) { if (cfg.onBroadcast) cfg.onBroadcast(note); };
    this.broadcastNoteRemove = function (noteId) { if (cfg.onBroadcastRemove) cfg.onBroadcastRemove(noteId); };
    this.applyNoteLocal = function (note) {
      var idx = -1;
      for (var i = 0; i < self.notes.length; i++) if (self.notes[i].id === note.id) { idx = i; break; }
      if (idx >= 0) self.notes[idx] = note; else self.notes.push(note);
      self.renderNoteEl(note);
    };
    this.removeNoteLocal = function (noteId) {
      self.notes = self.notes.filter(function (n) { return n.id !== noteId; });
      var el = cfg.canvasEl.querySelector('.bnote[data-id="' + CSS.escape(noteId) + '"]');
      if (el) el.remove();
    };
    /* 远端推送：按可见性过滤（自己的操作本地已更新，socket.to 不回声） */
    this.applyRemoteNote = function (note) {
      if (!self.canSeeNote(note)) { self.removeNoteLocal(note.id); return; }
      self.applyNoteLocal(note);
    };
    /* 加载列表（服务端已按角色过滤；本地再兜底一次可见性） */
    this.loadNotes = function (list) {
      self.notes = (list || []).filter(function (n) { return self.canSeeNote(n); });
      self.renderAllNotes();
    };
    this.renderAllNotes = function () {
      self.notes.forEach(function (n) { self.renderNoteEl(n); });
    };
    this.saveNote = function (n, fields) {
      self.noteApi('PUT', n.id, fields).then(function (res) {
        if (!res.success) { self.showToast(res.message || '保存失败'); return; }
        if (res.note) self.applyNoteLocal(res.note);
        /* 广播以服务端返回的最新状态为准，避免把本地未同步字段（如 hidden）发成旧值 */
        self.broadcastNote(res.note || n);
      }).catch(function () { self.showToast('保存失败'); });
    };
    this.bringNoteFront = function (n) {
      var max = 0;
      self.notes.forEach(function (x) { if (x.zOrder > max) max = x.zOrder; });
      n.zOrder = max + 1;
      var el = cfg.canvasEl.querySelector('.bnote[data-id="' + CSS.escape(n.id) + '"]');
      if (el) el.style.zIndex = self.noteZ(n);
    };
    /* 缩放兜底：host 未初始化缩放时按 1 处理，防止位置计算出现 NaN（NaN 序列化为 null 会导致后端 NOT NULL 500） */
    this.zoom = function () {
      var z = cfg.getZoom ? cfg.getZoom() : 1;
      return (typeof z === 'number' && isFinite(z) && z > 0) ? z : 1;
    };

    /* ========== 渲染单个贴纸 ========== */
    /* 头像贴纸：圆形头像（无头像时名字显示在圆中央）+ 下方小字名字；无头部按钮，全员可见可拖动，创建者/经理右键可删 */
    this.renderAvatarNoteEl = function (n, canvas) {
      var old = canvas.querySelector('.bnote[data-id="' + CSS.escape(n.id) + '"]');
      if (old) old.remove();
      var d = n.data || {};
      var el = document.createElement('div');
      el.className = 'bnote avatar' + (n.pinned ? ' pinned' : '');
      el.dataset.id = n.id;
      el.style.cssText = 'position:absolute;left:' + (n.x + self.offset) + 'px;top:' + (n.y + self.offset) + 'px;width:96px;z-index:' + self.noteZ(n) + ';pointer-events:auto;';

      var circ = document.createElement('div');
      circ.className = 'bnote-ava-circle';
      circ.title = (d.name || '') + '（拖动调整位置）';
      if (d.avatar) {
        var img = document.createElement('img');
        img.src = d.avatar.indexOf('http') === 0 ? d.avatar : '/' + d.avatar;
        img.alt = '';
        circ.appendChild(img);
      } else {
        var sp = document.createElement('span');
        sp.textContent = d.name || '？';
        circ.appendChild(sp);
      }
      el.appendChild(circ);
      if (d.name) {
        var nm = document.createElement('div');
        nm.className = 'bnote-ava-name';
        nm.textContent = d.name;
        el.appendChild(nm);
      }
      /* 拖动：全员可拖（头像贴纸无锁定）；pointer+mouse 双事件，按缩放换算 */
      var lastDown = 0;
      var dragStart = function (e) {
        if (Date.now() - lastDown < 80) return;
        lastDown = Date.now();
        e.stopPropagation(); e.preventDefault();
        var sX = e.clientX, sY = e.clientY, ol = el.offsetLeft, ot = el.offsetTop;
        var moved = false, done = false;
        var onMove = function (ev) {
          if (done) return;
          if (!moved) { moved = true; self.bringNoteFront(n); }
          el.style.left = Math.max(-self.offset, ol + (ev.clientX - sX) / self.zoom()) + 'px';
          el.style.top = Math.max(-self.offset, ot + (ev.clientY - sY) / self.zoom()) + 'px';
        };
        var onUp = function () {
          if (done) return;
          done = true;
          document.removeEventListener('pointermove', onMove);
          document.removeEventListener('mousemove', onMove);
          document.removeEventListener('pointerup', onUp);
          document.removeEventListener('mouseup', onUp);
          if (moved) {
            n.x = el.offsetLeft - self.offset; n.y = el.offsetTop - self.offset;
            self.noteApi('PUT', n.id, { x: n.x, y: n.y, zOrder: n.zOrder }).then(function (res) {
              if (!res.success && res.message) self.showToast(res.message);
            }).catch(function () {});
            self.broadcastNote(n);
          }
        };
        document.addEventListener('pointermove', onMove);
        document.addEventListener('mousemove', onMove);
        document.addEventListener('pointerup', onUp);
        document.addEventListener('mouseup', onUp);
      };
      el.addEventListener('pointerdown', dragStart);
      el.addEventListener('mousedown', dragStart);
      el.addEventListener('contextmenu', function (e) {
        if (self.canEditNote(n)) { e.preventDefault(); self.openNoteMenu(n, e.clientX, e.clientY); }
      });
      canvas.appendChild(el);
    };

    this.renderNoteEl = function (n) {
      var canvas = cfg.canvasEl;
      if (!canvas) return;
      if (n.kind === 'avatar') { self.renderAvatarNoteEl(n, canvas); return; }
      var old = canvas.querySelector('.bnote[data-id="' + CSS.escape(n.id) + '"]');
      if (old) old.remove();
      var canEdit = self.canEditNote(n);
      var canMove = self.canMoveNote(n);
      var el = document.createElement('div');
      el.className = 'bnote ' + n.kind + (n.locked ? ' locked' : '') + (n.pinned ? ' pinned' : '') + (n.hidden ? ' hidden' : '');
      el.dataset.id = n.id;
      var w = (n.kind === 'text' && n.data && n.data.w) ? Math.round(n.data.w) : (n.kind === 'clock' ? 232 : 176);
      el.style.cssText = 'position:absolute;left:' + (n.x + self.offset) + 'px;top:' + (n.y + self.offset) + 'px;width:' + w + 'px;z-index:' + self.noteZ(n) + ';pointer-events:auto;';

      var head = document.createElement('div');
      head.className = 'bnote-head';
      var ico = document.createElement('span');
      ico.className = 'bnote-ico';
      ico.innerHTML = NICO[n.kind] || NICO.note;
      var titleEl = document.createElement('span');
      titleEl.className = 'bnote-title';
      titleEl.textContent = n.title || '';
      var flags = document.createElement('span');
      flags.className = 'bnote-flags';
      /* 标题区标识：可见性标识（隐藏/仅经理/仅自己）+ 锁定 + 置顶 */
      var badge = self.badgeFor(n);
      if (badge) {
        var bf = document.createElement('i');
        bf.className = 'bnote-flag bnote-vis-badge';
        bf.title = badge.title;
        bf.innerHTML = badge.icon;
        flags.appendChild(bf);
      }
      if (n.locked) { var f1 = document.createElement('i'); f1.className = 'bnote-flag'; f1.title = '已锁定（他人只读）'; f1.innerHTML = NICO.lock; flags.appendChild(f1); }
      if (n.pinned) { var f2 = document.createElement('i'); f2.className = 'bnote-flag'; f2.title = '已置顶'; f2.innerHTML = NICO.pin; flags.appendChild(f2); }
      head.appendChild(ico);
      head.appendChild(titleEl);
      head.appendChild(flags);
      if (canEdit) {
        var visBtn = document.createElement('button');
        visBtn.className = 'bnote-vis-btn';
        visBtn.title = '可见性：' + (n.hidden ? '隐藏（玩家不可见）' : (n.visibility === 'all' ? '全员可见' : (n.visibility === 'manager' ? '仅经理可见' : '仅自己可见')));
        visBtn.innerHTML = self.visIcon(n);
        visBtn.addEventListener('click', function (e) { e.stopPropagation(); self.openVisMenu(n, e.clientX, e.clientY); });
        head.appendChild(visBtn);
        var mb = document.createElement('button');
        mb.className = 'bnote-menu-btn';
        mb.title = '便签菜单';
        mb.innerHTML = NICO.dots;
        mb.addEventListener('click', function (e) { e.stopPropagation(); self.openNoteMenu(n, e.clientX, e.clientY); });
        head.appendChild(mb);
      }
      el.appendChild(head);

      var body = document.createElement('div');
      body.className = 'bnote-body';
      if (n.kind === 'clock') {
        /* 24 小时制 HH:MM（00:00 起，跨天后小时归零），超过 24 小时下方显示天数 */
        var cd = n.data || {};
        var sec = Math.max(0, Math.round(cd.totalSec || 0));
        var cDays = Math.floor(sec / 86400);
        var cRem = sec % 86400;
        var cHh = pad2(Math.floor(cRem / 3600));
        var cMm = pad2(Math.floor((cRem % 3600) / 60));
        body.innerHTML = '<div class="bnote-clock-val">' + cHh + ':' + cMm + '</div>'
          + (cDays > 0 ? '<div class="bnote-clock-days">第 ' + (cDays + 1) + ' 天</div>' : '');
        if (canEdit) {
          var ctrls = document.createElement('div');
          ctrls.className = 'bnote-clock-ctrls';
          /* 每档一个单元格（2 列网格），格内横排 [- 档位名 +] */
          [['1M', 60], ['10M', 600], ['30M', 1800], ['1H', 3600]].forEach(function (g) {
            var cell = document.createElement('div');
            cell.className = 'bnote-clock-cell';
            var mn = document.createElement('button');
            mn.className = 'bnote-ctrl bnote-clock-step';
            mn.textContent = '−';
            mn.title = '减少' + g[0];
            mn.addEventListener('click', function () { self.bumpClock(n, -g[1]); });
            var lbl = document.createElement('span');
            lbl.className = 'bnote-clock-lbl';
            lbl.textContent = g[0];
            var pl = document.createElement('button');
            pl.className = 'bnote-ctrl bnote-clock-step';
            pl.textContent = '＋';
            pl.title = '增加' + g[0];
            pl.addEventListener('click', function () { self.bumpClock(n, g[1]); });
            cell.appendChild(mn);
            cell.appendChild(lbl);
            cell.appendChild(pl);
            ctrls.appendChild(cell);
          });
          body.appendChild(ctrls);
        }
      } else if (n.kind === 'slider') {
        var sd = n.data || {};
        var max = Math.max(1, parseInt(sd.max, 10) || 10);
        var val = Math.min(max, Math.max(0, parseInt(sd.value, 10) || 0));
        body.innerHTML = '<div class="bnote-slider-val">' + val + ' / ' + max + '</div>'
          + '<input type="range" class="bnote-range" min="0" max="' + max + '" value="' + val + '"' + (canEdit ? '' : ' disabled') + '>';
        var valEl = body.querySelector('.bnote-slider-val');
        var range = body.querySelector('.bnote-range');
        if (canEdit) {
          valEl.title = '点击设置最大值';
          valEl.style.cursor = 'pointer';
          valEl.addEventListener('click', function () { self.setSliderMax(n); });
          range.addEventListener('input', function () {
            var v = parseInt(range.value, 10) || 0;
            valEl.textContent = v + ' / ' + max;
            if (self._sliderSaveT) clearTimeout(self._sliderSaveT);
            self._sliderSaveT = setTimeout(function () {
              n.data.value = v;
              self.saveNote(n, { data: n.data });
            }, 350);
          });
        }
      } else if (n.kind === 'text') {
        var td = n.data || {};
        var ta = document.createElement('textarea');
        ta.className = 'bnote-textarea';
        ta.style.height = (td.h || 120) + 'px';
        ta.value = td.text || '';
        if (canEdit) {
          ta.placeholder = '输入文本…';
          ta.addEventListener('input', function () {
            td.text = ta.value;
            if (self._textSaveT) clearTimeout(self._textSaveT);
            self._textSaveT = setTimeout(function () { self.saveNote(n, { data: td }); }, 800);
          });
        } else {
          ta.readOnly = true;
          ta.placeholder = '暂无内容';
        }
        body.appendChild(ta);
        if (canEdit) {
          var rz = document.createElement('div');
          rz.className = 'bnote-resizer';
          rz.title = '拖动调整大小';
          rz.addEventListener('pointerdown', function (e) {
            e.stopPropagation(); e.preventDefault();
            var sX = e.clientX, sY = e.clientY;
            var sW = el.offsetWidth, sH = ta.offsetHeight;
            var onMove = function (ev) {
              var nw = Math.min(420, Math.max(140, sW + (ev.clientX - sX) / self.zoom()));
              var nh = Math.min(320, Math.max(80, sH + (ev.clientY - sY) / self.zoom()));
              el.style.width = nw + 'px';
              ta.style.height = nh + 'px';
            };
            var onUp = function () {
              document.removeEventListener('pointermove', onMove);
              document.removeEventListener('mousemove', onMove);
              document.removeEventListener('pointerup', onUp);
              document.removeEventListener('mouseup', onUp);
              td.w = el.offsetWidth; td.h = ta.offsetHeight;
              self.saveNote(n, { data: td });
            };
            document.addEventListener('pointermove', onMove);
            document.addEventListener('mousemove', onMove);
            document.addEventListener('pointerup', onUp);
            document.addEventListener('mouseup', onUp);
          });
          body.appendChild(rz);
        }
      } else if (n.kind === 'counter') {
        var cdata = n.data || {};
        body.innerHTML = '<div class="bnote-num">' + (parseInt(cdata.value, 10) || 0) + '</div>';
        if (canEdit) {
          var cc = document.createElement('div');
          cc.className = 'bnote-counter-ctrls';
          var mn = document.createElement('button');
          mn.className = 'bnote-ctrl minus'; mn.textContent = '−1';
          mn.addEventListener('click', function () { self.bumpCounter(n, -1); });
          var pl = document.createElement('button');
          pl.className = 'bnote-ctrl plus'; pl.textContent = '＋1';
          pl.addEventListener('click', function () { self.bumpCounter(n, 1); });
          cc.appendChild(mn); cc.appendChild(pl);
          body.appendChild(cc);
        }
      } else {
        var items = (n.data && n.data.items) || [];
        var itemsBox = document.createElement('div');
        itemsBox.className = 'bnote-items';
        if (!items.length) {
          itemsBox.innerHTML = '<div class="bnote-item empty">' + (canEdit ? '还没有内容' : '暂无内容') + '</div>';
        } else {
          items.forEach(function (it, i) {
            var row = document.createElement('div');
            row.className = 'bnote-item';
            row.textContent = it;
            if (canEdit) {
              var del = document.createElement('button');
              del.className = 'bnote-item-del'; del.textContent = '×';
              del.title = '删除此项';
              del.addEventListener('click', function () { self.delNoteItem(n, i); });
              row.appendChild(del);
            }
            itemsBox.appendChild(row);
          });
        }
        body.appendChild(itemsBox);
        if (canEdit) {
          var inp = document.createElement('input');
          inp.className = 'bnote-input';
          inp.placeholder = '输入内容，作为一项，回车';
          inp.addEventListener('keydown', function (e) {
            if (e.key === 'Enter' && inp.value.trim()) {
              self.addNoteItem(n, inp.value.trim());
              inp.value = '';
            }
          });
          body.appendChild(inp);
        }
      }
      el.appendChild(body);

      /* 拖动：pointer+mouse 双事件（合成事件只派发其一），按缩放换算位移 */
      if (canMove) {
        head.style.cursor = 'move';
        var lastDown = 0;
        var dragStart = function (e) {
          if (Date.now() - lastDown < 80) return;
          lastDown = Date.now();
          if (e.target.closest('.bnote-menu-btn, .bnote-vis-btn, .bnote-input, .bnote-ctrl, .bnote-item-del, .bnote-range, .bnote-textarea, .bnote-resizer, .bnote-slider-val, .bnote-clock-val')) return;
          e.stopPropagation(); e.preventDefault();
          var sX = e.clientX, sY = e.clientY, ol = el.offsetLeft, ot = el.offsetTop;
          var moved = false, done = false;
          var onMove = function (ev) {
            if (done) return;
            if (!moved) { moved = true; self.bringNoteFront(n); }
            el.style.left = Math.max(-self.offset, ol + (ev.clientX - sX) / self.zoom()) + 'px';
            el.style.top = Math.max(-self.offset, ot + (ev.clientY - sY) / self.zoom()) + 'px';
          };
          var onUp = function () {
            if (done) return;
            done = true;
            document.removeEventListener('pointermove', onMove);
            document.removeEventListener('mousemove', onMove);
            document.removeEventListener('pointerup', onUp);
            document.removeEventListener('mouseup', onUp);
            if (moved) {
              n.x = el.offsetLeft - self.offset; n.y = el.offsetTop - self.offset;
              self.noteApi('PUT', n.id, { x: n.x, y: n.y, zOrder: n.zOrder }).then(function (res) {
                if (!res.success && res.message) self.showToast(res.message);
              }).catch(function () {});
              self.broadcastNote(n);
            }
          };
          document.addEventListener('pointermove', onMove);
          document.addEventListener('mousemove', onMove);
          document.addEventListener('pointerup', onUp);
          document.addEventListener('mouseup', onUp);
        };
        el.addEventListener('pointerdown', dragStart);
        el.addEventListener('mousedown', dragStart);
      }
      el.addEventListener('contextmenu', function (e) {
        if (self.canEditNote(n)) { e.preventDefault(); self.openNoteMenu(n, e.clientX, e.clientY); }
      });
      canvas.appendChild(el);
    };

    /* ========== 各控件交互 ========== */
    this.bumpClock = function (n, sec) {
      var d = n.data || {};
      d.totalSec = Math.max(0, (d.totalSec || 0)) + sec;
      n.data = d;
      self.saveNote(n, { data: d });
    };
    this.setSliderMax = function (n) {
      var sd = n.data || {};
      var cur = Math.max(1, parseInt(sd.max, 10) || 10);
      var val = prompt('设置滑动条最大值（正整数）：', String(cur));
      if (val === null) return;
      var max = parseInt(val, 10);
      if (!max || max < 1) { self.showToast('最大值必须是正整数'); return; }
      sd.max = max;
      sd.value = Math.min(sd.value || 0, max);
      self.saveNote(n, { data: sd });
    };
    this.bumpCounter = function (n, delta) {
      var v = (parseInt(n.data && n.data.value, 10) || 0) + delta;
      n.data.value = Math.max(0, v);
      self.saveNote(n, { data: n.data });
    };
    this.addNoteItem = function (n, text) {
      var items = (n.data && n.data.items) || [];
      items.push(text);
      n.data.items = items;
      self.saveNote(n, { data: n.data });
    };
    this.delNoteItem = function (n, idx) {
      var items = (n.data && n.data.items) || [];
      items.splice(idx, 1);
      n.data.items = items;
      self.saveNote(n, { data: n.data });
    };

    /* ========== 菜单 ========== */
    this.openVisMenu = function (n, x, y) {
      var old = document.querySelector('.bnote-menu');
      if (old) old.remove();
      var menu = document.createElement('div');
      menu.className = 'bnote-menu';
      menu.innerHTML = '<div class="bm-sec">可见性</div>'
        + self.visOpts().map(function (o) {
            var on = (o[0] === 'hidden') ? !!n.hidden : (!n.hidden && n.visibility === o[0]);
            return '<div class="bm-item' + (on ? ' on' : '') + '" data-vis="' + o[0] + '">'
              + '<span class="bm-ico">' + NICO[o[2]] + '</span>' + o[1] + '</div>';
          }).join('');
      menu.style.left = Math.min(x, window.innerWidth - 230) + 'px';
      menu.style.top = Math.min(y, window.innerHeight - 240) + 'px';
      document.body.appendChild(menu);
      menu.addEventListener('click', function (e) {
        var it = e.target.closest('.bm-item');
        if (!it) return;
        menu.remove();
        var vis = it.dataset.vis;
        if (vis === 'hidden') {
          if (!n.hidden) self.saveNote(n, { hidden: true });
        } else {
          if (n.hidden || n.visibility !== vis) self.saveNote(n, { visibility: vis, hidden: false });
        }
      });
      var close = function (ev) {
        if (!menu.contains(ev.target)) { menu.remove(); document.removeEventListener('mousedown', close); }
      };
      document.addEventListener('mousedown', close);
    };
    this.openNoteMenu = function (n, x, y) {
      var old = document.querySelector('.bnote-menu');
      if (old) old.remove();
      var menu = document.createElement('div');
      menu.className = 'bnote-menu';
      var item = function (label, act, opts) {
        opts = opts || {};
        return '<div class="bm-item' + (opts.on ? ' on' : '') + (opts.danger ? ' danger' : '') + '" data-act="' + act + '">'
          + (opts.check !== undefined ? '<span class="bm-check">' + (opts.check ? '✓' : '') + '</span>' : '')
          + label + '</div>';
      };
      menu.innerHTML = item('锁定（他人只读）', 'lock', { check: !!n.locked, on: !!n.locked })
        + item('置顶', 'pin', { check: !!n.pinned, on: !!n.pinned })
        + (n.kind === 'clock' ? item('清零', 'reset-clock') : '')
        + '<div class="bm-sep"></div>'
        + item('删除便签', 'del', { danger: true });
      menu.style.left = Math.min(x, window.innerWidth - 210) + 'px';
      menu.style.top = Math.min(y, window.innerHeight - 200) + 'px';
      document.body.appendChild(menu);
      menu.addEventListener('click', function (e) {
        var it = e.target.closest('.bm-item');
        if (!it) return;
        var act = it.dataset.act;
        menu.remove();
        if (act === 'del') {
          if (!confirm('确定删除这张便签吗？')) return;
          self.noteApi('DELETE', n.id).then(function (res) {
            if (!res.success) { self.showToast(res.message || '删除失败'); return; }
            self.removeNoteLocal(n.id);
            self.broadcastNoteRemove(n.id);
          }).catch(function () { self.showToast('删除失败'); });
        } else if (act === 'lock') {
          n.locked = !n.locked;
          self.saveNote(n, { locked: n.locked });
        } else if (act === 'pin') {
          n.pinned = !n.pinned;
          self.saveNote(n, { pinned: n.pinned });
        } else if (act === 'reset-clock') {
          n.data.totalSec = 0;
          self.saveNote(n, { data: n.data });
        }
      });
      var close = function (ev) {
        if (!menu.contains(ev.target)) { menu.remove(); document.removeEventListener('mousedown', close); }
      };
      document.addEventListener('mousedown', close);
    };

    /* ========== 新增贴纸 ========== */
    this.addNote = function (kind, atX, atY, payload) {
      var defaults = {
        note: { title: '便签', data: { items: [] } },
        clock: { title: '时钟', data: { totalSec: 0 } },
        slider: { title: '滑动条', data: { max: 10, value: 5 } },
        text: { title: '文本块', data: { text: '', w: 200, h: 120 } },
        counter: { title: '计数器', data: { value: 0 } },
        avatar: { title: '头像', data: { charId: '', name: '头像', avatar: '' } }
      };
      var cfg0 = defaults[kind] || defaults.note;
      var title = (payload && payload.title !== undefined) ? payload.title : cfg0.title;
      var data = (payload && payload.data !== undefined) ? payload.data : cfg0.data;
      self.noteApi('POST', null, { kind: kind, title: title, data: data }).then(function (res) {
        if (!res.success || !res.note) { self.showToast(res.message || '创建失败'); return; }
        var n = res.note;
        var canvas = cfg.canvasEl;
        /* 滚动容器解析：桌面端 canvasEl 是缩放层（不滚动），滚动的是父级 .board-canvas；
           mission-panel 的 canvasEl 本身就是滚动容器 */
        var host = canvas;
        if (host && (host.scrollHeight - host.clientHeight) < 1 && host.parentElement && (host.parentElement.scrollHeight - host.parentElement.clientHeight) > 1) {
          host = host.parentElement;
        }
        var z = self.zoom();
        var dx = (self.notes.length % 4) * 26, dy = (self.notes.length % 4) * 26;
        var exact = !!(payload && payload.exact);   /* 精确落点（头像拖放）：不加错开偏移 */
        if (atX === undefined) {
          n.x = Math.max(-self.offset + 8, ((host ? host.scrollLeft + Math.round(host.clientWidth / 2) : 5000) / z) - self.offset - 88 + dx);
          n.y = Math.max(-self.offset + 8, ((host ? host.scrollTop + Math.round(host.clientHeight / 2) : 5000) / z) - self.offset - 60 + dy);
        } else {
          n.x = Math.max(-self.offset + 8, atX + (exact ? 0 : dx));
          n.y = Math.max(-self.offset + 8, atY + (exact ? 0 : dy));
        }
        self.notes.push(n);
        self.renderNoteEl(n);
        self.bringNoteFront(n);
        self.noteApi('PUT', n.id, { x: n.x, y: n.y, zOrder: n.zOrder }).catch(function () {});
        self.broadcastNote(n);
      }).catch(function () { self.showToast('创建失败'); });
    };
  };
})();
