/* 桌面窗口管理：APPWINS/任务栏/打开关闭最小化/持久化恢复 + 入口绑定 + 图标权限 */
(function () {
  'use strict';
  var $ = DA.$, showToast = DA.showToast;

  /* ========== 窗口开关与入口（多开维持，任务栏常驻直到关闭） ========== */
  var APPWINS = { docs: 'winDocs', board: 'winBoard', shop: 'winShop', highwall: 'winHW', 'siphon-shop': 'winSiphonShop', office: 'winOffice', history: 'winHistory', 'branch-join': 'winBranchJoin', 'm-invite': 'winInvite',
    'm-char': 'winMChar', 'm-missions': 'winMMissions', 'm-items': 'winMItems', 'm-siphon': 'winMSiphon',
    'm-anomaly': 'winMAnomaly', 'm-dest': 'winMDest', 'm-apps': 'winMApps', 'm-npc': 'winMNpc',
    'm-admin': 'winMAdmin' };
  var APP_META = {
    docs: { title: '我的档案', ico: '<svg viewBox="0 0 48 48"><rect x="10" y="6" width="28" height="36" rx="3" fill="#fff"/></svg>' },
    board: { title: '外勤OS', ico: '<svg viewBox="0 0 48 48"><rect x="6" y="8" width="36" height="26" rx="2" fill="#fff"/><rect x="20" y="34" width="8" height="4" fill="#fff"/></svg>' },
    mail: { title: '邮箱', ico: '<svg viewBox="0 0 48 48"><rect x="7" y="12" width="34" height="24" rx="3" fill="#fff"/></svg>' },
    shop: { title: '职员内购', ico: '<svg viewBox="0 0 48 48"><path d="M11 17 h26 l-2.6 23 a3 3 0 0 1 -3 2.7 h-14.8 a3 3 0 0 1 -3 -2.7 Z" fill="#fff"/></svg>' },
    'siphon-shop': { title: '虹吸商店', ico: '<svg viewBox="0 0 48 48"><path d="M12 8 h24 l-8 13 v14 l-8 5 v-19 Z" fill="#fff"/></svg>' },
    highwall: { title: '高墙文件', ico: '<svg viewBox="0 0 48 48"><rect x="8" y="8" width="32" height="32" rx="4" fill="#fff"/></svg>' },
    office: { title: '办公室', ico: '<svg viewBox="0 0 48 48"><path d="M9 42 V14 a2 2 0 0 1 2 -2 h12 a2 2 0 0 1 2 2 v28 Z" fill="#fff"/><path d="M25 42 V22 a2 2 0 0 1 2 -2 h11 a2 2 0 0 1 2 2 v20 Z" fill="#fff" opacity=".82"/></svg>' },
    history: { title: '出勤记录', ico: '<svg viewBox="0 0 48 48"><circle cx="24" cy="25" r="16" fill="none" stroke="#fff" stroke-width="3.5"/><path d="M24 16 v9 l7 5" fill="none" stroke="#fff" stroke-width="3.5" stroke-linecap="round" stroke-linejoin="round"/><path d="M17 6 L10 12 M31 6 L38 12" fill="none" stroke="#fff" stroke-width="3" stroke-linecap="round"/></svg>' },
    'm-invite': { title: '邀请码', ico: '<svg viewBox="0 0 48 48"><path d="M6 15 a3 3 0 0 1 3 -3 h30 a3 3 0 0 1 3 3 v5 a4 4 0 0 0 0 8 v5 a3 3 0 0 1 -3 3 H9 a3 3 0 0 1 -3 -3 v-5 a4 4 0 0 0 0 -8 Z" fill="#fff"/><path d="M28 13 v22" stroke="#d0402c" stroke-width="2.6" stroke-dasharray="4 3"/></svg>' },
    'branch-join': { title: '加入分部', ico: '<svg viewBox="0 0 48 48"><path d="M10 44 V9 a3 3 0 0 1 3 -3 h14 a3 3 0 0 1 3 3 v35 Z" fill="#fff"/><circle cx="25.5" cy="26" r="1.8" fill="#e8907f"/><path d="M40 26 H33 M33 26 L28 21 M33 26 L28 31" fill="none" stroke="#fff" stroke-width="4" stroke-linecap="round" stroke-linejoin="round"/></svg>' },
    'm-char': { title: '特工档案', ico: '<svg viewBox="0 0 48 48"><circle cx="18" cy="17" r="7" fill="#fff"/><path d="M6 38 a12 12 0 0 1 24 0 Z" fill="#fff"/></svg>' },
    'm-missions': { title: '外勤任务', ico: '<svg viewBox="0 0 48 48"><rect x="8" y="6" width="32" height="36" rx="4" fill="#fff"/></svg>' },
    'm-items': { title: '申领物', ico: '<svg viewBox="0 0 48 48"><path d="M7 18 h34 v20 a3 3 0 0 1 -3 3 H10 a3 3 0 0 1 -3 -3 Z" fill="#fff"/></svg>' },
    'm-siphon': { title: 'Siphon', ico: '<svg viewBox="0 0 48 48"><path d="M4 24 C11 13 37 13 44 24 C37 35 11 35 4 24 Z" fill="#fff"/><circle cx="24" cy="24" r="6.5" fill="#e8907f"/></svg>' },
    'm-anomaly': { title: '异常', ico: '<svg viewBox="0 0 48 48"><path d="M26 4 L10 28 h9 L17 44 L36 19 h-10 Z" fill="#fff"/></svg>' },
    'm-dest': { title: '破坏条', ico: '<svg viewBox="0 0 48 48"><circle cx="24" cy="24" r="14" fill="#fff"/></svg>' },
    'm-apps': { title: '申请', ico: '<svg viewBox="0 0 48 48"><path d="M10 6 h20 l8 8 v28 a2 2 0 0 1 -2 2 H10 a2 2 0 0 1 -2 -2 V8 a2 2 0 0 1 2 -2 Z" fill="#fff"/></svg>' },
    'm-npc': { title: 'NPC', ico: '<svg viewBox="0 0 48 48"><path d="M8 6 h24 l8 8 v20 a4 4 0 0 1 -4 4 H8 a4 4 0 0 1 -4 -4 V10 a4 4 0 0 1 4 -4 Z" fill="#fff"/></svg>' },
    'm-admin': { title: '设置', ico: '<svg viewBox="0 0 48 48"><circle cx="24" cy="24" r="14" fill="#fff"/></svg>' },
  };
  var boardCtl = null;
  var mailCtl = null;
  var shopCtl = null;

  /* ========== 手机端窗口模型（≤860px，与桌面端逻辑完全分离） ==========
     单窗口：打开任一窗口前先关闭所有窗口/浮窗（全屏窗口不再互相叠层遮盖）；
     关闭即全关：任意关闭动作（×/最小化/Esc）直接关闭全部窗口，任务栏不留残留；
     不停留：不写不读 ta_desktop_apps，刷新后桌面干净，不恢复上次窗口。 */
  var mqMobile = window.matchMedia('(max-width: 860px)');
  function isMobile() { return mqMobile.matches; }
  var closingAll = false;
  function closeAllMobile() {
    if (closingAll) return;
    closingAll = true;
    Object.keys(APPWINS).forEach(function (k) {
      if (taskBtn(k) || $(APPWINS[k]).classList.contains('show')) closeApp(k);
    });
    var FLOAT_BTNS = { winAnom: 'tbAnom', winReal: 'tbReal', winItem: 'tbItem' };
    Object.keys(FLOAT_BTNS).forEach(function (id) {
      var w = $(id);
      if (w.classList.contains('show')) {
        w.classList.remove('show');
        var b = $(FLOAT_BTNS[id]);
        if (b) b.classList.remove('open');
      }
    });
    if (window.DA && DA.mail && DA.mail.closeFloat) DA.mail.closeFloat();
    if (window.DA && DA.career && DA.career.closeFloat) DA.career.closeFloat();
    closingAll = false;
  }

  function taskBtn(key) { return $('taskWins').querySelector('[data-task="' + key + '"]'); }
  function addTaskBtn(key) {
    if (taskBtn(key)) return;
    var b = document.createElement('button');
    b.className = 'tb-win active';
    b.dataset.task = key;
    b.title = APP_META[key].title;
    b.innerHTML = APP_META[key].ico + '<span>' + APP_META[key].title + '</span>';
    b.addEventListener('click', function () {
      if ($(APPWINS[key]).classList.contains('show')) minimizeApp(key);
      else openApp(key);
    });
    $('taskWins').appendChild(b);
    return b;
  }
  function removeTaskBtn(key) { var b = taskBtn(key); if (b) b.remove(); }

  function visibleApps() {
    return Object.keys(APPWINS).filter(function (k) { return $(APPWINS[k]).classList.contains('show'); });
  }
  function syncTaskStates() {
    Object.keys(APPWINS).forEach(function (k) {
      var b = taskBtn(k);
      if (b) b.classList.toggle('active', $(APPWINS[k]).classList.contains('show'));
    });
  }
  function openApp(key) {
    var w = $(APPWINS[key]);
    /* 手机端：再点同一图标 = 关闭（无最小化概念）；点其它图标 = 先全关再开，永远只有一层窗口 */
    if (isMobile()) {
      if (w.classList.contains('show')) { closeAllMobile(); return; }
      closeAllMobile();
      document.body.dataset.ma = 'home';   /* 防止窗口开在分部选择屏（z=58）之下被盖住 */
    }
    if (!w.dataset.started) {
      w.dataset.started = '1';
      var f = DA.feats[key];
      if (f && f.start) f.start();
    } else {
      /* 已启动的窗口再次打开/还原时刷新数据（仅显式提供 reload 的模块响应） */
      var rf = DA.feats[key];
      if (rf && rf.reload) rf.reload();
    }
    /* 管理台窗口需经理权限；系统设置仅超管（图标已隐藏，这里防绕过）。
       破坏条（m-dest）例外：角色解锁 L10/Q3/X3 后玩家也能看只读版，
       放行与否以门禁结果（图标 .granted，由 desktop.js checkDestGate 判定）为准 */
    var role = parseInt(localStorage.getItem('ta_role') || '0', 10);
    var destIco = document.querySelector('.dico[data-app="m-dest"]');
    var destPlayerOk = key === 'm-dest' && !!(destIco && destIco.classList.contains('granted'));
    if (key.slice(0, 2) === 'm-' && role < 1 && !destPlayerOk) {
      showToast('需要经理权限');
      return;
    }
    if (key === 'm-admin' && role < 2) {
      showToast('需要超级管理员权限');
      return;
    }
    w.classList.add('opening');   /* 打开即以最终几何定妆：跳过“最大化→窗口化”收缩过渡，仅保留淡入上浮 */
    w.classList.add('show');
    /* 我的文档默认窗口化（可点最大化切全屏） */
    if (key === 'docs') {
      w.classList.add('windowed');
      var mb = w.querySelector('[data-maxbtn]');
      if (mb) mb.title = '最大化';
    }
    setTimeout(function () { w.classList.remove('opening'); }, 320);
    addTaskBtn(key);
    window.DESKTOP.bringToFront(w);
    syncTaskStates();
    persistApps();
    /* 管理台窗口：每次打开刷新数据 + 分部选择器 */
    if (key.slice(0, 2) === 'm-' && window.MANAGER_APP) window.MANAGER_APP.startApp(key);
  }
  function minimizeApp(key) {
    /* 手机端没有最小化：收起 = 全部关闭 */
    if (isMobile()) { closeAllMobile(); return; }
    $(APPWINS[key]).classList.remove('show');
    syncTaskStates();
    persistApps();
  }
  function persistApps() {
    if (isMobile()) return;   /* 手机端窗口不停留，不持久化 */
    var open = Object.keys(APPWINS).filter(function (k) { return taskBtn(k); });
    localStorage.setItem('ta_desktop_apps', JSON.stringify({ open: open, visible: visibleApps() }));
  }
  function closeApp(key) {
    $(APPWINS[key]).classList.remove('show');
    removeTaskBtn(key);
    delete $(APPWINS[key]).dataset.started;
    var f = DA.feats[key];
    if (f && f.close) f.close();
    syncTaskStates();
    persistApps();
  }

  Array.prototype.forEach.call(document.querySelectorAll('[data-appclose]'), function (b) {
    b.addEventListener('click', function () {
      /* 手机端：关闭即全关 */
      if (isMobile()) { closeAllMobile(); return; }
      var w = b.closest('.appwin');
      Object.keys(APPWINS).forEach(function (k) { if (APPWINS[k] === w.id) closeApp(k); });
    });
  });
  document.addEventListener('keydown', function (e) {
    if (e.key === 'Escape' && DA.mail) DA.mail.closeFloat();
    if (e.key === 'Escape' && document.querySelector('.appwin.show')) {
      visibleApps().forEach(function (k) { minimizeApp(k); });
    }
  });
  document.querySelector('.cards').addEventListener('click', function (e) {
    var card = e.target.closest('.wcard[data-app]');
    if (!card) return;
    if (card.dataset.app === 'career') DA.career.openFloat();
    else openApp(card.dataset.app);
  });

  document.querySelector('.dicons').addEventListener('click', function (e) {
    if (window.__iconDrag) return;   /* 拖拽排序后误触忽略 */
    var dico = e.target.closest('.dico');
    if (!dico) return;
    var key = dico.dataset.app;
    if (key === 'gt-terminal') {
      /* 总经理终端：带第一个进行中任务打开 mission-panel */
      fetch('/api/manager/missions?status=active', { headers: window.DESKTOP.authHeaders() })
        .then(function (r) { return r.json(); })
        .then(function (list) {
          var mid = (list && list[0] && list[0].id) || '';
          window.open('mission-panel.html' + (mid ? '?missionId=' + encodeURIComponent(mid) : ''), '_blank');
        })
        .catch(function () { window.open('mission-panel.html', '_blank'); });
      return;
    }
    if (!APPWINS[key]) return;
    openApp(key);
  });
  /* ========== 应用窗口：窗口化/最大化切换 + 可拖动 ========== */
  Array.prototype.forEach.call(document.querySelectorAll('[data-maxbtn]'), function (b) {
    b.addEventListener('click', function () {
      var w = b.closest('.appwin');
      var winned = w.classList.toggle('windowed');
      b.title = winned ? '最大化' : '向下还原';
      if (!winned) {
        /* 最大化：暂存窗口化时的拖拽尺寸，向下还原时恢复 */
        if (w.style.width) { w.dataset.winW = w.style.width; w.dataset.winH = w.style.height; }
        w.style.left = ''; w.style.top = ''; w.style.right = ''; w.style.bottom = ''; w.style.marginLeft = '';
        w.style.width = ''; w.style.height = '';
      } else if (w.dataset.winW) {
        w.style.width = w.dataset.winW;
        w.style.height = w.dataset.winH;
      }
    });
  });
  /* ========== 应用窗口：最小化（收进任务栏，点任务栏按钮还原） ========== */
  Array.prototype.forEach.call(document.querySelectorAll('.appwin [data-minbtn]'), function (b) {
    b.addEventListener('click', function () {
      var w = b.closest('.appwin');
      Object.keys(APPWINS).forEach(function (k) { if (APPWINS[k] === w.id) minimizeApp(k); });
    });
  });
  ['winDocs', 'winBoard', 'winShop', 'winHW', 'winOffice', 'winHistory', 'winBranchJoin'].forEach(function (id) {
    window.DESKTOP.makeDraggable($(id), true);
  });
  ['winDocs', 'winBoard', 'winShop', 'winHW', 'winOffice', 'winHistory', 'winBranchJoin', 'winCareer', 'winAnom', 'winReal', 'winItem', 'winMail'].forEach(function (id) {
    window.DESKTOP.registerWin($(id));
  });
  /* 管理台窗口：自动注册层叠顺序 + 窗口化拖动 */
  Array.prototype.forEach.call(document.querySelectorAll('.appwin.mgr-win'), function (w) {
    window.DESKTOP.registerWin(w);
    window.DESKTOP.makeDraggable(w, true);
  });
  /* 应用窗口 + 浮窗：右下角拖拽缩放（手机端手柄由 CSS 隐藏） */
  Array.prototype.forEach.call(document.querySelectorAll('.appwin'), function (w) {
    window.DESKTOP.makeResizable(w, { minW: 480, minH: 320 });
  });
  ['winCareer', 'winMail', 'winAnom', 'winReal', 'winItem'].forEach(function (id) {
    window.DESKTOP.makeResizable($(id), { minW: 340, minH: 240 });
  });

  /* ========== 桌面图标：拖动任意排序 + 按账号持久化 ========== */
  (function initIconSort() {
    var wrap = document.querySelector('.dicons');
    if (!wrap) return;
    var KEY = 'ta_desktop_icons_' + (localStorage.getItem('ta_uid') || 'anon');
    function icons() {
      return Array.prototype.slice.call(wrap.children).filter(function (c) { return c.classList.contains('dico'); });
    }
    function persist() {
      try { localStorage.setItem(KEY, JSON.stringify(icons().map(function (el) { return el.dataset.app; }))); } catch (e) {}
    }
    /* 恢复保存的顺序 */
    try {
      var saved = JSON.parse(localStorage.getItem(KEY) || 'null');
      if (Array.isArray(saved) && saved.length) {
        var map = {};
        icons().forEach(function (el) { map[el.dataset.app] = el; });
        saved.forEach(function (app) { var el = map[app]; if (el) wrap.appendChild(el); });
        persist();
      }
    } catch (e) {}

    var dragging = null;
    icons().forEach(function (el) {
      el.draggable = true;
      el.addEventListener('dragstart', function (e) {
        dragging = el;
        el.classList.add('dragging');
        window.__iconDrag = true;
        try { e.dataTransfer.effectAllowed = 'move'; } catch (err) {}
      });
      el.addEventListener('dragend', function () {
        el.classList.remove('dragging');
        dragging = null;
        setTimeout(function () { window.__iconDrag = false; }, 80);
        persist();
      });
    });
    wrap.addEventListener('dragover', function (e) {
      e.preventDefault();
      if (!dragging) return;
      var target = e.target.closest ? e.target.closest('.dico') : null;
      if (!target || target === dragging) return;
      var rect = target.getBoundingClientRect();
      var before = (e.clientY - rect.top) < rect.height / 2;
      wrap.insertBefore(dragging, before ? target : target.nextSibling);
    });
  })();

  /* ========== 管理台/系统设置入口权限：经理(1)见管理台图标，超管(2)另见设置图标 ========== */
  function gateManagerIcons() {
    var role = parseInt(localStorage.getItem('ta_role') || '0', 10);
    Array.prototype.forEach.call(document.querySelectorAll('.dico.mgr-only'), function (d) {
      if (role >= 1) d.classList.add('granted');
    });
    Array.prototype.forEach.call(document.querySelectorAll('.dico.admin-only'), function (d) {
      if (role >= 2) d.classList.add('granted');
    });
  }
  gateManagerIcons();

  /* 会话切换（同页登出/换号登录）：清掉上个账号的全部窗口、任务栏与图标点亮，按新角色重算。
     应用窗口走 closeApp 标准链路（释放 board socket/office 定时器等、清 started 标记，
     下次打开一律按新账号重新 start 渲染）；浮窗点 data-close 收起并熄灭任务栏灯 */
  function resetPrivilegedUi() {
    var role = parseInt(localStorage.getItem('ta_role') || '0', 10);
    Array.prototype.forEach.call(document.querySelectorAll('.dico.mgr-only, .dico.admin-only'), function (d) {
      d.classList.remove('granted');
      if ((d.classList.contains('mgr-only') && role >= 1) || (d.classList.contains('admin-only') && role >= 2)) d.classList.add('granted');
    });
    Object.keys(APPWINS).forEach(function (k) {
      if (taskBtn(k) || $(APPWINS[k]).classList.contains('show')) closeApp(k);
    });
    ['winCareer', 'winMail', 'winAnom', 'winReal', 'winItem'].forEach(function (id) {
      var w = $(id);
      if (w && w.classList.contains('show')) {
        var c = w.querySelector('[data-close]');
        if (c) c.click();
      }
    });
    syncTaskStates();
    persistApps();
  }
  window.DESKTOP.resetPrivilegedUi = resetPrivilegedUi;
  /* 手机端窗口模型桥：bindWin(desktop.js) 与 mail/career 浮窗模块在开关窗口时调用 */
  window.DESKTOP.closeAllMobile = closeAllMobile;
  window.DESKTOP.isMobile = isMobile;
  /* ========== 恢复上次打开的应用（刷新不关闭；管理台窗口仅经理/超管恢复；手机端不恢复） ========== */
  (function restoreApps() {
    if (mqMobile.matches) return;   /* 手机端窗口不停留：刷新后桌面干净 */
    var saved;
    try { saved = JSON.parse(localStorage.getItem('ta_desktop_apps') || 'null'); } catch (e) {}
    if (!saved || !saved.open || !saved.open.length) return;
    var role = parseInt(localStorage.getItem('ta_role') || '0', 10);
    saved.open.forEach(function (k) {
      if (!APPWINS[k]) return;
      if (k.slice(0, 2) === 'm-' && role < 1 && k !== 'm-dest') return;   /* 低权限账号不恢复管理台窗口（破坏条除外：玩家只读版） */
      if (k === 'm-admin' && role < 2) return;
      addTaskBtn(k);
    });
    var visList = Array.isArray(saved.visible) ? saved.visible : (saved.visible ? [saved.visible] : []);
    visList.forEach(function (vis) {
      if (!APPWINS[vis]) return;
      if (vis.slice(0, 2) === 'm-' && role < 1 && vis !== 'm-dest') return;   /* 低权限账号不恢复管理台窗口（破坏条除外：玩家只读版） */
      if (vis === 'm-admin' && role < 2) return;
      var w = $(APPWINS[vis]);
      w.dataset.started = '1';
      w.classList.add('opening');
      w.classList.add('show');
      if (vis === 'docs') w.classList.add('windowed');
      setTimeout(function () { w.classList.remove('opening'); }, 320);
      var b = taskBtn(vis);
      if (b) b.classList.add('active');
      var rf = DA.feats[vis];
      if (rf && rf.start) rf.start();
    });
  })();
})();
