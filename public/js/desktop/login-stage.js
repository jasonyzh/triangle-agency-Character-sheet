(function () {
  'use strict';

  /* ============ 登录层（desktop.html 内嵌）：桌面场景缩放 ============ */
  var scene = document.getElementById('scene');
  function fit() {
    var s = Math.max(window.innerWidth / 1600, window.innerHeight / 900);
    if (scene) scene.style.setProperty('--s', s);
  }
  window.addEventListener('resize', fit);
  fit();

  /* ============ 键盘按键生成 ============ */
  var kb = document.getElementById('kbRows');
  if (kb) {
    var rows = [14, 14, 13, 12];
    rows.forEach(function (n) {
      var row = document.createElement('div');
      row.className = 'kb-row';
      for (var i = 0; i < n; i++) {
        var k = document.createElement('i');
        k.className = 'kb-key';
        row.appendChild(k);
      }
      kb.appendChild(row);
    });
    var spaceRow = document.createElement('div');
    spaceRow.className = 'kb-row';
    var space = document.createElement('i');
    space.className = 'kb-key space';
    spaceRow.appendChild(space);
    kb.appendChild(spaceRow);
  }

  var isMobile = function () { return window.matchMedia('(max-width: 860px)').matches; };
  function showLoginStage() {
    resetStage();
    state = 'idle';   /* 同页登出后重新登录：上次成功登录后 state 停在 loading，必须复位 */
    var stage = document.getElementById('loginStage');
    if (stage) stage.classList.add('show');
  }
  function hideLoginStage() {
    var stage = document.getElementById('loginStage');
    if (stage) stage.classList.remove('show');
  }
  /* 重置登录层到初始状态（登出后显示/重新登录时避免残留放大/三角状态） */
  function resetStage() {
    var fill = document.getElementById('triFill');
    if (fill) fill.classList.remove('active');
    var fillM = document.getElementById('triFillM');
    if (fillM) fillM.classList.remove('active');
    var ms = document.querySelector('#loginStage .m-screen');
    if (ms) {
      ms.style.transition = '';
      ms.style.transform = '';
      ms.style.transformOrigin = '';
      ms.style.borderRadius = '';
      ms.style.background = '';
    }
    var st = document.querySelector('#loginStage .stage');
    if (st) {
      st.style.transition = '';
      st.style.transform = '';
      st.style.transformOrigin = '';
    }
    var intro = document.getElementById('triIntro');
    if (intro) {
      intro.classList.remove('show', 'active');
      /* 必须清掉上次过场残留的 inline display:none：
         finishLogin 收尾时把 display 写成了内联样式，若不清除，重新登录时
         .show 类的 display:block 会被内联样式压过，收拢变白动画整个丢失 */
      intro.style.display = '';
      var sh = intro.querySelector('.tri-shape');
      if (sh) { sh.style.transform = ''; }
      var svgEl = intro.querySelector('svg');
      if (svgEl) { svgEl.style.width = ''; svgEl.style.height = ''; }
    }
    /* 显示器过场结束后恢复电源指示灯/摄像头（zooming 类在放大段隐藏它们） */
    var stageEl = document.getElementById('loginStage');
    if (stageEl) stageEl.classList.remove('zooming');
    var mask = document.getElementById('mLoadingMask');
    if (mask) mask.classList.remove('show');
    var mmsg = document.getElementById('mMsg');
    if (mmsg) mmsg.classList.remove('show');
    var merr = document.getElementById('errTxt');
    if (merr) merr.classList.remove('show');
  }

  /* 缩小段：triIntro 初始画面与放大段结束画面精确同步（scale/logo 尺寸取自上一段），无跳变 */

  /* ============ 登录逻辑（真实接口 /api/login） ============ */
  var state = 'idle';
  var userInput = document.getElementById('userInput');
  var passInput = document.getElementById('passInput');
  var goBtn = document.getElementById('goBtn');
  var errTxt = document.getElementById('errTxt');
  var mUser = document.getElementById('mUser');
  var mPass = document.getElementById('mPass');
  var mBtn = document.getElementById('mBtn');
  var mMsg = document.getElementById('mMsg');
  /* 注册模式（开放注册时登录层内直接注册，不再跳旧注册页） */
  var regLink = document.getElementById('regLink');
  var mRegLink = document.getElementById('mRegLink');
  var regNameInput = document.getElementById('regName');
  var regPass2Input = document.getElementById('regPass2');
  var regEmailInput = document.getElementById('regEmail');
  var regCodeInput = document.getElementById('regCode');
  var regSendBtn = document.getElementById('regSendBtn');
  var mNameInput = document.getElementById('mName');
  var mPass2Input = document.getElementById('mPass2');
  var mEmailInput = document.getElementById('mEmail');
  var mCodeInput = document.getElementById('mCode');
  var mSendBtn = document.getElementById('mSendBtn');
  var regInviteInput = document.getElementById('regInvite');
  var mInviteInput = document.getElementById('mInvite');
  var regMode = false;            /* 当前登录层是否处于注册模式 */
  var registrationEnabled = false;
  var emailRequired = false;
  var goBtnDefaultHtml = goBtn ? goBtn.innerHTML : '';
  var mBtnDefaultHtml = mBtn ? mBtn.innerHTML : '';

  function showErr(msg, ok) {
    if (!errTxt) return;
    errTxt.textContent = msg;
    errTxt.classList.add('show');
    errTxt.classList.toggle('ok', !!ok);
    clearTimeout(showErr.t);
    showErr.t = setTimeout(function () { errTxt.classList.remove('show'); errTxt.classList.remove('ok'); }, 2600);
  }
  function showMErr(msg, ok) {
    if (!mMsg) return;
    mMsg.textContent = msg;
    mMsg.classList.add('show');
    mMsg.classList.toggle('ok', !!ok);
    clearTimeout(showMErr.t);
    showMErr.t = setTimeout(function () { mMsg.classList.remove('show'); mMsg.classList.remove('ok'); }, 2600);
  }

  function applySession(data) {
    localStorage.setItem('ta_uid', data.userId);
    localStorage.setItem('ta_token', data.token);
    localStorage.setItem('ta_role', data.role);
    if (data.isAdmin) localStorage.setItem('ta_is_admin', 'true'); else localStorage.removeItem('ta_is_admin');
    if (data.isManager) localStorage.setItem('ta_is_manager', 'true'); else localStorage.removeItem('ta_is_manager');
    /* 跨设备登录记忆：服务端保存的上次分部/角色优先于首个分部（登出/过期时本地键已被清空），
       换设备登录也能回到上次的角色 */
    var rememberedBranch = data.lastBranchId || (data.branches && data.branches.length ? data.branches[0].id : '');
    if (rememberedBranch) localStorage.setItem('ta_current_branch', rememberedBranch);
    else localStorage.removeItem('ta_current_branch');
    if (data.lastCharId) localStorage.setItem('ta_current_char', data.lastCharId);
    else localStorage.removeItem('ta_current_char');
    /* 「每次登录询问」开关：勾选后登录完成由 desktop.js 自动弹出角色选择界面 */
    if (data.askCharOnLogin) localStorage.setItem('ta_ask_char', '1');
    else localStorage.removeItem('ta_ask_char');
  }

  /* 电脑端两段式过场：
     放大段：三角旋转展开填满屏幕区域(0.85s) → 整个 m-screen 放大填满视口(0.9s)
     缩小段：切换独立 triIntro 全屏三角旋转缩小露出桌面(1.5s) */
  function zoomToDesktop() {
    var fill = document.getElementById('triFill');
    var ms = document.querySelector('#loginStage .m-screen');
    if (!fill || !ms) { finishLogin(); return; }
    fill.classList.add('active');
    setTimeout(function () {
      /* m-screen 开始放大覆盖边框时，隐去边框上的电源指示灯/摄像头：
         它们在 DOM 中位于 m-screen 之后（图层更高），不放大会变成红屏上漂浮的绿点 */
      var stageEl = document.getElementById('loginStage');
      if (stageEl) stageEl.classList.add('zooming');
      /* 屏幕四角原露 loginbg，补成与三角同色渐变，放大后全屏纯红（角部保留显示器式圆角） */
      ms.style.background = 'linear-gradient(180deg, #e0503a 0%, #d0402c 100%)';
      var r = ms.getBoundingClientRect();
      var vw = window.innerWidth, vh = window.innerHeight;
      var scale = Math.max(vw / r.width, vh / r.height) * 1.03;
      var tx = vw / 2 - (r.left + r.width / 2);
      var ty = vh / 2 - (r.top + r.height / 2);
      ms.style.transition = 'transform .9s cubic-bezier(.65,.05,.25,1), border-radius .9s cubic-bezier(.65,.05,.25,1)';
      ms.style.transformOrigin = 'center center';
      ms.style.transform = 'translate(' + tx + 'px,' + ty + 'px) scale(' + scale + ')';
      ms.style.borderRadius = '26px';
    }, 900);
    setTimeout(finishLogin, 1800);
  }

  /* 缩小段：triIntro 满屏出现（无动画）→ 停留 → active 缓慢缩小露出桌面 */
  function finishLogin() {
    var intro = document.getElementById('triIntro');
    if (intro) {
      intro.style.display = '';   /* 清掉上次过场残留的 inline display:none，保证 .show 生效 */
      intro.classList.add('show');
      setTimeout(function () { intro.classList.add('active'); }, 400);
      setTimeout(function () {
        intro.style.display = 'none';
        intro.classList.remove('show', 'active');
      }, 1900);
    }
    setTimeout(function () { hideLoginStage(); }, 200);
    /* 通知桌面核心：登录成功，开始加载用户数据 */
    try {
      if (window.DESKTOP && window.DESKTOP.onLoginOK) window.DESKTOP.onLoginOK();
      window.dispatchEvent(new CustomEvent('ta:login-ok'));
    } catch (e) {
      /* 数据加载异常不阻断过场动画 */
    }
  }

  function tryLogin() {
    if (state !== 'idle') return;
    var u = userInput.value.trim();
    var p = passInput.value;
    if (!u) { showErr('Please enter your username'); return; }
    if (!p) { showErr('Please enter your password'); return; }
    state = 'loading';
    fetch('/api/login', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ username: u, password: p })
    })
    .then(function (r) { return r.json(); })
    .then(function (data) {
      if (!data.success) {
        showErr(data.message || '账号或密码错误');
        state = 'idle';
        return;
      }
      applySession(data);
      zoomToDesktop();
    })
    .catch(function () {
      showErr('Server connection failed');
      state = 'idle';
    });
  }

  /* 手机端：loading 遮罩 → 直接进入桌面（同页） */
  function mLogin() {
    if (!isMobile()) return;
    if (state !== 'idle') return;
    var u = mUser.value.trim();
    var p = mPass.value;
    if (!u) { showMErr('Please enter your username'); return; }
    if (!p) { showMErr('Please enter your password'); return; }
    state = 'loading';
    mMsg.classList.remove('show');
    fetch('/api/login', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ username: u, password: p })
    })
    .then(function (r) { return r.json(); })
    .then(function (data) {
      if (!data.success) {
        showMErr(data.message || '账号或密码错误');
        state = 'idle';
        return;
      }
      applySession(data);
      zoomMobile();
    })
    .catch(function () {
      showMErr('Server connection failed');
      state = 'idle';
    });
  }

  /* 手机端过场：
     ①红三角旋转遮盖手机屏幕(0.85s，表单/按钮被红盖住)
     ②整个手持手机与 svg 同步放大 1200% 往屏幕外飘(1.2s)
     ③消失后切 triIntro 全屏红缩小露出桌面 */
  function zoomMobile() {
    var fill = document.getElementById('triFillM');
    var st = document.querySelector('#loginStage .stage');
    if (!fill || !st) { finishLogin(); return; }
    fill.classList.add('active');
    setTimeout(function () {
      st.style.transition = 'transform 1.2s cubic-bezier(.55,.05,.5,1)';
      st.style.transformOrigin = 'center center';
      st.style.transform = 'scale(3)';
    }, 900);
    setTimeout(finishLogin, 2300);
  }

  /* 注册模式切换：登录表单与注册表单共用同一组按钮/链接，仅切换显隐与文案 */
  function setRegMode(on) {
    regMode = !!on && registrationEnabled;
    var show = regMode;
    var showEmail = show && emailRequired;
    var d = function (id) { var el = document.getElementById(id); if (el) el.style.display = show ? '' : 'none'; };
    d('regNameField'); d('regPass2Field'); d('regInviteField');
    var eb = document.getElementById('regEmailBox'); if (eb) eb.style.display = showEmail ? '' : 'none';
    d('mRegNameField'); d('mRegPass2Field'); d('mInviteField');
    var mb = document.getElementById('mEmailBox'); if (mb) mb.style.display = showEmail ? '' : 'none';
    /* 注册模式表单更紧凑并限制在屏幕内（tri-content 加 reg-mode 类） */
    var tri = document.querySelector('#loginStage .tri-content');
    if (tri) tri.classList.toggle('reg-mode', show);
    var content = document.querySelector('#loginStage .content');
    if (content) content.classList.toggle('reg-mode', show);
    /* 按钮文案 */
    if (goBtn) goBtn.innerHTML = show ? '<span>提交申请</span>' : goBtnDefaultHtml;
    if (mBtn) {
      var span = mBtn.querySelector('span');
      if (span) span.textContent = show ? '提交申请' : 'SIGN IN';
    }
    /* 底部链接文案 */
    var linkHtml = show ? '已有账号？<span>返回登录</span>' : '没有账号？<span>申请入职</span>';
    if (regLink) regLink.innerHTML = '<a href="javascript:void(0)">' + linkHtml + '</a>';
    if (mRegLink) mRegLink.innerHTML = '<a href="javascript:void(0)">' + linkHtml + '</a>';
    if (errTxt) errTxt.classList.remove('show', 'ok');
    if (mMsg) mMsg.classList.remove('show', 'ok');
  }

  /* 注册提交（桌面/手机共用，按侧取值） */
  function tryRegister(side) {
    if (state !== 'idle') return;
    var desk = side !== 'mob';
    var u = (desk ? userInput : mUser).value.trim();
    var p = (desk ? passInput : mPass).value;
    var p2 = (desk ? regPass2Input : mPass2Input).value;
    var name = (desk ? regNameInput : mNameInput).value.trim();
    var email = (desk ? regEmailInput : mEmailInput).value.trim();
    var code = (desk ? regCodeInput : mCodeInput).value.trim();
    var invite = (desk ? regInviteInput : mInviteInput).value.trim();
    var msg = desk ? showErr : showMErr;
    if (!u) return msg('请输入账号');
    if (!p) return msg('请输入密码');
    if (p2 !== p) return msg('两次密码输入不一致');
    if (p.length < 3) return msg('密码至少 3 位');
    if (emailRequired && (!email || !code)) return msg('请填写邮箱和验证码');
    if (!invite) return msg('请填写邀请码（向经理索取）');
    state = 'loading';
    fetch('/api/register/verify', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ username: u, password: p, name: name, email: email, code: code, invite: invite })
    })
    .then(function (r) { return r.json(); })
    .then(function (data) {
      state = 'idle';
      if (!data.success) { msg(data.message || '注册失败'); return; }
      /* 成功：切回登录模式并预填账号 */
      setRegMode(false);
      (desk ? userInput : mUser).value = u;
      (desk ? passInput : mPass).value = '';
      if (desk) { regPass2Input.value = ''; } else { mPass2Input.value = ''; }
      msg('注册成功，请登录', true);
    })
    .catch(function () {
      state = 'idle';
      msg('网络连接失败');
    });
  }

  /* 发送邮箱验证码（60s 倒计时） */
  function sendRegCode(side) {
    var desk = side !== 'mob';
    var email = (desk ? regEmailInput : mEmailInput).value.trim();
    var btn = desk ? regSendBtn : mSendBtn;
    var msg = desk ? showErr : showMErr;
    if (!email) return msg('请输入邮箱地址');
    if (btn && btn.disabled) return;
    if (btn) { btn.disabled = true; btn.textContent = '发送中...'; }
    fetch('/api/register/send-code', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ email: email })
    })
    .then(function (r) { return r.json(); })
    .then(function (data) {
      if (data.success) {
        msg('验证码已发送到邮箱');
        var n = 60;
        var tick = function () {
          if (!btn) return;
          if (n > 0) { btn.textContent = n + 's'; n--; setTimeout(tick, 1000); }
          else { btn.disabled = false; btn.textContent = '发送'; }
        };
        tick();
      } else {
        if (btn) { btn.disabled = false; btn.textContent = '发送'; }
        msg(data.message || '发送失败');
      }
    })
    .catch(function () {
      if (btn) { btn.disabled = false; btn.textContent = '发送'; }
      msg('网络连接失败');
    });
  }

  if (goBtn) goBtn.addEventListener('click', function () { if (regMode) tryRegister('desk'); else tryLogin(); });
  if (userInput) userInput.addEventListener('keydown', function (e) { if (e.key === 'Enter') { if (regMode) tryRegister('desk'); else tryLogin(); } });
  if (passInput) passInput.addEventListener('keydown', function (e) { if (e.key === 'Enter') { if (regMode) tryRegister('desk'); else tryLogin(); } });
  if (regPass2Input) regPass2Input.addEventListener('keydown', function (e) { if (e.key === 'Enter') tryRegister('desk'); });
  if (regCodeInput) regCodeInput.addEventListener('keydown', function (e) { if (e.key === 'Enter') tryRegister('desk'); });
  if (regSendBtn) regSendBtn.addEventListener('click', function () { sendRegCode('desk'); });
  if (mBtn) mBtn.addEventListener('click', function () { if (regMode) tryRegister('mob'); else mLogin(); });
  if (mUser) mUser.addEventListener('keydown', function (e) { if (e.key === 'Enter') { if (regMode) tryRegister('mob'); else mLogin(); } });
  if (mPass) mPass.addEventListener('keydown', function (e) { if (e.key === 'Enter') { if (regMode) tryRegister('mob'); else mLogin(); } });
  if (mPass2Input) mPass2Input.addEventListener('keydown', function (e) { if (e.key === 'Enter') tryRegister('mob'); });
  if (mCodeInput) mCodeInput.addEventListener('keydown', function (e) { if (e.key === 'Enter') tryRegister('mob'); });
  if (mSendBtn) mSendBtn.addEventListener('click', function () { sendRegCode('mob'); });
  if (regLink) regLink.addEventListener('click', function () { setRegMode(!regMode); });
  if (mRegLink) mRegLink.addEventListener('click', function () { setRegMode(!regMode); });

  /* 注册开关（登录层内）：开放注册时点亮「申请入职」入口 */
  fetch('/api/register/status')
    .then(function (r) { return r.json(); })
    .then(function (data) {
      registrationEnabled = data.registrationEnabled === true;
      emailRequired = data.emailRequired === true;
      if (registrationEnabled) {
        if (regLink) regLink.style.display = 'block';
        if (mRegLink) mRegLink.style.display = 'block';
      }
    })
    .catch(function () {});

  /* 未登录（desktop.js 检测后调用）：显示登录层 */
  window.LS = { show: showLoginStage, hide: hideLoginStage };
})();
