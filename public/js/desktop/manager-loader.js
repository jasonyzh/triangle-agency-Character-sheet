/* 管理台模块加载器：仅经理(role>=1)/超级管理员(role>=2)加载 manager-main.js
   玩家不加载，避免 manager/state.js 的权限重定向影响桌面页 */
(function () {
  'use strict';
  function tryLoad() {
    var tk = localStorage.getItem('ta_token');
    var r = parseInt(localStorage.getItem('ta_role') || '0', 10);
    if (!tk || r < 1) return;
    import('./manager-main.js?v=6').catch(function (e) {
      console.error('[管理台] 模块加载失败:', e);
    });
  }
  tryLoad();
  /* 同页登录成功后再按角色加载——监听器必须在任何时刻都注册（此前 if 早退导致
     未登录/玩家状态下打开的页面在登录后永远不加载管理台，重登后需刷新才可用） */
  window.addEventListener('ta:login-ok', tryLoad);
})();
