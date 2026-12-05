/* 高墙文件配图：点击放大查看大图（事件委托，桌面终端/角色卡/档案库三处通用）
   配图由 routes/documents.js 在文档正文末尾注入 <img class="hw-doc-img">，
   本文件只负责交互：点击图片弹出全屏遮罩，点击遮罩 / 按 Esc 关闭。 */
(function () {
    'use strict';
    var CLS = 'hw-doc-img';
    var overlay = null;
    var hintTimer = null;

    function ensureStyle() {
        if (document.getElementById('hwDocImgStyle')) return;
        var st = document.createElement('style');
        st.id = 'hwDocImgStyle';
        st.textContent =
            '.' +
            CLS +
            ' { cursor: zoom-in; }' +
            '#hwDocImgView { position: fixed; inset: 0; z-index: 2147483000; display: flex; align-items: center;' +
            ' justify-content: center; padding: 2vh 2vw; box-sizing: border-box; background: rgba(8, 6, 10, .92);' +
            ' opacity: 0; transition: opacity .18s ease; cursor: zoom-out; }' +
            '#hwDocImgView.show { opacity: 1; }' +
            '#hwDocImgView img { max-width: 96vw; max-height: 92vh; width: auto; height: auto; border-radius: 6px;' +
            ' box-shadow: 0 24px 70px rgba(0, 0, 0, .6); transform: scale(.97); transition: transform .18s ease; }' +
            '#hwDocImgView.show img { transform: scale(1); }' +
            '#hwDocImgView .hw-doc-img-hint { position: absolute; left: 0; right: 0; bottom: 18px; text-align: center;' +
            ' color: rgba(255, 255, 255, .55); font-size: 12px; letter-spacing: 1px; pointer-events: none;' +
            ' transition: opacity .4s ease; }' +
            '#hwDocImgView .hw-doc-img-hint.fade { opacity: 0; }';
        document.head.appendChild(st);
    }

    function onKey(e) {
        if (e.key === 'Escape' && overlay) {
            e.stopPropagation();
            close();
        }
    }

    function close() {
        if (!overlay) return;
        var el = overlay;
        overlay = null;
        clearTimeout(hintTimer);
        el.classList.remove('show');
        document.removeEventListener('keydown', onKey, true);
        document.documentElement.style.overflow = '';
        setTimeout(function () {
            if (el.parentNode) el.parentNode.removeChild(el);
        }, 200);
    }

    function open(src, alt) {
        if (!src) return;
        ensureStyle();
        if (overlay) close();
        overlay = document.createElement('div');
        overlay.id = 'hwDocImgView';
        var img = document.createElement('img');
        img.src = src;
        img.alt = alt || '';
        var hint = document.createElement('div');
        hint.className = 'hw-doc-img-hint';
        hint.textContent = '点击任意位置 / Esc 关闭';
        overlay.appendChild(img);
        overlay.appendChild(hint);
        overlay.addEventListener('click', close);
        document.body.appendChild(overlay);
        document.documentElement.style.overflow = 'hidden';
        document.addEventListener('keydown', onKey, true);
        requestAnimationFrame(function () {
            if (overlay) overlay.classList.add('show');
        });
        hintTimer = setTimeout(function () {
            hint.classList.add('fade');
        }, 2200);
    }

    /* 捕获阶段委托：无论配图渲染在哪个容器里，点击都能放大 */
    document.addEventListener(
        'click',
        function (e) {
            var t = e.target;
            if (!t || t.tagName !== 'IMG' || !t.classList || !t.classList.contains(CLS)) return;
            e.preventDefault();
            e.stopPropagation();
            open(t.currentSrc || t.src, t.getAttribute('alt') || '');
        },
        true
    );

    window.hwDocImgView = open;
})();
