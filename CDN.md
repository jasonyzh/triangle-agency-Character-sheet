# CDN 配置清单（同域名整站 CDN）

适用场景：域名 CNAME 到 CDN，回源到本机 `node server.js`（Cloudflare / 腾讯云 CDN / 阿里云 CDN 等）。

本项目的资源引用几乎全是**相对路径**，`/api`、`/socket.io`、PWA 也都在同源下，因此**同域名 CDN 零代码改动**，只需按下面的规则配置缓存与回源。

---

## 一、不缓存 / 必须绕过（最高优先级）

| 路径 | 规则 | 原因 |
| --- | --- | --- |
| `/api/*` | 不缓存；透传 `Authorization` / `Origin` / 请求方法 | 全部动态接口 + Bearer 鉴权 |
| `/playwallimg/*` | 不缓存，优先于通用图片规则 | 每次回源检查原图开关，关闭时返回 404 |
| `/socket.io/*` | 不缓存 + 放行 WebSocket 升级 + 关闭响应缓冲 | 实时通信（polling 也不能缓存） |
| `/sw.js` | `no-cache`（`max-age=0`） | Service Worker 更新入口，长缓存会把已安装 PWA 永久钉在旧缓存 |
| `*.html`、`/` | `no-cache` 或极短 TTL（≤60s）+ 每次发版刷新 | HTML 不带版本号且携带 `?v=` 引用；SW 导航为 network-first |
| `manifest.webmanifest` | 短 TTL（5–60 分钟） | PWA 元数据随发版变化 |
| `/pcimg/*` | 短 TTL（5–60 分钟）或上传后刷新 | 头像 / 分部图标是**同名覆盖** URL（`pcimg/{charId}.jpg`），长缓存会导致换了头像不更新 |

## 二、可以长缓存

| 路径 | TTL | 依据 |
| --- | --- | --- |
| 带 `?v=` 的资源：`desktop.html` 的 `css/*` 与 `js/desktop/*`、`mission-panel.html` 的 `css/mission-panel.css` 与 `js/mission-panel.js`、`js/hw-doc-img.js` 等 | 30–365 天 + `immutable`；**必须按完整 query 缓存**（不要开"忽略查询参数"） | 手工版本号，URL 变即失效。注意版本号是逐页手写的，同一文件在别的页面可能没带 `?v=`（如 `sheet.html` 的 `board-core.js`），那些按第三节短 TTL 处理 |
| `/icons/*`、`/img/*`、`/favicon.svg` | 7–30 天 + 发版刷新 | 稳定但不带版本号 |
| `vendor/font-awesome/*`、`vendor/cropper/*` | 7–30 天 + 发版刷新 | 同上 |
| 图库图片（`data/uploads` 挂在根路径，如 `/默认/NPC/xxx.jpg`） | 7–30 天 | 文件名随机、不可变 |

## 三、⚠️ 最容易踩的坑：无版本号的模块树

`public/js/sheet/*`（19 个模块）与 `public/js/manager/*`（12 个模块）是 ES module，由 `sheet.html` / `manager.html` 直接 `src="js/sheet/init.js"`、`src="js/manager/init.js"` 加载，**没有 `?v=`**，内部 import 也是裸相对路径。这类文件若给长 TTL，改完代码 CDN 上永远是旧版（历史上出过同类缓存事故，见 `CHANGELOG.md` 里"CSS 版本未升导致按钮点不动"）。

处理方式（二选一）：

- **推荐**：给这些路径短 TTL（5–60 分钟）+ 每次发版刷新 CDN 缓存；
- 或者以后把入口与内部 import 改成带版本号（需要动模块路径或引入构建）。

同样按短 TTL 处理的还有：`css/common.css`、`css/sheet.css`、`css/manager.css`、`css/office.css`、`js/common.js`、`js/sheet.js`、`js/manager.js`、`js/marked.min.js`。

## 四、头 / 压缩 / 其它

- **CDN 侧开启 gzip/brotli**：源站没有 `compression` 中间件，不压缩时 `desktop.html` 142KB、`sheet.js` 186KB、`desktop.css` 132KB 全量传输。
- 透传 `Authorization`、`Origin`、`Accept-Encoding`；源站 CORS 为 `*`，无需 `Vary: Origin`。
- 保留 `ETag` / `Last-Modified`：源站静态资源为 `max-age=0` + ETag，回源可走 304。
- 单实例**不需要会话保持**；将来多实例时 socket.io 才需要 Redis adapter + 粘性会话。
- `/` 的 302 跳转（→ `/desktop.html`）不要配长缓存。

## 五、上线注意事项

从旧版升级时，先禁用 `/playwallimg/*` 缓存，再清除该路径下所有已缓存的图片。反向代理也应将此路径交给应用处理，避免直接暴露磁盘目录。

1. **回源端口**：`server.js` 的端口硬编码为 `3333`。若 CDN 要求回源 80/443，需要加一层 nginx 反代，或改成读取 `process.env.PORT`（这是唯一可能要动代码的点）。
2. **PWA 上 CDN 后才真正启用**（局域网 HTTP 下 Service Worker 会被跳过）。之后**每次发版必须把 `public/sw.js` 顶部的 `CACHE` 版本号 +1**，否则老用户（含已安装 PWA）看不到更新，刷新 CDN 边缘缓存也救不了。

## 六、上线自检

```bash
# 接口不应命中缓存
curl -I https://你的域名/api/options

# 无版本号模块应为短 TTL
curl -I https://你的域名/js/sheet/init.js

# 默认关闭时应返回 404，响应头包含 Cache-Control: private, no-store
curl -I https://你的域名/playwallimg/A2.webp
```

- 浏览器 Network 面板：`/socket.io/?EIO=…` 为 200/101 且未被缓存
- 改一处 CSS 并升 `?v=` → 刷新应立刻生效
- 手机安装 PWA → 杀进程重开 → 能离线打开 `desktop.html`

## 七、发版清单

1. 升对应资源的 `?v=`（HTML 里的引用）
2. `public/sw.js` 的 `CACHE` 版本号 +1
3. 刷新 CDN 缓存：无版本号文件（`js/sheet/*`、`js/manager/*`、`css/common.css`、HTML、`sw.js`、`manifest.webmanifest`）

## 八、相关代码位置

| 内容 | 位置 |
| --- | --- |
| 静态资源挂载及高墙原图开关（`/playwallimg` 禁用缓存） | `server.js` |
| 高墙配图 URL 生成（`/playwallimg/<编号>.webp`） | `routes/documents.js` `docImageHtml()` |
| Service Worker 缓存版本与策略 | `public/sw.js`（`CACHE` 常量、跳过 `/api/`、`/playwallimg/`、`/socket.io/`、跨域） |
| 版本号引用清单位于各 HTML 的 `?v=` | `public/desktop.html`、`public/mission-panel.html`、`public/sheet.html`、`public/documents.html` |
| 开发环境 Vite 代理（含 `/playwallimg`） | `vite.config.js` |
