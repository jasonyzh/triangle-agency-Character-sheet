# Triangle Agency

三角机构跑团管理平台，提供特工档案、分部管理、外勤任务和实时共享画板。

[快速开始](#快速开始) · [升级已有部署](#升级已有部署) · [环境变量](#环境变量) · [部署与 CDN](#部署与-cdn)
<img width="2552" height="1274" alt="ScreenShot_2026-09-06_192829_685" src="https://github.com/user-attachments/assets/f194c746-294e-420c-81b0-086b69febda0" />
<img width="2552" height="1274" alt="ScreenShot_2026-09-06_192843_124" src="https://github.com/user-attachments/assets/ba641eac-e7bc-4ef6-95b5-b9fb6b4ff520" />
<img width="2552" height="1274" alt="ScreenShot_2026-09-06_192058_407" src="https://github.com/user-attachments/assets/cd6dc4ee-96d3-496e-8039-76c39c0fb6cc" />
<img width="2552" height="1274" alt="ScreenShot_2026-09-06_192114_155" src="https://github.com/user-attachments/assets/43c92fec-dc72-4f94-8fb2-a71a6124abff" />

## 其他主题色

<img width="2552" height="1274" alt="ScreenShot_2026-09-06_191857_153" src="https://github.com/user-attachments/assets/fb209d7d-504f-402b-9609-fc5b8af084e5" />
<img width="2552" height="1274" alt="ScreenShot_2026-09-06_191941_971" src="https://github.com/user-attachments/assets/924804b1-da7a-477d-ab82-287dfa26743f" />

## 手机端
<img width="430" height="932" alt="ScreenShot_2026-09-06_192619_107" src="https://github.com/user-attachments/assets/bed0f056-1776-4db8-862a-e0e919ccf48b" />
<img width="430" height="932" alt="ScreenShot_2026-09-06_192631_717" src="https://github.com/user-attachments/assets/6161092b-c285-48f8-adb6-60eab68f2085" />

## 功能

- **内网终端桌面** — 登录后进入桌面式终端（desktop.html）：应用图标、多开窗口、任务栏持久化，手机端自动切换为 APP 网格 + Dock + 三屏导航；支持 PWA 安装与离线缓存（HTTPS/localhost）
- **散逸端低语气泡** — 分部散逸端 ≥ 11 时桌面浮现「窃窃私语」提醒气泡（壁纸层级、随机轮播、同屏 ≤3、10s 渐入渐出），优先带关系网人名前缀
- **角色档案** — 创建、编辑、导出角色卡，支持异常/关系/物品卡片化管理
- **角色头像** — 角色卡上传头像，cropper.js 正方形裁剪，本地/腾讯云 COS 双存储（`pcimg` 文件夹）
- **角色卡打印** — A4 排版打印视图，一键导出完整角色档案
- **分部系统** — 多部门隔离，用户凭一次性邀请码注册，可申请加入分部，由经理或管理员审批
- **办公室** — 等距 3D（isometric）工位俯视图（桌面应用窗口），角色以头像入座，按进度三轴（职能/现实/异常）自动配色，支持排序（MVP/察看期/出勤）、分部切换（与开始菜单联动）、定位自己、签名编辑；工位信息卡展示三轴/统计/模组/签名
- **任务管理** — 外勤任务创建、分配、归档，自动计算逸散端
- **特工编组** — 经理可在特工档案中创建分部共享编组，向任务添加成员时支持按组名检索
- **总经理终端** — 按特工查看资质、首要指令、许可、异常能力、关系网和申领物，快速调整混沌、逸散端和天气
- **天气 / 事件卡** — 44 张天气/事件骰子卡，GM 多选设置 + 递进展开，Socket 实时广播玩家端，画板悬浮按钮 + Win98 风格详情弹窗 + 故障闪烁特效
- **NPC 关系预设** — 经理预设关系模板，角色卡片/任务详情一键赋予，直接写入角色关系网
- **画板系统** — GM 和玩家共享画布，拖拽摆放 NPC 和地图图片，实时同步，手机端触控适配
- **连线系统** — 地图节点虚线连接，玩家 NPC 关系连线（友善/敌对/中立/未知）
- **骰子系统** — 骰子剪影按钮（d4-d20 + d%），检定 6d4 统计3，结果广播全员
- **邮件系统** — GM 群发邮件给任务参与者，Socket.IO 实时通知收件人
- **申领物** — 物资申领商店，支持一次性/限制型物品
- **虹吸商店** — 特殊道具购买与管理，需解锁高墙文件 X2
- **高墙文件** — Markdown 格式的机密文档阅读器
- **COS 对象存储** — 腾讯云 COS 图库上传，系统设置开关切换，支持自定义域名/CDN
- **管理后台** — 用户管理、分部管理、入职审批、系统设置（注册/SMTP/COS）
- **经理台** — 角色审核、任务管理、申领物审批、异常能力模板、NPC 关系预设

## 技术栈

- **后端**: Express + better-sqlite3 + Socket.IO
- **前端**: 原生 HTML/CSS/JS（ES Modules 模块化）
- **开发工具**: Vite（开发服务器）+ ESLint + Prettier + nodemon
- **认证**: JWT + bcrypt
- **实时通信**: Socket.IO（画板同步、骰子广播、邮件通知、天气广播）
- **文件上传**: multer（图片素材库 + 角色头像，支持本地/腾讯云 COS 双模式）
- **对象存储**: cos-nodejs-sdk-v5（腾讯云 COS，可选）
- **图片裁剪**: cropper.js（角色头像正方形裁剪，本地 vendor 引入）

## 快速开始

准备 Node.js 和 npm，在项目根目录中执行以下命令。本项目已用 Node.js 24 验证。

```bash
npm ci
npm start
```

首次启动时，服务器终端会提示你创建超级管理员。**没有预设账号、默认密码或测试用户。**

1. 输入登录账号，长度为 1 至 64 个字符。
2. 输入密码，再输入一次确认。终端不会显示密码或星号。密码去掉首尾空白后至少 12 个字符，完整密码最多 72 个 UTF-8 字节。
3. 看到服务启动提示后，打开 [三角机构内网终端](http://localhost:3333)，使用刚创建的账号登录。

首位管理员自动加入“三联城本部”。在桌面打开 **系统设置 → 人员管理**，可以创建用户、调整角色和重置密码。若开放注册，经理可在 **邀请码** 中生成一次性邀请码供新成员注册。

### 无人值守部署

使用进程管理器、容器或后台服务时，可以先在服务器终端单独执行初始化，再启动服务。

```bash
npm run setup:admin
npm start
```

如果没有交互式终端，通过部署平台的密钥管理功能同时注入 `TA_ADMIN_USERNAME` 和 `TA_ADMIN_PASSWORD`，执行 `npm run setup:admin` 或直接启动服务。初始化完成后移除这两个变量。首次初始化没有可用凭据时，进程会提示原因并退出，不会开放网络端口等待访客创建管理员。

初始化和运行服务必须使用同一个持久化 `data/` 目录。数据库中已有超级管理员时，重复执行初始化不会新增账号、提升已有账号的权限或重置密码。

## 升级已有部署

1. 停止旧服务并备份整个 `data/` 目录，保留数据库、上传文件和自定义内容。
2. 更新代码，执行 `npm ci` 和 `npm start`。程序自动迁移现有数据库，**请勿删除数据库**。旧版明文密码会转换为 bcrypt 哈希并清空明文字段。已有哈希的用户保留原哈希。
3. 原有账号和角色会保留。如果曾经使用旧版预置账号，请在 **系统设置 → 人员管理** 中重置其密码，并检查旧测试账号是否仍需保留。仅修改代码不会使旧账号失效。
4. 如果以前使用源码内置的 JWT 密钥，升级后会生成新的部署密钥，用户需要重新登录。已经单独配置 `JWT_SECRET` 的部署可继续沿用该配置。

`npm run setup:admin` 仅在没有超级管理员时创建新账号。修改已有管理员密码请使用人员管理中的 **重置密码**。

## 高墙文件原图

新部署和从未设置过此项的旧部署均默认关闭原图。关闭时高墙文件只展示正文，原图地址返回 404。

1. 仓库仅保留 `data/playwallimg/` 目录占位文件。从旧版升级前，请先将需要保留且已获授权的原图备份到仓库外，避免更新代码时被 Git 移除。
2. 如需显示原图，请自行放入与文档同名的 WebP 文件。例如 `data/high-security/A5.md` 对应 `data/playwallimg/A5.webp`。没有配图时只显示正文。
3. 以超级管理员身份进入 **系统设置 → 高墙文件**，开启 **显示高墙文件原图** 并保存配置。设置对所有分部生效，已打开的文档可重新打开查看变化。开启期间，知道原图地址的人可以直接访问图片。

使用 CDN 的旧部署请清除 `/playwallimg/*` 的旧缓存，并按 [CDN 配置](CDN.md) 禁用该路径的缓存。

## 开发模式

```bash
# 后端热重载
npm run dev

# 前端 + 后端同时启动（Vite 端口 30303，代理 API 到 3333）
npm run dev:all

# 代码检查
npm run lint

# 代码格式化
npm run format
```

## 项目结构

```
├── server.js                # 入口（含 Socket.IO）
├── vite.config.js           # Vite 开发服务器配置
├── eslint.config.js         # ESLint v10 flat config
├── .prettierrc              # Prettier 配置
├── constants.js             # 角色、哈希参数和签名密钥加载
├── scripts/setup-admin.js   # 首位超级管理员初始化
├── utils.js                 # 工具函数
├── cos.js                   # 腾讯云 COS 工具模块（上传/删除/URL构造）
├── db/init.js               # 数据库初始化与迁移（better-sqlite3 同步 API）
├── middleware/auth.js        # JWT 认证中间件
├── routes/                  # API 路由
│   ├── auth.js              # 登录注册
│   ├── admin.js             # 管理后台
│   ├── branches.js          # 分部管理
│   ├── characters.js        # 角色档案 + 头像上传 + 办公室列表接口
│   ├── records.js           # 角色记录
│   ├── missions.js          # 外勤任务
│   ├── items.js             # 申领物
│   ├── siphon.js            # 虹吸商店
│   ├── documents.js         # 高墙文件
│   ├── messages.js          # 消息
│   ├── mail.js              # 邮件（含 GM 群发）
│   ├── boards.js            # 画板 + 地图连线 CRUD
│   ├── image-library.js     # 图片素材库 + 文件夹管理
│   ├── anomaly-templates.js # 异常能力模板
│   ├── npc-templates.js     # NPC 关系预设模板
│   ├── monitor.js           # 监控
│   ├── manager-inbox.js     # 经理收件箱
│   ├── options.js           # 下拉选项数据
│   └── shares.js            # 分享
├── public/                  # 静态前端
│   ├── desktop.html         # 内网终端桌面（登录层 + 桌面图标 + 多开应用窗口）
│   ├── dashboard.html       # 用户主页
│   ├── manager.html         # 经理台
│   ├── admin.html           # 管理后台
│   ├── sheet.html           # 角色卡编辑（含画板 tab + 骰子栏 + 头像上传）
│   ├── print-sheet.html     # 角色卡打印页（A4 排版）
│   ├── mission-panel.html   # 总经理终端（特工总览、NPC / 地图、邮件）
│   ├── office.html          # 办公室（等距 3D 工位俯视图）
│   ├── items.html           # 申领物商店
│   ├── documents.html       # 高墙文件阅读器
│   ├── monitor.html         # 监控页
│   ├── css/
│   ├── js/
│   │   ├── common.js        # 通用工具函数（非模块页面使用）
│   │   ├── desktop/         # 内网终端桌面模块
│   │   │   ├── desktop.js       # 桌面壳（登录层/角色切换/浮窗/异常关系物品编辑）
│   │   │   ├── desktop.apps.js  # 共享底座 DA（工具 + 功能注册表）
│   │   │   ├── desktop.shell.js # 窗口管理（APPWINS/任务栏/持久化/图标拖拽）
│   │   │   ├── desktop.docs.js  # 我的档案（档案页 + 编辑 + 职能问答 + 资质分配）
│   │   │   ├── desktop.office.js# 办公室（等距工位 + 信息卡 + 分部/排序/签名）
│   │   │   ├── desktop.scatter-tips.js # 散逸端低语气泡调度
│   │   │   ├── desktop.mobile.js# 手机端（Dock/三屏手势/返回桌面）
│   │   │   └── ...              # board/mail/shop/highwall/career/weather 等
│   │   ├── board-core.js    # 画布引擎（拖拽/缩放/连线SVG）
│   │   ├── common-modules/  # ES module 共享模块
│   │   │   ├── auth.js      # 认证工具
│   │   │   ├── ui.js        # UI 工具（toast、escapeHtml）
│   │   │   ├── nav.js       # 导航工具（侧边栏、转场）
│   │   │   └── index.js     # 统一导出
│   │   ├── sheet/           # 角色卡模块（19 个文件）
│   │   │   ├── init.js      # 入口（window 挂载 + 初始化）
│   │   │   ├── state.js     # 共享状态对象 S
│   │   │   ├── api.js       # API 调用
│   │   │   ├── tabs.js      # 标签页切换
│   │   │   ├── anomaly.js   # 异常能力
│   │   │   ├── reality.js   # 关系网
│   │   │   ├── items.js     # 申领物
│   │   │   ├── dice.js      # 骰子系统
│   │   │   ├── board.js     # 画板
│   │   │   ├── mail.js      # 邮件系统
│   │   │   └── ...
│   │   ├── manager/         # 经理台模块
│   │   │   ├── init.js      # 入口
│   │   │   ├── state.js     # 共享状态对象 S
│   │   │   ├── characters.js# 角色管理
│   │   │   ├── agent-groups.js # 特工编组与成员检索
│   │   │   ├── missions.js  # 任务管理
│   │   │   ├── items.js     # 申领物管理
│   │   │   ├── npc-templates.js # NPC 关系预设
│   │   │   └── ...
│   │   ├── sheet.js         # 原始文件（备份）
│   │   ├── manager.js       # 原始文件（备份）
│   │   └── ...
│   └── ...
└── data/                    # 运行时数据
    ├── database.db          # SQLite 数据库（首次启动自动创建）
    ├── .jwt-secret          # 本地签名密钥（未显式指定 JWT_SECRET 时生成）
    ├── uploads/             # 图片素材库（NPC/MAP）
    │   └── pcimg/           # 角色头像（头像上传自动创建）
    ├── functions.json       # 职能选项
    ├── anoms.json           # 异常选项
    ├── realities.json       # 现实选项
    ├── bonuses.json          # 加值选项
    ├── tianqi.json           # 天气/事件卡数据（44 张）
    ├── high-security/       # 高墙文档 (.md)
    └── playwallimg/         # 可选的本地授权原图，仅跟踪 .gitkeep
```

> 第三方库（font-awesome 图标、cropper.js 裁剪）已下载到 `public/vendor/`，随项目分发，无需额外安装。

## 用户角色

| 角色    | 说明                         |
| ----- | -------------------------- |
| 玩家    | 创建角色、加入分部、查看档案、拖拽画板图片、投骰子、查看天气  |
| 经理    | 管理本分部角色、任务、申领物审批、画板管理、群发邮件、NPC 关系预设、天气设置 |
| 超级管理员 | 管理全部分部、用户、系统配置（注册/SMTP/COS） |

## 数据库表

| 表                        | 说明                  |
| ------------------------ | ------------------- |
| `users`                  | 用户账户                |
| `characters`             | 角色卡片（data 字段存 JSON） |
| `agent_groups` / `agent_group_members` | 分部编组和成员关系 |
| `invite_codes`            | 一次性注册邀请码 |
| `branches`               | 分部信息                |
| `user_branches`          | 用户-分部分配             |
| `field_missions`         | 外勤任务（含天气 weather 字段）|
| `field_mission_members`  | 任务成员                |
| `requisitions`           | 申领物                 |
| `siphon_products`        | 虹吸商店商品              |
| `anomaly_templates`      | 异常能力模板              |
| `npc_templates`          | NPC 关系预设模板           |
| `image_library`          | 图片素材库               |
| `mission_boards`         | 任务画板                |
| `board_images`           | 画板图片（经理/玩家坐标分离）     |
| `board_connections`      | 地图节点连线              |
| `player_npc_connections` | 玩家 NPC 关系连线         |
| `character_messages`     | 角色消息/邮件             |
| `document_permissions`   | 高墙文件权限              |

## 环境变量

| 变量 | 作用 |
| --- | --- |
| `TA_ADMIN_USERNAME` | 首次初始化时使用的超级管理员登录账号，与密码成对设置 |
| `TA_ADMIN_PASSWORD` | 首次初始化时使用的超级管理员密码，验证规则与交互式创建一致 |
| `JWT_SECRET` | 可选。签发和验证登录令牌的密钥。未配置时，程序随机生成并保存到 `data/.jwt-secret`，重启时复用 |

程序读取运行进程的环境变量，不自动加载 `.env`。请不要把密码或密钥写入源码、提交到 Git 或放在 `public/` 和 `data/uploads/` 中。运行多个实例时，为各实例配置相同的 `JWT_SECRET`。更换密钥后旧令牌会失效。

## 部署与 CDN

上 CDN（同域名整站 CDN）需要配的缓存规则、回源与发版清单，见 [CDN.md](./CDN.md)。

## 开源协议

本项目采用 **MIT** 协议开源。

- ✅ 允许自由使用、修改、分发、商用
- ✅ 允许闭源衍生
- ⚠️ **必须保留版权声明与许可声明**（署名原作者 ska）
- 📄 完整协议见根目录 [LICENSE](./LICENSE) 文件

## 致谢

感谢 **残光（[Airexplosion](https://github.com/Airexplosion)）** 对项目的贡献，主要合并的 PR 包括：

- [#1 完整用户系统与角色卡管理功能](https://github.com/jasonyzh/triangle-agency-Character-sheet/pull/1)
- [#2 任务系统权限修复、已发邮件、嘉奖历史、高墙文件优化](https://github.com/jasonyzh/triangle-agency-Character-sheet/pull/2)
- [#6 任务报告三Tab系统与终审自动轨道结算](https://github.com/jasonyzh/triangle-agency-Character-sheet/pull/6)

以及 [#4](https://github.com/jasonyzh/triangle-agency-Character-sheet/pull/4)、[#5](https://github.com/jasonyzh/triangle-agency-Character-sheet/pull/5)、[#7](https://github.com/jasonyzh/triangle-agency-Character-sheet/pull/7) 等任务报告结算、申领物商店、经理台显示的多轮修复与完善。

[查看全部 PR](https://github.com/jasonyzh/triangle-agency-Character-sheet/pulls?q=is%3Apr+is%3Aclosed)
