[![安心陪 Anxinpei 开源封面。不急着让孩子完美，先稳住大人的情绪。](./docs/v31/cover.png)](./docs/v31/cover.png)

<h1 align="center">安心陪 · Anxinpei</h1>

<p align="center">
  <strong>先稳住大人的情绪，再陪孩子一起长大。</strong><br>
  0–18 岁育儿助手 · 免注册 · 可离线
</p>

<p align="center">
  <a href="https://anxinpei.top/"><strong>在线体验</strong></a> ·
  <a href="#分龄锦囊">分龄锦囊</a> ·
  <a href="#本地运行">本地运行</a> ·
  <a href="#部署云端功能">自部署</a>
</p>

## 孩子说「我不会」时

积木倒了，孩子一下哭了起来。你也急了，一句「这有什么好哭的」到了嘴边。

[![情绪急停与卡住了。用五轮呼吸暂停一下，再根据情绪、不肯做或作业卡壳选择三步提示。](./docs/v31/pause.png)](./docs/v31/pause.png)

1. **先停一下。** 确认孩子身边安全，点「我现在很着急」，跟着光晕做五轮呼吸。
2. **换一句话。** 试试「这个好难，你很着急，对吗？我在这儿。」在「锦囊 → 怎么说」里标星，首页就会轮换显示。
3. **记下后来发生的事。** 在「今日瞬间」写下那句「我想再试一次」。睡前打开「成长」，回看这些小事。

<p align="center">
  <a href="./docs/breathe.png"><img src="./docs/breathe.png" width="31%" alt="跟着光晕呼吸，第一轮"></a>
  <a href="./docs/toolkit.png"><img src="./docs/toolkit.png" width="31%" alt="在育儿锦囊里给替代表达标星"></a>
  <a href="./docs/moment.png"><img src="./docs/moment.png" width="31%" alt="今日瞬间，搭积木的记录已存到本机"></a>
</p>

<p align="center"><sub>跟着呼吸　·　换一句话　·　记下今天</sub></p>

碰到别的难题，打开 **锦囊 → 情境卡 → 卡住了**，选「情绪爆了」或「不肯做」，查看当下能做的三件事。在手机浏览器里，可以将安心陪添加到主屏幕。

## 分龄锦囊

填好出生年月，锦囊会随年龄切换。

- **0–2 岁**　记录喂养和睡眠，整理就医前想告诉医生的情况。
- **3–6 岁**　从收玩具、洗漱、睡觉这些日常情境里，挑一句孩子听得懂的话。
- **7–12 岁**　作业卡住时试着只给一个小提示，也可以和孩子一起商量屏幕使用规则。
- **13–18 岁**　孩子放学后关上房门，试试「我把水果放门口了。想找人说话，我一直在。」

[![从婴幼儿到青春期的四个阶段，以及辅食提示、紧急求助、家庭共享和 AI 解读的设计。](./docs/v31/stages.png)](./docs/v31/stages.png)

> **关于图中的安全说明**
>
> 配图介绍 v31 的设计目标。仓库未附可独立核验的审计报告。规则可能漏报，AI 也可能编造细节。请勿依赖应用判断食物是否安全、诊断疾病或处理急症。详见[隐私和使用边界](#隐私和使用边界)。

## 本地运行

安装 Git 和 Python 3，在终端执行以下命令。

```sh
git clone https://github.com/Sherlock887/anxinpei.git
cd anxinpei
python -m http.server 8000 --bind 127.0.0.1
```

打开 [http://127.0.0.1:8000/](http://127.0.0.1:8000/)。如果系统使用 `python3` 或 `py`，请替换命令中的 `python`。按 Ctrl+C 停止服务。

前端无需构建或安装 npm 依赖。首次加载并完成缓存后，可断网刷新测试。这个静态服务器不执行 `/api/*`，账号、跨设备同步、家庭共享、AI 和反馈需另行部署。公开部署请使用 HTTPS 和独立域名。

> **请先备份。** 访客数据保存在当前浏览器，换域名、换设备或清理网站数据后可能无法读取。开源版使用独立的本地记录和登录存储键，不能直接接管其他版本的本机数据。迁移前先从原应用的「成长」页导出，在空白环境中导入核对。导入会替换本机记录。

## 部署云端功能

安心陪是无需构建的渐进式网页应用（PWA）。要跨设备同步或与另一位照护者共享记录，再配置 EdgeOne Pages 和 Supabase。AI 和邮件反馈可以分别开启。

[![部署架构。浏览器通过五个边缘函数访问 Supabase，可选接入模型服务和反馈邮件。](./docs/v31/architecture.png)](./docs/v31/architecture.png)

首次部署请预留邮箱验证和域名配置的时间，实际用时可能超过图中的 5 分钟。下文以 EdgeOne Pages 为例，其他平台可能需要适配。

<details>
<summary>查看数据流向图</summary>

```mermaid
flowchart LR
  A["浏览器 PWA"] <--> B["本机存储"]
  A <-->|同源 /api| C["EdgeOne Pages 边缘函数"]
  C <--> D["Supabase Auth 和 PostgreSQL"]
  C <-->|可选| E["兼容 Chat Completions 的模型服务"]
  C -->|可选反馈| F["Resend"]
```

</details>

### 部署步骤

1. **准备独立的 Supabase 项目。** 在 SQL Editor 执行 [schema.sql](./supabase/schema.sql)，创建个人记录、家庭、成员和限流四张表。脚本依赖 Supabase 的 `auth.users` 及内置角色，启用 RLS 并显式授权服务端。保持 Data API 可用。请勿把初始化脚本直接用作已有业务库的迁移脚本。[数据库权限说明](https://supabase.com/docs/guides/api/securing-your-api)

2. **配置邮箱注册。** 启用邮箱密码登录与邮箱确认。将 Site URL 和允许的重定向地址设为自己的 HTTPS 站点根地址。在注册确认邮件正文放入 `{{ .Token }}` 显示数字验证码，找回密码邮件保留确认链接。对外开放前配置自己的 SMTP 并测试收信。[邮件模板](https://supabase.com/docs/guides/auth/auth-email-templates)

3. **用 Git 仓库部署到 EdgeOne Pages。** Fork 后导入仓库，按无框架静态项目配置。根目录和静态输出目录都使用仓库根目录，无需前端构建命令。保留根目录的 [edge-functions/api](./edge-functions/api) 和 [edgeone.json](./edgeone.json)。开启 HTTPS，核对域名重定向和 HSTS 对子域名的影响。[构建配置](https://edgeone.cloud.tencent.com/pages/document/162936788693114880) · [Pages Functions](https://edgeone.cloud.tencent.com/pages/document/162936866445025280)

4. **在平台后端设置环境变量并重新部署。** 按需选择功能，详细默认值见 [.env.example](./.env.example)。不要把示例值当作真实配置。密钥只放在服务端，勿写入网页、提交到 Git 或上传含本地配置的目录。预览环境与正式站点分开配置。

### 服务端环境变量

- **账号、同步和父母互通**　设置 `SUPABASE_URL` 和 `SUPABASE_SERVICE_ROLE_KEY`。按上述 Supabase 路径部署，无需绑定旧版 `PEIBAN_KV`。
- **AI（可选）**　另设 `AI_API_KEY`、`AI_BASE_URL` 和供应商当前支持的 `AI_MODEL`。地址应包含所需版本路径，代码自动补上 `/chat/completions`。建议保留 `AI_REQUIRE_AUTH=true`。调用次数限制不能代替费用预算。
- **反馈（可选）**　设置 `RESEND_API_KEY`、`FEEDBACK_FROM_EMAIL` 和 `FEEDBACK_TO_EMAIL`。发件域名要在 Resend 验证。此通道与注册邮件分开配置。

**上线前用虚构数据验证。** 用两个测试账号完成注册、换设备登录、同步、申请加入家庭和审批。确认共享范围符合预期，测试 JSON 备份恢复。启用 AI 或反馈时，分别检查模型响应和邮件投递。第三方服务可能收费。

## 隐私和使用边界

- 注册或登录会将已有记录同步到所用站点的数据库。共享家庭记录前请和家人确认。备份文件是明文，可能包含其他成员的内容，请妥善保管。
- 使用 AI 功能时，部分档案、输入及相关记录可能发送给模型服务商，包含家人共享的文字。程序用泛称代替姓名字段，无法保证自由文本匿名。请先去掉姓名、学校、住址和联系方式。
- 提交反馈会通过邮件传递反馈内容、账号邮箱、可选联系方式、年龄阶段和设备信息。自部署者应按实际服务商、存储地区、保留期限和联系方式更新站内隐私说明。
- 应用提供家庭记录、沟通参考和就医前信息整理。规则和模型都可能出错或漏报，不能用于诊断、治疗、判断食物是否安全或替代急救。遇到紧急情况请立即联系当地急救服务，不要等待应用回复。

## 开发与贡献

`index.html` 包含界面与本机存储逻辑，`stages.js` 提供分龄内容，`sw.js` 管理离线缓存。部署新版静态资源时请同步更新缓存版本。安装 Node.js 22.12 或更新版本后，可运行 `node scripts/check.mjs` 检查脚本、离线资源和未配置云服务时的接口响应，无需密钥。

欢迎提交改进建议和 PR。公开 Issue 请只使用虚构例子，勿附孩子照片、真实成长记录、导出文件、登录凭据或家庭邀请码。涉及敏感信息的问题请勿公开披露细节。

## 许可

项目采用 [GNU Affero General Public License v3.0](./LICENSE)（`AGPL-3.0-only`）。若你修改程序并通过网络提供交互服务，请按协议第 13 条向远程用户显著提供免费获取该版本对应源码的方式。请将 `index.html` 中「查看安心陪源代码」的链接指向实际部署版本。其他授权需求可通过 GitHub Issues 联系作者。
