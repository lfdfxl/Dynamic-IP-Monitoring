# 动态 IP 白名单监测工具

用于家庭宽带 IP 动态变化时，自动更新云服务器上 fail2ban 的 SSH 白名单（`ignoreip`），并通过邮件通知新旧 IP 与更新结果。

## 功能

- 每 5 分钟（可配）解析指定 DDNS 域名 / DNSPod A 记录，获取家庭宽带公网 IP
- IP 变化时自动生成 fail2ban jail 覆盖配置并 reload，替换旧动态 IP，保留固定白名单
- 变化后发送邮件，展示新/旧 IP、域名、检测时间、白名单更新状态
- 本地 Web 配置页（仅绑定 127.0.0.1）：首次创建管理员账号、登录认证、修改全部配置、查看日志、手动触发监测
- 管理员密码 PBKDF2 加盐哈希；邮箱授权码、DNSPod 密钥等敏感配置 Fernet 加密后存入 SQLite
- 内置上传前隐私检测脚本，扫描本地路径 / 账号 / 邮箱 / 密钥，并核对 `.gitignore` 覆盖情况

## 工作原理

1. **解析**：`app/ddns.py` 优先用 dnspython 查 A 记录，失败回退系统解析；也可切换为 DNSPod API 直读。
2. **更新白名单**：`app/fail2ban.py` 将「本机回环 + 固定 IP + 当前动态 IP」写入 `/etc/fail2ban/jail.d/dynamic-ip.local`（覆盖配置，重启后仍生效），再执行 `fail2ban-client reload <jail>` 立即生效。旧动态 IP 因整份覆盖配置被重写而自动移除。
3. **通知**：`app/mailer.py` 通过 SMTP 发送 HTML 邮件。
4. **调度**：`run_monitor.py` 支持守护循环（`--interval`）与单轮（`--once`，供 crontab）。

> 本程序只管理白名单，不定义封禁规则。请确保 fail2ban 的 sshd jail 本身已正确配置（`port`、`logpath`、`maxretry`、`bantime` 等）。

## 一、安装（Linux 云服务器）

以部署到 `/opt/dynamic-ip-monitor` 为例：

```bash
sudo mkdir -p /opt/dynamic-ip-monitor
# 将本项目文件上传/克隆到该目录后：
cd /opt/dynamic-ip-monitor
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt
```

## 二、fail2ban 前提

- 已安装并启动 fail2ban，SSH jail 已启用。用 `fail2ban-client status` 确认 jail 名称（默认 `sshd`）。
- 程序需要写 `/etc/fail2ban/jail.d/` 并执行 `fail2ban-client`，因此以 root 运行。
- 生成的文件为覆盖配置，其中 `ignoreip` 会覆盖 `jail.conf` / `jail.local` 中的同名项；程序已自动保留 `127.0.0.1/8` 与 `::1/128`。
- 页面「2. fail2ban 白名单」顶部有**端口现状探测**面板：自动显示 sshd 实际监听端口、fail2ban 默认端口（`jail.conf`）、当前生效端口及其来源文件，并直接给出「是否需要填写 SSH 端口」的建议。按建议操作即可，通常无需修改。
- 该「SSH 端口」字段只决定 fail2ban 封禁哪个端口，不会改变 sshd 自身的监听端口（后者由 `sshd_config` 决定）。若已在 `sshd.local` / `jail.local` 配过 `port`，不要勾选「将 SSH 端口写入 jail 配置」，以免覆盖。

## 三、首次使用

1. 启动配置页面：

   ```bash
   .venv/bin/python run_web.py --port 10053
   ```

2. 浏览器访问 `http://127.0.0.1:10053`。在服务器上可先建 SSH 隧道，再从本地访问：

   ```bash
   ssh -p <你的SSH端口> -L 10053:127.0.0.1:10053 root@<服务器IP>
   ```

3. 首次访问按提示创建管理员账号密码（至少 8 位）。
4. 在配置页填写：DDNS 域名、固定 IP 白名单、jail 名称与配置路径、SMTP 信息、收件邮箱。
5. 建议先勾选「模拟模式」，点「立即执行一次监测」验证解析和邮件流程；确认无误后取消模拟模式。

## 四、一键部署（默认 systemd）

把代码上传到服务器后，在服务器项目目录执行：

```bash
# 默认：systemd 守护（监测 + Web 两个服务常驻，无需手动启动）
sudo bash deploy/install.sh

# 轻量模式：crontab 单轮 + Web 按需启动（最省资源，无常驻进程）
sudo bash deploy/install.sh --lite

# 预览模式：只打印将执行的操作，不改动系统（无需 root）
bash deploy/install.sh --dry-run

# 停止服务与定时任务（保留数据与代码）
sudo bash deploy/uninstall.sh
```

脚本自动完成：复制源码到 `/opt/dynamic-ip-monitor`（排除运行时数据与密钥）、创建虚拟环境安装依赖、初始化数据库、安装并启动所选调度方式。默认路径可用 `--dir <路径>` 修改。

### 部署后常用命令

- **systemd 模式**：`systemctl status dynamic-ip-monitor`、`journalctl -u dynamic-ip-monitor -f`；配置页面在你自己电脑执行 `ssh -p <你的SSH端口> -L 10053:127.0.0.1:10053 root@<服务器公网IP>`，再打开 `http://127.0.0.1:10053`（部署脚本结束时也会直接打印这条命令）。
- **轻量模式**：日志 `tail -f /opt/dynamic-ip-monitor/data/cron.log`；需要配置时执行 `/opt/dynamic-ip-monitor/web.sh`，用完 Ctrl+C 退出。

两种模式互斥，脚本会自动停用另一种，避免重复执行。

### 手动部署（可选参考）

systemd 方式：

```bash
sudo cp deploy/dynamic-ip-monitor.service /etc/systemd/system/
sudo cp deploy/dynamic-ip-monitor-web.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now dynamic-ip-monitor dynamic-ip-monitor-web
```

crontab 方式（参考 `deploy/crontab.example`）：

```
*/5 * * * * cd /opt/dynamic-ip-monitor && /opt/dynamic-ip-monitor/.venv/bin/python run_monitor.py --once >> /opt/dynamic-ip-monitor/data/cron.log 2>&1
```

### 资源占用说明

- 默认 systemd 模式最省心：监测与 Web 两个服务常驻，实测单个 Web 进程常驻内存约 10 MB 量级（视 Python 环境而定）。
- 若资源紧张，用 `--lite`：监测每 5 分钟启动短进程、执行完退出（实测单轮约 1.1 秒），Web 按需启动，无常驻 Python 进程。
- 程序已做轻量优化：Fernet 密钥进程内复用、SQLite 按需连接、日志表由触发器自动保留最近 500 条不会无限增长、DNS/API 超时收紧、Web 单线程处理。

## 五、QQ 邮箱授权码

QQ 邮箱 → 设置 → 账户 → POP3/SMTP 服务 → 开启服务并生成授权码。配置页填写：

- SMTP 服务器：`smtp.qq.com`
- 端口：`465`，加密方式选 SSL/TLS
- 发件邮箱：你的 QQ 邮箱
- 授权码：上一步生成的字符串（不是邮箱登录密码）

## 六、数据安全

- 管理员密码：PBKDF2-HMAC-SHA256，200000 轮加盐哈希，不存明文。
- 所有配置项（含授权码、DNSPod Token）经 Fernet 加密后存入 `data/monitor.db`；密钥 `data/secret.key` 权限 600。
- Web 会话密钥 `data/web_secret.key` 随机生成，权限 600。
- 备份时请一并保存 `data/` 目录；**密钥丢失将导致已存配置无法解密**。
- Web 服务强制绑定 `127.0.0.1`，不提供外网访问；请勿改为 `0.0.0.0`。
- `.gitignore` 已排除 `data/`、`.workbuddy/`、`.venv/`、`__pycache__/` 及 `*.key`/`*.db`/`*.log` 等，正常情况下这些文件不会进入仓库。

## 七、上传前隐私检测（开源到 GitHub 前必做）

```bash
python scripts/check_privacy.py
# 补充检测你的用户名、邮箱、域名等自定义词：
python scripts/check_privacy.py --keyword 你的用户名,你的邮箱,你的域名
```

脚本会检查：

- 源码与文档中是否出现 Windows / Unix 本地路径、手机号、邮箱、公网 IP、硬编码凭据
- 是否出现当前系统账户名（自动读取，不写入脚本）及 `--keyword` 指定的自定义词
- `.gitignore` 是否覆盖 `data/`、`.workbuddy/`、`.venv/`、`*.key`、`*.db` 等关键条目
- 若已初始化 git，核对被禁止跟踪的文件是否进入暂存区

通过后返回退出码 0；发现问题时逐项列出文件与行号。开源前请确认：

- `data/`（数据库、密钥）和 `.workbuddy/`（本地工作日志）**不要提交**，也不要用 `git add -f` 强制添加。
- 不要直接打包整个项目目录上传；用 `git clone` 或按 `.gitignore` 过滤后的文件清单上传。
- 如果曾在配置页填入真实邮箱、授权码或固定 IP，请确认这些值只存在于被忽略的 `data/` 中。

## 八、风险提示

- 家庭宽带 IP 变化到 DDNS 记录生效存在延迟（取决于路由器 DDNS 更新周期），程序最快只能在解析到新 IP 后更新白名单。
- 建议先在模拟模式下确认解析和邮件链路；真实模式下若 fail2ban-client 不可用，程序会写配置但无法 reload，日志会给出 WARNING。
- 程序以 root 运行是因需修改 fail2ban 配置，请限制代码目录的写权限。
- 固定 IP 白名单请填写准确；错误配置可能导致合法 IP 被 fail2ban 封禁。

## 九、目录说明

```
app/crypto.py      Fernet 加密工具
app/auth.py        密码哈希与校验
app/db.py          SQLite 持久化
app/ddns.py        DDNS / DNSPod 解析
app/fail2ban.py    白名单生成与 reload
app/mailer.py      邮件发送
app/monitor.py     监测主逻辑
app/web.py         Flask 配置页
app/templates/     页面模板
run_monitor.py     监测入口
run_web.py         Web 入口
deploy/            一键部署/卸载脚本，systemd 与 crontab 示例
scripts/           上传前隐私检测脚本
data/              运行时生成：数据库与密钥（勿提交）
.workbuddy/        本地工作日志（勿提交）
```
