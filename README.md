# 动态 IP 白名单监测

家庭宽带的公网 IP 不固定，运营商重新分配或路由器重启后就会变。这个程序盯住一个 DDNS 域名，发现 IP 变了就自动更新云服务器上 fail2ban 的 SSH 白名单，并发一封邮件告诉你新旧 IP。

配置页面只监听 `127.0.0.1`，不对外网开放。

## 它做什么

- 每 5 分钟（可改）解析 DDNS 域名或 DNSPod 的 A 记录，拿到当前公网 IP
- IP 变化后重写 fail2ban 的覆盖配置：保留你填的固定 IP，把旧的家庭 IP 换成新的，然后 reload jail
- 发一封邮件，写明新旧 IP、域名、检测时间和白名单更新结果
- 网页配置页改域名、邮箱、白名单这些参数，不用改代码
- 管理员密码加盐哈希，邮箱授权码和 DNSPod Token 加密后存 SQLite

程序只负责白名单，不定义封禁规则。`maxretry`、`bantime` 这些还得你自己在 fail2ban 里配好。

## 工作原理

1. `app/ddns.py` 用 dnspython 查 A 记录，失败就退回系统解析；也可以切成 DNSPod API 直接读记录。
2. `app/fail2ban.py` 把「本机回环 + 固定 IP + 当前动态 IP」写进 `/etc/fail2ban/jail.d/dynamic-ip.local`，再执行 `fail2ban-client reload <jail>`。因为是整份覆盖，旧 IP 自然就没了，重启后也还在。
3. `app/mailer.py` 通过 SMTP 发 HTML 邮件。
4. `run_monitor.py` 既能常驻循环，也能单轮跑一次（给 crontab 用）。

## 安装

以部署到 `/opt/dynamic-ip-monitor` 为例：

```bash
sudo mkdir -p /opt/dynamic-ip-monitor
cd /opt/dynamic-ip-monitor
git clone https://github.com/lfdfxl/Dynamic-IP-Monitoring.git .
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt
```

Python 3.9 及以上。

## fail2ban 前提

服务器上要有 fail2ban，SSH jail 已经启用。用 `fail2ban-client status` 确认 jail 名字，默认是 `sshd`。

程序以 root 运行，因为要写 `/etc/fail2ban/jail.d/` 和执行 `fail2ban-client`。生成的覆盖配置里，`ignoreip` 会盖掉 `jail.conf` / `jail.local` 里的同名项；本机回环 `127.0.0.1/8` 和 `::1/128` 程序会自动加上。

配置页「fail2ban 白名单」那一节顶部有个端口探测面板，会列出 sshd 实际监听端口、fail2ban 默认端口和当前生效端口，并告诉你那个「SSH 端口」字段要不要填。那个字段只决定 fail2ban 封禁哪个端口，跟 sshd 自己监听哪个端口没关系。通常保持留空就行。

## 部署

在项目目录执行：

```bash
# systemd 守护，监测和 Web 两个服务常驻
sudo bash deploy/install.sh

# 轻量模式：crontab 每 5 分钟跑一轮，Web 要用时再手动起
sudo bash deploy/install.sh --lite

# 只看会做什么，不真改系统
bash deploy/install.sh --dry-run

# 卸载服务，保留数据和代码
sudo bash deploy/uninstall.sh
```

脚本会复制源码（跳过运行时数据和密钥）、建虚拟环境装依赖、初始化数据库、装好服务并启动。目录不想用默认的就加 `--dir <路径>`。两种调度方式互斥，脚本会自动停掉另一种。

部署结束时脚本会直接打印怎么打开配置页面，不用再来翻这里。复制那条 SSH 隧道命令在你自己电脑上执行，然后浏览器打开 `http://127.0.0.1:10053`。

想手动装也行：

```bash
sudo cp deploy/dynamic-ip-monitor.service /etc/systemd/system/
sudo cp deploy/dynamic-ip-monitor-web.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now dynamic-ip-monitor dynamic-ip-monitor-web
```

或者写 crontab（见 `deploy/crontab.example`）：

```
*/5 * * * * cd /opt/dynamic-ip-monitor && /opt/dynamic-ip-monitor/.venv/bin/python run_monitor.py --once >> /opt/dynamic-ip-monitor/data/cron.log 2>&1
```

日常命令：

```bash
systemctl status dynamic-ip-monitor
journalctl -u dynamic-ip-monitor -f
```

轻量模式下看日志用 `tail -f /opt/dynamic-ip-monitor/data/cron.log`，要配置时执行 `/opt/dynamic-ip-monitor/web.sh`，用完 Ctrl+C。

资源占用不大。systemd 方式两个常驻进程，Web 进程实测十几 MB 内存。想再省一点就用 `--lite`，无常驻 Python 进程，单轮跑一次约 1 秒。

## 第一次配置

1. 打开配置页面，按提示创建管理员账号，密码至少 8 位。
2. 填上 DDNS 域名、固定 IP 白名单、SMTP 信息、收件邮箱。
3. 先勾上「模拟模式」，点「立即执行一次监测」，确认解析和邮件都正常。
4. 没问题了就把模拟模式取消。

QQ 邮箱的话，去「设置 → 账户 → POP3/SMTP 服务」开启服务并生成授权码。配置页填 `smtp.qq.com`、端口 `465`、SSL/TLS，授权码填生成那串（不是邮箱登录密码）。

## 数据安全

管理员密码用 PBKDF2-HMAC-SHA256 加盐哈希存，不存明文。其它配置项（授权码、Token 等）用 Fernet 加密后写进 `data/monitor.db`，密钥 `data/secret.key` 权限 600。Web 会话密钥 `data/web_secret.key` 也是随机生成、权限 600。

备份时记得连 `data/` 一起备份，密钥丢了里面的配置就解不开了。

Web 服务写死只绑 `127.0.0.1`，别改成 `0.0.0.0`。

## 几个要注意的地方

- DDNS 记录更新有延迟，取决于你路由器的 DDNS 刷新周期。程序只能在解析到新 IP 之后才更新白名单。
- 真实模式下如果找不到 fail2ban-client，程序会写配置但没法 reload，日志里会出 WARNING。
- 固定 IP 白名单填错的话，合法的 IP 也可能被 fail2ban 封掉。

## 目录

```
app/crypto.py      Fernet 加解密
app/auth.py        密码哈希与校验
app/db.py          SQLite 存储
app/ddns.py        DDNS / DNSPod 解析
app/fail2ban.py    白名单生成与 reload
app/port_inspect.py  端口探测
app/mailer.py      邮件发送
app/monitor.py     监测主逻辑
app/web.py         Flask 配置页
app/templates/     页面模板
run_monitor.py     监测入口
run_web.py         Web 入口
deploy/            部署与卸载脚本
scripts/           隐私检测脚本
data/              运行时生成，数据库和密钥
```

## 协议

GPL-3.0。你可以随便用、随便改，但改过的版本也得开源，并且用同样的协议。完整条款见 [LICENSE](LICENSE)。
