# 动态 IP 白名单监测

家里宽带的公网 IP 会变，云服务器的 SSH 白名单得跟着变。这个程序盯着一个 DDNS 域名，发现 IP 换了就自动更新 fail2ban 的白名单，再发一封邮件告诉你。

配置页只监听 `127.0.0.1`，外面访问不到。

## 功能

- 每 5 分钟解析一次 DDNS 域名，也可以直接读 DNSPod 的 A 记录
- IP 变了就重写 fail2ban 的覆盖配置，保留固定 IP、换掉旧的家庭 IP，然后 reload
- 邮件里写明新旧 IP、域名、检测时间和更新结果
- 配置页可以改域名、邮箱、白名单这些参数，不用动代码
- 管理员密码加盐哈希，授权码和 Token 加密后存 SQLite

程序只管白名单。`maxretry`、`bantime` 这类封禁规则得自己在 fail2ban 里配好。

## 怎么工作的

`app/ddns.py` 查域名的 A 记录，dnspython 查不到就退回系统解析。`app/fail2ban.py` 把本机回环、固定 IP 和当前动态 IP 写进 jail 覆盖配置，执行 reload 生效。旧 IP 随整份配置重写而移除，服务器重启后也还在。`app/mailer.py` 负责发信。`run_monitor.py` 既能常驻循环，也能单轮跑一次给 crontab 用。

## 安装

需要 Python 3.9 以上。以 `/opt/dynamic-ip-monitor` 为例：

```bash
sudo mkdir -p /opt/dynamic-ip-monitor
cd /opt/dynamic-ip-monitor
git clone https://github.com/lfdfxl/Dynamic-IP-Monitoring.git .
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt
```

## fail2ban 的配置

服务器上要装好 fail2ban，SSH jail 已经启用。用 `fail2ban-client status` 看一下 jail 名字，默认是 `sshd`。

程序以 root 运行，因为要写 `/etc/fail2ban/jail.d/`。生成的覆盖配置里 `ignoreip` 会盖掉别处的同名项，`127.0.0.1/8` 和 `::1/128` 会自动保留。

配置页顶部有端口探测面板，列出 sshd 实际监听端口、fail2ban 默认端口和当前生效端口，按提示判断要不要填「SSH 端口」。那个字段只决定 fail2ban 封哪个端口，跟 sshd 自己监听哪个端口无关，一般留空就行。

## 部署

在服务器项目目录里执行：

```bash
sudo bash deploy/install.sh          # systemd 守护，默认
sudo bash deploy/install.sh --lite   # crontab 定时，Web 按需启动
bash deploy/install.sh --dry-run     # 只预览，不改系统
sudo bash deploy/uninstall.sh        # 卸载，保留数据
```

脚本会建虚拟环境、装依赖、初始化数据库、装好服务并启动。默认装在 `/opt/dynamic-ip-monitor`，用 `--dir` 可以改。systemd 和 crontab 两种调度互斥，脚本会自动停掉另一种。

systemd 方式看状态用 `systemctl status dynamic-ip-monitor`，看日志用 `journalctl -u dynamic-ip-monitor -f`。轻量模式看 `tail -f /opt/dynamic-ip-monitor/data/cron.log`，要配置时执行 `/opt/dynamic-ip-monitor/web.sh`，用完 Ctrl+C。

想手动装，把 `deploy/` 里的两个 service 文件复制到 `/etc/systemd/system/`，再执行 `systemctl daemon-reload` 和 `systemctl enable --now dynamic-ip-monitor dynamic-ip-monitor-web`。crontab 写法见 `deploy/crontab.example`。

打开配置页需要先建 SSH 隧道，在你自己电脑的终端执行：

```bash
ssh -p <SSH端口> -L 10053:127.0.0.1:10053 root@<服务器IP>
```

然后浏览器访问 `http://127.0.0.1:10053`。部署脚本结束时也会把这条命令打印出来。

## 第一次配置

打开页面后按提示创建管理员账号，密码至少 8 位。然后填上 DDNS 域名、固定 IP 白名单、SMTP 信息和收件邮箱。

建议先勾上「模拟模式」，点一次「立即执行一次监测」，确认解析和邮件都正常，再取消模拟模式。

QQ 邮箱在「设置 → 账户 → POP3/SMTP 服务」里开启服务并生成授权码。配置页填 `smtp.qq.com`、端口 `465`、SSL/TLS，授权码填生成的那串，不是邮箱登录密码。

## 数据安全

管理员密码用 PBKDF2-HMAC-SHA256 加盐哈希。配置项（授权码、Token 等）用 Fernet 加密后写进 `data/monitor.db`，密钥在 `data/secret.key`，权限 600。Web 会话密钥 `data/web_secret.key` 也是随机生成、权限 600。

备份时把 `data/` 一起带上，密钥丢了里面的配置就解不开了。Web 服务固定绑 `127.0.0.1`，别改成 `0.0.0.0`。

## 注意

- DDNS 记录更新有延迟，取决于路由器的刷新周期，程序只能在解析到新 IP 之后才更新白名单
- fail2ban-client 找不到时程序会写配置但没法 reload，日志里会有 WARNING
- 固定 IP 白名单填错可能导致合法 IP 被封

## 目录

```
app/            源码：解析、白名单、邮件、监测、加密、数据库、Web
app/templates/  页面模板
deploy/         部署与卸载脚本
scripts/        隐私检测脚本
data/           运行时生成的数据库和密钥
```

## 协议

GPL-3.0，详见 [LICENSE](LICENSE)。
