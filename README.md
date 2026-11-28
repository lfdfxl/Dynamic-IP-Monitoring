# 动态 IP 白名单监测

监测 DDNS 域名，公网 IP 变化时更新 fail2ban 的 SSH 白名单并邮件通知。配置页只绑定 `127.0.0.1`。

## 功能

- 每 5 分钟（可配）解析 DDNS 域名或 DNSPod A 记录
- IP 变化后重写 fail2ban `ignoreip`：保留固定 IP，替换动态 IP，reload jail
- 邮件通知新旧 IP、域名、时间、更新结果
- 本地 Web 配置页，首次访问创建管理员
- 密码 PBKDF2 加盐哈希；授权码、Token Fernet 加密存 SQLite

只管白名单。封禁规则（`maxretry`、`bantime` 等）自行配置。

## 组成

| 文件 | 作用 |
| --- | --- |
| `app/ddns.py` | DDNS / DNSPod 解析 |
| `app/fail2ban.py` | 白名单生成与 reload |
| `app/port_inspect.py` | 端口探测 |
| `app/mailer.py` | 邮件发送 |
| `app/monitor.py` | 监测主逻辑 |
| `app/db.py` | SQLite 存储 |
| `app/crypto.py` / `app/auth.py` | 加密与密码哈希 |
| `app/web.py` / `app/templates/` | 配置页 |
| `run_monitor.py` / `run_web.py` | 入口 |
| `deploy/` | 部署与卸载脚本 |
| `scripts/` | 隐私检测脚本 |
| `data/` | 运行时数据库与密钥 |

## 安装

Python 3.9+。

```bash
sudo mkdir -p /opt/dynamic-ip-monitor
cd /opt/dynamic-ip-monitor
git clone https://github.com/lfdfxl/Dynamic-IP-Monitoring.git .
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt
```

## 前提

- fail2ban 已装，SSH jail 已启用（`fail2ban-client status`，默认 `sshd`）
- root 运行：写 `/etc/fail2ban/jail.d/`、调 `fail2ban-client`
- 生成的覆盖配置里 `ignoreip` 会盖掉其它配置；`127.0.0.1/8` 和 `::1/128` 自动保留
- 配置页顶部有端口探测面板；「SSH 端口」字段只影响 fail2ban 封禁端口，留空即可

## 部署

```bash
sudo bash deploy/install.sh          # systemd，默认
sudo bash deploy/install.sh --lite   # crontab + 按需 Web
bash deploy/install.sh --dry-run     # 预览
sudo bash deploy/uninstall.sh        # 卸载，保留数据
```

`--dir <路径>` 改安装目录。两种调度互斥。

systemd：`systemctl status dynamic-ip-monitor`、`journalctl -u dynamic-ip-monitor -f`。
lite：`tail -f /opt/dynamic-ip-monitor/data/cron.log`、`/opt/dynamic-ip-monitor/web.sh`。

手动装：

```bash
sudo cp deploy/dynamic-ip-monitor.service /etc/systemd/system/
sudo cp deploy/dynamic-ip-monitor-web.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now dynamic-ip-monitor dynamic-ip-monitor-web
```

crontab 见 `deploy/crontab.example`。

访问配置页，在本机终端：

```bash
ssh -p <SSH端口> -L 10053:127.0.0.1:10053 root@<服务器IP>
```

浏览器打开 `http://127.0.0.1:10053`。

## 配置

1. 首次访问创建管理员，密码 ≥ 8 位
2. 填 DDNS 域名、固定 IP 白名单、SMTP、收件邮箱
3. 勾「模拟模式」→「立即执行一次监测」验证，通过后取消

QQ 邮箱：`smtp.qq.com`、465、SSL/TLS、授权码（非登录密码）。

## 数据

- 密码 PBKDF2-SHA256 200000 轮；配置项 Fernet 加密存 `data/monitor.db`
- `data/secret.key`、`data/web_secret.key` 权限 600
- 备份含 `data/`；密钥丢失则无法解密
- Web 固定绑定 `127.0.0.1`

## 注意

- DDNS 更新有延迟；程序在解析到新 IP 后才更新
- `fail2ban-client` 不可用时会写配置但不 reload，日志出 WARNING
- 固定 IP 填错可能封掉合法 IP

## 协议

GPL-3.0，详见 [LICENSE](LICENSE)。
