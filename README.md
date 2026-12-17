# 动态 IP 白名单监测

家里宽带的公网 IP 会变，云服务器的 SSH 白名单得跟着变。这个程序盯着域名或 DNS 托管平台的解析记录，发现 IP 换了就自动更新 fail2ban 白名单并发邮件通知。配置页只监听 `127.0.0.1`，外面访问不到。

## 功能

- 同时监测多个域名或解析记录，支持 A、AAAA 或两者
- 两种取值方式：直接查 DNS（可指定 DNS 服务器），或读托管平台 API 绕开缓存
- 托管平台支持 DNSPod、阿里云、华为云、Cloudflare、AWS Route 53、Google Cloud DNS、Azure DNS、GoDaddy、Linode、DigitalOcean
- 所有目标的有效 IP 合并写入同一份 fail2ban 白名单；解析失败时保留旧 IP，避免把自己锁在外面
- IPv6 可以按掩码整段放行，适合没开 NAT6、每台设备各一个地址的家庭宽带
- IP 变了才重写配置、reload 并发邮件；写文件失败不推进状态，下一轮重试
- 邮箱支持 QQ、网易 163/126、Gmail、Outlook、腾讯企业邮箱、阿里云邮箱、飞书、网易企业邮箱
- 管理页按 4 个主导航组织：总览、监测（二级页签：监测目标 / 托管平台账号）、运行日志、系统设置（仅白名单与封禁、邮件通知两分区）；顶栏提供全局「立即监测」与用户菜单（修改密码 / 退出），列表编辑使用右侧抽屉，未保存离开会弹窗确认
- 运行日志带统计与分析：按级别/关键字/时间范围筛选，日趋势堆叠柱图、24 小时分布、同类事件聚类，可导出 CSV
- 管理员密码加盐哈希，授权码和 Token 用 Fernet 加密后存 SQLite

程序只管白名单。`maxretry`、`bantime` 这类封禁规则得自己在 fail2ban 里配好。

## 安装

需要 Python 3.9 以上和 pip。以 `/opt/dynamic-ip-monitor` 为例：

```bash
sudo mkdir -p /opt/dynamic-ip-monitor
cd /opt/dynamic-ip-monitor
git clone https://github.com/lfdfxl/Dynamic-IP-Monitoring.git .
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt
```

## fail2ban 的配置

服务器上要装好 fail2ban，SSH jail 已启用。用 `fail2ban-client status` 确认 jail 名字，默认是 `sshd`。

程序以 root 运行，因为要写 `/etc/fail2ban/jail.d/`。生成的文件默认是 `/etc/fail2ban/jail.d/zz-dynamic-ip.local`，里面的 `ignoreip` 会盖掉别处的同名项，`127.0.0.1/8` 和 `::1/128` 自动保留。

jail.d 下的文件按文件名排序读取，**排在后面的覆盖前面的**。所以默认文件名带 `zz-` 前缀，保证晚于 `sshd.local` 之类的手写配置被读到。要是把它改成排序更靠前的名字，程序会在日志里提示哪个文件会盖掉它。

系统设置页「白名单与封禁」分区里有折叠的端口探测面板，列出 sshd 实际监听端口、fail2ban 默认端口和当前生效端口，并给出是否要填「SSH 端口」的建议。那个字段只决定 fail2ban 封哪个端口，跟 sshd 自己监听哪个端口无关，一般留空。

### IPv6 白名单方式

家庭宽带没开 NAT6 时，每台设备各有一个 IPv6，路由器出口那个地址只代表路由器本身。设置页「白名单与封禁」分区的「IPv6 白名单方式」提供三种选法：

| 方式 | 写进 `ignoreip` 的内容 |
| --- | --- |
| 精确地址 | 监测到的 IPv6 原样写入，即 `/128`，只放行这一台设备 |
| 监测地址 + 掩码 | 把监测到的 IPv6 按掩码截断成网段，默认 `/64`，同前缀下的设备一起放行 |
| 公网探测地址 + 掩码 | 程序自己请求 IPv6 回显服务拿到本机出口地址，再按掩码截断成网段 |

掩码长度默认 64，运营商按 `/56`、`/60` 分配时改成对应值。填得比实际分配短，放行的地址会更多。

「公网探测」只在程序与设备处于同一网络时才有意义；程序跑在云服务器上时探测到的是服务器自己的地址，别选它。探测失败会退回监测到的地址，并在日志里记一条 WARNING。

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
ssh -p <SSH端口> -L 50053:127.0.0.1:50053 root@<服务器IP>
```

然后浏览器访问 `http://127.0.0.1:50053`。部署脚本结束时也会打印这条命令。

## 第一次配置

打开页面后创建管理员账号，密码至少 8 位。建议先勾「模拟模式」，确认解析和邮件都正常再取消。

1. 在「监测」页切到「托管平台账号」添加要用的平台账号；哪些字段必填见页面底部折叠的「平台说明与凭据填写参考」，也链接了各家官方文档。
2. 切回「监测目标」添加域名。选「DNS 查询」时填域名、记录类型，需要的话指定 DNS 服务器；选「托管平台 API」时选账号，并按平台要求填区域。同一个域名可以分别用 A 和 AAAA 建两条目标。监测间隔可在页面右上「监测间隔」下拉里调整。
3. 在「系统设置」页填写固定 IP 白名单和邮件信息，选邮箱服务商会自动带出 SMTP 服务器、端口和加密方式。授权码填邮箱生成的那串，不是登录密码。修改管理员密码在右上角用户菜单里。

每个目标独立记录 IP 和变更时间，页面上能看到最近一次检查时间和解析错误。

## 日志分析

「运行日志」页顶部的分析基于日志表，不额外落盘：

- 概览：范围内日志数、ERROR/WARNING 计数、IP 变化次数、最近监测与最近错误时间
- 每日趋势：按级别堆叠的柱图，横轴是日期；「全部」范围时趋势图只画最近 90 天，避免柱宽挤成一条线
- 小时分布：24 格热力，颜色越深说明该时段事件越集中，用来判断变动多发生在哪个时间段
- 事件分析：把 ERROR/WARNING 消息里的目标名、IP、数字替换成占位符后聚类，同一类问题合并成一行，给出次数、占比、首次与最近发生时间
- 明细：按级别、关键字、时间范围筛选，每页 50 条，筛选条件会一路带到分页和导出

导出 CSV 带 BOM，Excel 直接打开不乱码；以 `=`、`+`、`-`、`@` 开头的内容会加前缀 `'`，避免被当成公式执行。

日志上限 10000 条，超出后按插入顺序裁掉最旧的。

## 数据安全

管理员密码用 PBKDF2-HMAC-SHA256 加盐哈希。配置项（授权码、Token 等）用 Fernet 加密后写进 `data/monitor.db`，密钥在 `data/secret.key`，权限 600。Web 会话密钥 `data/web_secret.key` 也是随机生成、权限 600。托管平台账号的凭据和邮件授权码都不回显到页面，留空即保留原值。

备份时把 `data/` 一起带上，密钥丢了里面的配置就解不开了。Web 服务固定绑 `127.0.0.1`，别改成 `0.0.0.0`。

## 测试

```bash
.venv/bin/python tests/test_all.py
```

测试用多线程并发执行，线程数取 CPU 逻辑线程的 2/3，各用例用独立数据库，可安全并行。覆盖加密、数据库、旧配置迁移、DNS 解析、签名、10 个平台适配器、邮件、白名单、设置项元数据规范化、Web 流程和监测逻辑。

## 注意

- DNS 记录更新有延迟，取决于 DDNS 服务商的刷新周期，程序只能在解析到新 IP 之后才更新白名单
- fail2ban-client 找不到时程序会写配置但没法 reload，日志里会有 WARNING
- 固定 IP 白名单填错可能导致合法 IP 被封
- 平台 API 的 Token 需要只读权限即可，程序不会修改解析记录

## 目录

```
app/                  源码：解析、白名单、邮件、监测、加密、数据库、Web
app/dns_providers/    托管平台适配器与请求签名
app/templates/        页面模板
deploy/               部署与卸载脚本
scripts/              隐私检测脚本
tests/                多线程全量测试
data/                 运行时生成的数据库和密钥
```

## 协议

GPL-3.0，详见 [LICENSE](LICENSE)。
