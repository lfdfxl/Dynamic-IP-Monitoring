<div align="center">

![Banner](docs/banner.svg)

**家宽 IP 一变，服务器白名单自动跟上；谁在试你的 SSH，也一目了然。**

[![Python](https://img.shields.io/badge/Python-3.9%2B-3776AB?logo=python&logoColor=white)](https://www.python.org/)
[![Flask](https://img.shields.io/badge/Flask-3.x-0EA5E9?logo=flask&logoColor=white)](https://flask.palletsprojects.com/)
[![License](https://img.shields.io/badge/License-GPL--3.0-blue)](LICENSE)
[![Platform](https://img.shields.io/badge/Platform-Linux-1E293B?logo=linux&logoColor=white)](https://www.linux.org/)
[![Tests](https://img.shields.io/badge/Tests-17%2F17%20passing-16A34A)](tests/test_all.py)

</div>

一个跑在云服务器上的小工具：盯着域名或 DNS 平台的解析记录，发现公网 IP 变了就自动更新 fail2ban 白名单并发邮件；同时把系统登录日志、fail2ban 日志和管理后台登录汇总起来，判定正常 / 异常 / 恶意，异常成功登录会显著告警。配置页只绑 `127.0.0.1`，外面访问不到。

## ✨ 特性

- **动态白名单**：多域名 / 多记录并发监测，支持 A、AAAA 或两者；可直查 DNS（指定服务器），也可走托管平台 API 绕开缓存
- **10 家托管平台**：DNSPod、阿里云、华为云、Cloudflare、AWS Route 53、Google Cloud DNS、Azure DNS、GoDaddy、Linode、DigitalOcean
- **合并放行、失败保护**：所有目标 IP 与固定 IP 合并写入同一份 jail 覆盖配置；解析失败时保留旧 IP，写文件失败不推进状态、下轮重试
- **IPv6 网段**：精确地址 / 地址+掩码 / 公网探测+掩码三种方式，适配没开 NAT6 的家庭宽带
- **登录安全监测**：采集 SSH、fail2ban、Web 后台登录，10 分钟窗口判定风险，图表化展示并按频率发告警邮件
- **本地持久化**：SQLite 保存事件与日志，支持任意时间段汇总、快捷 1 天/1 周/1 月/1 季度筛选与 CSV 导出
- **管理页**：总览 / 监测 / 运行日志 / 安全监测 / 系统设置五个导航，右侧抽屉编辑，未保存离开会弹窗提醒
- **安全存储**：管理员密码加盐哈希，授权码与 Token 用 Fernet 加密，敏感字段不回显

> 程序只负责白名单。`maxretry`、`bantime` 这类封禁规则仍需自己在 fail2ban 里配好。

## 🧭 工作原理

![工作原理](docs/architecture.svg)

每个目标独立记录 IP 与变更时间；没变化时只写心跳，不重写配置、不发邮件。登录安全监测跟随每轮监测执行，采集失败不会影响 IP 监测主流程。

## 🔐 安全监测判定

![安全监测判定](docs/security-flow.svg)

只看结论的话：**可信来源的成功登录**放行；**非可信来源成功**或**失败堆到阈值**分别记为异常、恶意；其中**异常成功登录**是最需要立刻核查的信号，页面顶部会拉红条，并可选发告警邮件。可信来源按**事件发生时间点**判定——动态 IP 变更后旧地址只在它当时生效的时间段内可信，不会因为 IP 换了就把历史合法登录追溯成恶意。

## 🚀 快速开始

需要 Python 3.9+ 与 pip，程序以 root 运行（要写 `/etc/fail2ban/jail.d/`）。

```bash
sudo mkdir -p /opt/dynamic-ip-monitor && cd /opt/dynamic-ip-monitor
git clone https://github.com/lfdfxl/Dynamic-IP-Monitoring.git .
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt
```

一键部署（systemd 守护 / crontab 定时 / 预览 / 卸载）：

```bash
sudo bash deploy/install.sh          # 默认，systemd
sudo bash deploy/install.sh --lite   # crontab 定时 + Web 按需启动
bash deploy/install.sh --dry-run     # 只预览，不改系统
sudo bash deploy/uninstall.sh        # 卸载，保留数据
```

脚本会建虚拟环境、装依赖、初始化数据库并启用服务；重复执行不会丢 `data/` 里的配置和密钥。systemd 与 crontab 两种调度互斥，脚本自动停掉另一种。

打开配置页需要在**自己电脑**上建一条 SSH 隧道：

```bash
ssh -p <SSH端口> -L 50053:127.0.0.1:50053 root@<服务器地址>
```

浏览器访问 `http://127.0.0.1:50053`。启动脚本也会打印这条命令。systemd 方式用 `journalctl -u dynamic-ip-monitor -f` 看日志；轻量模式用 `tail -f /opt/dynamic-ip-monitor/data/cron.log`，配置时执行 `/opt/dynamic-ip-monitor/web.sh`。

## ⚙️ 配置指引

1. 打开页面创建管理员账号（至少 8 位）。建议先勾「模拟模式」观察解析结果，确认无误再取消。
2. 「监测 → 托管平台账号」添加要用到的平台；必填字段见页面底部「平台说明与凭据填写参考」。
3. 「监测 → 监测目标」添加域名。DNS 查询填域名与记录类型（必要时指定 DNS 服务器）；平台 API 选账号并填区域。同一域名可分别建 A 与 AAAA 两条。监测间隔在页面右上调整。
4. 「系统设置」填写固定 IP 白名单与邮件信息；选服务商会自动带出 SMTP 参数，授权码填邮箱生成的那串而非登录密码。
5. 「安全监测」页底部按需开启监测与告警邮件（**告警默认关闭**），可设置可信网段、日志路径与发送频率。

### fail2ban

确认 SSH jail 已启用（`fail2ban-client status`，默认名 `sshd`）。程序生成的 `/etc/fail2ban/jail.d/zz-dynamic-ip.local` 会自动保留 `127.0.0.1/8` 与 `::1/128`。jail.d 下**文件名靠后的覆盖靠前的**，默认用 `zz-` 前缀就是为了避免被 `sshd.local` 之类盖掉；改名后被盖会写 WARNING。

系统设置里有折叠的端口探测面板，列出 sshd 实际端口、fail2ban 默认端口与生效端口。「SSH 端口」只决定 fail2ban 封禁哪个端口，不改变 sshd 监听端口，一般留空。

### IPv6 白名单方式

| 方式 | 写进 `ignoreip` 的内容 |
| --- | --- |
| 精确地址 | 监测到的 IPv6 原样写入（`/128`），只放行这一台 |
| 监测地址 + 掩码 | 按掩码截断成网段，默认 `/64`，同前缀一起放行 |
| 公网探测地址 + 掩码 | 请求 IPv6 回显服务取本机出口地址再截断 |

掩码默认 64，运营商按 `/56`、`/60` 分配时改对应值；填得比实际分配短会放行更多地址。「公网探测」仅当程序与设备同网才有意义，跑在云服务器上探测到的是服务器自己，别选它；探测失败会退回监测地址并记 WARNING。

## 🛡️ 安全监测详解

数据落在 `data/monitor.db` 的 `login_events` 表（上限 50000 条，超出裁旧）与 `ip_history` 表（IP 生效历史，不裁剪）。管理后台同秒多次登录各自入库，SSH / fail2ban 的重复日志按唯一索引去重。

**IP 生效记录**：`ip_history` 保存每条地址的用途（监测目标动态 IP / 服务器自身公网 IP）、对象、生效时间与失效时间，区间按左闭右开 `[effective_from, effective_to)` 记录，失效时间为空表示当前生效。目标每次监测到 IP 变化且白名单写入成功后记录新区间并关闭旧区间；服务器公网 IP 在安全监测开启时每轮通过外网回显服务探测入库（优先用系统设置里的检测地址，不可用时自动尝试其它内置回显服务；首次探测的生效起点按库里该 IP 的最早记录估算）。目标停用或删除时自动关闭未失效区间；解析为空或探测失败不会清空既有记录。升级时会从历史「IP 变化」日志与目标当前状态自动回填一次。

**采集**：每轮监测或点「立即采集」时增量读取。SSH 识别 `Accepted` / `Failed`（兼容 syslog 无年份与 ISO 时间戳、跨年归属）；fail2ban 只记 `Ban`，忽略 `Unban`；后台登录直接记一条。游标按 `dev:ino` 与文件头指纹识别轮转（含 `copytruncate`），2MB 积压只取末尾，未写完的半行留到下一轮；路径配错或权限不足会给警告而非静默漏采。日志路径可在页底「高级」里改，留空自动探测。

**可信来源** = 自定义网段 + 固定 IP + 当前 fail2ban 白名单地址 + 回环地址（`127.0.0.0/8`、`::1/128` 始终可信），再加上**按事件时间点命中的 `ip_history` 生效区间**（曾经属于本机的动态目标 IP、服务器公网 IP）。网段支持空格 / 逗号 / 分号 / 换行分隔，`::ffff:x.x.x.x` 会先归一化为 IPv4 再判断。可信来源的成功登录判正常（不再因登录前失败次数升为恶意），失败仍记异常但不触发恶意阈值；升级后与区间变化时会对相关历史事件按新规则重算（例如旧动态 IP 的误判会被修正回正常）。

**页面**：快捷近 1 天 / 7 天 / 30 天 / 90 天，自定义起止日期（含首尾最长 366 天，未来日期夹到当天）；概览卡显示登录行为总数及正常/异常/恶意的成功、失败次数与占比，「登录行为构成」矩阵进一步拆出各级别的封禁次数、级别内成功/失败占比和占全部登录比例（封禁单列、不计入登录行为）；再有按天堆叠柱图、24 格小时热力、Top 10 来源 IP 与被尝试用户名、可筛选分页的明细表、以及「IP 生效记录」表（地址、用途、对象、生效时间、失效时间与状态）。明细筛选与翻页会定位到明细区块，不再跳回页顶。服务器公网 IP 变化会记入运行日志。CSV 带 BOM，以 `= + - @`、制表符或换行开头的值会加前缀 `'`，防公式注入。

**告警邮件**：默认关闭，需主动勾选并保存，复用「系统设置」的 SMTP。频率可选立即 / 10 分钟 / 30 分钟 / 每小时合并。只通知异常或恶意的**成功**登录，普通失败与封禁只在页面展示；已通知不重复发，发送失败不推进进度、隔天也照常补发；首次导入超过 24 小时的历史只归档不发信。进程内互斥锁 + 文件锁协同，并发触发也只发一封。「立即采集」把发信检查放到后台线程，SMTP 超时不会卡住页面。

## 📊 运行日志分析

「运行日志」页顶部的分析基于日志表，不额外落盘：范围内日志数与 ERROR/WARNING 计数、IP 变化次数；按级别堆叠的日趋势柱图（「全部」范围只画最近 90 天）；24 小时热力；把目标名 / IP / 数字替换成占位符后的同类事件聚类。明细按级别 / 关键字 / 时间筛选，每页 50 条，条件一路带到分页与导出。日志上限 10000 条，超出裁旧。

## 🔒 数据安全

管理员密码用 PBKDF2-HMAC-SHA256 加盐哈希。配置项（授权码、Token 等）用 Fernet 加密后写入 `data/monitor.db`，密钥 `data/secret.key` 与会话密钥 `data/web_secret.key` 均为随机生成、权限 600。敏感字段不回显，留空即保留原值。

备份请连同 `data/` 一起带上，密钥丢失则其中配置无法解密。Web 服务固定绑定 `127.0.0.1`，**不要改成 `0.0.0.0`**。

## ✅ 测试

```bash
.venv/bin/python tests/test_all.py      # 17 组用例，多线程并发，独立库隔离
python scripts/check_privacy.py         # 上传前的隐私与敏感信息检测
```

覆盖加密、数据库与旧配置迁移、DNS 解析、签名、10 个平台适配器、邮件、白名单、IPv6 探测、设置项元数据、Web 流程、监测逻辑、日志上限与分析，以及安全监测的采集、判定、告警频率、IP 生效历史与页面路由。

## ⚠️ 注意

- DNS 更新有延迟，只能在解析到新 IP 后才更新白名单
- fail2ban-client 找不到时会写配置但无法 reload，日志会有 WARNING
- 固定 IP 白名单填错可能导致合法 IP 被封
- 平台 API 的 Token 只读权限即可，程序不会修改解析记录
- 安全监测默认采集但不发告警邮件；可信网段过宽会漏报、过窄会误报，按实际网络调整

## 📁 目录

```
app/                  源码：解析、白名单、邮件、监测、加密、数据库、Web、安全监测
app/dns_providers/    托管平台适配器与请求签名
app/templates/        页面模板
docs/                 文档示意图（SVG）
deploy/               部署与卸载脚本
scripts/              隐私检测脚本
tests/                多线程全量测试
data/                 运行时生成的数据库和密钥
```

## 📄 协议

[GPL-3.0](LICENSE)
