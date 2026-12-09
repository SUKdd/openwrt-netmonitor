# 软路由 · 设备与站点监视器

局域网设备活动观察工具。从 OpenWrt 软路由读取租约、邻居表、conntrack 与 dnsmasq 查询日志，
按设备聚合成「谁在线、用了多少流量、最近访问了哪些站点、连到哪个远端」。

单文件 Python，无第三方依赖，GUI 用标准库 tkinter。

## 版本

| 分支 | 说明 |
|---|---|
| `main` | 与 `beta1.1` 同步 |
| `beta1.1` | 当前版本：增加站点识别、IPv6 归并、域名分类、JSON 输出、自检与 DNS 日志开关 |
| `beta1.0` | 初版：只到「IP + 端口 + 流量」，站点靠硬编码 IP 段猜 |

## 能力

- 设备清单：DHCP 租约 + IPv4/IPv6 邻居表 + conntrack 来源地址合并
- 流量与连接数：按 conntrack 的 `bytes=` 累加，按设备排序
- **站点识别（beta1.1）**：读 dnsmasq 查询日志，把「客户端 → 域名」与「域名 → 解析 IP」两张表拼起来，
  于是每个设备的连接能标出域名；IPv6 连接通过邻居表的 MAC 归并回同一台设备
- 域名分类：B 站、腾讯、字节、阿里、京东、百度、Google、Apple、Microsoft、Steam、GitHub、小米、华为、网易、快手、知乎、小红书
- 三种输出：GUI 实时刷新 / `--once` 文本 / `--json` 结构化

## 数据源

在路由器上执行一条组合命令，一次 SSH 取全：

```
/tmp/dhcp.leases                              # 租约（IP、MAC、主机名）
ip neigh / ip -6 neigh                        # 邻居状态、MAC
/proc/net/nf_conntrack                        # 连接、目的地址、端口、字节数
/var/run/dnsmasq/dnsmasq.log                  # DNS 查询与应答（tail 400 KB）
```

## 用法

```bash
python net_monitor.py                 # GUI
python net_monitor.py --once          # 抓一次，文本
python net_monitor.py --json          # 抓一次，JSON
python net_monitor.py --check         # 自检：SSH、各数据源行数、解析到几台设备
python net_monitor.py --setup-dnslog  # 在路由器上开启 DNS 查询日志
python net_monitor.py --rollback-dnslog
```

连接参数走环境变量，默认值对应本机环境：

| 变量 | 默认 |
|---|---|
| `NETMON_SSH` | `C:\Windows\System32\OpenSSH\ssh.exe` |
| `NETMON_KEY` | `H:\VM\OpenWrt\id_openwrt` |
| `NETMON_HOST` | `192.168.31.254` |
| `NETMON_USER` | `root` |
| `NETMON_DNSLOG` | `/var/run/dnsmasq/dnsmasq.log` |
| `NETMON_LAN4` | `192.168.31.` |

## DNS 日志：为什么需要它

conntrack 只能给出目的 IP，没有域名。域名只能从 DNS 侧拿：

- `/etc/dnsmasq.conf` 里默认是 `log-facility=/dev/null`，查询不入日志
- 改为 `/var/run/dnsmasq/dnsmasq.log`（tmpfs，重启即清空，不写闪存）
- 同时 `uci set dhcp.@dnsmasq[0].logqueries=1`，`log-queries=extra` 才会把客户端 IP 和应答 IP 一并写出来
- dnsmasq 跑在 ujail 里，`/tmp` 不可写，所以日志必须放 `/var/run/dnsmasq/` 这类 jail 内可写目录

`--setup-dnslog` 做的就是这三步，会先备份 `/etc/dnsmasq.conf` 到 `/etc/dnsmasq.conf.bak-netmon`；
`--rollback-dnslog` 用它还原并重启 dnsmasq。

注意：dnsmasq 重启会让局域网 DNS 中断约 1-2 秒。

## 限制

- 站点来自 DNS 查询，客户端用 DoH/DoT 时会漏（这类连接只显示 IP）
- 只用 CDN 域名时看到的是一串 `*.bilicdn1.com`，不是「B 站」这种语义；分类表按后缀兜底
- 日志窗口只有最近 400 KB，所以站点是「近期」而不是「全天」
- conntrack 的 `bytes=` 是连接累计值，长期连接会重复计入，流量是量级参考

## 隐私

工具只读取路由器本地的连接元数据与 DNS 查询记录，不上报、不外传，无任何网络出站（除 SSH 到自己的路由器）。
