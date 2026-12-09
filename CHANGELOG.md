# 变更记录

## beta1.1 — 站点可见

- **新增站点识别**：读 dnsmasq 查询日志，按 `qid` 把「query 域名 from 客户端」与「reply 域名 is IP」配对，
  得到两张表：客户端 → 域名、IP → 域名。设备列表新增「近期站点」，详情面板列域名与查询次数
- **远端标注域名**：conntrack 的目的 IP 用上面第二张表反查，详情里显示成 `www.bilibili.com  123.234.3.167:443`
- **IPv6 归并**：`ip -6 neigh` 取 MAC，与 IPv4 租约的 MAC 对齐，同一台设备的 v6 流量并入同一行
  （beta1.0 只统计 `192.168.31.x`，IPv6 连接全部丢失）
- **域名分类**：按后缀识别 B 站、腾讯、字节、阿里、京东、百度、Google、Apple、Microsoft、Steam、GitHub、
  小米、华为、网易、快手、知乎、小红书；识别不到才回落到端口/网段规则
- **新增命令**
  - `--json` 结构化输出，便于接其它脚本
  - `--check` 自检：各数据源行数、解析到几台设备、几台有站点
  - `--setup-dnslog` / `--rollback-dnslog` 开关路由器 DNS 查询日志，带备份
- **配置外置**：SSH 路径、密钥、路由器地址、日志路径、网段都可用环境变量覆盖
- **界面**：列改为 设备 / IP / 状态 / 连接 / 流量 / 近期站点 / 主要活动；MAC 移入详情面板；
  状态栏显示 DNS 日志是否可用
- **健壮性**：单次 SSH 取全部数据源，分区标记解析，缺少任一数据源不中断；日志与查询域名过滤
  `.arpa` / `.local` / `.lan` / `wpad`

## beta1.0 — 初版

- 读取 DHCP 租约、`ip neigh`、`/proc/net/nf_conntrack`
- 设备列表：主机名、IP、MAC、在线状态、连接数、流量、主要活动、Top 远端
- 活动类型按硬编码 IP 段与端口猜测（Steam、腾讯 CDN、Azure、Akamai）
- 单文件 tkinter GUI，3 秒刷新，`--once` 文本输出
