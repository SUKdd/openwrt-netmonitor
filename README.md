# net_monitor · beta1.0 初版

只到「IP + 端口 + 流量」：读 DHCP 租约、`ip neigh`、`/proc/net/nf_conntrack`，
活动类型按硬编码 IP 段与端口猜测，没有域名信息。

对比与升级说明见 `main` 分支的 README 与 CHANGELOG。
