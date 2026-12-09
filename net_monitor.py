#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
软路由 · 设备与站点监视器  beta1.1
数据源：OpenWrt (192.168.31.254) 的 DHCP 租约 / 邻居表 / conntrack / dnsmasq 查询日志
用法：
  python net_monitor.py                # GUI
  python net_monitor.py --once         # 抓一次，文本输出
  python net_monitor.py --json         # 抓一次，输出 JSON
  python net_monitor.py --setup-dnslog # 在路由器上开启 DNS 查询日志（可回滚）
  python net_monitor.py --check        # 自检：SSH、租约、conntrack、DNS 日志
"""
import argparse
import json
import os
import re
import subprocess
import sys
import time
from collections import Counter, defaultdict

SSH = os.environ.get("NETMON_SSH", r"C:\Windows\System32\OpenSSH\ssh.exe")
KEY = os.environ.get("NETMON_KEY", r"H:\VM\OpenWrt\id_openwrt")
HOST = os.environ.get("NETMON_HOST", "192.168.31.254")
USER = os.environ.get("NETMON_USER", "root")
DNS_LOG = os.environ.get("NETMON_DNSLOG", "/var/run/dnsmasq/dnsmasq.log")
LAN4 = os.environ.get("NETMON_LAN4", "192.168.31.")
DNS_TAIL = 400 * 1024
CREATE_NO_WINDOW = 0x08000000

REMOTE = (
    "echo __LEASE__; cat /tmp/dhcp.leases 2>/dev/null; "
    "echo __NEIGH__; ip neigh 2>/dev/null; "
    "echo __NEIGH6__; ip -6 neigh 2>/dev/null; "
    "echo __CT__; cat /proc/net/nf_conntrack 2>/dev/null; "
    "echo __DNS__; tail -c %d %s 2>/dev/null" % (DNS_TAIL, DNS_LOG)
)

# ---------------- SSH ----------------

def run_ssh(cmd=REMOTE, timeout=15):
    args = [
        SSH, "-i", KEY,
        "-o", "BatchMode=yes",
        "-o", "StrictHostKeyChecking=accept-new",
        "-o", "ConnectTimeout=6",
        "%s@%s" % (USER, HOST),
        cmd,
    ]
    p = subprocess.run(args, capture_output=True, text=True, encoding="utf-8",
                       errors="replace", timeout=timeout,
                       creationflags=CREATE_NO_WINDOW if os.name == "nt" else 0)
    if p.returncode != 0:
        raise RuntimeError((p.stderr or p.stdout or "ssh failed").strip()[:300])
    return p.stdout

# ---------------- 解析 ----------------

def parse_leases(text):
    leases = {}
    for line in text.splitlines():
        parts = line.split()
        if len(parts) >= 5 and re.match(r"^\d+\.\d+\.\d+\.\d+$", parts[2]):
            mac, ip, host = parts[1].lower(), parts[2], parts[3]
            leases[ip] = {"mac": mac, "host": "" if host == "*" else host}
    return leases


def parse_neigh4(text):
    neigh = {}
    for line in text.splitlines():
        m = re.match(r"^(%s\d+)\s+dev\s+\S+\s+lladdr\s+(\S+)\s+(\S+)" % re.escape(LAN4), line)
        if m:
            neigh[m.group(1)] = {"mac": m.group(2).lower(), "state": m.group(3)}
            continue
        m = re.match(r"^(%s\d+)\s+dev\s+\S+\s+(FAILED|INCOMPLETE)" % re.escape(LAN4), line)
        if m:
            neigh[m.group(1)] = {"mac": "", "state": m.group(2)}
    return neigh


def parse_neigh6(text):
    out = {}
    for line in text.splitlines():
        m = re.match(r"^([0-9a-fA-F:]{6,})\s+dev\s+\S+\s+lladdr\s+(\S+)\s+(\S+)", line)
        if not m:
            continue
        addr, mac, state = m.group(1).lower(), m.group(2).lower(), m.group(3)
        if addr.startswith("fe80"):
            continue
        out[addr] = {"mac": mac, "state": state}
    return out


DNS_QUERY = re.compile(r"(\d+)\s+([0-9a-fA-F.:]+)/\d+\s+query\[[A-Z0-9]+\]\s+(\S+)\s+from\s+(\S+)")
DNS_REPLY = re.compile(r"(\d+)\s+([0-9a-fA-F.:]+)/\d+\s+(?:reply|cached)\s+(\S+)\s+is\s+(?!<CNAME>)(\S+)")


def parse_dnslog(text):
    """返回 (client -> Counter(域名), ip -> 域名)"""
    client_dom = defaultdict(Counter)
    ip2name = {}
    qid_name = {}
    for line in text.splitlines():
        m = DNS_QUERY.search(line)
        if m:
            qid = m.group(1)
            client = m.group(2).split("/")[0]
            name = m.group(3)
            if name.endswith((".arpa", ".local", ".lan")) or name in ("wpad", "localhost"):
                continue
            qid_name[qid] = name
            client_dom[client][name] += 1
            continue
        m = DNS_REPLY.search(line)
        if m:
            qid, ip = m.group(1), m.group(4)
            name = qid_name.get(qid) or m.group(3)
            if ip.startswith("<") or not ip:
                continue
            if ip not in ip2name:
                ip2name[ip] = name
    return client_dom, ip2name


CAT_RULES = [
    (("bilibili", "hdslb", "bilivideo", "biliapi"), "B 站"),
    (("qq.com", "gtimg", "qpic", "tencent", "weixin", "qlogo", "myqcloud"), "腾讯/微信"),
    (("bytedance", "douyin", "byteimg", "snssdk", "toutiao", "ixigua"), "字节/抖音"),
    (("alicdn", "taobao", "tmall", "aliyun", "alipay", "aliyuncs"), "阿里/淘宝"),
    (("jd.com", "360buy", "jdcloud"), "京东"),
    (("baidu", "bdstatic", "bdimg"), "百度"),
    (("google", "gstatic", "googleapis", "youtube", "ggpht", "googlevideo"), "Google/YouTube"),
    (("apple", "icloud", "mzstatic", "cdn-apple"), "Apple"),
    (("microsoft", "windowsupdate", "msftconnecttest", "live.com", "office", "azure", "msedge"), "Microsoft"),
    (("steam", "valve", "steamcontent", "akamai"), "Steam/CDN"),
    (("github", "githubusercontent", "ghcr"), "GitHub"),
    (("cloudflare", "cf-"), "Cloudflare"),
    (("xiaomi", "mi.com", "miui"), "小米"),
    (("huawei", "hicloud", "dbank"), "华为"),
    (("netease", "126.net", "127.net", "163.com"), "网易"),
    (("kuaishou", "gifshow"), "快手"),
    (("zhihu", "zhimg"), "知乎"),
    (("xiaohongshu", "xhscdn"), "小红书"),
]


def classify(domain, dst, dport):
    d = (domain or "").lower()
    for keys, label in CAT_RULES:
        for k in keys:
            if k in d:
                return label
    if dport == "53":
        return "DNS"
    if dst.startswith(LAN4):
        return "局域网"
    if dst.startswith(("52.", "20.", "150.171.", "159.27.", "4.230.")):
        return "Microsoft/Azure"
    if dport in ("40060", "40064", "5438", "26313", "27015", "27016", "27017", "441"):
        return "游戏/语音"
    if dport == "443":
        return "HTTPS"
    if dport == "80":
        return "HTTP"
    if ":" in dst:
        return "IPv6"
    return "其他"

# ---------------- 采集 ----------------

def split_sections(raw):
    sec = {}
    marks = ["__LEASE__", "__NEIGH__", "__NEIGH6__", "__CT__", "__DNS__"]
    idx = []
    for i, m in enumerate(marks):
        p = raw.find(m)
        idx.append((p, m))
    for i, (p, m) in enumerate(idx):
        if p < 0:
            sec[m] = ""
            continue
        end = idx[i + 1][0] if i + 1 < len(idx) and idx[i + 1][0] > p else len(raw)
        sec[m] = raw[p + len(m):end]
    return sec


def parse_ct(text, v6map, leases):
    """按源地址聚合，v6 归并到同一台设备（按 MAC 匹配 IPv4 租约）"""
    mac2ip4 = {v["mac"]: ip for ip, v in leases.items() if v.get("mac")}
    dev = defaultdict(lambda: {
        "conn": 0, "bytes": 0, "remotes": Counter(), "remote_bytes": Counter(),
        "ports": Counter(), "cats": Counter(),
    })
    for line in text.splitlines():
        parts = line.split()
        src = dst = dport = None
        by = 0
        for p in parts:
            if p.startswith("src=") and src is None:
                src = p[4:]
            elif p.startswith("dst=") and src and dst is None:
                dst = p[4:]
            elif p.startswith("dport=") and src and dport is None:
                dport = p[6:]
            elif p.startswith("bytes="):
                try:
                    by = int(p[6:])
                except ValueError:
                    by = 0
        if not src or not dst:
            continue
        key_ip = None
        if src.startswith(LAN4):
            key_ip = src
        elif src in v6map:
            mac = v6map[src]["mac"]
            key_ip = mac2ip4.get(mac)
        if not key_ip:
            continue
        d = dev[key_ip]
        d["conn"] += 1
        d["bytes"] += by
        rk = "%s|%s" % (dst, dport or "-")
        d["remotes"][rk] += 1
        d["remote_bytes"][rk] += by
        if dport:
            d["ports"][dport] += 1
    return dev


def collect():
    raw = run_ssh()
    sec = split_sections(raw)
    leases = parse_leases(sec["__LEASE__"])
    neigh = parse_neigh4(sec["__NEIGH__"])
    neigh6 = parse_neigh6(sec["__NEIGH6__"])
    ct_raw = sec["__CT__"]
    dns_raw = sec["__DNS__"]

    client_dom, ip2name = parse_dnslog(dns_raw) if dns_raw.strip() else (defaultdict(Counter), {})
    ct = parse_ct(ct_raw, neigh6, leases)

    ips = set(leases) | set(neigh) | set(ct)
    ips.discard(HOST)
    ips.discard(LAN4 + "1")

    mac2ip4 = {v["mac"]: ip for ip, v in leases.items() if v.get("mac")}
    devices = []
    for ip in ips:
        d = ct.get(ip, {})
        mac = (leases.get(ip, {}).get("mac") or neigh.get(ip, {}).get("mac") or "")
        host = leases.get(ip, {}).get("host", "")
        st = neigh.get(ip, {}).get("state", "")
        if st in ("REACHABLE", "DELAY", "PROBE", "STALE") or d.get("conn", 0) > 0:
            online = "在线"
        elif st in ("FAILED", "INCOMPLETE"):
            online = "离线/睡眠"
        else:
            online = "离线/睡眠"

        # 站点：DNS 日志里以该 IP 或同一 MAC 的 v6 地址发起的查询
        sites = Counter(client_dom.get(ip, {}))
        for v6, info in neigh6.items():
            if info["mac"] and info["mac"] == mac:
                sites.update(client_dom.get(v6, {}))

        # 远端：把 IP 换回域名
        remotes = []
        for rk, cnt in d.get("remotes", Counter()).items():
            dst, _, dp = rk.rpartition("|")
            name = ip2name.get(dst, "")
            cat = classify(name, dst, dp)
            remotes.append({
                "dst": dst, "port": dp, "domain": name, "cat": cat,
                "conn": cnt, "bytes": d["remote_bytes"][rk],
            })
        remotes.sort(key=lambda x: (x["bytes"], x["conn"]), reverse=True)

        if sites:
            act = "、".join(k for k, _ in sites.most_common(2))
            top = sites.most_common(1)[0][0]
        elif remotes:
            act = remotes[0]["cat"]
            top = remotes[0]["domain"] or remotes[0]["dst"]
        else:
            act, top = "空闲", ""

        devices.append({
            "ip": ip, "mac": mac, "host": host, "online": online,
            "conn": d.get("conn", 0), "bytes": d.get("bytes", 0),
            "sites": sites, "remotes": remotes,
            "act": act, "top": top,
        })

    devices.sort(key=lambda x: (x["bytes"], len(x["sites"])), reverse=True)
    return devices, {"dns_log": bool(dns_raw.strip()), "devices": len(devices)}


def fmt_bytes(n):
    if n >= 1024 ** 3:
        return "%.2f GB" % (n / 1024 ** 3)
    if n >= 1024 ** 2:
        return "%.1f MB" % (n / 1024 ** 2)
    if n >= 1024:
        return "%.0f KB" % (n / 1024)
    return "%d B" % n

# ---------------- 输出 ----------------

def print_once(as_json=False):
    devices, meta = collect()
    if as_json:
        out = []
        for x in devices:
            out.append({
                "ip": x["ip"], "mac": x["mac"], "host": x["host"], "online": x["online"],
                "conn": x["conn"], "bytes": x["bytes"],
                "sites": [[k, v] for k, v in x["sites"].most_common(20)],
                "remotes": x["remotes"][:20],
            })
        print(json.dumps({"meta": meta, "devices": out}, ensure_ascii=False, indent=1))
        return
    print("%-18s %-15s %-8s %5s %9s  %-24s %s" % ("设备", "IP", "状态", "连接", "流量", "近期站点", "主要活动"))
    print("-" * 120)
    for x in devices:
        name = (x["host"] or "未知设备")[:16]
        sites = ", ".join(k for k, _ in x["sites"].most_common(2)) or "—"
        print("%-18s %-15s %-8s %5d %9s  %-24s %s" % (
            name, x["ip"], x["online"], x["conn"], fmt_bytes(x["bytes"]),
            sites[:24], x["act"]))
    print("\n共 %d 台设备；DNS 日志 %s；数据源 %s" % (
        len(devices), "已读取" if meta["dns_log"] else "不可用", HOST))

# ---------------- 路由器侧配置 ----------------

SETUP_CMDS = (
    "cp -n /etc/dnsmasq.conf /etc/dnsmasq.conf.bak-netmon 2>/dev/null; "
    "sed -i 's#^log-facility=.*#log-facility=%s#' /etc/dnsmasq.conf; "
    "grep -q '^log-facility' /etc/dnsmasq.conf || echo 'log-facility=%s' >> /etc/dnsmasq.conf; "
    "uci set dhcp.@dnsmasq[0].logqueries='1'; uci commit dhcp; "
    "/etc/init.d/dnsmasq restart >/dev/null 2>&1; sleep 2; "
    "ls -l %s 2>/dev/null && echo SETUP_OK || echo SETUP_FAIL"
) % (DNS_LOG, DNS_LOG, DNS_LOG)

ROLLBACK_CMDS = (
    "[ -f /etc/dnsmasq.conf.bak-netmon ] && cp /etc/dnsmasq.conf.bak-netmon /etc/dnsmasq.conf; "
    "uci delete dhcp.@dnsmasq[0].logqueries 2>/dev/null; uci commit dhcp; "
    "/etc/init.d/dnsmasq restart >/dev/null 2>&1; sleep 2; echo ROLLBACK_DONE"
)


def setup_dnslog(rollback=False):
    print("在 %s 上%s DNS 查询日志…" % (HOST, "回滚" if rollback else "开启"))
    print(run_ssh(ROLLBACK_CMDS if rollback else SETUP_CMDS, timeout=30))


def check():
    print("SSH …")
    out = run_ssh("echo __LEASE__; wc -l < /tmp/dhcp.leases; echo __NEIGH__; "
                  "ip neigh | wc -l; echo __NEIGH6__; ip -6 neigh | wc -l; "
                  "echo __CT__; wc -l < /proc/net/nf_conntrack; "
                  "echo __DNS__; ls -l %s 2>/dev/null | awk '{print $5}'" % DNS_LOG, timeout=20)
    sec = split_sections(out)
    print("  租约 %s 行 / IPv4 邻居 %s / IPv6 邻居 %s / conntrack %s 行 / DNS 日志 %s 字节"
          % tuple(s.strip() or "0" for s in (sec["__LEASE__"], sec["__NEIGH__"],
                                            sec["__NEIGH6__"], sec["__CT__"], sec["__DNS__"])))
    if not sec["__DNS__"].strip():
        print("  DNS 日志为空：先运行 --setup-dnslog")
    devices, meta = collect()
    print("  解析到 %d 台设备，其中 %d 台有站点记录"
          % (len(devices), sum(1 for d in devices if d["sites"])))
    for d in devices[:5]:
        print("   %-15s %-8s %8s  %s" % (d["ip"], d["online"], fmt_bytes(d["bytes"]),
                                         ", ".join(k for k, _ in d["sites"].most_common(3)) or "—"))

# ---------------- GUI ----------------

def run_gui(interval=3.0):
    import tkinter as tk
    from tkinter import ttk
    import threading

    root = tk.Tk()
    root.title("软路由 · 设备与站点监视器 beta1.1")
    root.geometry("1240x680")
    root.minsize(1000, 540)
    root.configure(bg="#f6f8fb")

    style = ttk.Style()
    try:
        style.theme_use("clam")
    except tk.TclError:
        pass
    style.configure("Treeview", font=("Microsoft YaHei UI", 9), rowheight=26)
    style.configure("Treeview.Heading", font=("Microsoft YaHei UI", 9, "bold"))
    style.configure("TButton", font=("Microsoft YaHei UI", 9))
    style.configure("TLabel", background="#f6f8fb", font=("Microsoft YaHei UI", 9))

    top = tk.Frame(root, bg="#f6f8fb")
    top.pack(fill="x", padx=12, pady=(10, 4))
    tk.Label(top, text="设备实时活动", font=("Microsoft YaHei UI", 14, "bold"),
             fg="#16324f", bg="#f6f8fb").pack(side="left")
    tk.Label(top, text="数据源 %s · 每 %.0f 秒刷新 · 站点来自 DNS 查询日志" % (HOST, interval),
             font=("Microsoft YaHei UI", 9), fg="#5b6b7c", bg="#f6f8fb").pack(side="left", padx=(12, 0), pady=(4, 0))

    body = tk.Frame(root, bg="#f6f8fb")
    body.pack(fill="both", expand=True, padx=12, pady=4)

    cols = ("host", "ip", "online", "conn", "bytes", "sites", "act")
    heads = {"host": "设备", "ip": "IP", "online": "状态", "conn": "连接",
             "bytes": "流量", "sites": "近期站点", "act": "主要活动"}
    widths = {"host": 170, "ip": 130, "online": 90, "conn": 60, "bytes": 90, "sites": 380, "act": 150}
    tree = ttk.Treeview(body, columns=cols, show="headings", height=15)
    for c in cols:
        tree.heading(c, text=heads[c])
        tree.column(c, width=widths[c], anchor="w" if c in ("host", "ip", "sites", "act") else "center")
    tree.tag_configure("online", foreground="#123c2b")
    tree.tag_configure("offline", foreground="#8a97a5")
    vsb = ttk.Scrollbar(body, orient="vertical", command=tree.yview)
    tree.configure(yscrollcommand=vsb.set)
    tree.pack(side="left", fill="both", expand=True)
    vsb.pack(side="left", fill="y")

    detail = tk.Text(root, height=11, font=("Consolas", 9), bg="#0f1b2a", fg="#dbe7f3",
                     insertbackground="#dbe7f3", relief="flat", padx=10, pady=8)
    detail.pack(fill="x", padx=12, pady=(4, 4))
    detail.insert("end", "选中设备查看站点与远端连接。\n")
    detail.configure(state="disabled")

    bottom = tk.Frame(root, bg="#f6f8fb")
    bottom.pack(fill="x", padx=12, pady=(2, 10))
    status = tk.Label(bottom, text="准备中…", font=("Microsoft YaHei UI", 9), fg="#5b6b7c", bg="#f6f8fb")
    status.pack(side="left")
    pb = ttk.Progressbar(bottom, mode="indeterminate", length=140)
    pb.pack(side="left", padx=10)
    auto = tk.BooleanVar(value=True)
    tk.Checkbutton(bottom, text="自动刷新", variable=auto, bg="#f6f8fb",
                   font=("Microsoft YaHei UI", 9), activebackground="#f6f8fb").pack(side="right", padx=(8, 0))
    ttk.Button(bottom, text="立即刷新", command=lambda: refresh(True)).pack(side="right")

    state = {"busy": False, "data": [], "meta": {}}

    def update_detail(_=None):
        sel = tree.selection()
        detail.configure(state="normal")
        detail.delete("1.0", "end")
        x = next((d for d in state["data"] if d["ip"] == sel[0]), None) if sel else None
        if not x:
            detail.insert("end", "选中设备查看站点与远端连接。\n")
        else:
            detail.insert("end", "%s  %s  %s  连接 %d  流量 %s\n" % (
                x["host"] or "未知设备", x["ip"], x["online"], x["conn"], fmt_bytes(x["bytes"])))
            if x["sites"]:
                detail.insert("end", "\n近期访问域名（DNS 查询次数）：\n")
                for name, cnt in x["sites"].most_common(12):
                    detail.insert("end", "  %-46s %3d 次\n" % (name[:44], cnt))
            detail.insert("end", "\n远端连接（Top 12，按流量）：\n")
            for r in x["remotes"][:12]:
                detail.insert("end", "  %-26s %-40s :%-5s %s\n" % (
                    r["domain"] or "-", r["dst"], r["port"], fmt_bytes(r["bytes"])))
        detail.configure(state="disabled")

    def update_ui(devices, meta, err=None):
        state["busy"] = False
        pb.stop()
        if err:
            status.configure(text="刷新失败：%s" % err, fg="#b42318")
        else:
            state["data"], state["meta"] = devices, meta
            tree.delete(*tree.get_children())
            for x in devices:
                tag = "online" if x["online"] == "在线" else "offline"
                tree.insert("", "end", iid=x["ip"], values=(
                    x["host"] or "未知设备", x["ip"], x["online"], x["conn"],
                    fmt_bytes(x["bytes"]),
                    ", ".join(k for k, _ in x["sites"].most_common(3)) or "—",
                    x["act"]), tags=(tag,))
            note = "DNS 日志已读取" if meta.get("dns_log") else "DNS 日志不可用（--setup-dnslog）"
            status.configure(text="最后刷新 %s · %d 台设备 · %s" % (
                time.strftime("%H:%M:%S"), len(devices), note), fg="#5b6b7c")
            update_detail()
        if auto.get():
            root.after(int(interval * 1000), refresh)

    def refresh(manual=False):
        if state["busy"]:
            return
        state["busy"] = True
        pb.start(12)
        status.configure(text="正在读取软路由…", fg="#5b6b7c")

        def worker():
            try:
                data, meta = collect()
                err = None
            except Exception as e:
                data, meta, err = None, {}, str(e)
            root.after(0, lambda: update_ui(data, meta, err))

        threading.Thread(target=worker, daemon=True).start()

    tree.bind("<<TreeviewSelect>>", update_detail)
    root.after(100, refresh)
    root.mainloop()


def main():
    ap = argparse.ArgumentParser(description="软路由设备与站点监视器")
    ap.add_argument("--once", action="store_true", help="抓一次并打印文本")
    ap.add_argument("--json", action="store_true", help="抓一次并输出 JSON")
    ap.add_argument("--check", action="store_true", help="自检数据源")
    ap.add_argument("--setup-dnslog", action="store_true", help="在路由器上开启 DNS 查询日志")
    ap.add_argument("--rollback-dnslog", action="store_true", help="回滚 DNS 查询日志配置")
    ap.add_argument("--interval", type=float, default=3.0, help="GUI 刷新间隔（秒）")
    a = ap.parse_args()
    if a.setup_dnslog:
        setup_dnslog(False)
    elif a.rollback_dnslog:
        setup_dnslog(True)
    elif a.check:
        check()
    elif a.json:
        print_once(True)
    elif a.once:
        print_once(False)
    else:
        run_gui(a.interval)


if __name__ == "__main__":
    main()
