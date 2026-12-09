#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
软路由 · 设备实时监视器
数据源：OpenWrt VM (192.168.31.254) 的 DHCP leases / ARP / conntrack
用法：
  python net_monitor.py          # 打开 GUI
  python net_monitor.py --once   # 只抓一次并打印文本结果（无窗口）
"""

import os
import re
import sys
import time
import subprocess
from collections import Counter, defaultdict

SSH = r"C:\Windows\System32\OpenSSH\ssh.exe"
KEY = r"H:\VM\OpenWrt\id_openwrt"
HOST = "192.168.31.254"
USER = "root"
REMOTE = (
    "cat /tmp/dhcp.leases 2>/dev/null; "
    "echo __NEIGH__; ip neigh 2>/dev/null; "
    "echo __CT__; cat /proc/net/nf_conntrack 2>/dev/null"
)
CREATE_NO_WINDOW = 0x08000000

# ---------- 采集 ----------

def run_ssh(timeout=10):
    cmd = [
        SSH, "-i", KEY,
        "-o", "BatchMode=yes",
        "-o", "StrictHostKeyChecking=accept-new",
        "-o", "ConnectTimeout=6",
        f"{USER}@{HOST}",
        REMOTE,
    ]
    p = subprocess.run(
        cmd, capture_output=True, text=True, encoding="utf-8",
        errors="replace", timeout=timeout,
        creationflags=CREATE_NO_WINDOW if os.name == "nt" else 0,
    )
    if p.returncode != 0:
        raise RuntimeError((p.stderr or p.stdout or "ssh failed").strip())
    return p.stdout


def parse_leases(text):
    leases = {}
    for line in text.splitlines():
        parts = line.split()
        if len(parts) >= 5 and re.match(r"^\d+\.\d+\.\d+\.\d+$", parts[2]):
            expiry, mac, ip, host = parts[0], parts[1], parts[2], parts[3]
            leases[ip] = {"mac": mac, "host": "" if host == "*" else host}
    return leases


def parse_neigh(text):
    neigh = {}
    for line in text.splitlines():
        m = re.match(r"^(192\.168\.31\.\d+)\s+dev\s+\S+\s+lladdr\s+(\S+)\s+(\S+)", line)
        if m:
            neigh[m.group(1)] = {"mac": m.group(2), "state": m.group(3)}
            continue
        m = re.match(r"^(192\.168\.31\.\d+)\s+dev\s+\S+\s+(FAILED|INCOMPLETE)", line)
        if m:
            neigh[m.group(1)] = {"mac": "", "state": m.group(2)}
    return neigh


def classify(dst, dport):
    if dport == "53":
        return "DNS"
    if dst.startswith("192.168.31."):
        return "局域网"
    if dst.startswith("162.254.") or dst.endswith("valve.net"):
        return "Steam/游戏"
    if dst.startswith(("134.175.", "123.207.", "106.75.", "120.233.",
                       "111.45.", "111.41.", "36.135.", "117.185.")):
        return "腾讯/国内 CDN"
    if dst.startswith(("52.110.", "20.184.", "150.171.", "159.27.", "4.230.")):
        return "Microsoft/Azure"
    if dst.startswith("23.205."):
        return "Akamai/CDN"
    if dport in ("40060", "40064", "5438", "26313", "27015", "27016", "27017", "441"):
        return "游戏/语音"
    if dport == "443":
        return "HTTPS"
    if dport == "80":
        return "HTTP"
    return "其他"


def parse_ct(text):
    dev = defaultdict(lambda: {
        "conn": 0, "bytes": 0,
        "remotes": Counter(), "remote_bytes": Counter(),
        "ports": Counter(), "cats": Counter(),
    })
    for line in text.splitlines():
        if "src=192.168.31." not in line:
            continue
        parts = line.split()
        src = dst = dport = None
        by = 0
        for p in parts:
            if p.startswith("src=") and src is None:
                val = p[4:]
                if val.startswith("192.168.31."):
                    src = val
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
        d = dev[src]
        d["conn"] += 1
        d["bytes"] += by
        key = f"{dst}:{dport or '-'}"
        d["remotes"][key] += 1
        d["remote_bytes"][key] += by
        if dport:
            d["ports"][dport] += 1
        d["cats"][classify(dst, dport or "")] += 1
    return dev


def collect():
    raw = run_ssh()
    if "__NEIGH__" not in raw or "__CT__" not in raw:
        raise RuntimeError("无法解析软路由返回内容")
    lease_txt, rest = raw.split("__NEIGH__", 1)
    neigh_txt, ct_txt = rest.split("__CT__", 1)
    leases = parse_leases(lease_txt)
    neigh = parse_neigh(neigh_txt)
    ct = parse_ct(ct_txt)

    ips = set(leases) | set(neigh) | set(ct)
    ips.discard("192.168.31.254")
    ips.discard("192.168.31.1")
    devices = []
    for ip in ips:
        d = ct.get(ip, {})
        mac = (leases.get(ip, {}).get("mac") or neigh.get(ip, {}).get("mac") or "")
        host = leases.get(ip, {}).get("host", "")
        st = neigh.get(ip, {}).get("state", "")
        if st in ("REACHABLE", "DELAY", "PROBE", "STALE"):
            online = "在线"
        elif st in ("FAILED", "INCOMPLETE"):
            online = "离线/睡眠"
        elif d.get("conn", 0) > 0:
            online = "在线"
        else:
            online = "离线/睡眠"
        cats = d.get("cats", Counter())
        if cats:
            act = "、".join(k for k, _ in cats.most_common(2))
        else:
            act = "空闲"
        top = ""
        if d.get("remotes"):
            top = d["remotes"].most_common(1)[0][0]
        devices.append({
            "ip": ip, "mac": mac, "host": host, "online": online,
            "conn": d.get("conn", 0), "bytes": d.get("bytes", 0),
            "act": act, "top": top,
            "remotes": d.get("remotes", Counter()),
            "remote_bytes": d.get("remote_bytes", Counter()),
            "cats": cats,
        })
    devices.sort(key=lambda x: (x["bytes"], x["conn"]), reverse=True)
    return devices


def fmt_bytes(n):
    if n >= 1024 ** 3:
        return f"{n / 1024 ** 3:.2f} GB"
    if n >= 1024 ** 2:
        return f"{n / 1024 ** 2:.1f} MB"
    if n >= 1024:
        return f"{n / 1024:.0f} KB"
    return f"{n} B"


def print_once():
    devices = collect()
    print(f"{'设备':<22} {'IP':<16} {'状态':<10} {'连接':>5} {'流量':>10}  活动 / Top 远端")
    print("-" * 110)
    for x in devices:
        name = x["host"] or "未知设备"
        print(f"{name[:20]:<22} {x['ip']:<16} {x['online']:<10} {x['conn']:>5} {fmt_bytes(x['bytes']):>10}  {x['act']} / {x['top']}")
    print(f"\n共 {len(devices)} 台设备；数据源 {HOST}")


# ---------- GUI ----------

def run_gui():
    import tkinter as tk
    from tkinter import ttk
    import threading

    root = tk.Tk()
    root.title("软路由 · 设备实时监视器")
    root.geometry("1180x640")
    root.minsize(980, 520)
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
    title = tk.Label(top, text="设备实时活动", font=("Microsoft YaHei UI", 14, "bold"),
                     fg="#16324f", bg="#f6f8fb")
    title.pack(side="left")
    sub = tk.Label(top, text=f"数据源 {HOST} · 每 3 秒刷新 · 活动类型为启发式判断",
                   font=("Microsoft YaHei UI", 9), fg="#5b6b7c", bg="#f6f8fb")
    sub.pack(side="left", padx=(12, 0), pady=(4, 0))

    body = tk.Frame(root, bg="#f6f8fb")
    body.pack(fill="both", expand=True, padx=12, pady=4)

    cols = ("host", "ip", "mac", "online", "conn", "bytes", "act", "top")
    tree = ttk.Treeview(body, columns=cols, show="headings", height=14)
    headings = {
        "host": "设备", "ip": "IP", "mac": "MAC", "online": "状态",
        "conn": "连接", "bytes": "流量", "act": "主要活动", "top": "Top 远端",
    }
    widths = {"host": 170, "ip": 130, "mac": 140, "online": 85,
              "conn": 60, "bytes": 85, "act": 160, "top": 190}
    for c in cols:
        tree.heading(c, text=headings[c])
        tree.column(c, width=widths[c], anchor="w" if c in ("host", "ip", "mac", "act", "top") else "center")
    tree.tag_configure("online", foreground="#123c2b")
    tree.tag_configure("offline", foreground="#8a97a5")
    vsb = ttk.Scrollbar(body, orient="vertical", command=tree.yview)
    tree.configure(yscrollcommand=vsb.set)
    tree.pack(side="left", fill="both", expand=True)
    vsb.pack(side="left", fill="y")

    detail = tk.Text(root, height=8, font=("Consolas", 9), bg="#0f1b2a", fg="#dbe7f3",
                     insertbackground="#dbe7f3", relief="flat", padx=10, pady=8)
    detail.pack(fill="x", padx=12, pady=(4, 4))
    detail.insert("end", "选中上方设备查看 Top 远端连接。\n")
    detail.configure(state="disabled")

    bottom = tk.Frame(root, bg="#f6f8fb")
    bottom.pack(fill="x", padx=12, pady=(2, 10))
    status = tk.Label(bottom, text="准备中…", font=("Microsoft YaHei UI", 9), fg="#5b6b7c", bg="#f6f8fb")
    status.pack(side="left")
    pb = ttk.Progressbar(bottom, mode="indeterminate", length=140)
    pb.pack(side="left", padx=10)
    auto = tk.BooleanVar(value=True)
    chk = tk.Checkbutton(bottom, text="自动刷新", variable=auto, bg="#f6f8fb",
                         font=("Microsoft YaHei UI", 9), activebackground="#f6f8fb")
    chk.pack(side="right", padx=(8, 0))
    btn = ttk.Button(bottom, text="立即刷新", command=lambda: refresh(manual=True))
    btn.pack(side="right")

    state = {"busy": False, "data": []}

    def update_detail(_=None):
        sel = tree.selection()
        detail.configure(state="normal")
        detail.delete("1.0", "end")
        if not sel:
            detail.insert("end", "选中上方设备查看 Top 远端连接。\n")
        else:
            iid = sel[0]
            x = next((d for d in state["data"] if d["ip"] == iid), None)
            if x:
                detail.insert("end", f"{x['host'] or '未知设备'}  {x['ip']}  {x['online']}  连接 {x['conn']}  流量 {fmt_bytes(x['bytes'])}\n")
                detail.insert("end", f"活动判断：{x['act']}\n\nTop 远端：\n")
                pairs = sorted(x["remotes"].items(), key=lambda kv: (x["remote_bytes"][kv[0]], kv[1]), reverse=True)[:10]
                for key, cnt in pairs:
                    by = x["remote_bytes"][key]
                    dst, _, dp = key.rpartition(":")
                    detail.insert("end", f"  {dst:<16} :{dp:<6}  {cnt:>3} 连接  {fmt_bytes(by):>9}  {classify(dst, dp)}\n")
        detail.configure(state="disabled")

    def update_ui(devices, err=None):
        state["busy"] = False
        pb.stop()
        if err:
            status.configure(text=f"刷新失败：{err}", fg="#b42318")
        else:
            state["data"] = devices
            tree.delete(*tree.get_children())
            for x in devices:
                name = x["host"] or "未知设备"
                tag = "online" if x["online"] == "在线" else "offline"
                tree.insert("", "end", iid=x["ip"], values=(
                    name, x["ip"], x["mac"], x["online"], x["conn"],
                    fmt_bytes(x["bytes"]), x["act"], x["top"],
                ), tags=(tag,))
            status.configure(text=f"最后刷新 {time.strftime('%H:%M:%S')} · {len(devices)} 台设备", fg="#5b6b7c")
            update_detail()
        if auto.get():
            root.after(3000, refresh)

    def refresh(manual=False):
        if state["busy"]:
            return
        state["busy"] = True
        pb.start(12)
        status.configure(text="正在读取软路由…", fg="#5b6b7c")

        def worker():
            try:
                data = collect()
                err = None
            except Exception as e:
                data, err = None, str(e)
            root.after(0, lambda: update_ui(data, err))

        threading.Thread(target=worker, daemon=True).start()

    tree.bind("<<TreeviewSelect>>", update_detail)
    root.after(100, refresh)
    root.mainloop()


if __name__ == "__main__":
    if "--once" in sys.argv:
        print_once()
    else:
        run_gui()
