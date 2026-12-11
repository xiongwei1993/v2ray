import tkinter as tk
from tkinter import ttk, scrolledtext, messagebox
import json, os, sys, time, threading, subprocess, yaml, base64, urllib.request, urllib.parse, re

# ================= 配置区 =================
BASE_DIR = os.path.dirname(os.path.abspath(sys.argv[0]))
CONFIG_FILE = os.path.join(BASE_DIR, "v2rayn_config.json")
SPEEDTEST_EXE = os.path.join(BASE_DIR, "clash-speedtest.exe")
OUTPUT_YAML = os.path.join(BASE_DIR, "result_nodes.yaml")

PROCESS_COUNT = 4
TOP_N = 10
SPEEDTEST_URL = "https://dl.google.com/chrome/mac/universal/stable/GGRO/googlechrome.dmg"

DEFAULTS = {"sub_urls": "", "interval": 30, "auto": False}

# ================= YAML 单引号支持 =================
class SingleQuoteDumper(yaml.Dumper):
    pass

def _repr_sq(dumper, data):
    return dumper.represent_scalar('tag:yaml.org,2002:str', data, style="'")

SingleQuoteDumper.add_representer(str, _repr_sq)


# ================= 配置读写 =================
def load_config():
    if os.path.exists(CONFIG_FILE):
        try:
            with open(CONFIG_FILE, "r", encoding="utf-8") as f:
                return {**DEFAULTS, **json.load(f)}
        except Exception:
            pass
    return dict(DEFAULTS)


def save_config(cfg):
    try:
        with open(CONFIG_FILE, "w", encoding="utf-8") as f:
            json.dump(cfg, f, ensure_ascii=False, indent=2)
    except Exception:
        pass


# ================= 订阅解析 =================
def _b64_decode(s):
    s = s.strip().replace("\n", "").replace("\r", "")
    s += "=" * (-len(s) % 4)
    try:
        return base64.b64decode(s).decode("utf-8", errors="ignore")
    except Exception:
        return ""


def _parse_vmess(link):
    try:
        d = json.loads(_b64_decode(link[8:]))
        p = {"name": d.get("ps") or "vmess", "type": "vmess",
             "server": d.get("add"), "port": int(d.get("port") or 0),
             "uuid": d.get("id"), "alterId": int(d.get("aid") or 0),
             "cipher": d.get("scy") or "auto", "udp": True}
        net = (d.get("net") or "tcp").lower()
        if net == "ws":
            p["network"] = "ws"
            ws = {"path": d.get("path") or "/"}
            if d.get("host"):
                ws["headers"] = {"Host": d["host"]}
            p["ws-opts"] = ws
        elif net == "grpc":
            p["network"] = "grpc"
            p["grpc-opts"] = {"grpc-service-name": d.get("path") or ""}
        if (d.get("tls") or "").lower() == "tls":
            p["tls"] = True
            if d.get("sni"):
                p["servername"] = d["sni"]
            if d.get("fp"):
                p["client-fingerprint"] = d["fp"]
        return p
    except Exception:
        return None


def _parse_ss(link):
    try:
        name = urllib.parse.unquote(link.split("#", 1)[1]) if "#" in link else "ss"
        body = link[5:].split("#", 1)[0]
        if "@" in body:
            userinfo, hostport = body.split("@", 1)
            userinfo = _b64_decode(userinfo.rstrip("/")) or userinfo
        else:
            raw = _b64_decode(body)
            userinfo, hostport = raw.rsplit("@", 1)
        method, password = (userinfo.split(":", 1) + [""])[:2]
        host, port = hostport.rsplit(":", 1)
        return {"name": name, "type": "ss", "server": host, "port": int(port),
                "cipher": method, "password": password, "udp": True}
    except Exception:
        return None


def _parse_trojan(link):
    try:
        name = urllib.parse.unquote(link.split("#", 1)[1]) if "#" in link else "trojan"
        u = urllib.parse.urlparse(link)
        return {"name": name, "type": "trojan", "server": u.hostname,
                "port": int(u.port or 443),
                "password": urllib.parse.unquote(u.username or ""),
                "udp": True, "tls": True}
    except Exception:
        return None


def _parse_vless(link):
    try:
        name = urllib.parse.unquote(link.split("#", 1)[1]) if "#" in link else "vless"
        u = urllib.parse.urlparse(link)
        q = urllib.parse.parse_qs(u.query or "")
        p = {"name": name, "type": "vless", "server": u.hostname,
             "port": int(u.port or 443),
             "uuid": urllib.parse.unquote(u.username or ""), "udp": True}
        if q.get("flow"):
            p["flow"] = q["flow"][0]
        sec = (q.get("security", [""])[0] or "").lower()
        if sec in ("tls", "reality"):
            p["tls"] = True
            if q.get("sni"):
                p["servername"] = q["sni"][0]
            if q.get("fp"):
                p["client-fingerprint"] = q["fp"][0]
        net = (q.get("type", ["tcp"])[0] or "tcp").lower()
        if net == "ws":
            p["network"] = "ws"
            ws = {"path": q.get("path", ["/"])[0]}
            if q.get("host"):
                ws["headers"] = {"Host": q["host"][0]}
            p["ws-opts"] = ws
        elif net == "grpc":
            p["network"] = "grpc"
            p["grpc-opts"] = {"grpc-service-name": q.get("serviceName", [""])[0]}
        return p
    except Exception:
        return None


_LINK_PARSERS = {"vmess://": _parse_vmess, "ss://": _parse_ss,
                 "trojan://": _parse_trojan, "vless://": _parse_vless}


def _parse_plain_links(text):
    out = []
    for line in text.splitlines():
        line = line.strip()
        for prefix, fn in _LINK_PARSERS.items():
            if line.startswith(prefix):
                p = fn(line)
                if p and p.get("server") and p.get("port"):
                    out.append(p)
                break
    return out


def fetch_subscription(url, timeout=20):
    req = urllib.request.Request(url, headers={"User-Agent": "clash-verge/1.0"})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        raw = r.read()

    try:
        text = raw.decode("utf-8")
        data = yaml.safe_load(text)
        if isinstance(data, dict) and isinstance(data.get("proxies"), list):
            return [p for p in data["proxies"] if isinstance(p, dict)]
    except Exception:
        text = raw.decode("utf-8", errors="ignore")

    decoded = _b64_decode(text)
    if decoded and "://" in decoded:
        parsed = _parse_plain_links(decoded)
        if parsed:
            return parsed

    parsed = _parse_plain_links(text)
    if parsed:
        return parsed

    raise ValueError("无法识别的订阅格式")


def fetch_all(urls, log_fn):
    proxies, errors, seen = [], [], set()
    for i, url in enumerate(urls, 1):
        try:
            log_fn(f"拉取订阅 {i}/{len(urls)}: {url[:80]}")
            items = fetch_subscription(url)
            for p in items:
                base = str(p.get("name") or "未命名")
                name, n = base, 1
                while name in seen:
                    n += 1
                    name = f"{base} ({n})"
                p["name"] = name
                seen.add(name)
                proxies.append(p)
            log_fn(f"  订阅 {i} 解析到 {len(items)} 个节点")
        except Exception as e:
            errors.append((url, str(e)))
            log_fn(f"  订阅 {i} 失败: {e}")
    return proxies, errors


# ================= 测速执行 =================
def _probe_server_url():
    try:
        si = subprocess.STARTUPINFO() if sys.platform == "win32" else None
        if si:
            si.dwFlags |= subprocess.STARTF_USESHOWWINDOW
        r = subprocess.run([SPEEDTEST_EXE, "--help"], capture_output=True, text=True,
                           encoding="utf-8", errors="ignore", timeout=15, startupinfo=si)
        return "server-url" in (r.stdout or "") + (r.stderr or "")
    except Exception:
        return False


def _speedtest_cmd(yaml_path, output_path, with_url):
    cmd = [SPEEDTEST_EXE, "-c", yaml_path, "-output", output_path,
           "-timeout", "30s", "-min-download-speed", "0",
           "-download-size", "5242880", "-speed-mode", "download", "-rename=false"]
    if with_url:
        cmd += ["-server-url", SPEEDTEST_URL]
    return cmd


def _parse_speed_str(s):
    """把 '12.34 MB/s' / '567 KB/s' / '1.2 GB/s' 统一转成 MB/s 浮点数。"""
    m = re.match(r"^([\d.]+)\s*(KB|MB|GB)/s$", s.strip(), re.I)
    if not m:
        return None
    val = float(m.group(1))
    unit = m.group(2).upper()
    if unit == "KB":
        return val / 1024.0
    if unit == "GB":
        return val * 1024.0
    return val


def _get_speed(p):
    for k in ("download-speed", "downloadSpeed", "download_speed"):
        v = p.get(k)
        if v is not None:
            try:
                return float(v)
            except Exception:
                pass
    return None


def _get_loss(p):
    for k in ("packet-loss", "packetLoss", "loss"):
        v = p.get(k)
        if v is not None:
            try:
                return float(v)
            except Exception:
                pass
    return None


def _get_delay(p):
    for k in ("delay", "latency", "ping", "tcp-delay", "tcpDelay", "http-delay"):
        v = p.get(k)
        if v is not None:
            try:
                return float(v)
            except Exception:
                pass
    return None


# ================= GUI =================
class App:
    def __init__(self, root):
        self.root = root
        self.root.title("Clash 节点多进程测速工具（多订阅版）")
        self.root.geometry("680x600")
        self.root.resizable(False, False)
        self.cfg = load_config()
        self.running = False
        self.after_id = None
        self._url_supported = None
        self._build_ui()
        self._load_ui()

    # ---- UI ----
    def _build_ui(self):
        frm = ttk.LabelFrame(self.root, text="基础配置", padding=10)
        frm.pack(fill="x", padx=10, pady=5)
        frm.columnconfigure(1, weight=1)

        ttk.Label(frm, text="订阅列表\n(每行一个)").grid(row=0, column=0, sticky="nw", pady=2)
        sub_f = ttk.Frame(frm)
        sub_f.grid(row=0, column=1, columnspan=2, padx=5, pady=2, sticky="ew")
        sub_f.columnconfigure(0, weight=1)
        self.sub_text = tk.Text(sub_f, height=5, wrap="none", font=("Consolas", 9))
        self.sub_text.grid(row=0, column=0, sticky="ew")
        sb = ttk.Scrollbar(sub_f, orient="vertical", command=self.sub_text.yview)
        sb.grid(row=0, column=1, sticky="ns")
        self.sub_text.config(yscrollcommand=sb.set)
        ttk.Button(frm, text="测试订阅", width=10, command=self._test_sub).grid(
            row=0, column=3, padx=2, pady=2, sticky="n")

        ttk.Label(frm, text="间隔(分钟)").grid(row=1, column=0, sticky="w", pady=2)
        self.interval_entry = ttk.Entry(frm, width=10)
        self.interval_entry.grid(row=1, column=1, padx=5, pady=2, sticky="w")

        ttk.Label(frm, text="自动模式").grid(row=2, column=0, sticky="w", pady=2)
        self.auto_var = tk.BooleanVar()
        ttk.Checkbutton(frm, text="开启定时循环（否则仅单次执行）",
                        variable=self.auto_var).grid(row=2, column=1, columnspan=2, sticky="w", pady=2)

        btn_frm = ttk.Frame(self.root)
        btn_frm.pack(fill="x", padx=10, pady=5)
        self.start_btn = ttk.Button(btn_frm, text="保存并开始", command=self.start)
        self.start_btn.pack(side="left", padx=5)
        self.stop_btn = ttk.Button(btn_frm, text="停止", command=self.stop, state="disabled")
        self.stop_btn.pack(side="left", padx=5)
        ttk.Button(btn_frm, text="立即执行一次", command=self.run_once_async).pack(side="left", padx=5)

        log_frm = ttk.LabelFrame(self.root, text="运行日志", padding=5)
        log_frm.pack(fill="both", expand=True, padx=10, pady=5)
        self.log_box = scrolledtext.ScrolledText(log_frm, height=18, state="disabled")
        self.log_box.pack(fill="both", expand=True)

    def _load_ui(self):
        self.sub_text.delete("1.0", tk.END)
        self.sub_text.insert("1.0", str(self.cfg.get("sub_urls", "")))
        self.interval_entry.delete(0, tk.END)
        self.interval_entry.insert(0, str(self.cfg.get("interval", 30)))
        self.auto_var.set(self.cfg.get("auto", False))

    def _read_ui(self):
        iv = self.interval_entry.get().strip()
        return {
            "sub_urls": self.sub_text.get("1.0", tk.END).strip(),
            "interval": int(iv) if iv.isdigit() else 30,
            "auto": self.auto_var.get(),
        }

    def _log(self, msg):
        self.log_box.config(state="normal")
        self.log_box.insert(tk.END, f"[{time.strftime('%H:%M:%S')}] {msg}\n")
        self.log_box.see(tk.END)
        self.log_box.config(state="disabled")

    def _safe_log(self, msg):
        self.root.after(0, self._log, msg)

    @staticmethod
    def _split_urls(text):
        return [ln.strip() for ln in text.splitlines()
                if ln.strip() and not ln.strip().startswith("#")]

    # ---- 控制 ----
    def start(self):
        self.cfg = self._read_ui()
        save_config(self.cfg)
        self.running = True
        self.start_btn.config(state="disabled")
        self.stop_btn.config(state="normal")
        self._schedule(0)

    def stop(self):
        self.running = False
        if self.after_id:
            self.root.after_cancel(self.after_id)
            self.after_id = None
        self.start_btn.config(state="normal")
        self.stop_btn.config(state="disabled")
        self._log("已停止。")

    def _schedule(self, delay_ms):
        if self.running:
            self.after_id = self.root.after(delay_ms, self._tick)

    def _tick(self):
        if not self.running:
            return
        self.run_once_async()
        self._log(f"下次执行: {self.cfg['interval']} 分钟后")
        self._schedule(self.cfg["interval"] * 60 * 1000)

    def run_once_async(self):
        threading.Thread(target=self._run_once, daemon=True).start()

    def _test_sub(self):
        urls = self._split_urls(self.sub_text.get("1.0", tk.END))
        if not urls:
            messagebox.showwarning("提示", "请先填写至少一个订阅链接")
            return

        def _work():
            self._safe_log(f"开始测试 {len(urls)} 个订阅...")
            proxies, errors = fetch_all(urls, self._safe_log)
            self._safe_log(f"测试完成：{len(proxies)} 个节点，失败 {len(errors)} 个订阅。")

        threading.Thread(target=_work, daemon=True).start()

    # ---- 测速核心 ----
    def _run_once(self):
        cfg = self._read_ui() if not self.running else self.cfg
        urls = self._split_urls(cfg.get("sub_urls", ""))
        if not urls:
            self._safe_log("订阅列表为空")
            return

        if self._url_supported is None:
            self._url_supported = _probe_server_url()

        self._safe_log(f"共 {len(urls)} 个订阅，开始拉取...")
        proxies, errors = fetch_all(urls, self._safe_log)
        if errors:
            self._safe_log(f"{len(errors)} 个订阅失败，已跳过。")
        if not proxies:
            self._safe_log("没有可测速的有效节点")
            return
        self._safe_log(f"合并后共 {len(proxies)} 个节点，开始测速...")

        results = self._speedtest_all(proxies)
        valid = [p for p in results
                 if (_get_speed(p) or 0) > 0 and (_get_loss(p) or 0) < 100]

        if not valid:
            self._safe_log("所有节点测速均失败")
            return

        valid.sort(key=lambda x: _get_speed(x) or 0, reverse=True)
        top_n = valid[:TOP_N]
        self._safe_log(f"有效节点 {len(valid)} 个，取前 {len(top_n)} 个写入 YAML。")

        self._write_result(top_n)
        self._safe_log(f"最优节点: {top_n[0].get('name')} "
                       f"({_get_speed(top_n[0]):.2f} MB/s)")

    def _speedtest_all(self, proxies):
        chunks = [[] for _ in range(PROCESS_COUNT)]
        for i, p in enumerate(proxies):
            chunks[i % PROCESS_COUNT].append(p)
        chunks = [c for c in chunks if c]

        tasks = []
        for idx, chunk in enumerate(chunks):
            yaml_path = os.path.join(BASE_DIR, f"temp_nodes_{idx}.yaml")
            out_path = os.path.join(BASE_DIR, f"result_nodes_{idx}.yaml")
            content = {"proxies": chunk,
                       "proxy-groups": [{"name": f"测速组{idx}", "type": "select",
                                         "proxies": [p["name"] for p in chunk]}],
                       "rules": [f"MATCH,测速组{idx}"]}
            try:
                with open(yaml_path, "w", encoding="utf-8") as f:
                    yaml.dump(content, f, allow_unicode=True, Dumper=SingleQuoteDumper)
            except Exception as e:
                self._safe_log(f"写入临时配置 P{idx} 失败: {e}")
                continue
            tasks.append((idx, yaml_path, out_path))

        all_results, lock = [], threading.Lock()
        header_shown = threading.Event()

        def worker(idx, yp, op):
            res = self._run_proc(idx, yp, op, header_shown)
            with lock:
                all_results.extend(res)

        threads = [threading.Thread(target=worker, args=t, daemon=True) for t in tasks]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        return all_results

    def _run_proc(self, idx, yaml_path, output_path, header_shown):
        results, speeds = [], {}
        try:
            si = subprocess.STARTUPINFO() if sys.platform == "win32" else None
            if si:
                si.dwFlags |= subprocess.STARTF_USESHOWWINDOW

            proc = subprocess.Popen(
                _speedtest_cmd(yaml_path, output_path, self._url_supported),
                stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                text=True, encoding="utf-8", errors="ignore",
                bufsize=1, startupinfo=si)

            start = time.time()
            while True:
                line = proc.stdout.readline()
                if line:
                    s = line.strip()
                    if s:
                        parts = s.split("\t")
                        if len(parts) >= 6:
                            spd = _parse_speed_str(parts[-1])
                            if spd is not None:
                                speeds[parts[1].strip()] = spd

                        low = s.lower()
                        is_header = ("节点名称" in s or s.startswith("序号")
                                     or s.startswith("Name"))
                        noise = (
                            "save config" in low or
                            "load config" in low or
                            "load proxies" in low or
                            "download request" in low or
                            "failed" in low or
                            "timeout" in low or
                            "error" in low or
                            "connection" in low
                        )

                        if is_header:
                            if not header_shown.is_set():
                                header_shown.set()
                                self._safe_log(f"[P{idx}] {line.rstrip()}")
                        elif not noise:
                            self._safe_log(
                                f"[P{idx}] {s[:120] + '...' if len(s) > 120 else s}"
                            )

                if proc.poll() is not None and not line:
                    break
                if time.time() - start > 600:
                    proc.kill()
                    self._safe_log(f"[P{idx}] 超时终止")
                    return results

            proc.wait()
            if os.path.exists(output_path):
                try:
                    with open(output_path, "r", encoding="utf-8") as f:
                        data = yaml.safe_load(f) or {}
                    for p in (data.get("proxies") or []):
                        if isinstance(p, dict):
                            if p.get("name") in speeds:
                                p["download-speed"] = speeds[p["name"]]
                            results.append(p)
                except Exception as e:
                    self._safe_log(f"[P{idx}] 解析结果失败: {e}")
        except Exception as e:
            self._safe_log(f"[P{idx}] 启动失败: {e}")
        return results

    def _write_result(self, proxies):
        for p in proxies:
            original = str(p.get("name") or "未命名")
            delay = _get_delay(p)
            spd = _get_speed(p)
            delay_str = f"{int(delay)}ms" if delay is not None else "N/A"
            spd_str = f"{spd:.2f}MB/s" if spd is not None else "N/A"
            p["name"] = f"{original} [{delay_str} | {spd_str}]"

        proxy_names = [str(p.get("name")) for p in proxies]
        content = {
            "proxies": proxies,
            "proxy-groups": [
                {
                    "name": "节点选择",
                    "type": "select",
                    "proxies": ["自动选择"] + proxy_names + ["DIRECT", "REJECT"],
                },
                {
                    "name": "自动选择",
                    "type": "url-test",
                    "proxies": proxy_names,
                    "url": "http://www.gstatic.com/generate_204",
                    "interval": 300,
                },
            ],
            "rules": ["MATCH,节点选择"],
        }
        try:
            with open(OUTPUT_YAML, "w", encoding="utf-8") as f:
                yaml.dump(content, f, allow_unicode=True, Dumper=SingleQuoteDumper)
            self._safe_log(f"结果已写入: {OUTPUT_YAML}")
        except Exception as e:
            self._safe_log(f"写入结果失败: {e}")


if __name__ == "__main__":
    root = tk.Tk()
    App(root)
    root.mainloop()
