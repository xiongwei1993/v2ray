import os
import sys
import json
import time
import logging
import threading
import subprocess
import yaml
import base64
import urllib.request
import urllib.parse
import re

# ================= 配置区 =================
BASE_DIR = r"D:\V2ray\BestNodes"
CONFIG_FILE = os.path.join(BASE_DIR, "config.json")
SPEEDTEST_EXE = os.path.join(BASE_DIR, "clash-speedtest.exe")
OUTPUT_YAML = os.path.join(BASE_DIR, "result_nodes.yaml")
LOG_FILE = os.path.join(BASE_DIR, "speedtest.log")

PROCESS_COUNT = 4
TOP_N = 10
SPEEDTEST_URL = "https://dl.google.com/chrome/mac/universal/stable/GGRO/googlechrome.dmg"
DEFAULTS = {"sub_urls": []}

# ================= 日志初始化 =================
logging.basicConfig(
    level=logging.INFO,
    format='[%(asctime)s] %(message)s',
    datefmt='%Y-%m-%d %H:%M:%S',
    handlers=[
        logging.FileHandler(LOG_FILE, encoding='utf-8'),
        logging.StreamHandler(sys.stdout)
    ]
)
logger = logging.getLogger()


# ================= YAML 单引号支持 =================
class SingleQuoteDumper(yaml.Dumper):
    pass


def _repr_sq(dumper, data):
    return dumper.represent_scalar('tag:yaml.org,2002:str', data, style="'")


SingleQuoteDumper.add_representer(str, _repr_sq)


# ================= 配置读取 =================
def load_config():
    if os.path.exists(CONFIG_FILE):
        try:
            with open(CONFIG_FILE, "r", encoding="utf-8") as f:
                cfg = {**DEFAULTS, **json.load(f)}
                # 兼容处理：如果还是老版本的字符串格式，自动转换为数组
                if isinstance(cfg.get("sub_urls"), str):
                    cfg["sub_urls"] = [ln.strip() for ln in cfg["sub_urls"].splitlines() if ln.strip()]
                return cfg
        except Exception as e:
            logger.error(f"读取配置失败: {e}")
    return dict(DEFAULTS)


# ================= 订阅解析 =================
def _b64_decode(s):
    s = s.strip().replace("\n", "").replace("\r", "")
    s += "=" * (-len(s) % 4)
    try:
        return base64.b64decode(s).decode("utf-8", errors="ignore")
    except:
        return ""


def _parse_vmess(link):
    try:
        d = json.loads(_b64_decode(link[8:]))
        p = {"name": d.get("ps") or "vmess", "type": "vmess", "server": d.get("add"),
             "port": int(d.get("port") or 0), "uuid": d.get("id"), "alterId": int(d.get("aid") or 0),
             "cipher": d.get("scy") or "auto", "udp": True}
        net = (d.get("net") or "tcp").lower()
        if net == "ws":
            p["network"] = "ws"
            p["ws-opts"] = {"path": d.get("path") or "/", "headers": {"Host": d["host"]} if d.get("host") else {}}
        elif net == "grpc":
            p["network"] = "grpc"
            p["grpc-opts"] = {"grpc-service-name": d.get("path") or ""}
        if (d.get("tls") or "").lower() == "tls":
            p["tls"] = True
            if d.get("sni"): p["servername"] = d["sni"]
            if d.get("fp"): p["client-fingerprint"] = d["fp"]
        return p
    except:
        return None


def _parse_ss(link):
    try:
        name = urllib.parse.unquote(link.split("#", 1)[1]) if "#" in link else "ss"
        body = link[5:].split("#", 1)[0]
        if "@" in body:
            userinfo, hostport = body.split("@", 1)
            userinfo = _b64_decode(userinfo.rstrip("/")) or userinfo
        else:
            userinfo, hostport = _b64_decode(body).rsplit("@", 1)
        method, password = (userinfo.split(":", 1) + [""])[:2]
        host, port = hostport.rsplit(":", 1)
        return {"name": name, "type": "ss", "server": host, "port": int(port), "cipher": method, "password": password,
                "udp": True}
    except:
        return None


def _parse_trojan(link):
    try:
        name = urllib.parse.unquote(link.split("#", 1)[1]) if "#" in link else "trojan"
        u = urllib.parse.urlparse(link)
        return {"name": name, "type": "trojan", "server": u.hostname, "port": int(u.port or 443),
                "password": urllib.parse.unquote(u.username or ""), "udp": True, "tls": True}
    except:
        return None


def _parse_vless(link):
    try:
        name = urllib.parse.unquote(link.split("#", 1)[1]) if "#" in link else "vless"
        u = urllib.parse.urlparse(link)
        q = urllib.parse.parse_qs(u.query or "")
        p = {"name": name, "type": "vless", "server": u.hostname, "port": int(u.port or 443),
             "uuid": urllib.parse.unquote(u.username or ""), "udp": True}
        if q.get("flow"): p["flow"] = q["flow"][0]
        if (q.get("security", [""])[0] or "").lower() in ("tls", "reality"):
            p["tls"] = True
            if q.get("sni"): p["servername"] = q["sni"][0]
            if q.get("fp"): p["client-fingerprint"] = q["fp"][0]
        net = (q.get("type", ["tcp"])[0] or "tcp").lower()
        if net == "ws":
            p["network"] = "ws"
            p["ws-opts"] = {"path": q.get("path", ["/"])[0], "headers": {"Host": q["host"][0]} if q.get("host") else {}}
        elif net == "grpc":
            p["network"] = "grpc"
            p["grpc-opts"] = {"grpc-service-name": q.get("serviceName", [""])[0]}
        return p
    except:
        return None


_LINK_PARSERS = {"vmess://": _parse_vmess, "ss://": _parse_ss, "trojan://": _parse_trojan, "vless://": _parse_vless}


def fetch_subscription(url, timeout=20):
    req = urllib.request.Request(url, headers={"User-Agent": "clash-verge/1.0"})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        raw = r.read()
    try:
        text = raw.decode("utf-8")
        data = yaml.safe_load(text)
        if isinstance(data, dict) and isinstance(data.get("proxies"), list):
            return [p for p in data["proxies"] if isinstance(p, dict)]
    except:
        text = raw.decode("utf-8", errors="ignore")

    decoded = _b64_decode(text)
    if decoded and "://" in decoded:
        parsed = [fn(line.strip()) for line in decoded.splitlines() if line.strip() for prefix, fn in
                  _LINK_PARSERS.items() if line.strip().startswith(prefix)]
        parsed = [p for p in parsed if p and p.get("server") and p.get("port")]
        if parsed: return parsed

    parsed = [fn(line.strip()) for line in text.splitlines() if line.strip() for prefix, fn in _LINK_PARSERS.items() if
              line.strip().startswith(prefix)]
    parsed = [p for p in parsed if p and p.get("server") and p.get("port")]
    if parsed: return parsed
    raise ValueError("无法识别的订阅格式")


def fetch_all(urls):
    proxies, errors, seen = [], [], set()
    for i, url in enumerate(urls, 1):
        try:
            logger.info(f"拉取订阅 {i}/{len(urls)}: {url[:80]}")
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
            logger.info(f"  订阅 {i} 解析到 {len(items)} 个节点")
        except Exception as e:
            errors.append((url, str(e)))
            logger.error(f"  订阅 {i} 失败: {e}")
    return proxies, errors


# ================= 测速辅助 =================
def _probe_server_url():
    try:
        si = subprocess.STARTUPINFO() if sys.platform == "win32" else None
        if si: si.dwFlags |= subprocess.STARTF_USESHOWWINDOW
        r = subprocess.run([SPEEDTEST_EXE, "--help"], capture_output=True, text=True,
                           encoding="utf-8", errors="ignore", timeout=15, startupinfo=si)
        return "server-url" in (r.stdout or "") + (r.stderr or "")
    except:
        return False


def _speedtest_cmd(yaml_path, output_path, with_url):
    cmd = [SPEEDTEST_EXE, "-c", yaml_path, "-output", output_path,
           "-timeout", "30s", "-min-download-speed", "0", "-download-size", "5242880",
           "-speed-mode", "download", "-rename=false"]
    if with_url: cmd += ["-server-url", SPEEDTEST_URL]
    return cmd


def _parse_speed_str(s):
    if not s: return None
    s = str(s).strip()
    try:
        return float(s)
    except:
        pass
    m = re.search(r"([\d.]+)\s*(KB|MB|GB)/s", s, re.I)
    if not m: return None
    return float(m.group(1)) * (
        1024.0 if m.group(2).upper() == "GB" else 1.0 / 1024.0 if m.group(2).upper() == "KB" else 1.0)


def _parse_delay_str(s):
    if not s: return None
    s = str(s).strip().lower()
    if s in ("n/a", "-"): return None
    try:
        return float(s)
    except:
        pass
    m = re.search(r"([\d.]+)\s*(ms|s)", s)
    return float(m.group(1)) * (1000.0 if m.group(2) == "s" else 1.0) if m else None


# ================= 核心流程 =================
def _run_proc(idx, yaml_path, output_path, header_shown, url_supported):
    results, speeds, delays = [], {}, {}
    try:
        si = subprocess.STARTUPINFO() if sys.platform == "win32" else None
        if si: si.dwFlags |= subprocess.STARTF_USESHOWWINDOW

        proc = subprocess.Popen(_speedtest_cmd(yaml_path, output_path, url_supported),
                                stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                text=True, encoding="utf-8", errors="ignore", bufsize=1, startupinfo=si)

        start = time.time()
        while True:
            line = proc.stdout.readline()
            if line:
                s = line.strip()
                if s:
                    parts = s.split("\t")
                    if len(parts) >= 7:
                        name = re.sub(r'^\d+\.\s*', '', parts[1].strip())
                        delays[name] = _parse_delay_str(parts[3])
                        speeds[name] = _parse_speed_str(parts[-1])

                    is_header = ("节点名称" in s or s.startswith("序号") or s.startswith("Name"))
                    noise = any(x in s.lower() for x in
                                ("save config", "load config", "load proxies", "download request", "failed", "timeout",
                                 "error", "connection"))
                    if is_header:
                        if not header_shown.is_set():
                            header_shown.set()
                            logger.info(f"[P{idx}] {line.rstrip()}")
                    elif not noise:
                        logger.info(f"[P{idx}] {s[:120] + '...' if len(s) > 120 else s}")

            if proc.poll() is not None and not line: break
            if time.time() - start > 600:
                proc.kill()
                logger.error(f"[P{idx}] 超时终止")
                return []

        proc.wait()
        if os.path.exists(output_path):
            try:
                with open(output_path, "r", encoding="utf-8") as f:
                    data = yaml.safe_load(f) or {}
                for p in (data.get("proxies") or []):
                    if isinstance(p, dict):
                        name = p.get("name")
                        if name in speeds: p["_spd"] = speeds[name]
                        if name in delays: p["_delay"] = delays[name]
                        results.append(p)
            except Exception as e:
                logger.error(f"[P{idx}] 解析结果失败: {e}")
        return results
    except Exception as e:
        logger.error(f"[P{idx}] 启动失败: {e}")
        return []


def _speedtest_all(proxies, url_supported):
    chunks = [[] for _ in range(PROCESS_COUNT)]
    for i, p in enumerate(proxies):
        chunks[i % PROCESS_COUNT].append(p)
    chunks = [c for c in chunks if c]

    tasks = []
    for idx, chunk in enumerate(chunks):
        yaml_path = os.path.join(BASE_DIR, f"temp_nodes_{idx}.yaml")
        out_path = os.path.join(BASE_DIR, f"result_nodes_{idx}.yaml")
        content = {"proxies": chunk,
                   "proxy-groups": [{"name": f"测速组{idx}", "type": "select", "proxies": [p["name"] for p in chunk]}],
                   "rules": [f"MATCH,测速组{idx}"]}
        try:
            with open(yaml_path, "w", encoding="utf-8") as f:
                yaml.dump(content, f, allow_unicode=True, Dumper=SingleQuoteDumper)
        except Exception as e:
            logger.error(f"写入临时配置 P{idx} 失败: {e}")
            continue
        tasks.append((idx, yaml_path, out_path))

    all_results, lock = [], threading.Lock()
    header_shown = threading.Event()

    def worker(idx, yp, op):
        res = _run_proc(idx, yp, op, header_shown, url_supported)
        with lock: all_results.extend(res)

    threads = [threading.Thread(target=worker, args=t) for t in tasks]
    for t in threads: t.start()
    for t in threads: t.join()
    return all_results


def _write_result(proxies):
    for p in proxies:
        original = str(p.get("name") or "未命名")
        delay = p.get("_delay")
        delay_str = f"{int(delay)}ms" if delay is not None else "N/A"
        spd_str = f"{p['_spd']:.2f}MB/s"
        p["name"] = f"{original} [{delay_str} | {spd_str}]"
        p.pop("_spd", None)
        p.pop("_delay", None)

    proxy_names = [str(p.get("name")) for p in proxies]
    content = {
        "proxies": proxies,
        "proxy-groups": [
            {"name": "节点选择", "type": "select", "proxies": ["自动选择"] + proxy_names + ["DIRECT", "REJECT"]},
            {"name": "自动选择", "type": "url-test", "proxies": proxy_names,
             "url": "http://www.gstatic.com/generate_204", "interval": 300}
        ],
        "rules": ["MATCH,节点选择"]
    }
    try:
        with open(OUTPUT_YAML, "w", encoding="utf-8") as f:
            yaml.dump(content, f, allow_unicode=True, Dumper=SingleQuoteDumper)
        logger.info(f"结果已写入: {OUTPUT_YAML}")
    except Exception as e:
        logger.error(f"写入结果失败: {e}")


# ================= 程序入口 =================
if __name__ == "__main__":
    try:
        logger.info("================ 开始执行定时测速 ================")
        cfg = load_config()
        urls = cfg.get("sub_urls", [])

        if not urls:
            logger.error("订阅列表为空，请检查 config.json 中的 sub_urls 数组。")
            sys.exit(1)

        url_supported = _probe_server_url()
        logger.info(f"共 {len(urls)} 个订阅，开始拉取...")

        proxies, errors = fetch_all(urls)
        if errors: logger.warning(f"{len(errors)} 个订阅失败，已跳过。")
        if not proxies:
            logger.error("没有可测速的有效节点，退出。")
            sys.exit(1)

        logger.info(f"合并后共 {len(proxies)} 个节点，开始测速...")
        results = _speedtest_all(proxies, url_supported)

        valid = []
        for p in results:
            spd = p.get("_spd") or 0
            loss = float(p.get("packet-loss") or p.get("packetLoss") or 0)
            if spd > 0 and loss < 100:
                valid.append(p)

        if not valid:
            logger.error("所有节点测速均失败，退出。")
            sys.exit(1)

        valid.sort(key=lambda x: x["_spd"], reverse=True)
        top_n = valid[:TOP_N]
        logger.info(f"有效节点 {len(valid)} 个，取前 {len(top_n)} 个写入 YAML。")

        _write_result(top_n)
        logger.info(f"最优节点: {top_n[0].get('name')}")
        logger.info("================ 测速任务执行完毕 ================")
        sys.exit(0)
    except Exception as e:
        logger.exception(f"发生未捕获的异常: {e}")
        sys.exit(1)
