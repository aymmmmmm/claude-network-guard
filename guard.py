#!/usr/bin/python3
"""Local diagnostics and a fail-closed HTTPS bridge for protected Claude Code sessions."""
import argparse
from concurrent.futures import ThreadPoolExecutor
import fcntl
import http.client
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import ipaddress
import json
import os
from pathlib import Path
import plistlib
import re
import secrets
import select
import shutil
import signal
import socket
import subprocess
import threading
import time

RUNTIME = Path.home() / "Library/Application Support/Claude Network Guard"
BASELINE = RUNTIME / "baseline.json"
STATE = RUNTIME / "status.json"
EVENTS = RUNTIME / "events.json"
PROFILE = "Shadowrocket-Mac-Oregon-断流熔断.db"
PREFS = (Path.home() / "Library/Group Containers/group.com.liguangming.Shadowrocket"
         / "Library/Preferences/group.com.liguangming.Shadowrocket.plist")
UPSTREAM = "127.0.0.1", 1082
DOMAINS = ("anthropic.com", "claude.ai", "claude.com", "claudeusercontent.com",
           "claudemcpclient.com")
TRACE_HOSTS = "api.anthropic.com", "claude.ai"
PROXY_ENV = ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY", "http_proxy",
             "https_proxy", "all_proxy", "no_proxy")
CHECK_INTERVAL = 180  # Between checks while the exit is healthy.
RETRY_INTERVAL = 4  # Between checks while blocked, so recovery stays quick.
HEALTH_LIFETIME = 210  # Must outlast CHECK_INTERVAL plus one slow check.
EVENT_LIMIT = 200


def run(*command, timeout=4):
    result = subprocess.run(command, capture_output=True, text=True, timeout=timeout)
    if result.returncode:
        raise OSError(result.returncode)
    return result.stdout


def write_json(path, value):
    RUNTIME.mkdir(mode=0o700, parents=True, exist_ok=True)
    staging = path.with_name("." + path.name + "-" + secrets.token_hex(4))
    try:
        with os.fdopen(os.open(staging, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600), "w") as stream:
            json.dump(value, stream, ensure_ascii=False)
        staging.replace(path)
    finally:
        staging.unlink(missing_ok=True)


def read_json(path):
    try:
        return json.loads(path.read_text())
    except (OSError, ValueError):
        return {}


def tunnel_status():
    state = run("/usr/sbin/scutil", "--nc", "status", "Shadowrocket")
    match = re.search(r"\bInterfaceName\s*:\s*(utun\d+)", state)
    if not state.startswith("Connected\n") or not match:
        raise ValueError("Shadowrocket TUN 未连接。请打开 Shadowrocket 的连接开关。")
    return match[1]


def verify_profile():
    with PREFS.open("rb") as stream:
        config = plistlib.load(stream)
    prefix = "group.com.liguangming."
    if config.get(prefix + "GlobalRoutingMethod") != "Config":
        raise ValueError("请把 Shadowrocket「全局路由」切回「配置」。")
    if config.get(prefix + "CurrentRuleFileName") != PROFILE:
        raise ValueError("请在 Shadowrocket 启用「Shadowrocket-Mac-Oregon-断流熔断.conf」。")


class ProbeFailure(ValueError):
    def __init__(self, code, reason, address=None):
        super().__init__(reason)
        self.code = code
        self.address = address


def probe_error(code, http_status, proxy_status, tls_time):
    if code == 28:
        if proxy_status == 200 and tls_time == 0:
            return "已连上 Shadowrocket，但与网站建立安全连接超时"
        if tls_time > 0:
            return "已连上网站，但等待检测结果超时"
        return "等待代理建立连接超时"
    if proxy_status >= 400:
        return f"Shadowrocket 无法打开连接（HTTP {proxy_status}）"
    if http_status >= 400:
        return f"网站返回错误（HTTP {http_status}）"
    return {
        5: "无法解析代理地址",
        6: "无法解析网站域名",
        7: "连不上本机 Shadowrocket 代理",
        35: "建立安全连接失败",
        52: "网站未返回数据",
        55: "发送检测请求失败",
        56: "读取结果时连接中断",
        60: "网站证书验证失败",
        63: "网站返回的检测数据超过大小限制",
    }.get(code, f"检测请求失败（错误码 {code}）")


def trace(host):
    try:
        response = subprocess.run([
            "/usr/bin/curl", "-qfsS", "--noproxy", "", "--proxy",
            f"http://{UPSTREAM[0]}:{UPSTREAM[1]}", "--connect-timeout", "5",
            "--max-time", "6", "--max-filesize", "16384",
            "--write-out", "\n%{http_code} %{http_connect} %{time_appconnect}",
            f"https://{host}/cdn-cgi/trace",
        ], capture_output=True, text=True, errors="replace", timeout=7)
    except subprocess.TimeoutExpired as error:
        raise ProbeFailure("probe", f"{host}：检测请求超时") from error
    except OSError as error:
        raise ProbeFailure("probe", f"{host}：无法发起检测请求") from error
    body, _, metadata = response.stdout.rpartition("\n")
    if response.returncode:
        try:
            http, proxy, tls = metadata.split()
            reason = probe_error(response.returncode, int(http), int(proxy), float(tls))
        except ValueError:
            reason = probe_error(response.returncode, 0, 0, 0)
        raise ProbeFailure("probe", f"{host}：{reason}")
    data = dict(line.split("=", 1) for line in body.splitlines() if "=" in line)
    try:
        address = ipaddress.ip_address(data.get("ip", ""))
    except ValueError as error:
        raise ProbeFailure("probe", f"{host}：检测结果没有有效的公网地址") from error
    if not address.is_global or address.version != 4:
        raise ProbeFailure("address", f"{host}：检测到的出口不符合美国公网 IPv4 要求")
    if data.get("loc") != "US":
        raise ProbeFailure("address", f"{host}：检测到的出口不符合美国公网 IPv4 要求", str(address))
    return str(address)


def probe_endpoint(host):
    start = time.monotonic()
    try:
        address = trace(host)
    except ProbeFailure as error:
        return dict(host=host, code=error.code, address=error.address,
                    durationMs=round((time.monotonic() - start) * 1000),
                    reason=str(error).removeprefix(host + "："))
    return dict(host=host, code="ready", address=address,
                durationMs=round((time.monotonic() - start) * 1000), reason=None)


def fixed_egress(probes=None):
    with ThreadPoolExecutor(max_workers=2) as pool:
        results = list(pool.map(probe_endpoint, TRACE_HOSTS))
    if probes is not None:
        probes.extend(results)
    errors = [result for result in results if result["code"] != "ready"]
    if errors:
        code = "address" if any(error["code"] == "address" for error in errors) else "probe"
        reason = "；".join(f'{error["host"]}：{error["reason"]}' for error in errors)
        raise ProbeFailure(code, reason + "。")
    api_ip, web_ip = (result["address"] for result in results)
    if api_ip != web_ip:
        raise ProbeFailure("address", "Claude 网页与 Claude Code 服务看到的出口不一致。")
    return api_ip


def check(baseline, probes=None):
    try:
        interface = tunnel_status()
    except ValueError as error:
        return False, "tunnel", str(error)
    except (OSError, subprocess.SubprocessError):
        return False, "tunnel_unknown", "无法检查 Shadowrocket 的连接。"
    try:
        verify_profile()
    except PermissionError:
        # Finder-launched builds cannot read another app's protected preferences.
        # The named tunnel and both destination IP checks still apply.
        pass
    except (ValueError, OSError, plistlib.InvalidFileException) as error:
        detail = str(error) if isinstance(error, ValueError) else "无法读取 Shadowrocket 的规则配置。"
        return False, "rules", detail
    if not baseline:
        return False, "baseline", "尚未记录俄勒冈出口基准。"
    try:
        observed = fixed_egress(probes)
    except ProbeFailure as error:
        return False, error.code, str(error)
    try:
        if tunnel_status() != interface:
            return False, "network_change", "检测期间 Shadowrocket 的连接发生变化。"
    except (OSError, ValueError, subprocess.SubprocessError):
        return False, "network_change", "复核出口时 Shadowrocket 的连接发生变化。"
    if observed != baseline:
        return False, "address", "Claude 的出口与原来记录的俄勒冈地址不同。"
    return True, "ready", f"Shadowrocket {interface} · Claude 网页与 API 出口 IPv4 与俄勒冈基准一致"


def diagnostics():
    rows = []

    def add(key, state, detail, value=None):
        rows.append(dict(id=key, state=state, detail=detail, value=value))

    try:
        state = run("/usr/sbin/scutil", "--proxy")
        http = any(re.search(rf"^{prefix}Enable\s*:\s*1\s*$", line.strip())
                   for line in state.splitlines() for prefix in ("HTTP", "HTTPS"))
        add("proxy", "on" if http else "off", f"系统 HTTP 代理：{'已打开' if http else '未打开'}；守护代理：127.0.0.1:1082。")
    except (OSError, subprocess.SubprocessError):
        add("proxy", "unknown", "无法读取 macOS 系统代理。")
    try:
        add("tunnel", "on", f"Shadowrocket {tunnel_status()} 已连接。")
    except ValueError:
        add("tunnel", "off", "Shadowrocket 隧道没有连接。")
    except (OSError, subprocess.SubprocessError):
        add("tunnel", "unknown", "无法查询 Shadowrocket 隧道。")
    try:
        verify_profile()
        add("rules", "matched", f"当前规则配置：{PROFILE}。")
    except PermissionError:
        add("rules", "unreadable", "macOS 限制读取 Shadowrocket 偏好。")
    except ValueError as error:
        add("rules", "different", str(error))
    except (OSError, plistlib.InvalidFileException):
        add("rules", "unknown", "无法读取 Shadowrocket 偏好。")
    try:
        addresses = run("/sbin/ifconfig")
        interface = ""
        global_interfaces = set()
        for line in addresses.splitlines():
            if line and not line[0].isspace():
                interface = line.split(":", 1)[0]
            elif line.lstrip().startswith("inet6 "):
                address = ipaddress.ip_address(line.split()[1].split("%")[0])
                if address in ipaddress.ip_network("2000::/3") and not interface.startswith("utun"):
                    global_interfaces.add(interface)
        state = "present" if global_interfaces else "absent"
        detail = "有全球地址的非隧道接口：" + "、".join(sorted(global_interfaces)) if global_interfaces else "非隧道接口没有全球 IPv6 地址。"
        add("ipv6", state, detail)
    except (OSError, ValueError, subprocess.SubprocessError):
        add("ipv6", "unknown", "无法读取网络接口地址。")
    try:
        dns = run("/usr/sbin/scutil", "--dns")
        first = re.search(r"nameserver\[0\]\s*:\s*(\S+)", dns)
        if first:
            add("dns", "tunnel" if first[1] == "198.18.0.2" else "other", f"macOS 首选解析地址：{first[1]}。")
        else:
            add("dns", "unknown", "macOS 没有返回首选解析地址。")
    except (OSError, subprocess.SubprocessError):
        add("dns", "unknown", "无法读取 macOS 域名解析设置。")
    zone = os.path.realpath("/etc/localtime").split("/zoneinfo/")[-1]
    add("time", "override" if os.environ.get("TZ") else "system",
        f"macOS 时区：{zone}；当前进程{'设置了' if os.environ.get('TZ') else '未设置'} TZ。", zone)
    names = [name for name in (*PROXY_ENV, "ANTHROPIC_BASE_URL", "CLAUDE_CODE_USE_BEDROCK",
                              "CLAUDE_CODE_USE_VERTEX", "CLAUDE_CODE_USE_FOUNDRY")
             if os.environ.get(name)]
    add("environment", "override" if names else "default",
        "当前进程设有：" + "、".join(names) if names else "当前进程未设置代理或模型服务地址的覆盖变量。")
    return rows


class Gate:
    def __init__(self, control):
        self.control = control
        self.revision = -1
        self.lock = threading.Lock()
        self.deadline = 0.0
        self.expires = 0.0  # Wall clock: monotonic time stops while the Mac sleeps.
        self.streams = set()

    def allowed(self):
        with self.lock:
            return self.current()

    def current(self):
        return (self.revision == self.control["revision"] and time.monotonic() < self.deadline
                and time.time() < self.expires)

    def update(self, allowed, revision=-1):
        with self.lock:
            self.revision = revision
            self.deadline = time.monotonic() + HEALTH_LIFETIME if allowed else 0
            self.expires = time.time() + HEALTH_LIFETIME if allowed else 0
            closing = tuple(self.streams) if not allowed else ()
        for pair in closing:
            for sock in pair:
                try:
                    sock.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass

    def register(self, pair):
        with self.lock:
            if not self.current():
                return False
            self.streams.add(pair)
            return True

    def remove(self, pair):
        with self.lock:
            self.streams.discard(pair)


class Bridge(BaseHTTPRequestHandler):
    rbufsize = 0

    def setup(self):
        super().setup()
        self.connection.settimeout(5)

    def log_message(self, *_):
        pass

    def do_GET(self):
        if self.path == "/status" and secrets.compare_digest(self.headers.get("X-Guard-Token", ""),
                                                            self.server.token):
            self.reply(200 if self.server.gate.allowed() else 503, b"")
        elif self.path == "/webrtc" and self.local_request():
            page = Path(__file__).with_name("webrtc.html").read_text()
            body = (page.replace("%%BASELINE%%", json.dumps(self.server.baseline))
                    .replace("%%WEB_TOKEN%%", json.dumps(self.server.web_token))).encode()
            self.reply(200, body)
        else:
            self.reply(404, b"")

    def local_request(self):
        return self.headers.get("Host") == f"127.0.0.1:{self.server.server_port}"

    def do_POST(self):
        if self.path != "/webrtc-result" or not self.local_request() or not secrets.compare_digest(
                self.headers.get("X-Web-Token", ""), self.server.web_token):
            self.reply(404, b"")
            return
        try:
            size = int(self.headers.get("Content-Length", ""))
            result = self.rfile.read(size).decode() if 0 < size <= 32 else ""
        except (OSError, ValueError):
            result = ""
        if result not in {"aligned", "different", "not_seen", "unsupported", "unknown"}:
            self.reply(400, b"")
            return
        self.server.web_result = dict(state=result, checked=time.time())
        self.reply(204, b"")

    def reply(self, status, body):
        self.send_response(status)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if body:
            self.wfile.write(body)

    def do_CONNECT(self):
        match = re.fullmatch(r"([a-zA-Z0-9.-]+):443", self.path)
        host = match[1].lower() if match else ""
        if len(host) > 253 or not any(host == d or host.endswith("." + d) for d in DOMAINS):
            self.reply(403, b"")
            return
        gate = self.server.gate
        if not gate.allowed():
            self.reply(503, b"")
            return
        established = False
        try:
            with socket.create_connection(UPSTREAM, timeout=4) as relay:
                pair = self.connection, relay
                if not gate.register(pair):
                    self.reply(503, b"")
                    return
                try:
                    target = f"{host}:443"
                    relay.sendall(f"CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n".encode("ascii"))
                    response = bytearray()
                    while b"\r\n\r\n" not in response and len(response) < 16384:
                        data = relay.recv(2048)
                        if not data:
                            break
                        response.extend(data)
                    header, complete, extra = response.partition(b"\r\n\r\n")
                    if not complete or header.split(b"\r\n", 1)[0].split()[1:2] != [b"200"] or not gate.allowed():
                        self.reply(502, b"")
                        return
                    self.wfile.write(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                    established = True
                    if extra:
                        self.connection.sendall(extra)
                    while gate.allowed():
                        ready, _, _ = select.select(pair, [], [], 0.5)
                        for source in ready:
                            data = source.recv(32768)
                            if not data or not gate.allowed():
                                return
                            destination = relay if source is self.connection else self.connection
                            destination.sendall(data)
                finally:
                    gate.remove(pair)
        except OSError:
            if not established:
                try:
                    self.reply(502, b"")
                except OSError:
                    pass


def monitor(parent=None):
    RUNTIME.mkdir(mode=0o700, parents=True, exist_ok=True)
    with (RUNTIME / "monitor.lock").open("a") as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            return 75
        serve(parent)
        return 0


class EventHistory:
    def __init__(self):
        saved = read_json(EVENTS)
        entries = saved.get("events", []) if isinstance(saved, dict) else []
        self.entries = [event for event in entries if isinstance(event, dict)
                        and {"id", "code", "reason", "checked"} <= event.keys()] if isinstance(entries, list) else []
        self.last = (self.entries[0]["code"], self.entries[0]["reason"]) if self.entries else None

    def record(self, code, reason, checked):
        if code == "ready":
            if self.last is None or self.last[0] == "ready":
                return
            reason = "已重新确认原来的俄勒冈出口，受保护会话可以联网。"
        if self.last == (code, reason):
            return
        event = dict(id=secrets.token_hex(8), code=code, reason=reason, checked=checked)
        entries = [event, *self.entries[:EVENT_LIMIT-1]]
        write_json(EVENTS, {"events": entries})
        self.entries = entries
        self.last = code, reason


def serve(parent):
    control = {"revision": 0, "stop": False, "paused": False, "network_change": False}
    gate = Gate(control)
    incoming, outgoing = socket.socketpair()
    outgoing.setblocking(False)
    incoming.setblocking(False)
    signal.set_wakeup_fd(outgoing.fileno())

    def on_signal(sig, _):
        if sig == signal.SIGHUP:
            return  # Wake for a fresh check without closing healthy connections.
        control["revision"] += 1
        if sig == signal.SIGTERM:
            control["stop"] = True
        elif sig == signal.SIGUSR2:
            control["paused"] = not control["paused"]
        elif sig == signal.SIGUSR1:
            control["network_change"] = True

    for sig in (signal.SIGTERM, signal.SIGUSR1, signal.SIGUSR2, signal.SIGHUP):
        signal.signal(sig, on_signal)
    server = ThreadingHTTPServer(("127.0.0.1", 0), Bridge)
    server.gate = gate
    server.token = secrets.token_hex(24)
    server.web_token = secrets.token_hex(24)
    server.web_result = None
    server.baseline = ""
    threading.Thread(target=server.serve_forever, daemon=True).start()
    history = EventHistory()
    try:
        while not control["stop"] and (parent is None or os.getppid() == parent):
            revision = control["revision"]
            if control["network_change"]:
                control["network_change"] = False
                if not control["paused"]:
                    history.record("network_change", "Mac 检测到网络切换或刚从睡眠唤醒，正在重新确认俄勒冈线路。", time.time())
            server.baseline = read_json(BASELINE).get("ip", "")
            probes = []
            allowed, code, reason = ((False, "paused", "已手动断开受保护的 Claude Code。") if control["paused"]
                               else check(server.baseline, probes))
            if revision != control["revision"]:
                gate.update(False)
                continue
            gate.update(allowed, revision)
            checked = time.time()
            history.record(code, reason, checked)
            write_json(STATE, dict(allowed=allowed, code=code, reason=reason, port=server.server_port,
                                   token=server.token, paused=control["paused"], checked=checked,
                                   pid=os.getpid(), webRTC=server.web_result, baselineIPv4=server.baseline,
                                   endpoints=[] if code == "network_change" else probes))
            interval = CHECK_INTERVAL if allowed else RETRY_INTERVAL
            # Short waits notice sleep and a closed menu app without contacting any site.
            while 0 <= time.time() - checked < interval and (parent is None or os.getppid() == parent):
                if select.select([incoming], [], [], min(RETRY_INTERVAL, interval))[0]:
                    incoming.recv(4096)
                    break
    finally:
        gate.update(False)
        server.shutdown()
        server.server_close()
        signal.set_wakeup_fd(-1)
        incoming.close()
        outgoing.close()
        STATE.unlink(missing_ok=True)


def guarded_session(arguments, self_test=False):
    state = read_json(STATE)
    port = state.get("port")
    if not isinstance(port, int) or not 1 <= port <= 65535:
        raise ValueError("请先打开「Claude 网络守护」菜单栏程序。")
    connection = http.client.HTTPConnection("127.0.0.1", port, timeout=2)
    try:
        connection.request("GET", "/status", headers={"X-Guard-Token": state["token"]})
        if connection.getresponse().status != 200:
            raise ValueError("守护当前禁止启动。请在菜单栏查看检测结果。")
    finally:
        connection.close()

    sandbox = (f'(version 1) (allow default) (deny network*) '
               f'(allow network-outbound (remote tcp "localhost:{port}"))')
    if self_test:
        target = "/usr/bin/curl"
        arguments = ["-qfsS", "--max-time", "8", "--output", "/dev/null",
                     "--write-out", "隔离后访问 Anthropic HTTP %{http_code}\n",
                     "https://api.anthropic.com/cdn-cgi/trace"]
    else:
        target = shutil.which("claude")
        if not target:
            raise ValueError("当前终端找不到本机的 claude 命令。此程序只保护本机启动的 CLI。")
    proxy = f"http://127.0.0.1:{port}"
    env = os.environ.copy()
    for name in PROXY_ENV:
        env[name] = "" if name.lower() == "no_proxy" else proxy
    os.execve("/usr/bin/sandbox-exec", ["sandbox-exec", "-p", sandbox, target, *arguments], env)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("monitor", "report", "check", "pin", "launch", "self-test"))
    parser.add_argument("args", nargs=argparse.REMAINDER)
    args = parser.parse_args()
    try:
        if args.action == "monitor":
            return monitor(int(args.args[0]) if args.args else None)
        elif args.action == "pin":
            if BASELINE.exists():
                raise ValueError("已有俄勒冈基准。请先核对出口，不自动覆盖。")
            before = tunnel_status()
            verify_profile()
            address = fixed_egress()
            if before != tunnel_status():
                raise ValueError("检测期间 TUN 接口发生变化。")
            write_json(BASELINE, {"ip": address})
            print("已记录两个 Claude 入口共同使用的美国 IPv4。")
        elif args.action == "report":
            print(json.dumps(diagnostics(), ensure_ascii=False))
        elif args.action == "check":
            allowed, _, reason = check(read_json(BASELINE).get("ip", ""))
            print(reason, *(row["detail"] for row in diagnostics()), sep="\n")
            return 0 if allowed else 1
        else:
            guarded_session(args.args, self_test=args.action == "self-test")
    except (OSError, ValueError, KeyError, http.client.HTTPException, subprocess.SubprocessError) as error:
        print(str(error) if isinstance(error, ValueError) else "无法完成操作。请检查菜单栏状态。", file=os.sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
