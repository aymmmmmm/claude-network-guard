#!/usr/bin/python3
"""Optional public probes and local diagnostics. Never used to decide CLI access."""
import argparse
from concurrent.futures import ThreadPoolExecutor
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import secrets
import socket
import struct
import subprocess
import sys
import time

import guard

STUN_COOKIE = bytes.fromhex("2112a442")
STUN_SERVERS = (
    ("stun.cloudflare.com", 3478),
    ("stun.l.google.com", 19302),
    ("stun.miwifi.com", 3478),
    ("stun.chat.bilibili.com", 3478),
)
TIMEOUT = 4
INTELLIGENCE_CACHE_AGE = 900
SERVICE_URLS = (
    ("api.anthropic.com", "https://api.anthropic.com/v1/models"),
    ("claude.ai", "https://claude.ai/cdn-cgi/trace"),
    ("anthropic.com", "https://www.anthropic.com/"),
)
RISK_FIELDS = {
    "vpn": "is_vpn", "proxy": "is_proxy", "tor": "is_tor",
    "crawler": "is_crawler", "abuse": "is_abuser",
}
ENV_NAMES = (*guard.PROXY_ENV, "ANTHROPIC_BASE_URL", "ANTHROPIC_API_KEY",
             "ANTHROPIC_AUTH_TOKEN", "CLAUDE_CODE_USE_BEDROCK", "CLAUDE_CODE_USE_VERTEX",
             "CLAUDE_CODE_USE_FOUNDRY")


def command(*arguments, timeout=TIMEOUT, input_text=None):
    try:
        result = subprocess.run(arguments, capture_output=True, text=True, errors="replace", timeout=timeout, input=input_text)
        return result.stdout.strip() if result.returncode == 0 else ""
    except (OSError, subprocess.TimeoutExpired):
        return ""


def public_ip(value, version=None):
    if not isinstance(value, str):
        return None
    try:
        addr = ipaddress.ip_address(value.strip())
    except ValueError:
        return None
    if addr.is_global and not addr.is_multicast and (version is None or addr.version == version):
        return str(addr)
    return None


def record(value):
    return value if isinstance(value, dict) else {}


def decode_json(text):
    try:
        return json.loads(text)
    except (TypeError, ValueError):
        return None


def read_record(path):
    try:
        with path.open("rb") as stream:
            return record(decode_json(stream.read(2 * 1024 * 1024)))
    except OSError:
        return {}


def request(url, via_proxy=False, discard_body=False, json_body=None, timeout=TIMEOUT):
    proxy = f"http://{guard.UPSTREAM[0]}:{guard.UPSTREAM[1]}" if via_proxy else ""
    post = ("--header", "Content-Type: application/json", "--data-binary", "@-") if json_body else ()
    output = command(
        "/usr/bin/curl", "-qsS", "--proxy", proxy, "--noproxy", "" if via_proxy else "*",
        "--proto", "=https", "--connect-timeout", str(min(5, timeout)), "--max-time", str(timeout),
        "--max-filesize", "262144", "--output", "/dev/null" if discard_body else "-",
        "--write-out", "\n%{http_code} %{time_total}", *post, url, timeout=timeout + 1,
        input_text=json.dumps(json_body) if json_body else None,
    )
    # command() strips leading newlines when the body is empty.
    body, _, metadata = output.rpartition("\n")
    try:
        status, elapsed = (metadata or output).split()
        return int(status), round(float(elapsed) * 1000), body
    except (ValueError, OverflowError):
        return None, None, ""


def trace_exit(url):
    status, _, body = request(url)
    if status != 200:
        return {}
    return dict(line.split("=", 1) for line in body.splitlines() if "=" in line)


def domestic_exit():
    status, _, body = request("https://myip.ipip.net/json")
    if status == 200:
        data = record(record(decode_json(body)).get("data"))
        address = public_ip(data.get("ip"), 4)
        if address:
            raw_location = data.get("location")
            location = [part for part in raw_location if isinstance(part, str) and part] if isinstance(raw_location, list) else []
            return dict(address=address, location=" · ".join(location[:5]), source="ipip.net")
    status, _, body = request("https://4.ipw.cn")
    return dict(address=public_ip(body, 4) if status == 200 else None, source="ipw.cn")


def cloudflare_exit():
    for url in ("https://1.1.1.1/cdn-cgi/trace", "https://www.cloudflare.com/cdn-cgi/trace"):
        fields = trace_exit(url)
        address = public_ip(fields.get("ip"))
        if address:
            return dict(address=address, location=clean_text(fields.get("loc")), source="Cloudflare Trace")
    return dict(address=None, source="Cloudflare Trace")


def bool_signal(value):
    if isinstance(value, bool):
        return value
    if isinstance(value, str) and value.strip():
        signal = value.strip().lower()
        if signal in {"unknown", "null", "n/a"}:
            return None
        return signal not in {"false", "0"}
    return None


def clean_text(*values):
    return next((value.strip()[:160] for value in values if isinstance(value, str) and value.strip()), None)


def fetch_intelligence(expected, key):
    # Each provider looks up the request's own IP. Compare the exit locally.
    status, _, body = request("https://api.ipquery.io/?format=json", via_proxy=True, timeout=7)
    data = record(decode_json(body)) if status == 200 else {}
    matched = public_ip(data.get("ip")) == expected
    location = record(data.get("location")) if matched else {}
    organization = record(data.get("isp")) if matched else {}
    risk = record(data.get("risk")) if matched else {}
    seen_different = bool(public_ip(data.get("ip")) and not matched)
    supplement = {}
    if key or not matched:
        extra_status, _, extra_body = request("https://api.ipapi.is/", via_proxy=True, timeout=7,
                                               json_body={"key": key} if key else None)
        candidate = record(decode_json(extra_body)) if extra_status == 200 else {}
        address = public_ip(candidate.get("ip"))
        if address == expected:
            supplement = candidate
        elif address:
            seen_different = True
    if not matched and not supplement:
        return dict(state="different_exit" if seen_different else "unavailable")
    extra_location = record(supplement.get("location"))
    extra_org = record(supplement.get("company"))
    extra_asn = record(supplement.get("asn"))
    hosting = bool_signal(supplement.get("is_datacenter", risk.get("is_datacenter")))
    signals = {label: bool_signal(supplement.get(field, risk.get(field))) for label, field in RISK_FIELDS.items()}
    penalties = {"vpn": 15, "proxy": 18, "tor": 40, "crawler": 5, "abuse": 30}
    score = None
    if hosting is not None and all(signals[name] is not None for name in ("vpn", "proxy", "tor")):
        score = max(0, 100 - 25 * hosting - sum(penalties[name] for name, flagged in signals.items() if flagged))
        if any(flagged is None for flagged in signals.values()):
            score = min(score, 90)
    asn = extra_asn.get("asn")
    return dict(state="matched", address=expected, score=score, risks=signals,
                country=clean_text(location.get("country_code"), extra_location.get("country_code"), supplement.get("country")),
                city=clean_text(location.get("city"), extra_location.get("city"), supplement.get("city")),
                region=clean_text(location.get("state"), extra_location.get("state"), supplement.get("region")),
                asn=clean_text(organization.get("asn"), f"AS{asn}" if isinstance(asn, int) else asn, supplement.get("asn")),
                organization=clean_text(organization.get("isp"), organization.get("org"), extra_org.get("name"), supplement.get("company")),
                networkType="hosting" if hosting else clean_text(extra_org.get("type"), "non_hosting") if hosting is False else None,
                timezone=clean_text(location.get("timezone"), extra_location.get("timezone"), supplement.get("timezone")))


def ip_intelligence(expected, key=None):
    if not expected:
        return dict(state="no_reference")
    cache_file = guard.RUNTIME / "ip-intelligence.json"
    cached = read_record(cache_file)
    saved_at = cached.get("sampled")
    valid_cache = (cached.get("state") == "matched" and cached.get("address") == expected
                   and isinstance(saved_at, (int, float)) and 0 <= time.time() - saved_at < INTELLIGENCE_CACHE_AGE)
    fresh = fetch_intelligence(expected, key)
    if valid_cache and (fresh["state"] != "matched"
                        or (fresh.get("score") is None and cached.get("score") is not None)):
        return dict(cached, cached=True)
    if fresh["state"] == "matched":
        fresh["sampled"] = time.time()
        try:
            guard.write_json(cache_file, fresh)
        except OSError:
            pass
    return fresh


def service_latency(target):
    host, url = target
    status, elapsed, _ = request(url, via_proxy=True, discard_body=True)
    return dict(host=host, status=status, durationMs=elapsed)


def resolved_v4(host):
    output = command("/usr/bin/dscacheutil", "-q", "host", "-a", "name", host, timeout=3)
    matches = re.findall(r"^ip_address:\s*(\S+)", output, flags=re.MULTILINE)
    return matches[0] if matches else None


def external_resolvers():
    token = secrets.token_hex(12)
    status, _, body = request(f"https://{token}.edns.ip-api.com/json")
    dns = record(record(decode_json(body)).get("dns")) if status == 200 else {}
    if address := public_ip(dns.get("ip")):
        return {address: clean_text(dns.get("geo"))}, "EDNS"

    # Connect to the random hostnames so Fake-IP tunnels must actually resolve them.
    test_id = str(10**8 + secrets.randbelow(9 * 10**8))
    with ThreadPoolExecutor(max_workers=4) as executor:
        triggers = [
            executor.submit(request, f"https://{index}.{test_id}.bash.ws", discard_body=True)
            for index in range(1, 5)
        ]
        for trigger in triggers:
            trigger.result()
    status, _, body = request(f"https://bash.ws/dnsleak/test/{test_id}?json=2")
    payload = decode_json(body) if status == 200 else None
    observations = {}
    for item in payload if isinstance(payload, list) else []:
        if not isinstance(item, dict) or item.get("type") != "dns":
            continue
        if address := public_ip(item.get("ip")):
            observations[address] = clean_text(item.get("country_name"))
    return observations, "bash.ws"


def dns_audit():
    fake_net = ipaddress.ip_network("198.18.0.0/15")
    addresses = [resolved_v4(host) for host in guard.TRACE_HOSTS]
    if all(addresses):
        try:
            fake_ip = all(ipaddress.ip_address(address) in fake_net for address in addresses)
        except ValueError:
            fake_ip = None
    else:
        fake_ip = None
    resolvers, source = external_resolvers()
    labels = sorted({label for label in resolvers.values() if label})
    mismatch = any("china" in label.lower() or "中国" in label for label in labels)
    state = "domestic_resolver" if mismatch else "observed" if resolvers else "unresolved"
    return dict(state=state, fakeIP=fake_ip, resolver=next(iter(resolvers), None),
                resolvers=list(resolvers), organization=" · ".join(labels) or None,
                source=source if resolvers else None)


def stun_address(packet, transaction):
    if len(packet) < 20:
        return None
    kind, length = struct.unpack_from("!HH", packet)
    if (kind != 0x0101 or length % 4 or 20 + length > len(packet)
            or packet[4:20] != STUN_COOKIE + transaction):
        return None
    offset = 20
    mapped = None
    while offset + 4 <= 20 + length:
        kind, size = struct.unpack_from("!HH", packet, offset)
        offset += 4
        end = offset + size
        if end > 20 + length:
            return None
        if kind in (0x0001, 0x0020) and size in (8, 20):
            family = packet[offset + 1]
            address = packet[offset + 4:end]
            if (family, len(address)) in ((1, 4), (2, 16)):
                if kind == 0x0020:
                    mask = STUN_COOKIE + transaction
                    address = bytes(byte ^ mask[index] for index, byte in enumerate(address))
                    return public_ip(str(ipaddress.ip_address(address)))
                mapped = public_ip(str(ipaddress.ip_address(address)))
        offset = (end + 3) & ~3
    return mapped


def stun_probe(server):
    transaction = secrets.token_bytes(12)
    packet = struct.pack("!HH", 1, 0) + STUN_COOKIE + transaction
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
            probe.settimeout(1.75)
            probe.connect(server)
            probe.send(packet)
            return stun_address(probe.recv(2048), transaction)
    except OSError:
        return None


def udp_audit(reference):
    with ThreadPoolExecutor(max_workers=len(STUN_SERVERS)) as executor:
        replies = list(executor.map(stun_probe, STUN_SERVERS))
    addresses = sorted(set(filter(None, replies)))
    state = "unresolved"
    if addresses:
        if not reference:
            state = "multiple" if len(addresses) > 1 else "no_reference"
        else:
            state = "matched" if all(address == reference for address in addresses) else "different"
    return dict(state=state, addresses=addresses, replies=sum(reply is not None for reply in replies), total=len(replies))


def trusted_exit():
    state = guard.read_json(guard.STATE)
    if not isinstance(state, dict) or state.get("allowed") is not True or state.get("paused"):
        return None
    checked = state.get("checked")
    if not isinstance(checked, (int, float)) or not 0 <= time.time() - checked < guard.HEALTH_LIFETIME:
        return None
    baseline = public_ip(state.get("baselineIPv4"), 4)
    endpoints = state.get("endpoints")
    if not isinstance(endpoints, list):
        return None
    results = {item.get("host"): item for item in endpoints
               if isinstance(item, dict) and isinstance(item.get("host"), str)}
    if baseline and all(results.get(host, {}).get("address") == baseline and
                        results.get(host, {}).get("code") == "ready" for host in guard.TRACE_HOSTS):
        return baseline
    return None


def public_audit(key=None):
    reference = trusted_exit()
    baseline = reference or public_ip(guard.read_json(guard.BASELINE).get("ip"), 4)
    with ThreadPoolExecutor(max_workers=8) as executor:
        domestic = executor.submit(domestic_exit)
        cloudflare = executor.submit(cloudflare_exit)
        risk = executor.submit(ip_intelligence, baseline, key)
        dns = executor.submit(dns_audit)
        udp = executor.submit(udp_audit, reference)
        latency = [executor.submit(service_latency, target) for target in SERVICE_URLS]
        return dict(checked=time.time(), claudeAddress=reference, domestic=domestic.result(),
                    cloudflare=cloudflare.result(), intelligence=risk.result(), dns=dns.result(),
                    udp=udp.result(), latency=[probe.result() for probe in latency])


def browser_language(application):
    profiles = {"com.google.Chrome": "Google/Chrome", "com.microsoft.edgemac": "Microsoft Edge",
                "com.brave.Browser": "BraveSoftware/Brave-Browser"}
    if application not in profiles:
        return None
    root = Path.home() / "Library/Application Support" / profiles[application]
    last = record(read_record(root / "Local State").get("profile")).get("last_used")
    if not isinstance(last, str) or not re.fullmatch(r"Default|Profile [0-9]+", last):
        last = "Default"
    options = record(read_record(root / last / "Preferences").get("intl"))
    return clean_text(options.get("accept_languages"))


def short_digest(value):
    return hashlib.sha256(value.encode()).hexdigest()[:8] if isinstance(value, str) and value else None


def cli_audit(browser=None):
    user_dir = Path.home()
    dirs = [Path(directory) for directory in os.get_exec_path() if os.path.isabs(directory)]
    dirs += [user_dir / ".local/bin", Path("/opt/homebrew/bin"), Path("/usr/local/bin")]
    processes = command("/bin/ps", "-axo", "comm=")
    running = [Path(line.strip()) for line in processes.splitlines() if Path(line.strip()).name == "claude"]
    dirs += [process.parent for process in running if process.is_absolute()]
    paths = {}
    for directory in dirs:
        candidate = directory / "claude"
        if candidate.is_file() and os.access(candidate, os.X_OK):
            paths.setdefault(os.path.realpath(candidate), str(candidate))
    path = next(iter(paths.values()), None)
    version = command(path, "--version", timeout=3) if path else ""
    version_match = re.search(r"\b\d+\.\d+\.\d+(?:[-+][A-Za-z0-9.-]+)?\b", version)
    version = version_match.group() if version_match else None
    settings = record(read_record(user_dir / ".claude/settings.json").get("env"))
    claude = read_record(user_dir / ".claude.json")
    account = record(claude.get("oauthAccount"))
    return dict(path=path, version=version, installations=len(paths),
                installedVia="homebrew" if path and "Cellar" in os.path.realpath(path) else
                "npm" if path and "node_modules" in os.path.realpath(path) else
                "native" if path and path.startswith(str(user_dir / ".local")) else None,
                cachedAccount=bool(account),
                userDigest=short_digest(claude.get("userID")), machineDigest=short_digest(claude.get("machineID")),
                browserLanguage=browser_language(browser),
                running=len(running),
                overrides=sorted({name for name in ENV_NAMES if settings.get(name) or os.environ.get(name)}))


def repair():
    try:
        guard.verify_profile()
    except (ValueError, OSError):
        return dict(state="check_profile")
    try:
        guard.tunnel_status()
        return dict(state="already_connected")
    except ValueError:
        pass
    except (OSError, subprocess.SubprocessError):
        return dict(state="manual")
    try:
        subprocess.run(["/usr/sbin/scutil", "--nc", "start", "Shadowrocket"], capture_output=True,
                       check=True, timeout=5)
    except (OSError, subprocess.SubprocessError):
        return dict(state="manual")
    for _ in range(8):
        time.sleep(0.4)
        try:
            guard.tunnel_status()
            return dict(state="reconnected")
        except (ValueError, OSError, subprocess.SubprocessError):
            continue
    return dict(state="manual")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("local", "public", "repair"))
    parser.add_argument("--key-stdin", action="store_true")
    parser.add_argument("--browser")
    args = parser.parse_args()
    if args.action == "public":
        key = sys.stdin.read(513).strip() if args.key_stdin else None
        result = public_audit(key if key and len(key) <= 512 else None)
    elif args.action == "local":
        result = cli_audit(args.browser)
    else:
        result = repair()
    print(json.dumps(result, ensure_ascii=False))


if __name__ == "__main__":
    main()
