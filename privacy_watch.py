"""Local privacy and version observations. No network, client execution or config writes."""
import fcntl
import plistlib
import re
import tempfile
import time
import argparse
import json
import os
import stat
import sys
from pathlib import Path

# Semantics from Anthropic's environment variable reference, not a plugin API.
PRESENT = ("CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC", "DISABLE_TELEMETRY",
           "DISABLE_ERROR_REPORTING")
BOOLS = ("DO_NOT_TRACK", "CLAUDE_CODE_DISABLE_FEEDBACK_SURVEY",
         "DISABLE_FEEDBACK_COMMAND", "CLAUDE_CODE_ENABLE_TELEMETRY",
         "CLAUDE_CODE_ENABLE_FEEDBACK_SURVEY_FOR_OTEL", "DISABLE_AUTOUPDATER",
         "DISABLE_UPDATES", "CLAUDE_CODE_DISABLE_FEATURE_FLAGS", "DISABLE_GROWTHBOOK")
NAMES = PRESENT + BOOLS
LIMIT = 1024 * 1024


def flag(name, value):
    # Never return user-supplied strings. Treat non-string JSON as ambiguous.
    if not isinstance(value, str):
        return "unknown"
    if not value:
        return "empty"
    v = value.lower()
    if name in PRESENT:
        return "on_nonempty" if v in {"0", "false", "off", "no"} else "on"
    if v in {"1", "yes", "true", "on"}:
        return "on"
    if v in {"0", "no", "false", "off"}:
        return "off"
    return "unknown"


def redact(mapping):
    return {k: flag(k, mapping[k]) for k in NAMES if k in mapping}


def no_duplicates(pairs):
    obj = {}
    for k, v in pairs:
        if k in obj:
            raise ValueError()
        obj[k] = v
    return obj


def invalid_number(_):
    raise ValueError()


def parse(data):
    try:
        obj = json.loads(data.decode("utf-8-sig"), object_pairs_hook=no_duplicates,
                         parse_constant=invalid_number)
        if not isinstance(obj, dict) or not isinstance(obj.get("env", {}), dict):
            return "invalid_format", {}
        return "read", redact(obj.get("env", {}))
    except (ValueError, RecursionError, OverflowError):
        return "invalid_json", {}


def settings(root):
    """Only open a bounded, regular user-owned file below a non-symlink root."""
    try:
        if not root.is_absolute() or root.resolve() != root:
            return "unsafe_path", {}
        flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
        folder = os.open(root, flags | os.O_DIRECTORY)
        try:
            if os.fstat(folder).st_uid != os.geteuid():
                return "unsafe_path", {}
            before = os.stat("settings.json", dir_fd=folder, follow_symlinks=False)
            if not stat.S_ISREG(before.st_mode) or before.st_uid != os.geteuid():
                return "unsafe_file", {}
            if before.st_size > LIMIT:
                return "too_large", {}
            fd = os.open("settings.json", flags, dir_fd=folder)
            with os.fdopen(fd, "rb") as source:
                opened = os.fstat(fd)
                if not os.path.samestat(opened, before) or not stat.S_ISREG(opened.st_mode):
                    return "changed", {}
                data = source.read(LIMIT + 1)
                if len(data) > LIMIT:
                    return "too_large", {}
                after = os.stat("settings.json", dir_fd=folder, follow_symlinks=False)
                if (not os.path.samestat(after, opened) or
                        after.st_mtime_ns != before.st_mtime_ns or
                        len(data) != before.st_size or after.st_size != before.st_size):
                    return "changed", {}
        finally:
            os.close(folder)
        return parse(data)
    except FileNotFoundError:
        return "absent", {}
    except (OSError, RuntimeError, ValueError):
        return "unavailable", {}


def collect(user_settings=False, env=None):
    env = os.environ if env is None else env
    custom = env.get("CLAUDE_CONFIG_DIR")
    origin = "custom" if custom else "default"
    if user_settings:
        try:
            state, file_flags = settings(Path(custom) if custom else Path.home() / ".claude")
        except (RuntimeError, ValueError, OSError):
            state, file_flags = "unavailable", {}
    else:
        state, file_flags = "not_requested", {}
    caller = redact(env)
    combined = [caller, file_flags]
    enabled = {k for m in combined for k, v in m.items() if v in {"on", "on_nonempty"}}
    notes = []
    master = "CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC" in enabled
    if master or enabled.intersection({"DISABLE_AUTOUPDATER", "DISABLE_UPDATES"}):
        notes.append("review_updates")
    if master or enabled.intersection({"CLAUDE_CODE_DISABLE_FEATURE_FLAGS", "DISABLE_GROWTHBOOK",
                                       "DISABLE_TELEMETRY", "DO_NOT_TRACK"}):
        notes.append("review_remote_control")
    if enabled.intersection({"CLAUDE_CODE_ENABLE_TELEMETRY", "CLAUDE_CODE_ENABLE_FEEDBACK_SURVEY_FOR_OTEL"}):
        notes.append("review_separate_otel_policy")
    if any(v == "on_nonempty" for m in combined for v in m.values()):
        notes.append("nonempty_counts_even_if_false")
    if any(v == "unknown" for m in combined for v in m.values()):
        notes.append("unrecognized_value")
    if state not in ("read", "absent", "not_requested"):
        notes.append("user_source_unverified")
    return {
        "schema": 1, "scope": "observations_only",
        "platform": sys.platform if sys.platform in ("darwin", "linux") else "other",
        "config_root": origin, "settings_status": state,
        "user_file_flags": file_flags, "caller_flags": caller,
        "source_differences": sorted(k for k in file_flags.keys() & caller.keys()
                                     if file_flags[k] != caller[k]),
        "review": notes,
        "effective_session": "unknown",
        "excluded": ["project", "managed", "other_processes", "network_payloads"],
    }


VERSION = re.compile(r"[0-9]{1,7}\.[0-9]{1,7}\.[0-9]{1,7}")
SOURCES = ("desktop", "bundled", "npm", "native", "ssh", "homebrew")
STATES = {"absent", "read", "unsafe_path", "unsafe_file", "too_large", "changed",
          "unavailable", "invalid_json", "invalid_format"}
GOOD = ("read", "absent")
VALUES = {"on", "off", "on_nonempty", "unknown", "empty"}
KINDS = {"settings", "versions", "read_error", "recovered", "state_reset"}
HISTORY = 50


def version_file(path, plist=False):
    try:
        meta = path.lstat()
        if not stat.S_ISREG(meta.st_mode) or meta.st_size > LIMIT:
            return "?"
        with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as f:
            if not os.path.samestat(meta, os.fstat(f.fileno())):
                return "?"
            payload = f.read(LIMIT + 1)
        if len(payload) > LIMIT:
            return "?"
        value = (plistlib.loads(payload).get("CFBundleShortVersionString") if plist
                 else json.loads(payload.decode("utf-8")).get("version"))
        return value if isinstance(value, str) and VERSION.fullmatch(value) else "?"
    except FileNotFoundError:
        return None
    except (OSError, ValueError, TypeError, AttributeError, RecursionError,
            plistlib.InvalidFileException, OverflowError):
        return "?"


def inventory(home, platform):
    """Versions from installed files only. Do not start any client to query it."""
    versions = {}
    def latest(label, values):
        numbers = {v for v in values if v and VERSION.fullmatch(v)}
        if numbers:
            versions[label] = max(numbers, key=lambda v: tuple(map(int, v.split("."))))
        elif "?" in values:
            versions[label] = "?"

    def entries(root):
        try:
            return list(root.iterdir())
        except FileNotFoundError:
            return []
        except OSError:
            return None

    if platform == "darwin":
        for root in (Path("/Applications"), home / "Applications"):
            version = version_file(root / "Claude.app/Contents/Info.plist", True)
            if version:
                versions["desktop"] = version
                break
        base = home / "Library/Application Support/Claude/claude-code"
        dirs = entries(base)
        bundles = ["?"] if dirs is None else []
        for d in dirs or []:
            if VERSION.fullmatch(d.name) and not d.is_symlink():
                for child in entries(d) or []:
                    if not child.is_symlink():
                        bundles.append(version_file(child / "claude.app/Contents/Info.plist", True))
        latest("bundled", bundles)
        for root in (Path("/opt/homebrew"), Path("/usr/local")):
            try:
                path = (root / "bin/claude").resolve(strict=True)
            except (OSError, RuntimeError):
                continue
            if "Caskroom" in path.parts or "Cellar" in path.parts:
                latest("homebrew", list(path.parts))
                if "homebrew" in versions:
                    break
    if platform == "linux":
        found = entries(home / ".claude/remote/ccd-cli")
        choices = ["?"] if found is None else []
        for item in found or []:
            match = re.fullmatch(r"([0-9.]+)-[0-9a-fA-F]+", item.name)
            if match and not item.is_symlink() and item.is_file():
                choices.append(match.group(1))
        latest("ssh", choices)
    npm_roots = [home / ".npm-global", home / ".local"]
    if platform == "darwin":
        npm_roots.extend([Path("/opt/homebrew"), Path("/usr/local")])
    latest("npm", [version_file(p / "lib/node_modules/@anthropic-ai/claude-code/package.json")
                   for p in npm_roots])
    native = entries(home / ".local/share/claude/versions")
    latest("native", ["?"] if native is None else
           [p.name for p in native if not p.is_symlink() and p.is_file()])
    return versions


def safe_names(keys, allow):
    return (isinstance(keys, list) and len(keys) <= len(allow)
            and all(isinstance(k, str) and k in allow for k in keys))


def safe_versions(v):
    return isinstance(v, dict) and all(
        k in SOURCES and isinstance(x, str) and (x == "?" or VERSION.fullmatch(x))
        for k, x in v.items())


def valid_saved(s):
    try:
        if not (s["schema"] == 1 and s["sample"]["settings_status"] in STATES
                and s["sample"]["config_root"] in ("default", "custom")
                and safe_versions(s["versions"]) and isinstance(s["events"], list)
                and len(s["events"]) <= HISTORY and type(s["checked"]) is int):
            return False
        for key in ("user_file_flags", "caller_flags"):
            if any(k not in NAMES or v not in VALUES for k, v in s["baseline"][key].items()):
                return False
        for e in s["events"]:
            if (set(e) != {"time", "kinds", "keys", "sources"}
                    or type(e["time"]) is not int or not 0 <= e["time"] < 4102444800
                    or not safe_names(e["kinds"], KINDS)
                    or not safe_names(e["keys"], NAMES)
                    or not safe_names(e["sources"], SOURCES)):
                return False
        return True
    except (KeyError, TypeError, AttributeError, ValueError):
        return False


def read_saved(path):
    try:
        with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as f:
            meta = os.fstat(f.fileno())
            if not stat.S_ISREG(meta.st_mode) or meta.st_uid != os.geteuid() or meta.st_size > LIMIT:
                raise ValueError()
            previous = json.loads(f.read(LIMIT + 1), object_pairs_hook=no_duplicates,
                                  parse_constant=invalid_number)
        if not valid_saved(previous):
            raise ValueError()
        return previous
    except FileNotFoundError:
        return None


def changed(a, b):
    return {k for k in a.keys() | b.keys() if a.get(k) != b.get(k)}


def update(previous, sample, versions, now, reset=False):
    """Compare safe semantic states only. A parse failure must not erase good flags."""
    ok = sample["settings_status"] in GOOD
    kinds, keys, sources = [], set(), set()
    baseline = {k: sample[k] for k in ("user_file_flags", "caller_flags")}
    events = []
    if reset:
        kinds.append("state_reset")
    if previous:
        old = previous["sample"]
        before = old["settings_status"]
        events = previous["events"]
        sources = changed(previous["versions"], versions)
        if sources:
            kinds.append("versions")
        if not ok:
            baseline["user_file_flags"] = previous["baseline"]["user_file_flags"]
            if before != sample["settings_status"]:
                kinds.append("read_error")
        elif before not in GOOD:
            kinds.append("recovered")
        for k in baseline:
            keys.update(changed(previous["baseline"][k], baseline[k]))
        if (keys or (ok and before in GOOD and sample["settings_status"] != before)
                or old["config_root"] != sample["config_root"]):
            kinds.append("settings")
    elif not ok:
        kinds.append("read_error")
    if kinds:
        event = {"time": now, "kinds": kinds, "keys": sorted(keys), "sources": sorted(sources)}
        events = [event] + events[:HISTORY-1]
    return {"schema": 1, "checked": now, "versions": versions, "sample": sample,
            "baseline": baseline, "events": events}, bool(kinds)


def state_directory():
    if sys.platform == "darwin":
        return Path.home() / "Library/Application Support/Claude Network Guard/Privacy"
    return Path.home() / ".claude-privacy-watch/state"


def scan(directory=None, env=None):
    directory = directory or state_directory()
    directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    info = directory.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o077:
        raise PermissionError()
    with os.fdopen(os.open(directory / "watch.lock", os.O_WRONLY | os.O_CREAT | os.O_NOFOLLOW,
                           0o600), "wb") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        target = directory / "summary.json"
        reset = False
        try:
            previous = read_saved(target)
        except (ValueError, RecursionError, OverflowError):
            previous = None
            reset = True
        # Read the switches AFTER observing all version sources, including on upgrades.
        versions = inventory(Path.home(), sys.platform)
        sample = collect(True, env)
        new, notify = update(previous, sample, versions, int(time.time()), reset)
        with tempfile.NamedTemporaryFile(dir=directory, prefix=".summary-", mode="w",
                                         delete=False, encoding="utf-8") as f:
            tmp = Path(f.name)
            try:
                json.dump(new, f, sort_keys=True, separators=(",", ":"))
                f.flush()
                os.fsync(f.fileno())
                os.replace(tmp, target)
            finally:
                tmp.unlink(missing_ok=True)
        return new, notify


def event_text(event):
    labels = {"read_error": "设置读取失败", "recovered": "设置恢复可读",
              "settings": "隐私配置变化", "versions": "版本清单变化，已复查设置",
              "state_reset": "历史不可解析，已重建基准"}
    stamp = time.strftime("%m-%d %H:%M:%S", time.localtime(event["time"]))
    return " ".join([stamp] + [labels[k] for k in event["kinds"]] +
                    event["sources"] + event["keys"])


def display(state, compact=False):
    if not state:
        print("尚未建立隐私基准")
        return
    sample = state["sample"]
    flags = sample["user_file_flags"]
    elapsed = time.time() - state["checked"]
    age = "（检查已过期）" if elapsed < -30 or elapsed > 150 else ""
    stamp = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(state["checked"]))
    count = "%d/%d 项显式设置" % (len(flags), len(NAMES)) if sample["settings_status"] in GOOD else "未判定"
    print("隐私检查 %s%s · %s · %s" % (stamp, age, sample["settings_status"], count))
    print("已安装版本（各来源最高版本） " +
          (", ".join("%s %s" % (k, v) for k, v in sorted(state["versions"].items())) or "未发现"))
    if not compact:
        for k in NAMES:
            print("  %-48s %s" % (k, flags.get(k, "未设置" if sample["settings_status"] in GOOD else "未判定")))
        print("仅显示用户文件设置。on 表示开关生效，on_nonempty 表示非空即开启，未设置不代表关闭。")
        print("未推断会话实际生效值或发送内容。")
    for e in state["events"][:1 if compact else HISTORY]:
        print("  " + event_text(e))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("scan", "timer", "status", "summary"))
    action = parser.parse_args().action
    if action in ("scan", "timer"):
        state, notify = scan()
        if action == "scan":
            print(json.dumps(dict(state, notify=notify), separators=(",", ":")))
        elif notify:
            print("[Claude 隐私监测] " + event_text(state["events"][0]), flush=True)
    else:
        display(read_saved(state_directory() / "summary.json"), compact=action == "summary")


if __name__ == "__main__":
    os.umask(0o077)
    try:
        main()
    except Exception as exc:
        print("Privacy check unavailable: " + type(exc).__name__, file=sys.stderr)
        raise SystemExit(1)
