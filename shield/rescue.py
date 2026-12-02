# -*- coding: utf-8 -*-
"""内置急救箱（v1.7.0）

为什么要有这个：熔断和页面卡死那两条链路都建立在「这台机器上有个杀软可调」之上。
真遇到一个杀软都没有的机器（Defender 被裁掉 / 被接管后没在跑，第三方一个没装），
那两条链路就全落空了 —— 没有命令可调，也没有界面可点，浏览器出事后机器上
什么都不会发生。

这里补最后一道，分两层：

  1. **内置扫描器**：纯 Python，完全离线，不依赖任何外部程序。扫临时目录、
     下载目录、启动项、Run 键这几处木马最爱待的地方，用确定性证据判（恶意
     hash、PE 伪装、文件名伪装、启动项指向临时目录），可疑但不确定的只报不杀。
  2. **360 系统急救箱**：本机装了就直接拉起来；没装就给出官网地址，让用户
     自己下载。不把 360 的安装包打进本项目 —— 那是第三方软件，随 MIT 分发
     不合适，而且它有 57 MB，会把 13 MB 的安装包撑到 70 MB。

调用方式：
    from shield import rescue
    rescue.av_status()          # 本机到底有没有杀软
    rescue.emergency("quick")   # 零杀软时的总入口：先扫，再拉 360
"""
import glob
import hashlib
import json
import os
import subprocess
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from browser import settings  # noqa: E402

DETACHED_PROCESS = 0x00000008

# ---------- 扫描范围 ----------
PE_EXTS = {".exe", ".dll", ".sys", ".scr", ".com", ".ocx", ".cpl", ".drv"}
SCRIPT_EXTS = {".ps1", ".psm1", ".vbs", ".vbe", ".js", ".jse", ".wsf", ".wsh",
               ".bat", ".cmd", ".hta", ".jar", ".lnk", ".url", ".reg"}
SCAN_EXTS = PE_EXTS | SCRIPT_EXTS

# 这些扩展名"看起来人畜无害"，里面躺着 MZ 就是明确的伪装。
# 反过来 .old/.bak/.tmp 这类本身就是备份文件，带 exe 头很正常，不能算。
MZ_FAKE_EXTS = {
    ".pdf", ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx", ".txt", ".rtf",
    ".csv", ".jpg", ".jpeg", ".png", ".gif", ".bmp", ".webp", ".svg",
    ".mp3", ".mp4", ".avi", ".mkv", ".wav", ".flac", ".m4a", ".mov",
    ".zip", ".rar", ".7z", ".tar", ".gz", ".iso", ".img", ".apk", ".jar",
    ".log", ".json", ".xml", ".html", ".htm", ".css", ".yaml", ".yml",
}

# 这些目录里全是系统自己的合法文件，扫进去只会淹掉真信号
SKIP_NAMES = {
    "windows", "winsxs", "servicing", "installer", "softwaredistribution",
    "$recycle.bin", "system volume information", "node_modules", ".git",
    "__pycache__", "recovery", "driverstore", "assembly",
}

# 恶意软件最常见的落点：临时目录、下载目录
HOT_DIR_HINTS = ("\\temp\\", "\\tmp\\", "\\downloads\\", "\\appdata\\local\\temp")

# 启动项命令行里的高危写法
BAD_CLI = (
    ("powershell", "-enc"), ("-encodedcommand", ""), ("mshta", ""),
    ("certutil", "-decode"), ("certutil", "-urlcache"),
    ("rundll32", "javascript:"), ("wscript.shell", ""), ("regsvr32", "/i:http"),
)

MAX_FILES_QUICK = 20000
MAX_FILES_FULL = 80000
MAX_HITS = 300             # 报告条目上限，超了只计数不再列，避免刷屏
DEFAULT_BUDGET = 45.0      # 秒，超了就收工，不让急救本身拖垮机器
MAX_HEAD = 8192


def log(msg: str):
    try:
        os.makedirs(settings.LOG_DIR, exist_ok=True)
        with open(os.path.join(settings.LOG_DIR, "rescue.log"),
                  "a", encoding="utf-8") as f:
            f.write(f"[{time.strftime('%Y-%m-%d %H:%M:%S')}] {msg}\n")
    except OSError:
        pass


# ---------------- 本机到底有没有杀软 ----------------

def av_status() -> dict:
    """把三条线索合起来看：安全中心登记、按安装路径探、Defender 是否在跑。

    单看任何一条都会误判：安全中心会漏登记（火绒），路径探测会漏掉
    非默认安装位置，Defender 文件在但不一定在跑。
    """
    names, seen = [], set()

    try:
        from shield import avscan
    except Exception:  # noqa: BLE001
        avscan = None

    if avscan:
        try:
            for p in avscan.list_products():
                nm = (p.get("name") or "").strip()
                if nm and nm not in seen:
                    seen.add(nm)
                    names.append(nm)
        except Exception:  # noqa: BLE001
            pass

    try:
        from shield import agent
        for name in agent.KNOWN_PATHS:
            if name in seen:
                continue
            for pat in agent.KNOWN_PATHS[name]:
                if any(os.path.isfile(q) for q in glob.glob(pat)):
                    seen.add(name)
                    names.append(name)
                    break
    except Exception:  # noqa: BLE001
        pass

    defender = False
    if avscan:
        try:
            defender = bool(avscan.defender_running().get("running"))
        except Exception:  # noqa: BLE001
            defender = False

    return {"names": names, "count": len(names), "defender": defender,
            "none": (not names) and (not defender)}


# ---------------- 360 系统急救箱 ----------------

# 360 急救箱是绿色版，解压在哪取决于用户；这些是最常见的落点
SYS_RESCUE_PATHS = (
    r"C:\Program Files (x86)\360\360Sysrescue\360Sysrescue.exe",
    r"C:\Program Files\360\360Sysrescue\360Sysrescue.exe",
    r"C:\Program Files (x86)\360\Sysrescue\360Sysrescue.exe",
    r"C:\Program Files\360\Sysrescue\360Sysrescue.exe",
    r"C:\360Sysrescue\360Sysrescue.exe",
    r"D:\360Sysrescue\360Sysrescue.exe",
    r"D:\APP\360Sysrescue\360Sysrescue.exe",
    r"C:\Program Files (x86)\360\360Safe\360Sysrescue.exe",
)
SYS_RESCUE_EXE_NAMES = ("360Sysrescue.exe", "Sysrescue.exe", "360SysrescueOut.exe")
OFFICIAL_URL = "http://www.360.cn/jijiuxiang/"


def find_sysrescue() -> str:
    """找 360 系统急救箱主程序。先看项目自带的 vendor 目录，再看系统里。"""
    root = getattr(settings, "PROJECT_ROOT", "")
    cands = []
    if root:
        for n in SYS_RESCUE_EXE_NAMES:
            cands.append(os.path.join(root, "vendor", n))
    cands.extend(SYS_RESCUE_PATHS)
    for p in cands:
        if os.path.isfile(p):
            return p

    # 兜底：在几个大目录里按名字浅搜（深度 3，别把整盘翻一遍）
    bases = [r"C:\Program Files", r"C:\Program Files (x86)",
             os.environ.get("ProgramFiles", ""),
             os.environ.get("ProgramFiles(x86)", "")]
    for base in [b for b in bases if b and os.path.isdir(b)]:
        for name in SYS_RESCUE_EXE_NAMES:
            for p in glob.glob(os.path.join(base, "*", "*", name)):
                return p
    return ""


def launch_sysrescue(wait: bool = False) -> dict:
    """拉起 360 系统急救箱。没装就返回官网地址，不静默失败。"""
    exe = find_sysrescue()
    if not exe:
        log("未找到 360 系统急救箱，给官网地址让用户自己下")
        return {"ok": False, "exe": "", "url": OFFICIAL_URL,
                "detail": "本机没有 360 系统急救箱，需要先下载"}

    try:
        proc = subprocess.Popen(
            [exe], cwd=os.path.dirname(exe),
            stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL, close_fds=True,
            creationflags=DETACHED_PROCESS)
    except OSError as e:
        log(f"360 急救箱启动失败：{e}")
        return {"ok": False, "exe": exe, "url": OFFICIAL_URL,
                "detail": f"启动失败：{e}"}

    log(f"360 急救箱已拉起：{exe}，PID={proc.pid}")
    if wait:
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            pass
    return {"ok": True, "exe": exe, "pid": proc.pid, "url": "",
            "detail": "已打开 360 系统急救箱，点「开始急救」"}


# ---------------- 内置扫描器 ----------------

def _head(path: str, n: int = MAX_HEAD) -> bytes:
    try:
        with open(path, "rb") as f:
            return f.read(n)
    except OSError:
        return b""


def _sha256(path: str) -> str:
    try:
        h = hashlib.sha256()
        with open(path, "rb") as f:
            while chunk := f.read(1 << 20):
                h.update(chunk)
        return h.hexdigest()
    except OSError:
        return ""


def _name_risk(name: str):
    """文件名层面的伪装，和下载检疫用同一套判断。"""
    try:
        from shield.detector import ThreatDetector
        return ThreatDetector.inspect_filename(name)
    except Exception:  # noqa: BLE001
        return "", ""


def check_file(path: str, bad_hashes=None):
    """看单个文件。返回 (level, reason)，level 0 正常 / 1 可疑 / 2 确定有问题。"""
    name = os.path.basename(path)
    ext = os.path.splitext(name)[1].lower()
    low = path.lower()

    # 1) 名字就在骗人：确定性问题
    risk, why = _name_risk(name)
    if risk == "high":
        return 2, why

    # 2) 先看文件头：一个 .pdf 里躺着 MZ，是伪装里最值钱的一类，
    #    不能因为扩展名不在扫描列表里就放过。只读 2 字节，代价可以忽略。
    if ext not in SCAN_EXTS:
        if ext in MZ_FAKE_EXTS and _head(path, 2) == b"MZ":
            return 2, f"文件头是 Windows 可执行程序，扩展名却是 {ext}（改名伪装）"
        return 0, ""

    head = _head(path)

    # 3) 文件头是 PE，扩展名却是无害类型：改名伪装，确定性
    if head[:2] == b"MZ" and ext in MZ_FAKE_EXTS:
        return 2, f"文件头是 Windows 可执行程序，扩展名却是 {ext}（改名伪装）"

    # 3) 恶意文件指纹，确定性
    if bad_hashes:
        try:
            if os.path.getsize(path) <= 64 * 1024 * 1024:
                if _sha256(path) in bad_hashes:
                    return 2, "命中恶意文件指纹库"
        except OSError:
            pass

    # 4) 落在临时/下载目录里的可执行文件：不签名才可疑。
    #    只看扩展名会淹掉——安装器、PyInstaller 解包出来的一堆 exe 全在 TEMP，
    #    真正有别的是「没有数字签名的野生 exe」。
    in_hot = any(h in low for h in HOT_DIR_HINTS)
    if in_hot and ext in (".exe", ".scr", ".com", ".pif"):
        signed = pe_signed(path)
        if signed is False:
            age = _age_days(path)
            when = f"{age:.0f} 天前落地" if age is not None else "新落地"
            return 1, f"临时/下载目录里未签名的可执行文件（{when}）"
        if signed is None:
            return 1, "临时/下载目录里的可执行文件（不是标准 PE，读不出签名）"

    # 5) 脚本不看位置只看内容：TEMP 里躺着的 ps1 绝大多数是安装器自带的
    #    （Visual Studio、VC 运行库都会在临时目录里解一个），按位置报会淹死人

    # 6) 脚本里出现下载并执行的写法：可疑
    if ext in SCRIPT_EXTS and head:
        text = head.decode("utf-8", "ignore").lower()
        for kw in ("downloadstring", "downloadfile", "frombase64string",
                   "invoke-expression", "wscript.shell", "adodb.stream"):
            if kw in text:
                return 1, f"脚本含 {kw} 这类下载执行特征"

    return 0, ""


def _age_days(path: str):
    try:
        return max(0.0, (time.time() - os.path.getmtime(path)) / 86400.0)
    except OSError:
        return None


def pe_signed(path: str):
    """看 PE 有没有数字签名目录项。实现放在 quarantine 里，两处共用一份。"""
    try:
        from shield.quarantine import pe_signed as _ps
        return _ps(path)
    except Exception:  # noqa: BLE001
        return None


# 这些目录名是安装器/打包器的运行时解包目录，里面成千上万个 dll 全是正常文件
UNPACK_HINTS = ("_mei", "nsis", "inno", "7z", "pyinstaller", "bundle")


def _is_unpack_dir(name: str) -> bool:
    low = name.lower()
    return any(low.startswith(h) or low == h for h in UNPACK_HINTS)


def _walk(root: str, depth: int, budget, counter):
    """在 root 下按深度遍历，产出文件路径。"""
    if not root or not os.path.isdir(root):
        return
    base_depth = root.rstrip("\\").count("\\")
    try:
        stack = [(root, 0)]
        while stack:
            if time.time() > budget or counter["n"] >= counter["max"]:
                return
            cur, d = stack.pop()
            try:
                entries = list(os.scandir(cur))
            except OSError:
                continue
            for e in entries:
                if time.time() > budget or counter["n"] >= counter["max"]:
                    return
                try:
                    if e.is_dir(follow_symlinks=False):
                        if d + 1 <= depth and e.name.lower() not in SKIP_NAMES \
                                and not _is_unpack_dir(e.name):
                            stack.append((e.path, d + 1))
                    elif e.is_file(follow_symlinks=False):
                        counter["n"] += 1
                        yield e.path
                except OSError:
                    continue
    except Exception:  # noqa: BLE001
        return


def _scan_roots(mode: str):
    home = os.environ.get("USERPROFILE", r"C:\Users\Default")
    appdata = os.environ.get("APPDATA", os.path.join(home, "AppData", "Roaming"))
    local = os.environ.get("LOCALAPPDATA", os.path.join(home, "AppData", "Local"))
    progdata = os.environ.get("ProgramData", r"C:\ProgramData")

    out = [
        (os.environ.get("TEMP", os.path.join(local, "Temp")), 2),
        (os.path.join(local, "Temp"), 2),
        (os.path.join(home, "Downloads"), 3),
        (os.path.join(home, "Desktop"), 2),
        (local, 2),
        (appdata, 2),
        (os.path.join(appdata, "Microsoft", "Windows", "Start Menu", "Programs",
                      "Startup"), 2),
        (os.path.join(progdata, "Microsoft", "Windows", "Start Menu",
                      "Programs", "StartUp"), 2),
    ]
    if mode == "full":
        for d in "CDEFGH":
            p = f"{d}:\\"
            if os.path.isdir(p):
                out.append((p, 2))
    return out


def _scan_startup_registry():
    """查 Run / RunOnce。木马最省事的自启就是往这里塞一条。"""
    hits = []
    try:
        import winreg
    except Exception:  # noqa: BLE001
        return hits

    locations = [
        (winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\Run"),
        (winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\RunOnce"),
        (winreg.HKEY_LOCAL_MACHINE, r"Software\Microsoft\Windows\CurrentVersion\Run"),
        (winreg.HKEY_LOCAL_MACHINE, r"Software\Microsoft\Windows\CurrentVersion\RunOnce"),
        (winreg.HKEY_LOCAL_MACHINE,
         r"Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run"),
    ]
    for hive, sub in locations:
        try:
            key = winreg.OpenKey(hive, sub, 0, winreg.KEY_READ)
        except OSError:
            continue
        try:
            i = 0
            while True:
                try:
                    name, value, _ = winreg.EnumValue(key, i)
                except OSError:
                    break
                i += 1
                value = str(value or "")
                # %temp% / %AppData% 这种写法要先展开，不然位置判据全落空
                low = os.path.expandvars(value).lower()
                where = "HKLM" if hive == winreg.HKEY_LOCAL_MACHINE else "HKCU"
                item = {"path": f"{where}\\{sub}\\{name}", "cmd": value}

                level, why = 0, ""
                if any(h in low for h in HOT_DIR_HINTS):
                    level, why = 2, "自启项指向临时/下载目录"
                elif any(a in low and b in low for a, b in BAD_CLI):
                    level, why = 2, "自启项用了脚本解释器的隐蔽写法"
                else:
                    exe = _exe_in_cmd(value)
                    if exe:
                        exe = os.path.expandvars(exe)
                    if exe and not os.path.isfile(exe):
                        level, why = 1, f"自启项指向的文件不存在（{exe}）"

                if level:
                    item.update({"level": level, "reason": why})
                    hits.append(item)
        finally:
            try:
                winreg.CloseKey(key)
            except OSError:
                pass
    return hits


def _exe_in_cmd(cmd: str) -> str:
    """从命令行里抠出可执行文件路径。"""
    cmd = (cmd or "").strip()
    if not cmd:
        return ""
    if cmd[0] == '"':
        end = cmd.find('"', 1)
        return cmd[1:end] if end > 1 else ""
    low = cmd.lower()
    for ext in (".exe", ".dll", ".scr", ".com", ".bat", ".cmd", ".vbs", ".js"):
        i = low.find(ext)
        if i > 0:
            return cmd[:i + len(ext)]
    return cmd.split(" ")[0]


def builtin_scan(mode: str = "quick", quarantine: bool = False,
                 budget: float = DEFAULT_BUDGET, progress=None) -> dict:
    """内置急救扫描。

    返回 {"ok", "scanned", "hits": [...], "startup": [...], "duration",
          "truncated", "report", "quarantine": [...]}
    """
    mode = "full" if (mode or "").lower() == "full" else "quick"
    t0 = time.time()
    deadline = t0 + max(5.0, budget)
    counter = {"n": 0, "max": MAX_FILES_FULL if mode == "full" else MAX_FILES_QUICK}

    bad = set()
    try:
        from shield import quarantine as q
        bad = q.load_bad_hashes()
    except Exception:  # noqa: BLE001
        pass

    hits, seen = [], set()
    overflow = 0
    for root, depth in _scan_roots(mode):
        if not root or not os.path.isdir(root):
            continue
        for path in _walk(root, depth, deadline, counter):
            try:
                level, why = check_file(path, bad)
            except Exception:  # noqa: BLE001
                continue
            if not level:
                continue
            # 8.3 短名和长名会指向同一个文件（C:\Users\ADMINI~1 与 C:\Users\Administrator），
            # 只对命中的文件做一次规范化，代价可以接受
            try:
                key = os.path.normcase(os.path.realpath(path))
            except OSError:
                key = os.path.normcase(path)
            if key in seen:
                continue
            seen.add(key)
            if len(hits) >= MAX_HITS:
                overflow += 1
                continue
            hits.append({"path": path, "level": level, "reason": why,
                         "source": "file"})
            if progress:
                try:
                    progress(len(hits), path)
                except Exception:  # noqa: BLE001
                    pass

    startup = _scan_startup_registry()
    hits.extend(startup)

    quarantined = []
    if quarantine:
        quarantined = _quarantine_hits(hits)

    duration = round(time.time() - t0, 1)
    truncated = counter["n"] >= counter["max"] or time.time() > deadline
    report = _write_report(mode, hits, counter["n"], duration, truncated,
                           quarantined, overflow)
    log(f"内置急救扫描完成：{mode}，{counter['n']} 个文件，"
        f"{len(hits)} 条发现，{duration}s，报告={report}")

    return {"ok": True, "mode": mode, "scanned": counter["n"], "hits": hits,
            "startup": startup, "duration": duration, "truncated": truncated,
            "overflow": overflow, "report": report, "quarantine": quarantined}


def _quarantine_hits(hits):
    """把确定有问题的文件挪进隔离区。只动 level 2，可疑的留在原地只报告。"""
    import shutil
    import stat as _stat

    out = []
    dest_dir = os.path.join(settings.QUARANTINE_DIR, "rescue")
    for h in hits:
        if h.get("level", 0) < 2 or h.get("source") == "startup":
            continue
        src = h.get("path") or ""
        if not os.path.isfile(src):
            continue
        try:
            os.makedirs(dest_dir, exist_ok=True)
            dest = os.path.join(dest_dir, os.path.basename(src) + ".blocked")
            if os.path.exists(dest):
                dest = dest + f".{int(time.time())}"
            shutil.move(src, dest)
            os.chmod(dest, _stat.S_IREAD | _stat.S_IRGRP | _stat.S_IROTH)
            out.append({"from": src, "to": dest})
        except OSError as e:
            log(f"隔离失败 {src}：{e}")
    return out


def _write_report(mode, hits, scanned, duration, truncated, quarantined,
                  overflow=0) -> str:
    d = os.path.join(settings.LOG_DIR, "rescue")
    try:
        os.makedirs(d, exist_ok=True)
    except OSError:
        return ""

    stamp = time.strftime("%Y%m%d-%H%M%S")
    json_path = os.path.join(d, f"rescue-{stamp}.json")
    txt_path = os.path.join(d, "rescue-latest.txt")

    payload = {"ts": time.strftime("%Y-%m-%d %H:%M:%S"), "mode": mode,
               "scanned": scanned, "duration": duration,
               "truncated": truncated, "hits": hits,
               "quarantined": quarantined}
    try:
        with open(json_path, "w", encoding="utf-8") as f:
            json.dump(payload, f, ensure_ascii=False, indent=2)
    except OSError:
        pass

    lines = [
        "SafeBrowse 内置急救箱 — 扫描报告",
        f"时间：{payload['ts']}",
        f"模式：{'全盘' if mode == 'full' else '快速'}",
        f"扫描文件：{scanned} 个，用时 {duration} 秒"
        + ("（达到上限，提前收工）" if truncated else ""),
        f"发现问题：{len(hits)} 条"
        + (f"（另有 {overflow} 条超出条数上限，未逐条列出）" if overflow else ""),
        "",
    ]
    if not hits:
        lines.append("没有发现明显问题。")
    for h in hits:
        tag = "确定" if h.get("level") == 2 else "可疑"
        lines.append(f"[{tag}] {h.get('path')}")
        lines.append(f"        {h.get('reason')}")
    if quarantined:
        lines.append("")
        lines.append(f"已隔离 {len(quarantined)} 个文件到 quarantine\\rescue\\")
    lines.append("")
    lines.append("说明：内置扫描只看确定性证据和几处高危位置，不能替代杀软。")
    lines.append(f"需要更强查杀时，可装 360 系统急救箱：{OFFICIAL_URL}")

    try:
        with open(txt_path, "w", encoding="utf-8") as f:
            f.write("\n".join(lines))
    except OSError:
        return json_path
    return txt_path


# ---------------- 总入口 ----------------

def emergency(mode: str = "quick", budget: float = DEFAULT_BUDGET) -> dict:
    """零杀软时的总入口：先跑内置扫描，再看能不能拉起 360 急救箱。"""
    if not getattr(settings, "ENABLE_RESCUE_BOX", True):
        return {"ok": False, "skipped": True,
                "detail": "内置急救箱已在设置里关闭"}

    st = av_status()
    log(f"急救箱启动：本机杀软 {st['count']} 个，Defender={st['defender']}")

    scan = builtin_scan(mode, budget=budget,
                        quarantine=bool(getattr(
                            settings, "RESCUE_QUARANTINE_HITS", False)))
    box = launch_sysrescue()

    return {"ok": True, "av_status": st, "scan": scan, "sysrescue": box,
            "detail": _summary(scan, box)}


def _summary(scan: dict, box: dict) -> str:
    n = len(scan.get("hits") or [])
    head = f"内置扫描 {scan.get('scanned', 0)} 个文件，发现 {n} 条"
    if box.get("ok"):
        return head + "；已打开 360 系统急救箱"
    return head + "；本机没有 360 系统急救箱"
