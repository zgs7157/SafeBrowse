# -*- coding: utf-8 -*-
"""熔断后自动全盘查杀（v1.6.8）

看门狗判定浏览器异常（心跳超时 / 进程被强杀）后执行应急熔断，熔断的最后一步
会调用本模块，让系统里已安装的杀毒软件对整台电脑做一次全盘扫描。

为什么放在看门狗侧：熔断时浏览器进程已经被终止，扫描必须能从看门狗进程里
脱钩启动（DETACHED_PROCESS），否则看门狗退出时会把扫描一起带走。

支持两条路径：
  1. 默认走 Windows Defender（MpCmdRun.exe），命令固定、无需配置；
  2. 用户可在设置里填自定义命令模板，带 {scan_type} 占位符，适配第三方杀软。

本模块只负责「把扫描拉起来」，不等待、不解析结果——全盘扫描动辄一两个小时，
等它会拖住看门狗。扫描进度看杀软自己的界面，启动记录在 logs\\avscan.log。
"""
import glob
import os
import shlex
import subprocess
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from browser import settings  # noqa: E402

CREATE_NO_WINDOW = 0x08000000
DETACHED_PROCESS = 0x00000008

SCAN_TYPES = ("full", "quick")


def log(msg: str):
    """写入 logs\\avscan.log（无控制台环境下仍可追踪）"""
    try:
        os.makedirs(settings.LOG_DIR, exist_ok=True)
        with open(os.path.join(settings.LOG_DIR, "avscan.log"),
                  "a", encoding="utf-8") as f:
            f.write(f"[{time.strftime('%Y-%m-%d %H:%M:%S')}] {msg}\n")
    except OSError:
        pass


# ---------------- 杀软探测 ----------------

def _platform_dir() -> str:
    return os.path.join(os.environ.get("ProgramData", r"C:\ProgramData"),
                        "Microsoft", "Windows Defender", "Platform")


def defender_exe() -> str:
    """定位 MpCmdRun.exe。

    新版 Defender 的引擎在 Platform\\<版本号>\\ 下滚动更新，旧路径
    Program Files\\Windows Defender\\ 里那个可能是个过期的桩；所以先按
    版本目录倒序找，找不到再退回旧路径。
    """
    base = _platform_dir()
    if os.path.isdir(base):
        try:
            names = sorted(os.listdir(base), reverse=True)
        except OSError:
            names = []
        for name in names:
            p = os.path.join(base, name, "MpCmdRun.exe")
            if os.path.isfile(p):
                return p
    for root in (os.environ.get("ProgramFiles", r"C:\Program Files"),
                 os.environ.get("ProgramFiles(x86)", r"C:\Program Files (x86)")):
        p = os.path.join(root, "Windows Defender", "MpCmdRun.exe")
        if os.path.isfile(p):
            return p
    # 兜底：扫一遍常见位置
    hits = glob.glob(os.path.join(base, "*", "MpCmdRun.exe"))
    return hits[0] if hits else ""


def _decode_out(raw: bytes) -> str:
    """解码 powershell.exe 的输出。

    powershell.exe（5.1）默认按系统 ANSI 代码页写管道，中文杀软名（火绒、
    360 之类）到了这边就是乱码。脚本里已经要求它改用 UTF-8，但个别系统上
    这句不生效，所以这里再按本地代码页兜一层。
    """
    if not raw:
        return ""
    try:
        text = raw.decode("utf-8")
        if "\ufffd" not in text:
            return text.strip()
    except UnicodeDecodeError:
        pass
    for enc in ("mbcs", "gbk", "cp936"):
        try:
            return raw.decode(enc).strip()
        except (UnicodeDecodeError, LookupError):
            continue
    return raw.decode("utf-8", "replace").strip()


def list_products() -> list:
    """枚举已注册到安全中心的杀软（第三方 + Defender）。

    走 WMI 的 root\\SecurityCenter2，这是 Windows 官方登记杀软的地方。
    服务器版系统没有这个命名空间，此时返回空列表，不影响 Defender 直连。
    """
    ps = ("try { [Console]::OutputEncoding = "
          "[System.Text.Encoding]::UTF8 } catch {}; "
          "try { Get-CimInstance -Namespace root/SecurityCenter2 "
          "-ClassName AntiVirusProduct | "
          "Select-Object displayName,productState,pathToSignedProductExe | "
          "ConvertTo-Json -Compress } catch { '' }")
    try:
        r = subprocess.run(["powershell", "-NoProfile", "-NonInteractive",
                            "-Command", ps],
                           capture_output=True, timeout=20,
                           creationflags=CREATE_NO_WINDOW)
    except (OSError, subprocess.TimeoutExpired):
        return []
    raw = _decode_out(r.stdout or b"")
    if not raw:
        return []
    try:
        import json
        data = json.loads(raw)
    except ValueError:
        return []
    if isinstance(data, dict):
        data = [data]
    out = []
    for it in data if isinstance(data, list) else []:
        if not isinstance(it, dict):
            continue
        state = it.get("productState")
        try:
            state = int(state)
        except (TypeError, ValueError):
            state = 0
        out.append({
            "name": it.get("displayName") or "",
            "path": it.get("pathToSignedProductExe") or "",
            "state": state,
            # productState 是 0x00AABBCC 结构，中间字节是产品状态。
            # Defender 填 0x01（SECURITY_PRODUCT_STATE_ON），火绒这类第三方
            # 填 0x10，两种都按启用算。
            "enabled": ((state >> 8) & 0xFF) in (0x01, 0x10, 0x11),
        })
    return out


# ---------------- 扫起来 ----------------

_STATUS_CACHE = {"t": 0.0, "value": None}


def defender_running() -> dict:
    """查 Windows Defender 是不是真在跑。

    装了第三方杀软（火绒、360、卡巴之类）之后，Defender 会被接管进入
    `AMRunningMode = Not running`。这时 MpCmdRun.exe 还在磁盘上，看着能被
    defender_exe() 找到，但一调就返回错误码——只看文件存不存在会误判成可用。
    """
    now = time.time()
    if _STATUS_CACHE["value"] is not None and now - _STATUS_CACHE["t"] < 30:
        return _STATUS_CACHE["value"]
    val = {"running": False, "mode": "", "error": ""}
    ps = ("try { [Console]::OutputEncoding = "
          "[System.Text.Encoding]::UTF8 } catch {}; "
          "try { (Get-MpComputerStatus).AMRunningMode } catch { '' }")
    try:
        r = subprocess.run(["powershell", "-NoProfile", "-NonInteractive",
                            "-Command", ps],
                           capture_output=True, timeout=20,
                           creationflags=CREATE_NO_WINDOW)
        mode = _decode_out(r.stdout or b"")
        val["mode"] = mode
        val["running"] = bool(mode) and mode.strip().lower() != "not running"
    except (OSError, subprocess.TimeoutExpired) as e:
        val["error"] = str(e)
    _STATUS_CACHE["t"] = now
    _STATUS_CACHE["value"] = val
    return val


def _third_party(prods=None) -> list:
    """从安全中心登记列表里挑出非 Defender 的杀软名"""
    prods = list_products() if prods is None else prods
    return [p["name"] for p in prods
            if p["name"] and "defender" not in p["name"].lower()]


def _split_cmd(text: str) -> list:
    """按 Windows 习惯切分命令行。

    不能用 shlex 的 posix 模式：它把反斜杠当转义符，`"C:\\Program Files\\x.exe"`
    会被啃成 `C:Program Filesx.exe`。posix=False 保留反斜杠，但引号会留在
    token 里，所以再手工剥掉首尾成对的引号。
    """
    try:
        parts = shlex.split(text, posix=False)
    except ValueError:
        return []
    out = []
    for p in parts:
        if len(p) >= 2 and p[0] == p[-1] and p[0] in "\"'":
            p = p[1:-1]
        out.append(p)
    return out


def _build_command(scan_type: str, custom_cmd: str):
    """返回 (命令列表, 产品名, 错误)。"""
    scan_type = (scan_type or "full").lower()
    if scan_type not in SCAN_TYPES:
        scan_type = "full"
    custom = (custom_cmd or "").strip()
    if custom:
        cmd = _split_cmd(custom.replace("{scan_type}", scan_type))
        if cmd:
            return cmd, "自定义命令", ""
        return None, "", "自定义命令解析为空"

    exe = defender_exe()
    if not exe:
        return None, "", "未找到 Windows Defender（MpCmdRun.exe）"
    st = defender_running()
    if not st["running"]:
        third = _third_party()
        who = f"（系统里实际在用的是{third[0]}）" if third else ""
        return None, "", (f"Windows Defender 未运行{who}，自动扫描拉不起来；"
                          f"请在下面填自定义扫描命令")
    stype = "2" if scan_type == "full" else "1"
    return [exe, "-Scan", "-ScanType", stype], "Windows Defender", ""


def start(scan_type: str = "full", custom_cmd: str = "") -> dict:
    """把全盘/快速扫描拉起来，立即返回（不等待扫描结束）。

    返回 {"ok": bool, "product": str, "cmd": str, "pid": int, "error": str}
    """
    scan_type = (scan_type or "full").lower()
    if scan_type not in SCAN_TYPES:
        scan_type = "full"
    custom = (custom_cmd or "").strip()

    cmd, product, err = _build_command(scan_type, custom_cmd)
    if not cmd:
        log(f"启动失败（{scan_type}）：{err}")
        return {"ok": False, "product": "", "cmd": "", "pid": 0, "error": err}

    shown = " ".join(cmd)
    try:
        proc = subprocess.Popen(
            cmd,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            close_fds=True,
            # 关键：脱离控制台，看门狗退出后扫描继续跑
            creationflags=DETACHED_PROCESS,
        )
    except OSError as e:
        err = f"进程启动失败：{e}"
        log(f"启动失败（{scan_type}）：{err} | {shown}")
        return {"ok": False, "product": product, "cmd": shown, "pid": 0, "error": err}

    # 先落一行日志再等：万一后面看门狗被强杀，至少留下「已发起」的记录
    log(f"已发起{('全盘' if scan_type == 'full' else '快速')}扫描："
        f"{product}，PID={proc.pid}，命令={shown}")

    # 标准用户在部分机器上拉不起 Defender 扫描，进程会立刻带错误码退出。
    # 等两秒半看它是否当场死掉；死了就换成 Start-MpScan 再试一次。
    time.sleep(2.5)
    rc = proc.poll()
    if rc is not None and rc != 0 and not custom:
        log(f"Defender 直接启动失败（返回码 {rc}），改用 Start-MpScan 重试")
        ps = ["powershell", "-NoProfile", "-NonInteractive", "-Command",
              "Start-MpScan -ScanType %s"
              % ("FullScan" if scan_type == "full" else "QuickScan")]
        try:
            proc = subprocess.Popen(
                ps, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL, close_fds=True,
                creationflags=DETACHED_PROCESS)
            product = "Windows Defender (Start-MpScan)"
            shown = " ".join(ps)
            log(f"已改用 Start-MpScan 重试，PID={proc.pid}")
        except OSError as e:
            err = f"两种方式都失败，可能需要管理员权限：{e}"
            log(err)
            return {"ok": False, "product": product, "cmd": shown,
                    "pid": 0, "error": err}

    log(f"已启动{('全盘' if scan_type == 'full' else '快速')}扫描："
        f"{product}，PID={proc.pid}，命令={shown}")
    return {"ok": True, "product": product, "cmd": shown,
            "pid": proc.pid, "error": ""}


def status_hint() -> str:
    """给界面用的一句话现状说明。"""
    prods = list_products()
    third = _third_party(prods)
    running = defender_running()["running"]
    if prods:
        if third and not running:
            names = "、".join(
                f"{p['name']}（未运行）" if "defender" in p["name"].lower()
                else p["name"] for p in prods if p["name"])
            return f"检测到 {len(prods)} 个杀软：{names}"
        names = "、".join(p["name"] for p in prods if p["name"]) or "（未命名）"
        return f"检测到 {len(prods)} 个杀软：{names}"
    if defender_exe() and running:
        return "未在安全中心登记杀软，但可用 Windows Defender 直接扫描"
    if defender_exe():
        return "Defender 未运行，请在下面填写自定义扫描命令"
    return "未检测到可调用的杀软，请在下面填写自定义扫描命令"
