# -*- coding: utf-8 -*-
"""
下载检疫模块：所有下载先进隔离区，扫描判定后再决定放行/封锁
"""
import hashlib
import os
import shutil
import stat
import time
import json

from browser import settings


def scan_file(path: str):
    """
    对隔离区文件做静态扫描。
    返回 dict: {verdict: "clean"|"suspicious"|"malicious", reason, sha256, size, ext}
    """
    result = {
        "verdict": "clean", "reason": "", "sha256": "", "size": 0, "ext": "",
    }
    if not path or not os.path.exists(path):
        result["verdict"] = "suspicious"
        result["reason"] = "文件不存在或已被移动"
        return result

    try:
        result["size"] = os.path.getsize(path)
    except OSError:
        pass
    result["ext"] = os.path.splitext(path)[1].lower()

    # 计算 SHA-256
    try:
        h = hashlib.sha256()
        with open(path, "rb") as f:
            while chunk := f.read(1 << 20):
                h.update(chunk)
        result["sha256"] = h.hexdigest()
    except OSError as e:
        result["verdict"] = "suspicious"
        result["reason"] = f"无法读取文件内容: {e}"
        return result

    # --- 内容级静态检测 ---
    try:
        with open(path, "rb") as f:
            head = f.read(2048)
    except OSError:
        head = b""

    ext = result["ext"]
    reasons = []

    # 容器格式识别（压缩包/归档/镜像）：
    # 合法容器本身不是威胁，压缩内容天然高熵，不能用"高熵"当判定依据
    ARCHIVE_MAGIC = [
        (b"PK\x03\x04", "ZIP"),
        (b"PK\x05\x06", "ZIP(空)"),
        (b"Rar!\x1a\x07", "RAR"),
        (b"7z\xbc\xaf'\x1c", "7Z"),
        (b"\x1f\x8b", "GZIP"),
        (b"\x1f\x9d", "COMPRESS"),
    ]
    container = None
    for magic, name in ARCHIVE_MAGIC:
        if head.startswith(magic):
            container = name
            break
    if head[257:262] == b"ustar" or (ext in (".tar", ".gz", ".tgz") and head[:2] == b"\x1f"):
        container = container or "TAR"
    is_container = container is not None or ext in (
        ".zip", ".rar", ".7z", ".tar", ".gz", ".tgz", ".bz2", ".xz", ".iso", ".wim")

    # PE 可执行文件（MZ 头）
    if head[:2] == b"MZ":
        # 修正扩展名伪装（如 zip 扩展名但实际是 MZ）
        if ext not in (".exe", ".dll", ".sys", ".scr", ".com", ".ocx", ".drv", ".cpl", ""):
            reasons.append(f"文件头为 Windows 可执行程序(MZ)，但扩展名为 {ext or '空'}，疑似伪装")
            result["verdict"] = "malicious"
        else:
            reasons.append("Windows 可执行程序(PE)")
            result["verdict"] = "suspicious"

    # 容器内部清单检查（信息性，不因内部含可执行文件而封锁——
    # 软件包常内含 exe，深层检测交给杀软；但记录下来供用户判断）
    if container == "ZIP" and ext == ".zip":
        try:
            import zipfile
            with zipfile.ZipFile(path) as zf:
                names = zf.namelist()
                danger = [n for n in names
                          if os.path.splitext(n)[1].lower() in settings.EXECUTABLE_EXTS
                          or n.endswith((".exe", ".scr", ".bat", ".cmd"))]
                if danger:
                    reasons.append("压缩包内含可执行文件: " + ", ".join(danger[:5])
                                   + ("…" if len(danger) > 5 else ""))
        except Exception:  # noqa: BLE001 损坏/加密 zip 不影响主判定
            pass

    # 脚本类
    text_head = head.decode("utf-8", errors="ignore").lstrip("\ufeff \t\r\n")
    if text_head.startswith("#!") and any(k in text_head.lower() for k in
                                         ("python", "bash", "sh", "perl", "wscript", "cscript")):
        reasons.append("脚本文件（shebang）")
        result["verdict"] = "suspicious"
    if text_head.lower().startswith("<script") or "jscript" in text_head.lower() \
            or "vbscript" in text_head.lower():
        reasons.append("包含脚本标记内容")
        result["verdict"] = "suspicious"
    if ext in (".js", ".jse", ".vbs", ".vbe", ".ps1", ".psm1", ".bat", ".cmd",
               ".hta", ".wsf", ".wsh", ".jar", ".apk", ".lnk", ".url"):
        reasons.append(f"脚本/可执行类扩展名 {ext}")
        result["verdict"] = "suspicious"

    # 疑似加密载荷（高熵小文件）—— 仅对非容器文件判定，
    # 压缩包/镜像内容天然高熵，否则正常 zip 会被误判为病毒
    if not is_container and result["size"] < 4 * 1024 * 1024 and head:
        import collections
        freq = collections.Counter(head)
        entropy = 0.0
        n = len(head)
        if n:
            import math
            for c, cnt in freq.items():
                p = cnt / n
                entropy -= p * math.log2(p) if p else 0
        if entropy > 7.0 and result["size"] > 4096:
            reasons.append("文件内容高熵，疑似加密载荷")
            result["verdict"] = "suspicious"

    if result["verdict"] == "suspicious" and ext in settings.EXECUTABLE_EXTS:
        result["verdict"] = "malicious"

    result["reason"] = "；".join(reasons) if reasons else "未发现明显威胁特征"
    return result


def quarantine_file(path: str):
    """
    对隔离区内的文件做检疫。
    返回 (action, target_path)
      action: "blocked" 封锁（留在隔离区，加 .blocked 后缀、只读）
              "released" 放行（移动到 downloads 目录）
    """
    if not path or not os.path.exists(path):
        return "blocked", path

    info = scan_file(path)
    if info["verdict"] != "clean":
        # 封锁：改名 + 只读
        blocked_path = path + ".blocked"
        try:
            os.replace(path, blocked_path)
            os.chmod(blocked_path, stat.S_IREAD | stat.S_IRGRP | stat.S_IROTH)
        except OSError:
            blocked_path = path
        _log_quarantine(info, blocked_path, "blocked")
        return "blocked", blocked_path

    # 放行：移动到 downloads
    target = os.path.join(settings.DOWNLOADS_DIR, os.path.basename(path))
    try:
        shutil.move(path, target)
    except OSError:
        target = path
    _log_quarantine(info, target, "released")
    return "released", target


def _log_quarantine(info: dict, path: str, action: str):
    os.makedirs(settings.INCIDENT_DIR, exist_ok=True)
    record = {
        "ts": time.strftime("%Y-%m-%d %H:%M:%S"),
        "action": action,
        "file": path,
        **info,
    }
    logfile = os.path.join(settings.INCIDENT_DIR, "quarantine.log.jsonl")
    try:
        with open(logfile, "a", encoding="utf-8") as f:
            f.write(json.dumps(record, ensure_ascii=False) + "\n")
    except OSError:
        pass
