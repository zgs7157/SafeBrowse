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

# ---------- 恶意文件指纹库（v1.6.11） ----------
# data\bad_hashes.txt：每行一个 sha256，支持 # 注释。
# 命中即封锁，不做任何"疑似"的讨论 —— 指纹是确定性证据。
_HASH_CACHE = {"key": None, "hashes": set()}


def load_bad_hashes(path: str = "") -> set:
    """读指纹库，按 (路径, mtime) 缓存，改文件后下次自动重载。"""
    path = path or getattr(settings, "BAD_HASH_FILE", "")
    if not path:
        return set()
    try:
        key = (path, os.path.getmtime(path))
    except OSError:
        return set()
    if _HASH_CACHE["key"] == key:
        return _HASH_CACHE["hashes"]

    out = set()
    try:
        with open(path, "r", encoding="utf-8", errors="ignore") as f:
            for line in f:
                line = line.split("#", 1)[0].strip().lower()
                if len(line) == 64 and all(c in "0123456789abcdef" for c in line):
                    out.add(line)
    except OSError:
        return set()
    _HASH_CACHE["key"] = key
    _HASH_CACHE["hashes"] = out
    return out


def hash_known_bad(sha256: str) -> bool:
    return (sha256 or "").lower() in load_bad_hashes()


# 这些扩展名本来就该是 PE，MZ 头不算异常
PE_EXTS_OK = {".exe", ".dll", ".sys", ".scr", ".com", ".ocx", ".drv", ".cpl",
              ".msi", ".pif", ""}


def pe_signed(path: str):
    """看 PE 有没有数字签名目录项。

    返回 True（有证书表）/ False（没有）/ None（不是 PE 或读不了）。
    只看「有没有证书表」而不验签：验签要调 WinVerifyTrust，每个文件几十毫秒，
    扫描扛不住；没有证书表就一定没签名，这一条足够区分正常安装包和野生样本。
    """
    try:
        with open(path, "rb") as f:
            data = f.read(4096)
            if len(data) < 0x40 or data[:2] != b"MZ":
                return None
            off = int.from_bytes(data[0x3C:0x40], "little")
            if off <= 0 or off > 64 * 1024 * 1024:
                return None
            if off + 0x100 > len(data):
                f.seek(off)
                data = f.read(0x200)
                if len(data) < 0x90:
                    return None
                pe = data
            else:
                pe = data[off:]
            if pe[:4] != b"PE\0\0":
                return None
            opt = pe[24:]
            if len(opt) < 0x80:
                return None
            magic = int.from_bytes(opt[0:2], "little")
            dd_off = 0x60 if magic == 0x10B else 0x70
            sec = opt[dd_off + 4 * 8: dd_off + 4 * 8 + 8]
            if len(sec) < 8:
                return None
            return int.from_bytes(sec[4:8], "little") > 0
    except OSError:
        return None


# ---------- 扩展名与真实内容是否对得上（v1.6.11） ----------
# 只列"正常文件绝不该错"的几类：图片、PDF、Office、压缩包。
# 内容对不上不一定是病毒，但说明这个名字是假的 —— 隔离区里必须查清楚。
MAGIC = {
    ".pdf":  (b"%PDF",),
    ".png":  (b"\x89PNG\r\n\x1a\n",),
    ".jpg":  (b"\xff\xd8\xff",),
    ".jpeg": (b"\xff\xd8\xff",),
    ".gif":  (b"GIF87a", b"GIF89a"),
    ".bmp":  (b"BM",),
    ".zip":  (b"PK\x03\x04", b"PK\x05\x06", b"PK\x07\x08"),
    ".docx": (b"PK\x03\x04",),
    ".xlsx": (b"PK\x03\x04",),
    ".pptx": (b"PK\x03\x04",),
    ".jar":  (b"PK\x03\x04",),
    ".apk":  (b"PK\x03\x04",),
    ".doc":  (b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1",),
    ".xls":  (b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1",),
    ".ppt":  (b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1",),
    ".rar":  (b"Rar!\x1a\x07",),
    ".7z":   (b"7z\xbc\xaf'\x1c",),
    ".gz":   (b"\x1f\x8b",),
}


def _content_matches(head: bytes, ext: str) -> bool:
    """扩展名声称的类型 vs 文件头。表外的扩展名一律返回 True（不判）。"""
    sigs = MAGIC.get(ext)
    if not sigs:
        return True
    if ext == ".webp":
        return head[:4] == b"RIFF" and head[8:12] == b"WEBP"
    return any(head.startswith(s) for s in sigs)


def _double_ext(name: str) -> str:
    """检测落地文件名是否双扩展名伪装，返回形如 '.pdf.exe'，否则空串。"""
    parts = [p for p in (name or "").lower().split(".") if p]
    if len(parts) < 3:
        return ""
    last = "." + parts[-1]
    prev = "." + parts[-2]
    exts = settings.EXECUTABLE_EXTS
    docs = getattr(settings, "SUSPICIOUS_EXTS", set())
    if last in exts and prev in docs:
        return prev + last
    return ""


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

    # 指纹库：确定性证据，命中直接判恶意，不再往下看
    if hash_known_bad(result["sha256"]):
        result["verdict"] = "malicious"
        result["reason"] = (f"命中恶意文件指纹库（{result['sha256'][:16]}…）"
                            f"，该文件此前已被确认有问题")
        return result

    # --- 内容级静态检测 ---
    try:
        with open(path, "rb") as f:
            head = f.read(2048)
    except OSError:
        head = b""

    ext = result["ext"]
    reasons = []

    # 落地名双扩展名复核：下载前已拦一次，但 Content-Disposition 可能改过名字
    fake = _double_ext(os.path.basename(path))
    if fake:
        reasons.append(f"落地文件名是双扩展名伪装（{fake}）")
        result["verdict"] = "malicious"

    # 扩展名与真实内容对不上：名字说是图片/PDF，打开却是别的东西
    if head and ext in MAGIC and not _content_matches(head, ext):
        reasons.append(f"文件头与扩展名 {ext} 不符，内容不是它声称的类型（疑似改名伪装）")
        if result["verdict"] == "clean":
            result["verdict"] = "suspicious"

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
    # v1.7.0 改：正常安装包必然是 MZ，不能再「见到 PE 就判可疑再升级成恶意」，
    # 那样用户下一个正经安装包都过不去。只有两种情况拦：
    #   1) 扩展名不是可执行类（.pdf/.jpg 里躺着 MZ）—— 改名伪装，确定有问题；
    #   2) 项目自己的 PE 结构有问题（读不出来）。
    # 其余按有没有数字签名记一笔，放行。
    if head[:2] == b"MZ":
        if ext not in PE_EXTS_OK:
            reasons.append(f"文件头为 Windows 可执行程序(MZ)，但扩展名为 "
                           f"{ext or '空'}，疑似伪装")
            result["verdict"] = "malicious"
        else:
            if pe_signed(path):
                reasons.append("Windows 可执行程序（带数字签名）")
            else:
                reasons.append("Windows 可执行程序（没有数字签名，按安装包策略放行）")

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
               ".hta", ".wsf", ".wsh", ".jar", ".lnk", ".url"):
        # 注意 .apk 不在这里：它是 zip 容器，装的是安卓应用，
        # 放进「脚本类」会让正常 apk 一律被判可疑（v1.7.0 修）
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

    # v1.7.0：不再「可执行扩展名 + 可疑 = 恶意」。PE 本身就是可执行文件，
    # 正常安装包也会走到这里；真正的判据在上面（伪装 / 指纹 / 类型不符）。

    result["reason"] = "；".join(reasons) if reasons else "未发现明显威胁特征"
    return result


def quarantine_file(path: str, source: str = ""):
    """
    对隔离区内的文件做检疫。
    返回 (action, target_path)
      action: "blocked" 封锁（留在隔离区，加 .blocked 后缀、只读）
              "released" 放行（移动到 downloads 目录）
    source: 下载来源 URL，只用于留痕，方便事后回溯是哪个站给的东西。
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
        _log_quarantine(info, blocked_path, "blocked", source)
        return "blocked", blocked_path

    # 放行：移动到 downloads
    target = os.path.join(settings.DOWNLOADS_DIR, os.path.basename(path))
    try:
        shutil.move(path, target)
    except OSError:
        target = path
    _log_quarantine(info, target, "released", source)
    return "released", target


def _log_quarantine(info: dict, path: str, action: str, source: str = ""):
    os.makedirs(settings.INCIDENT_DIR, exist_ok=True)
    record = {
        "ts": time.strftime("%Y-%m-%d %H:%M:%S"),
        "action": action,
        "file": path,
        "source": source,
        **info,
    }
    logfile = os.path.join(settings.INCIDENT_DIR, "quarantine.log.jsonl")
    try:
        with open(logfile, "a", encoding="utf-8") as f:
            f.write(json.dumps(record, ensure_ascii=False) + "\n")
    except OSError:
        pass
