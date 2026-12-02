# -*- coding: utf-8 -*-
"""
下载检疫 2.0（v1.6.11）测试
覆盖：文件名伪装 / 来源站点闸门 / 指纹库 / 扩展名与内容一致性 / 隔离区全链路
"""
import hashlib
import io
import os
import shutil
import stat
import sys
import tempfile
import zipfile

sys.stdout = io.TextIOWrapper(sys.stdout.buffer, encoding="utf-8", errors="replace")
ROOT = r"D:\SafeBrowse"
sys.path.insert(0, ROOT)

from browser import settings
from shield import quarantine
from shield.detector import ThreatDetector

PASS = 0
FAIL = 0


def check(name, cond, detail=""):
    global PASS, FAIL
    if cond:
        PASS += 1
        print(f"[PASS] {name}")
    else:
        FAIL += 1
        print(f"[FAIL] {name}  {detail}")


# ============ 0. 沙箱：所有落盘操作都在临时目录里 ============
TMP = tempfile.mkdtemp(prefix="sb_test_dl_")
_orig = {
    "QUARANTINE_DIR": settings.QUARANTINE_DIR,
    "DOWNLOADS_DIR": settings.DOWNLOADS_DIR,
    "INCIDENT_DIR": settings.INCIDENT_DIR,
    "BAD_HASH_FILE": getattr(settings, "BAD_HASH_FILE", ""),
}
settings.QUARANTINE_DIR = os.path.join(TMP, "quarantine")
settings.DOWNLOADS_DIR = os.path.join(TMP, "downloads")
settings.INCIDENT_DIR = os.path.join(TMP, "incidents")
settings.BAD_HASH_FILE = os.path.join(TMP, "bad_hashes.txt")
os.makedirs(settings.QUARANTINE_DIR, exist_ok=True)
os.makedirs(settings.DOWNLOADS_DIR, exist_ok=True)

d = ThreatDetector()

# ============ 1. 文件名伪装 ============
print("\n--- 1. 文件名伪装 ---")

check("正常 pdf 不报警", d.inspect_filename("annual-report.pdf") == ("", ""))
check("正常 txt 不报警", d.inspect_filename("notes.txt") == ("", ""))

risk, why = d.inspect_filename("report.pdf.exe")
check("双扩展名 pdf+exe -> high", risk == "high", risk)
check("双扩展名理由点明伪装", "双扩展名" in why, why)

risk, _ = d.inspect_filename("假期照片.jpg.scr")
check("双扩展名 jpg+scr -> high", risk == "high", risk)

risk, _ = d.inspect_filename("invoice\u202egnp.exe")
check("RLO 字符 -> high", risk == "high", risk)

risk, _ = d.inspect_filename("setup\u202d.exe")
check("LRO 字符同样拦", risk == "high", risk)

risk, why = d.inspect_filename("setup.exe ")
check("尾部空格 + exe -> high", risk == "high", risk)
check("尾部空格理由说明截断", "截断" in why, why)

risk, _ = d.inspect_filename("setup.exe.")
check("尾部点 + exe -> high", risk == "high", risk)

risk, _ = d.inspect_filename("readme.txt ")
check("尾部空格 + txt -> mid（只隔离）", risk == "mid", risk)

risk, _ = d.inspect_filename("a\x01b.pdf")
check("控制字符 -> mid", risk == "mid", risk)

risk, _ = d.inspect_filename("C:\\Users\\x\\Downloads\\report.pdf.exe")
check("带路径也只看文件名", risk == "high", risk)

check("空文件名不报警", d.inspect_filename("") == ("", ""))

# ============ 2. 下载判定：类型层 ============
print("\n--- 2. 下载判定（类型层） ---")

action, _ = d.check_download("https://safe.example.com/a.exe", "setup.exe")
check("exe 先隔离，不再直接拒", action == "quarantine", action)

action, _ = d.check_download("https://safe.example.com/a.msi", "setup.msi")
check("msi 先隔离", action == "quarantine", action)

settings.EXE_QUARANTINE_ONLY = False
action, _ = d.check_download("https://safe.example.com/a.exe", "setup.exe")
check("关掉安装包隔离策略后回到直接拦", action == "block", action)
settings.EXE_QUARANTINE_ONLY = True

action, _ = d.check_download("https://safe.example.com/a.bat", "run.bat")
check("bat 直接拦", action == "block", action)

action, _ = d.check_download("https://safe.example.com/a.ps1", "x.ps1")
check("ps1 直接拦", action == "block", action)

action, why = d.check_download("https://unknown-site.example/a.zip", "pack.zip")
check("zip + 未知源 -> 隔离", action == "quarantine", action)

action, _ = d.check_download("https://safe.example.com/a.txt", "note.txt")
check("txt 正常放行", action == "allow", action)

action, _ = d.check_download("https://safe.example.com/a.jpg", "pic.jpg")
check("jpg 正常放行", action == "allow", action)

# v1.7.0：apk / iso 从「直接拦」改成「只隔离扫描」
action, why = d.check_download("https://safe.example.com/app.apk", "app.apk")
check("apk 不再直接拦，改为隔离", action == "quarantine", action)
check("apk 理由写明只隔离类型", "只隔离" in why, why)

action, _ = d.check_download("https://safe.example.com/win.iso", "win.iso")
check("iso 不再直接拦，改为隔离", action == "quarantine", action)

action, _ = d.check_download("https://trusted.example/app.apk", "app.apk")
check("白名单站点的 apk 也要过隔离区", action == "quarantine", action)

check("apk 已移出硬拦名单", ".apk" not in settings.EXECUTABLE_EXTS)
check("iso 已移出硬拦名单", ".iso" not in settings.EXECUTABLE_EXTS)
check("apk/iso 都在只隔离名单里",
      {".apk", ".iso"} <= set(settings.QUARANTINE_ONLY_EXTS))
check("apk/iso 仍在敏感名单里（隔离后要扫）",
      {".apk", ".iso"} <= set(settings.SUSPICIOUS_EXTS))

# 文件名伪装优先级高于一切
action, why = d.check_download("https://safe.example.com/a.exe", "report.pdf.exe")
check("双扩展名先于类型判定", action == "block" and "双扩展名" in why, why)

action, why = d.check_download("https://safe.example.com/a.exe", "发票\u202egnp.exe")
check("RLO 文件名被拦", action == "block" and "RLO" in why, why)

# ============ 3. 来源站点闸门 ============
print("\n--- 3. 来源站点闸门 ---")

d._blocklist.add("evil-dl.test")
action, why = d.check_download("https://evil-dl.test/readme.txt", "readme.txt")
check("黑名单站下发 txt 也拦", action == "block", action)
check("拦截理由说明是来源问题", "来源站点" in why, why)

action, _ = d.check_download("https://sub.evil-dl.test/pic.jpg", "pic.jpg")
check("子域同样命中来源闸门", action == "block", action)

# 关掉闸门 -> 回到只看文件类型
settings.ENABLE_DOWNLOAD_SOURCE_GATE = False
action, _ = d.check_download("https://evil-dl.test/readme.txt", "readme.txt")
check("闸门关闭后黑名单站 txt 可过", action == "allow", action)
settings.ENABLE_DOWNLOAD_SOURCE_GATE = True

# 来源只是"可疑" -> 无论什么类型都隔离
_real_check_url = d.check_url


class _Warn:
    level = 1
    reason = "启发式：域名极新且含仿冒品牌词"
    category = "heuristic"


d.check_url = lambda url: _Warn()
action, why = d.check_download("https://brand-new.example/a.txt", "a.txt")
check("来源可疑 -> txt 也隔离", action == "quarantine", action)
check("隔离理由带来源说明", "来源站点可疑" in why, why)
d.check_url = _real_check_url

# 来源判定异常不能阻断下载
d.check_url = lambda url: (_ for _ in ()).throw(RuntimeError("boom"))
action, _ = d.check_download("https://safe.example.com/a.txt", "a.txt")
check("情报异常时下载不受影响", action == "allow", action)
d.check_url = _real_check_url

# ============ 4. 可执行放行开关 ============
print("\n--- 4. 可执行放行开关 ---")
settings.EXE_QUARANTINE_ONLY = False
settings.BLOCK_EXECUTABLE_DOWNLOAD = False
action, why = d.check_download("https://safe.example.com/a.exe", "setup.exe")
check("两道关都放开时 exe 才允许隔离待查", action == "quarantine", action)
check("理由写明隔离待查", "隔离" in why, why)
settings.BLOCK_EXECUTABLE_DOWNLOAD = True
settings.EXE_QUARANTINE_ONLY = True

# 总开关
settings.ENABLE_DOWNLOAD_SHIELD = False
check("检疫总开关关闭 -> 一律放行",
      d.check_download("https://evil-dl.test/a.exe", "x.exe") == ("allow", ""))
settings.ENABLE_DOWNLOAD_SHIELD = True

# ============ 5. 指纹库 ============
print("\n--- 5. 恶意文件指纹库 ---")

p_clean = os.path.join(TMP, "hello.txt")
with open(p_clean, "wb") as f:
    f.write(b"hello world")
sha = hashlib.sha256(b"hello world").hexdigest()

check("未入库时不命中", quarantine.scan_file(p_clean)["verdict"] == "clean")

with open(settings.BAD_HASH_FILE, "w", encoding="utf-8") as f:
    f.write("# 恶意样本指纹\n")
    f.write(sha.upper() + "  # 某个被确认的样本\n")
    f.write("不是sha256的一行\n")
    f.write("abc\n")
quarantine._HASH_CACHE["key"] = None

info = quarantine.scan_file(p_clean)
check("入库后判恶意", info["verdict"] == "malicious", info["verdict"])
check("理由指向指纹库", "指纹库" in info["reason"], info["reason"])

check("指纹大小写不敏感", quarantine.hash_known_bad(sha.upper()) is True)
check("指纹库忽略非法行", len(quarantine.load_bad_hashes()) == 1)

# 改文件后应重新加载（不是改文件内容，是改库内容）
with open(settings.BAD_HASH_FILE, "a", encoding="utf-8") as f:
    f.write(hashlib.sha256(b"other").hexdigest() + "\n")
os.utime(settings.BAD_HASH_FILE, (0, 0))
check("指纹库变更后自动重载", len(quarantine.load_bad_hashes()) == 2)

# ============ 6. 扩展名与内容一致性 ============
print("\n--- 6. 扩展名与内容一致性 ---")


def mk(name, data):
    p = os.path.join(TMP, name)
    with open(p, "wb") as f:
        f.write(data)
    return p


info = quarantine.scan_file(mk("fake.pdf", b"<html>not a pdf</html>"))
check("假 pdf 被判可疑", info["verdict"] == "suspicious", info["verdict"])
check("理由说明文件头不符", "不符" in info["reason"], info["reason"])

info = quarantine.scan_file(mk("fake.png", b"MZ\x90\x00 not a png"))
check("假 png（实为 MZ）判恶意", info["verdict"] == "malicious", info["verdict"])

p_zip = os.path.join(TMP, "real.zip")
with zipfile.ZipFile(p_zip, "w") as z:
    z.writestr("readme.txt", "hi")
check("真 zip 放行", quarantine.scan_file(p_zip)["verdict"] == "clean")

info = quarantine.scan_file(mk("fake.zip", b"plain text pretending to be zip"))
check("假 zip 判可疑", info["verdict"] == "suspicious", info["verdict"])

info = quarantine.scan_file(mk("fake.docx", b"not a docx"))
check("假 docx 判可疑", info["verdict"] == "suspicious", info["verdict"])

with open(os.path.join(TMP, "fake.doc"), "wb") as f:
    f.write(b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1" + b"\x00" * 64)
check("真 OLE 头 .doc 放行",
      quarantine.scan_file(os.path.join(TMP, "fake.doc"))["verdict"] == "clean")

info = quarantine.scan_file(mk("landing.pdf.exe", b"whatever"))
check("落地双扩展名判恶意", info["verdict"] == "malicious", info["verdict"])

check("表外扩展名不误伤",
      quarantine.scan_file(mk("note.txt", b"anything"))["verdict"] == "clean")

# ---- v1.7.0：正常安装包必须能过隔离区 ----


def _mk_pe(signed=False):
    """手搓一个最小 PE，用来测签名目录项判定。"""
    data = bytearray(0x200)
    data[0:2] = b"MZ"
    data[0x3C:0x40] = (0x40).to_bytes(4, "little")      # e_lfanew
    data[0x40:0x44] = b"PE\0\0"
    data[0x54:0x56] = (0xE0).to_bytes(2, "little")      # SizeOfOptionalHeader
    data[0x58:0x5A] = (0x10B).to_bytes(2, "little")     # PE32
    if signed:
        # DataDirectory[4] = Security：opt(0x58) + 0x60 + 4*8 = 0xD8
        data[0xD8:0xDC] = (0x400).to_bytes(4, "little")
        data[0xDC:0xE0] = (0x100).to_bytes(4, "little")
    return bytes(data)


info = quarantine.scan_file(mk("unsigned.exe", _mk_pe(False)))
check("无签名 exe 不判恶意", info["verdict"] == "clean", info["verdict"])
check("理由写明没有数字签名", "没有数字签名" in info["reason"], info["reason"])

info = quarantine.scan_file(mk("signed.exe", _mk_pe(True)))
check("带签名 exe 判干净", info["verdict"] == "clean", info["verdict"])
check("理由写明带数字签名", "数字签名" in info["reason"], info["reason"])

check("pe_signed 认得出签名目录", quarantine.pe_signed(
    mk("s2.exe", _mk_pe(True))) is True)
check("pe_signed 认得出没签名", quarantine.pe_signed(
    mk("s3.exe", _mk_pe(False))) is False)

_signed = r"C:\Python314\python.exe"
if os.path.isfile(_signed):
    check("真实的 python.exe 读出带签名", quarantine.pe_signed(_signed) is True)

# 系统里有不少文件是「目录签名（catalog）」，PE 里没有证书表，读出来是 False。
# 这是预期行为：判定的是「有没有嵌入签名」，不是「文件被没被系统认可」。
_np = r"C:\Windows\System32\notepad.exe"
if os.path.isfile(_np):
    check("目录签名的文件不误报成有嵌入签名",
          quarantine.pe_signed(_np) in (False, None))

# 正常 apk（zip 容器）不能因为扩展名被判可疑
p_apk = os.path.join(TMP, "app.apk")
with zipfile.ZipFile(p_apk, "w") as z:
    z.writestr("AndroidManifest.xml", "<manifest/>")
check("正常 apk 放行", quarantine.scan_file(p_apk)["verdict"] == "clean",
      quarantine.scan_file(p_apk))

# ============ 7. 隔离区全链路 ============
print("\n--- 7. 隔离区全链路 ---")

src = os.path.join(settings.QUARANTINE_DIR, "good.zip")
with zipfile.ZipFile(src, "w") as z:
    z.writestr("a.txt", "ok")
action, target = quarantine.quarantine_file(src, "https://safe.example.com/good.zip")
check("干净文件放行", action == "released", action)
check("放行后落到 downloads", os.path.exists(os.path.join(
    settings.DOWNLOADS_DIR, "good.zip")), target)

bad = os.path.join(settings.QUARANTINE_DIR, "bad.pdf")
with open(bad, "wb") as f:
    f.write(b"<html>fake</html>")
action, target = quarantine.quarantine_file(bad, "https://evil-dl.test/bad.pdf")
check("可疑文件封锁", action == "blocked", action)
check("封锁后加 .blocked 后缀", target.endswith(".blocked"), target)
check("封锁文件只读", not (os.stat(target).st_mode & stat.S_IWRITE))

logf = os.path.join(settings.INCIDENT_DIR, "quarantine.log.jsonl")
lines = [l for l in open(logf, encoding="utf-8").read().splitlines() if l.strip()]
check("事件日志写了两条", len(lines) == 2, len(lines))
check("日志带来源 URL", "evil-dl.test" in lines[-1], lines[-1])
check("日志带 sha256", '"sha256"' in lines[-1], lines[-1])

check("文件不存在时安全返回", quarantine.quarantine_file("") == ("blocked", ""))

# ============ 8. 配置与接线 ============
print("\n--- 8. 配置与接线 ---")

settings.BAD_HASH_FILE = _orig["BAD_HASH_FILE"]
check("来源闸门默认开启", settings.ENABLE_DOWNLOAD_SOURCE_GATE is True)
check("指纹库路径在 data 下",
      os.path.basename(settings.BAD_HASH_FILE) == "bad_hashes.txt")

cfg_src = open(os.path.join(ROOT, "browser", "settings.py"), encoding="utf-8").read()
check("config 映射含来源闸门",
      '"enable_download_source_gate"' in cfg_src)

app_src = open(os.path.join(ROOT, "browser", "app.py"), encoding="utf-8").read()
check("app 把来源传给检疫", "quarantine_file(path, source)" in app_src)
check("app 回调带上来源", "u=url" in app_src)

dlg_src = open(os.path.join(ROOT, "browser", "settings_dialog.py"),
               encoding="utf-8").read()
check("设置页有来源闸门复选框", "cb_dlsrc" in dlg_src)
check("设置页保存来源闸门",
      "settings.ENABLE_DOWNLOAD_SOURCE_GATE = self.cb_dlsrc.isChecked()" in dlg_src)
check("设置页写入 config",
      '"enable_download_source_gate"' in dlg_src)

# ============ 清理 ============
settings.QUARANTINE_DIR = _orig["QUARANTINE_DIR"]
settings.DOWNLOADS_DIR = _orig["DOWNLOADS_DIR"]
settings.INCIDENT_DIR = _orig["INCIDENT_DIR"]
try:
    shutil.rmtree(TMP, ignore_errors=True)
except Exception:  # noqa: BLE001
    pass

print(f"\nRESULT {PASS}/{PASS + FAIL}")
if FAIL == 0:
    print("ALLPASS")
sys.exit(0 if FAIL == 0 else 1)
