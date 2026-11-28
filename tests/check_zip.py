# -*- coding: utf-8 -*-
"""验证：从 zgs7157.github.io 下载客户端 zip 的完整检疫流程"""
import os
import sys
import tempfile
import zipfile

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from shield.detector import ThreatDetector  # noqa: E402
from shield import quarantine                # noqa: E402

d = ThreatDetector()

print("=== 1. 下载判定 ===")
url = "https://zgs7157.github.io/n2n-lan/n2n-lan-client.zip"
name = "n2n-lan-client.zip"
act, reason = d.check_download(url, name)
print(f"check_download -> {act}  ({reason})")
assert act == "quarantine", "预期先进隔离区"

print("\n=== 2. 页面访问判定 ===")
r = d.check_url(url)
print(f"check_url -> level {r.level} (reason: {r.reason or '放行'})")
assert r.level == 0

print("\n=== 3. 隔离区扫描真实 zip（内含 exe）===")
tmp = tempfile.mkdtemp()
real_zip = os.path.join(tmp, "n2n-lan-client.zip")
with zipfile.ZipFile(real_zip, "w") as zf:
    zf.writestr("bin/edge.exe", "MZ fake payload")
    zf.writestr("start.bat", "@echo off\necho hi\n")
    zf.writestr("readme.txt", "hello world this is a normal file content")

info = quarantine.scan_file(real_zip)
print(f"verdict = {info['verdict']}")
print(f"reason  = {info['reason']}")
assert info["verdict"] == "clean", "真实 zip 不应被封锁"

print("\n=== 4. PK 头伪装（扩展名 exe 但内容是 zip）===")
fake_exe_zip = os.path.join(tmp, "evil.exe")
with open(fake_exe_zip, "wb") as f:
    f.write(b"PK\x03\x04" + b"\x00" * 300)
info = quarantine.scan_file(fake_exe_zip)
print(f"verdict = {info['verdict']}  ({info['reason']})")

print("\n=== 5. MZ 伪装（扩展名 zip 但内容是 MZ）应仍判恶意 ===")
mz_zip = os.path.join(tmp, "payload.zip")
with open(mz_zip, "wb") as f:
    f.write(b"MZ\x90\x00\x03\x00" + b"\x00" * 400)
info = quarantine.scan_file(mz_zip)
print(f"verdict = {info['verdict']}  ({info['reason']})")
assert info["verdict"] == "malicious", "MZ 伪装必须仍拦截"

print("\n=== 6. 正常图片仍 clean ===")
img = os.path.join(tmp, "photo.jpg")
with open(img, "wb") as f:
    f.write(b"\xff\xd8\xff\xe0" + b"\x00" * 500)
info = quarantine.scan_file(img)
print(f"verdict = {info['verdict']}")
assert info["verdict"] == "clean"

print("\n全部通过：真实 zip 放行，MZ 伪装仍拦截")
