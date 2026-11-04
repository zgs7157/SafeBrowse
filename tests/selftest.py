# -*- coding: utf-8 -*-
"""SafeBrowse 防护引擎自测（无 GUI）"""
import os
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from shield.detector import ThreatDetector  # noqa: E402
from shield import quarantine                # noqa: E402

d = ThreatDetector()
cases = [
    # (url, 期望level, 说明)
    ("http://malware.testing.google.test/", 2, "黑名单拦截"),
    ("http://malware.wicar.org/",           2, "黑名单拦截"),
    ("http://secure-bank-login.xyz/",       2, "仿冒品牌+.xyz"),
    ("http://61.135.169.125/",              2, "IP 直连"),
    ("https://xn--fiqs8s.com/",             2, "punycode 伪装"),
    ("http://paypal-verify-login.xyz/",     2, "仿冒 paypal"),
    ("https://www.baidu.com/s?wd=abc",      0, "可信站点"),
    ("https://login.taobao.com/",           0, "官方登录(白名单)"),
    ("https://github.com/",                 0, "可信站点"),
    ("https://www.bilibili.com/",           0, "可信站点"),
    ("http://paypal-login@evil.cn/x",    2, "@伪装含品牌词"),
    ("http://short.example@evil.cn/x",   1, "@伪装(非品牌)"),
    ("http://192.168.1.1:8080/",            2, "IP直连(内网IP)"),
    ("https://goo.gl/abc123",               1, "短链接可疑"),
]

fails = 0
for url, want, desc in cases:
    r = d.check_url(url)
    ok = "PASS" if r.level == want else "FAIL"
    if r.level != want:
        fails += 1
    print(f"[{ok}] {desc:12s} level={r.level} (want {want})  {url}")
    if r.level > 0:
        print(f"        -> {r.reason}")

# 下载判定
print("\n--- 下载判定 ---")
dl_cases = [
    ("https://evil.com/trojan.exe", "trojan.exe", "block"),
    ("https://evil.com/x.scr",       "x.scr",      "block"),
    ("https://evil.com/note.zip",    "note.zip",   "quarantine"),
    ("https://github.com/rel/a.zip", "a.zip",      "allow"),
    ("https://trusted.cn/pic.jpg",   "pic.jpg",    "allow"),
]
for url, name, want in dl_cases:
    act, _ = d.check_download(url, name)
    ok = "PASS" if act == want else "FAIL"
    if act != want:
        fails += 1
    print(f"[{ok}] {name:12s} -> {act} (want {want})")

# 检疫文件扫描
print("\n--- 隔离区扫描 ---")
tmp = tempfile.mkdtemp()
fake_exe = os.path.join(tmp, "payload.exe")
with open(fake_exe, "wb") as f:
    f.write(b"MZ\x90\x00\x03\x00\x00\x00\x04\x00\x00\x00\xff\xff\x00\x00" + b"\x00" * 200)
fake_img = os.path.join(tmp, "photo.jpg")
with open(fake_img, "wb") as f:
    f.write(b"\xff\xd8\xff\xe0" + b"\x00" * 500)

info1 = quarantine.scan_file(fake_exe)
info2 = quarantine.scan_file(fake_img)
print(f"payload.exe -> {info1['verdict']}  ({info1['reason']})")
print(f"photo.jpg   -> {info2['verdict']}  ({info2['reason']})")
if info1["verdict"] in ("suspicious", "malicious") and info2["verdict"] == "clean":
    print("SCAN PASS")
else:
    print("SCAN FAIL")
    fails += 1

print(f"\n{'='*50}\n结果: {'全部通过' if fails == 0 else f'{fails} 项未通过'}")
sys.exit(1 if fails else 0)
