# -*- coding: utf-8 -*-
"""验证可控危险测试站点在检测引擎中的判定"""
import os
import sys
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from shield.detector import ThreatDetector

d = ThreatDetector()
cases = [
    # (URL, 说明, 期望判定)
    ("http://malware.testing.google.test/", "Google 官方恶意测试域(黑名单)", "拦截"),
    ("http://malware.testing.google.test/malware/", "Google 测试域子路径(黑名单)", "拦截"),
    ("http://malware.wicar.org/", "WICAR 恶意测试站(黑名单)", "拦截"),
    ("http://malware.wicar.org/data/eicar.com", "WICAR 测试文件(黑名单)", "拦截"),
    ("http://secure-bank-login.xyz/", "仿冒登录页(启发式)", "拦截"),
    ("http://61.135.169.125/", "IP 直连(启发式)", "拦截"),
    ("https://www.eicar.org/", "EICAR 官网(正常站)", "放行"),
    ("https://secure.eicar.org/eicar.com.txt", "EICAR 官方测试文件(正常站)", "放行"),
]
ok = True
for url, desc, expect in cases:
    r = d.check_url(url)
    verdict = "拦截" if r.level >= 2 else "放行"
    flag = "✓" if verdict == expect else "✗ 与预期不符!"
    if verdict != expect:
        ok = False
    print(f"[{flag}] {desc:28s} level={r.level} -> {verdict}  ({r.reason or '-'})")
print("----")
print("全部符合预期" if ok else "存在不符")
