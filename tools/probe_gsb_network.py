# -*- coding: utf-8 -*-
"""真实网络连通性探测：用假 Key 打 Google Safe Browsing v5，看是否连得上。
预期：连得上 -> HTTP 403（Key 无效）；连不上 -> 网络不可达。"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from shield import safebrowsing

for proxy in ("", "http://127.0.0.1:26561"):
    c = safebrowsing.SafeBrowsingClient("FAKE_KEY_FOR_PROBE", proxy=proxy, timeout=12)
    r = c.search(["http://malware.testing.google.test/"])
    label = proxy or "直连/系统代理"
    print(f"[{label}] ok={r.ok} status={r.status} err={r.error!r}")
