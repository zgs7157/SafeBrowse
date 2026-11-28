# -*- coding: utf-8 -*-
"""验证 GitHub Pages / Cloudflare Pages 是否会被拦截"""
import os
import sys
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from shield.detector import ThreatDetector

d = ThreatDetector()
cases = [
    ("https://user.github.io/", "GitHub Pages 个人站点"),
    ("https://myproject.pages.dev/", "Cloudflare Pages 站点"),
    ("https://docs.github.com/", "GitHub 文档"),
    ("https://github.com/", "GitHub 主站"),
    ("https://anyuser.github.io/blog/", "GitHub Pages 子路径"),
    ("https://username.pages.dev/", "Cloudflare Pages 子路径"),
    ("http://user.github.io/", "GitHub Pages 非 HTTPS"),
]
for url, desc in cases:
    r = d.check_url(url)
    print(f"[{r.level}] {desc:24s} {url}  reason={r.reason or '-'}")
