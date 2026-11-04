# -*- coding: utf-8 -*-
"""检查抖音官网响应头：是否禁止被嵌入(iframe/嵌套浏览器)"""
import requests

UA = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
      "(KHTML, like Gecko) Chrome/120.0 Safari/537.36")

for url in ("https://www.douyin.com/", "https://douyin.com/"):
    try:
        r = requests.get(url, headers={"User-Agent": UA},
                         timeout=12, allow_redirects=True)
        print(f"URL: {url} -> 最终 {r.url}  状态 {r.status_code}")
        h = r.headers
        for k in ("x-frame-options", "content-security-policy",
                  "content-security-policy-report-only", "server", "location"):
            if k in h:
                print(f"  {k}: {h[k]}")
    except Exception as e:  # noqa: BLE001
        print(f"URL: {url} -> 异常 {e!r}")
    print("---")
