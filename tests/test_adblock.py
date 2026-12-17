# -*- coding: utf-8 -*-
"""内置广告拦截引擎自测：规则装载、命中、放行、性能、元素隐藏"""
import os
import random
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from browser import adblock  # noqa: E402

FAIL = []


def check(name, cond, msg=""):
    print(("[PASS] " if cond else "[FAIL] ") + name + ("  " + msg if msg else ""))
    if not cond:
        FAIL.append(name)


t0 = time.time()
eng = adblock.adblock.engine() if hasattr(adblock, "adblock") else adblock.engine()
load_ms = (time.time() - t0) * 1000
print("规则装载 %.0f ms，域名 %d，说明 %s" % (load_ms, len(eng.hosts), eng.reason))
check("规则包可用", eng.enabled)
check("域名规则量足够", len(eng.hosts) > 50000, str(len(eng.hosts)))

ADS = [
    "https://securepubads.g.doubleclick.net/tag/js/gpt.js",
    "https://pagead2.googlesyndication.com/pagead/js/adsbygoogle.js",
    "https://hm.baidu.com/hm.js?abc=1",
    "https://pos.baidu.com/pos.js",
    "https://cpro.baidu.com/cpro/ui/c.js",
    "https://www.google-analytics.com/analytics.js",
    "https://static.criteo.net/js/ld/publishertag.js",
    "https://cdn.taboola.com/libtrc/loader.js",
    "https://b.scorecardresearch.com/beacon.js",
    "https://mmstat.com/s.gif",
    "https://s.adroll.com/j/roundtrip.js",
]
for u in ADS:
    r = eng.should_block(u)
    check("拦截 " + u.split("/")[2], bool(r), r)

OK = [
    "https://www.baidu.com/img/PCtm_d9c8750bed0b3c7d089fa7d55720d6cf.png",
    "https://github.githubassets.com/assets/github-copilot-app-1f7d3e.js",
    "https://i0.hdslb.com/bfs/archive/abc.jpg",
    "https://gss0.bdstatic.com/5eR1dDebRNRTm2_p8IuM_a/res/icon.png",
    "https://www.doubao.com/static/app.js",
    "https://cdn.jsdelivr.net/npm/vue@3/dist/vue.js",
    "https://api.github.com/repos/zgs7157/SafeBrowse",
    "https://fonts.gstatic.com/s/roboto/v30/KFOmCnqEu92Fr1Mu4mxK.woff2",
]
for u in OK:
    r = eng.should_block(u)
    check("放行 " + u.split("/")[2], not r, r)

# 例外规则：EasyList 里 @@ 白名单域名不应被拦
checks = eng.allow_hosts
if checks:
    bad = 0
    for h in list(checks)[:200]:
        if eng.should_block("https://" + h + "/ad/banner.js"):
            bad += 1
    check("@@ 例外生效", bad == 0, "误拦 %d 个" % bad)

# 弹窗判定
check("弹窗-广告域名", eng.popup_should_block("https://ads.example-adnet.com/pop?x=1") or
      eng.popup_should_block("https://securepubads.g.doubleclick.net/x"))
check("弹窗-正常链接不掐", not eng.popup_should_block("https://github.com/zgs7157/SafeBrowse"))

# 元素隐藏
css = eng.css_for("www.baidu.com")
check("通用隐藏样式非空", len(css) > 20000, "%d 字节" % len(css))
css2 = eng.css_for("www.zhihu.com")
check("站点样式也出得来", len(css2) > 20000, "%d 字节" % len(css2))
check("两站样式不同（站点规则生效）", css != css2)

# 性能：真实页面上子资源很密集，单次判定必须远低于 1ms
samples = ADS + OK + ["https://cdn.example%d.com/a/%d.js" % (i % 500, i) for i in range(200)]
random.shuffle(samples)
N = 4000
t0 = time.time()
for i in range(N):
    eng.should_block(samples[i % len(samples)])
per = (time.time() - t0) / N * 1_000_000
print("单次判定 %.1f 微秒（%d 次）" % (per, N))
check("判定足够快", per < 800, "%.0f us" % per)

print()
if FAIL:
    print("FAILED:", len(FAIL), FAIL)
    sys.exit(1)
print("ADBLOCK_ALL_PASS")
