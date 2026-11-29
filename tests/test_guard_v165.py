# -*- coding: utf-8 -*-
"""v1.6.5 三项防护测试：零信任白名单 / blob 内存文档 / DNS 核验
直接跑：python tests\\test_guard_v165.py
"""
import os
import sys
import tempfile
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from browser import settings, ui  # noqa: E402
from shield import dnsguard, vision  # noqa: E402
from shield.detector import ThreatDetector  # noqa: E402

PASS = 0
FAIL = 0


def ok(cond, name, extra=""):
    global PASS, FAIL
    if cond:
        PASS += 1
        print(f"[PASS] {name}")
    else:
        FAIL += 1
        print(f"[FAIL] {name}  {extra}")


TMP = tempfile.mkdtemp(prefix="sb_v165_")
settings.DNS_CACHE_FILE = os.path.join(TMP, "dns_cache.json")
settings.DNS_POISON_FILE = os.path.join(TMP, "dns_poison.txt")
settings.ENABLE_DNS_GUARD = True
settings.ENABLE_ZERO_TRUST = True

# ============ 1. 零信任：白名单不再豁免内容证据 ============
print("=== 1. 零信任白名单 ===")

d = ThreatDetector()
# 伪造：可疑域名既在白名单，又在永久封杀名单
d._trusted.add("evil-shop.com")
d._live_ban.add("evil-shop.com")

r = d.check_url("https://evil-shop.com/live")
ok(r.level == 2 and r.category == "live",
   "白名单 + 内容证据 -> 仍然封杀", f"level={r.level} cat={r.category}")
ok(r.whitelisted, "标记出这是白名单站点", r.whitelisted)
ok("零信任" in r.reason, "封杀理由写明零信任", r.reason)

settings.ENABLE_ZERO_TRUST = False
d2 = ThreatDetector()
d2._trusted.add("evil-shop.com")
d2._live_ban.add("evil-shop.com")
r2 = d2.check_url("https://evil-shop.com/live")
ok(r2.level == 0, "关掉零信任后白名单恢复豁免（老行为）", r2.level)
settings.ENABLE_ZERO_TRUST = True

# 白名单仍应豁免「没有证据」的域名库判定
d._trusted.add("adult-site.com")
d._adult.add("adult-site.com")
r3 = d.check_url("https://adult-site.com/x")
ok(r3.level == 0 and r3.whitelisted, "白名单仍豁免色情域名库（误封出口保留）", r3.level)

# Google 明确判定，白名单从来不给豁免
d._gsb.add("phish-bank.com")
r4 = d.check_url("https://phish-bank.com/login")
ok(r4.level == 2 and r4.category == "gsb", "白名单不豁免 GSB 明确判定", r4.category)

# ============ 2. DNS 核验 ============
print()
print("=== 2. DNS 核验 ===")
ok(dnsguard.is_private_ip("10.1.2.3"), "10.x 判内网")
ok(dnsguard.is_private_ip("192.168.1.1"), "192.168.x 判内网")
ok(dnsguard.is_private_ip("127.0.0.1"), "127.x 判内网")
ok(dnsguard.is_private_ip("0.0.0.0"), "0.0.0.0 判保留")
ok(not dnsguard.is_private_ip("114.114.114.114"), "公共 DNS 地址不算内网")
ok(not dnsguard.is_private_ip("47.100.1.1"), "公网 IP 不算内网")
ok(dnsguard.is_ip_literal("1.2.3.4"), "IP 字面量识别")

dnsguard.reset_for_tests()
dnsguard._load()
host = "fresh-domain.top"
dnsguard._CACHE[host] = {"ips": ["45.9.9.9"], "ts": time.time()}
dnsguard._POISON.add("45.9.9.9")
res = dnsguard.lookup_cached(host)
ok(res and res["poison"] == ["45.9.9.9"], "缓存命中污染 IP", res)

r5 = d.check_url(f"https://{host}/a")
ok(r5.level == 2 and r5.category == "dns", "解析到污染 IP -> 直接封", r5.category)
ok("换皮" in r5.reason, "理由说明是换皮域名", r5.reason)

# 白名单也不能豁免污染 IP
d._trusted.add(host)
r6 = d.check_url(f"https://{host}/a")
ok(r6.level == 2, "白名单 + 污染 IP 仍封（零信任）", r6.level)

# 劫持：解析到内网
h2 = "hijacked-site.top"
dnsguard._CACHE[h2] = {"ips": ["10.0.0.8"], "ts": time.time()}
r7 = d.check_url(f"https://{h2}/")
ok(r7.level == 1 and r7.category == "dns", "解析到内网地址 -> 可疑（提示而非封）", r7.level)
ok("劫持" in r7.reason, "理由写疑似 DNS 劫持", r7.reason)

# TTL 过期
old_ttl = settings.DNS_CACHE_TTL
settings.DNS_CACHE_TTL = 1
dnsguard._CACHE["stale-domain.top"] = {"ips": ["45.9.9.9"], "ts": time.time() - 10}
ok(dnsguard.lookup_cached("stale-domain.top") is None, "缓存过期不再参与判定")
settings.DNS_CACHE_TTL = old_ttl

# 关掉 DNS 核验 -> 不参与
settings.ENABLE_DNS_GUARD = False
r8 = d.check_url(f"https://{host}/a")
ok(r8.level != 2 or r8.category != "dns", "关闭开关后 DNS 判定不生效", r8.category)
settings.ENABLE_DNS_GUARD = True

# ============ 3. blob 内存文档 ============
print()
print("=== 3. blob 内存文档 ===")
v1 = vision.judge(text="这里有 色情 内容", url="blob:https://x.com/u-1",
                  skin=0.05, blob_doc=True, exempt_words=[])
ok(v1.blocked and v1.category == "blob", "blob 文档 + 色情词 -> 封", v1.category)

v2 = vision.judge(text="", title="", url="blob:https://x.com/u-2",
                  skin=0.40, blob_doc=True, exempt_words=[])
ok(v2.blocked and v2.category == "blob", "blob 文档 + 裸露画面 -> 封", f"{v2.blocked} {v2.category}")

v3 = vision.judge(text="这是一个正常的技术博客页面，讲 Python 编程。",
                  url="blob:https://x.com/u-3", skin=0.06,
                  blob_doc=True, exempt_words=[])
ok(not v3.blocked, "blob 文档但内容正常 -> 放行", v3.reason)

v4 = vision.judge(text="百家乐 下注", url="blob:https://x.com/u-4",
                  skin=0.05, blob_doc=True, exempt_words=[])
ok(v4.blocked, "blob 文档 + 赌博词 -> 封", v4.category)

# 同样的内容，非 blob 文档不该被 blob 规则触发
v5 = vision.judge(text="这里有 色情 内容", url="https://normal.site/a",
                  skin=0.05, blob_doc=False, exempt_words=[])
ok(not v5.blocked, "非 blob 页面不套用 blob 规则（单个词不封）", v5.reason)

# 抖音豁免仍然优先
v6 = vision.judge(text="抖音 直播 色情", url="blob:https://douyin.com/u-6",
                  skin=0.05, blob_doc=True, exempt_words=["抖音", "douyin"])
ok(v6.exempt and not v6.blocked, "豁免站点优先于 blob 规则", v6.category)

# ============ 4. 封禁页与指纹 ============
print()
print("=== 4. 封禁页 / 结构指纹 ===")
h_dns = ui.banned_page_html("https://a.top/", "a.top", "解析到污染 IP", ["45.9.9.9"], 0.0,
                            kind="dns")
ok("DNS 核验" in h_dns, "DNS 封禁页文案")
ok("__safebrowse_force__" not in h_dns, "DNS 封禁页没有绕过入口")

h_blob = ui.banned_page_html("blob:https://a.top/x", "a.top", "blob 文档", [], 0.0,
                             kind="blob")
ok("blob:" in h_blob, "blob 封禁页文案")

from browser import app as app_mod  # noqa: E402
js = app_mod._STRUCT_JS
ok("blob:" in js and "bf:" in js, "结构指纹脚本含 blob 探测")

print()
print(f"RESULT {PASS}/{PASS + FAIL} passed, {FAIL} failed")
if FAIL == 0:
    print("ALLPASS")
sys.exit(0 if FAIL == 0 else 1)

