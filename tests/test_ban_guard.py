# -*- coding: utf-8 -*-
"""
内容管控「拉黑」闸门测试（v1.6.1）

起因：在百度里搜成人类关键词，搜索结果页文字命中画面判定词表，
导致 baidu.com 被写进黑名单 —— 一次误判把整个平台永久封掉。

修复后的约束：
  1. 受保护平台（百度/B站/知乎/抖音等）永远不写进黑名单；
  2. 伪主机（about、空白、无点字符串）一律拒绝；
  3. 正常可疑域名照旧可封，封了立刻生效。
"""
import os
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from browser import settings                     # noqa: E402
from shield import vision                        # noqa: E402
from shield.detector import ThreatDetector       # noqa: E402

PASS = 0
FAIL = 0


def ok(cond, name, extra=""):
    global PASS, FAIL
    if cond:
        PASS += 1
        print(f"[PASS] {name}")
    else:
        FAIL += 1
        print(f"[FAIL] {name} {extra}")


def lines_in(path):
    try:
        with open(path, encoding="utf-8") as f:
            return [x.strip() for x in f if x.strip() and not x.strip().startswith("#")]
    except OSError:
        return []


# ---------- 1. 演示「为什么需要保护」 ----------
text = ("成人网站 直播 在线观看 美女主播进入直播间 免费视频 "
        "黄色网站 在线观看 主播 打赏")
v = vision.judge(text, "成人网站 - 百度搜索", "https://www.baidu.com/s?wd=成人网站", None, 0, 0)
ok(getattr(v, "blocked", False) is True,
   "百度结果页文字确实会命中画面判定（正是要防的场景）",
   f"blocked={getattr(v, 'blocked', None)} reason={getattr(v, 'reason', '')}")

# ---------- 2. ban_domain 闸门 ----------
tmpdir = tempfile.mkdtemp(prefix="sb_ban_")
old_file = settings.BLOCKLIST_FILE
old_live = getattr(settings, "LIVE_BAN_FILE", "")
tmp_list = os.path.join(tmpdir, "blocklist.txt")
tmp_live = os.path.join(tmpdir, "live_ban.txt")
with open(tmp_list, "w", encoding="utf-8") as f:
    f.write("# test\n")
settings.BLOCKLIST_FILE = tmp_list
settings.LIVE_BAN_FILE = tmp_live
det = ThreatDetector()

ok(det.ban_domain("about") is False, "拒绝伪主机 about")
ok(det.ban_domain("") is False, "拒绝空域名")
ok(det.ban_domain("about:blank") is False, "拒绝 about:blank")

for d in ("baidu.com", "www.baidu.com", "m.baidu.com", "www.bilibili.com",
          "tieba.baidu.com", "zhihu.com", "www.douyin.com"):
    ok(det.ban_domain(d) is False, f"受保护平台拒绝拉黑：{d}")

ok(det.ban_domain("vvv-demo-bad.test") is True, "普通可疑域名可以拉黑")
ok([x.split()[0] for x in lines_in(tmp_list)] == ["vvv-demo-bad.test"],
   "只写入了合法条目", str(lines_in(tmp_list)))
det.reload()
r = det.check_url("https://a.vvv-demo-bad.test/")
ok(r.level == 2, "拉黑后立刻生效（含子域）")
ok(r.category == "live", "内容管控封杀走「不可绕过」类别", r.category)
ok(any("vvv-demo-bad.test" in x for x in
       ([] if not os.path.exists(tmp_live) else open(tmp_live, encoding="utf-8").read().split())), 
   "同时写入 live_ban.txt 永久封杀名单")

# ---------- 3. 保护名单覆盖关键平台 ----------
need = ["baidu.com", "bilibili.com", "zhihu.com", "douyin.com", "qq.com",
        "google.com", "bing.com", "weibo.com"]
missing = [x for x in need if x not in settings.LIVE_BAN_PROTECTED]
ok(not missing, "受保护平台清单包含主流入口站", str(missing))

# ---------- 4. 真实黑名单不再被污染 ----------
real = lines_in(old_file)
polluted = [x for x in real if x.split()[0] in ("baidu.com", "about")
            or x.split()[0].endswith(".baidu.com")]
ok(not polluted, "当前黑名单文件里没有百度/伪主机条目", str(polluted))

settings.BLOCKLIST_FILE = old_file

print(f"\nRESULT {PASS}/{PASS + FAIL} passed, {FAIL} failed")
if FAIL == 0:
    print("ALLPASS")
sys.exit(0 if FAIL == 0 else 1)
