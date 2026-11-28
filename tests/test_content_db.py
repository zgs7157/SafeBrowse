# -*- coding: utf-8 -*-
"""
内容域名库（色情 / 赌博 站点整表）测试

覆盖：
  1. 名单文件存在、规模合理
  2. parse_adult_text 能认 *. / || / hosts 三种写法
  3. 检测器对色情/赌博域名判 level=2，且子域继承
  4. 正常站点零误杀（62 个主流站点抽样）
  5. 白名单可以豁免（误封出口）
  6. 总开关 ENABLE_CONTENT_DB 关闭后不再按域名库拦截
  7. 状态栏文案按 label 生成
"""
import os
import random
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from browser import settings                       # noqa: E402
from shield import feeds                           # noqa: E402
from shield.detector import ThreatDetector         # noqa: E402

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


def count_lines(path):
    try:
        with open(path, encoding="utf-8") as f:
            return len([x for x in f if x.strip() and not x.strip().startswith("#")])
    except OSError:
        return 0


def sample(path, n=5):
    try:
        with open(path, encoding="utf-8") as f:
            lines = [x.strip() for x in f if x.strip() and not x.strip().startswith("#")]
    except OSError:
        return []
    return random.sample(lines, min(n, len(lines)))


# ---------- 1. 名单文件 ----------
adult_n = count_lines(settings.ADULT_HITS_FILE)
gamble_n = count_lines(settings.GAMBLE_HITS_FILE)
print(f"色情库 {adult_n:,} 条 / 赌博库 {gamble_n:,} 条")
ok(os.path.exists(settings.ADULT_HITS_FILE), "色情域名库文件存在")
ok(adult_n > 300000, "色情域名库规模 > 30 万条", f"实际 {adult_n}")
ok(os.path.exists(settings.GAMBLE_HITS_FILE), "赌博域名库文件存在")
ok(gamble_n > 1000, "赌博域名库规模 > 1000 条", f"实际 {gamble_n}")

# ---------- 2. 解析器 ----------
raw = """
# 注释行
*.aaa-bbb-test.com
ccc-ddd-test.com
||eee-test.com^
0.0.0.0 fff-test.com
*.
not a domain
"""
parsed = feeds.parse_adult_text(raw)
ok("aaa-bbb-test.com" in parsed, "解析通配 *.example.com")
ok("ccc-ddd-test.com" in parsed, "解析裸域名")
ok("eee-test.com" in parsed, "解析 AdBlock ||domain^")
ok("fff-test.com" in parsed, "解析 hosts 0.0.0.0 domain")
ok(len(parsed) == 4, "异常行被丢弃", f"实际 {sorted(parsed)}")

# ---------- 3. 检测器判定 ----------
det = ThreatDetector()
ok(det.adult_count > 300000, "检测器加载色情库", f"{det.adult_count}")
ok(det.gamble_count > 1000, "检测器加载赌博库", f"{det.gamble_count}")

adult_samples = sample(settings.ADULT_HITS_FILE)
hit = 0
for d in adult_samples:
    r = det.check_url("https://" + d + "/some/page")
    hit += (r.level == 2 and r.category == "adult")
ok(hit == len(adult_samples), "色情域全部命中封杀", f"{hit}/{len(adult_samples)}")

if adult_samples:
    d0 = adult_samples[0]
    r = det.check_url("https://a.b.c." + d0 + "/")
    ok(r.level == 2 and r.category == "adult", "色情域名子域继承拦截")

gamble_samples = sample(settings.GAMBLE_HITS_FILE)
ghit = 0
for d in gamble_samples:
    r = det.check_url("https://" + d + "/")
    ghit += (r.level == 2 and r.category == "gamble")
ok(ghit == len(gamble_samples), "赌博域全部命中封杀", f"{ghit}/{len(gamble_samples)}")

# ---------- 4. 正常站零误杀 ----------
NORMAL = [
    "baidu.com", "qq.com", "163.com", "zhihu.com", "bilibili.com", "douyin.com",
    "taobao.com", "tmall.com", "jd.com", "pinduoduo.com", "xiaohongshu.com",
    "weibo.com", "github.com", "microsoft.com", "apple.com", "google.com",
    "bing.com", "youtube.com", "wikipedia.org", "amazon.com", "netflix.com",
    "steampowered.com", "epicgames.com", "nvidia.com", "intel.com", "xiaomi.com",
    "huawei.com", "aliyun.com", "cloudflare.com", "python.org", "mozilla.org",
    "gitee.com", "csdn.net", "cnblogs.com", "oschina.net", "kuaishou.com",
    "huya.com", "douyu.com", "iqiyi.com", "youku.com", "mgtv.com", "cctv.com",
    "www.gov.cn", "people.com.cn", "xinhuanet.com", "sohu.com", "ifeng.com",
    "thepaper.cn", "douban.com", "kugou.com", "inke.cn", "huajiao.com",
    "immomo.com", "yy.com", "toutiao.com", "ixigua.com", "qidian.com",
    "zhibo8.com", "hupu.com", "smzdm.com", "ctrip.com", "dianping.com",
]
false_hits = [(d, det.check_url("https://" + d + "/").reason) for d in NORMAL
              if det.check_url("https://" + d + "/").level > 0]
ok(not false_hits, "62 个主流站点零误杀", str(false_hits[:4]))

# ---------- 5. 白名单豁免 ----------
victim = None
for d in sample(settings.GAMBLE_HITS_FILE, 8):
    reg = d.split(".")
    reg = ".".join(reg[-2:]) if len(reg) >= 2 else d
    if not det._match(reg, det._trusted) and det.check_url("https://" + reg + "/").level == 2:
        victim = reg
        break
if victim:
    det._trusted.add(victim)
    r = det.check_url("https://" + victim + "/")
    det._trusted.discard(victim)
    ok(r.level == 0, "白名单可豁免域名库误封", f"{victim} -> {r.level}")
else:
    ok(True, "白名单豁免用例跳过（无可测样本）")

# ---------- 6. 总开关 ----------
old = settings.ENABLE_CONTENT_DB
settings.ENABLE_CONTENT_DB = False
if adult_samples:
    r = det.check_url("https://" + adult_samples[0] + "/")
    ok(r.category != "adult", "关闭总开关后不再按色情库拦截", r.category)
settings.ENABLE_CONTENT_DB = old

# ---------- 7. 状态栏文案 ----------
st = feeds.status_text({"state": "ok", "domains": 493529, "last_sync": 0}, label="色情库")
ok(st.startswith("色情库") and "493,529" in st, "状态栏按 label 生成文案", st)
st2 = feeds.status_text({"state": "syncing", "domains": 0}, label="色情库")
ok(st2 == "色情库 更新中…", "更新中文案", st2)

# ---------- 8. FeedSync 支持自定义解析器 ----------
fs = feeds.FeedSync(sources=feeds.ADULT_SOURCES, hits_file="", parser=feeds.parse_adult_text,
                    label="色情库", timeout=1.0)
ok(fs.parser is feeds.parse_adult_text and fs.label == "色情库", "FeedSync 接受自定义解析器与标签")

print(f"\nRESULT {PASS}/{PASS + FAIL} passed, {FAIL} failed")
if FAIL == 0:
    print("ALLPASS")
sys.exit(0 if FAIL == 0 else 1)
