# -*- coding: utf-8 -*-
"""
内容域名库构建工具（离线跑一次，结果随包发布）

输入两个公开拦截表的原始快照：
  - oisd nsfw（色情域名，*.domain 通配语法，约 49 万条）
  - 1Hosts Xtra（综合拦截表，约 112 万条）

输出：
  data\\adult_hits.txt   色情域名（去通配前缀、去重、剔除受保护平台主域）
  data\\gamble_hits.txt  从综合表里按赌博特征词抽出的赌博域名

用法：
  python tools\\build_content_lists.py --oisd <oisd_raw.txt> --1hosts <1hosts_raw.txt>
"""
import argparse
import os
import re
import sys
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DATA = os.path.join(ROOT, "data")

# ---- 正规平台主域：无论名单里怎么写，一律不进本地名单 ----
PROTECTED = {
    # 短视频 / 直播
    "douyin.com", "iesdouyin.com", "douyinpic.com", "douyinvod.com", "douyincdn.com",
    "kuaishou.com", "gifshow.com", "kwaicdn.com", "kuaishouzt.com", "kwai.com",
    "bilibili.com", "biliapi.net", "bilivideo.com", "hdslb.com", "b23.tv",
    "huya.com", "douyu.com", "douyucdn.cn", "douyucdn2.cn",
    "yy.com", "yycdn.com", "duowan.com", "inke.cn", "huajiao.com",
    "immomo.com", "momo.com", "bytedance.com", "byteimg.com", "pstatp.com",
    "toutiao.com", "ixigua.com", "snssdk.com", "doubao.com",
    # 电商 / 社交 / 内容
    "taobao.com", "tmall.com", "alicdn.com", "alipay.com", "alibaba.com",
    "jd.com", "360buyimg.com", "jdcloud.com",
    "pinduoduo.com", "yangkeduo.com", "pddpic.com",
    "xiaohongshu.com", "xhscdn.com",
    "weibo.com", "weibo.cn", "sinaimg.cn", "sina.com.cn",
    "zhihu.com", "zhimg.com", "douban.com",
    "qq.com", "tencent.com", "gtimg.cn", "qpic.cn", "wechat.com",
    "iqiyi.com", "qiyipic.com", "youku.com", "ykimg.com", "tudou.com",
    "mgtv.com", "hitv.com", "163.com", "126.net", "netease.com",
    "kugou.com", "kgimg.com", "changba.com",
    "sohu.com", "ifeng.com", "thepaper.cn", "cctv.com", "cnr.cn",
    "people.com.cn", "xinhuanet.com", "chinadaily.com.cn",
    # 系统 / 开发
    "microsoft.com", "windows.com", "apple.com", "icloud.com",
    "google.com", "gstatic.com", "github.com", "githubusercontent.com",
    "gitee.com", "python.org", "qt.io", "mozilla.org",
    "steamcommunity.com", "steampowered.com", "epicgames.com", "battle.net",
    "nvidia.com", "amd.com", "intel.com", "xiaomi.com", "mi.com",
    "huawei.com", "oppo.com", "vivo.com", "aliyun.com", "cloudflare.com",
}

# ---- 赌博域名特征 token（按 . - 切分后整 token 比对，避免 alphabet/better 误伤）----
GAMBLE_TOKENS = {
    "bet", "bets", "betting", "bet365", "1xbet", "sbobet", "dafabet", "188bet",
    "12bet", "fun88", "m88", "w88", "unibet", "bwin", "pinnacle", "williamhill",
    "paddy", "paddypower", "betway", "betvictor", "betfair", "betano", "betsson",
    "casino", "casinos", "kasino", "kasyno", "baccarat", "roulette", "blackjack",
    "poker", "poker88", "dominoqq", "bandarq", "togel", "toto", "totobet",
    "slot", "slots", "slot88", "slotgacor", "maxwin", "gacor", "judi", "judi88",
    "jackpot", "jackpot88", "tangkas", "sbobet88", "idn", "idnpoker", "idnplay",
    "jili", "pgsoft", "pragmatic", "habanero", "spadegaming", "microgaming",
    "playtech", "evolution", "ezugi", "sexy", "sabung", "ayam",
    "lottery", "lotto", "togelonline", "4d", "toto4d",
    "bocoran", "prediksi", "rtp", "freespin", "freebet", "bonusnewmember",
    "k8", "k9", "ky", "ayx", "ybty", "ob", "mg", "pg", "pp", "cq9", "jdb",
    "wbet", "hbet", "ibet", "vbet", "xbet", "zbet", "abot", "kubet", "kubet88",
    "fabet", "fb88", "vn88", "bk8", "cmd368", "saba", "sportsbook",
}

GAMBLE_SUBSTR = (
    "sbobet", "1xbet", "dafabet", "bet365", "williamhill", "pinnacle",
    "baccarat", "roulette", "blackjack", "jackpot", "togel", "toto",
    "casino", "poker", "slot88", "slotgacor", "maxwin", "gacor", "judi",
    "pgsoft", "pragmatic", "habanero", "spadegaming", "microgaming",
    "freebet", "freespin", "bocoran", "prediksi", "sabungayam",
    "kubet", "fun88", "vn88", "fb88", "cmd368", "bk8", "m88", "w88",
)

ADULT_SUBSTR = (
    "porn", "xxx", "xvideo", "xnxx", "hentai", "jav", "avgle", "missav",
    "onlyfans", "chaturbate", "cam4", "stripchat", "bongacams", "livejasmin",
    "成人", "色情", "情色", "裸", "约炮", "援交", "黄片", "做爱", "自慰",
)

_DOMAIN_RE = re.compile(r"^[a-z0-9]([a-z0-9\-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9\-]*[a-z0-9])?)+$")
_TOKEN_SPLIT = re.compile(r"[.\-_]")


def is_protected(domain: str) -> bool:
    for p in PROTECTED:
        if domain == p or domain.endswith("." + p):
            return True
    return False


def clean_domain(line: str):
    """各种列表格式统一成裸域名"""
    s = line.strip()
    if not s or s.startswith("#") or s.startswith("!") or s.startswith("//"):
        return None
    if s.startswith("0.0.0.0"):
        s = s[7:].strip()
    elif s.startswith("127.0.0.1"):
        s = s[9:].strip()
    if s.startswith("*."):
        s = s[2:]
    if s.startswith("||"):
        s = s[2:].rstrip("^")
    s = s.strip(".").lower()
    if not s or len(s) > 253 or "." not in s:
        return None
    if not _DOMAIN_RE.match(s):
        return None
    return s


def looks_gamble(domain: str) -> bool:
    if any(k in domain for k in GAMBLE_SUBSTR):
        return True
    tokens = set(_TOKEN_SPLIT.split(domain))
    return bool(tokens & GAMBLE_TOKENS)


def looks_adult(domain: str) -> bool:
    return any(k in domain for k in ADULT_SUBSTR)


def build(src_path, predicate, out_path, title, source, extra_keep=None):
    seen = set()
    dropped_protected = 0
    n = 0
    with open(src_path, "r", encoding="utf-8", errors="ignore") as f:
        for line in f:
            d = clean_domain(line)
            if not d:
                continue
            n += 1
            if is_protected(d):
                dropped_protected += 1
                continue
            if predicate is not None and not predicate(d):
                continue
            seen.add(d)
    os.makedirs(os.path.dirname(out_path), exist_ok=True)
    tmp = out_path + ".tmp"
    with open(tmp, "w", encoding="utf-8", newline="\n") as f:
        f.write(f"# {title}\n")
        f.write(f"# 来源: {source}\n")
        f.write(f"# 生成: {time.strftime('%Y-%m-%d %H:%M:%S')}\n")
        f.write(f"# 条目: {len(seen)}\n")
        f.write("# 说明: 每行一个域名，支持 # 注释；父域自动覆盖子域\n")
        for d in sorted(seen):
            f.write(d + "\n")
    os.replace(tmp, out_path)
    return {"lines": n, "kept": len(seen), "protected_dropped": dropped_protected}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--oisd", default=os.path.join(ROOT, "_shots", "oisd_raw.txt"))
    ap.add_argument("--1hosts", dest="hosts", default=os.path.join(ROOT, "_shots", "1hosts_raw.txt"))
    ap.add_argument("--skip-adult", action="store_true")
    ap.add_argument("--skip-gamble", action="store_true")
    args = ap.parse_args()

    if not args.skip_adult:
        r = build(args.oisd, None, os.path.join(DATA, "adult_hits.txt"),
                  "色情域名库（oisd nsfw 全量，已剔除正规平台主域）",
                  "https://nsfw.oisd.nl/domainswild")
        print(f"adult: 读取 {r['lines']:,} 行 -> 保留 {r['kept']:,} 条"
              f"（剔除受保护平台 {r['protected_dropped']:,} 条）")

    if not args.skip_gamble:
        r = build(args.hosts, looks_gamble, os.path.join(DATA, "gamble_hits.txt"),
                  "赌博域名库（1Hosts Xtra 按赌博特征抽取）",
                  "https://badmojr.github.io/1Hosts/Xtra/domains.txt")
        print(f"gamble: 读取 {r['lines']:,} 行 -> 保留 {r['kept']:,} 条"
              f"（剔除受保护平台 {r['protected_dropped']:,} 条）")

    return 0


if __name__ == "__main__":
    sys.exit(main())
