# -*- coding: utf-8 -*-
"""把公开过滤列表编译成 SafeBrowse 内置广告拦截引擎用的紧凑规则包。

输入（在线抓取，缓存到 _shots/adrules_src/）：
  - AdGuard Base（不含 EasyList 的版本，避免与 EasyList 重复）
  - EasyList
  - EasyList China
  - EasyPrivacy（反跟踪）
输出（data/adrules/）：
  hosts.txt          域名后缀黑名单（||host^ 这种整站规则）
  paths.txt          host \t 路径模式（规则带路径）
  allow_hosts.txt    @@ 例外站点
  allow_paths.txt    @@ 例外路径
  generic_paths.txt  无主机前缀的通用路径规则（少量、保守）
  cosmetic_generic.txt   通用元素隐藏选择器
  cosmetic_site.txt  站点 \t 选择器
  meta.json          规则来源与统计
"""
import json
import os
import re
import sys
import time
import urllib.request

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
OUT_DIR = os.path.join(ROOT, "data", "adrules")
SRC_DIR = os.path.join(ROOT, "_shots", "adrules_src")
PROXY = "http://127.0.0.1:26561"

SOURCES = {
    "adguard_base": "https://filters.adtidy.org/extension/ublock/filters/2_without_easylist.txt",
    "easylist": "https://easylist.to/easylist/easylist.txt",
    "easylistchina": "https://easylist-downloads.adblockplus.org/easylistchina.txt",
    "easyprivacy": "https://easylist.to/easylist/easyprivacy.txt",
}

# 允许保留的选项（只做资源类型限制，不影响匹配语义）
TYPE_OPTS = {
    "script", "image", "stylesheet", "object", "xmlhttprequest", "subdocument",
    "document", "websocket", "media", "font", "ping", "other", "popup",
    "third-party", "important", "generichide", "genericblock",
}
BAD_OPTS = {"domain=", "denyallow=", "removeparam", "replace=", "csp", "redirect",
            "redirect-rule", "rewrite", "empty", "mp4", "inline-script", "inline-font"}

HOST_RE = re.compile(r"^[a-z0-9._-]+$")
AD_TOKEN = ("ad", "ads", "adv", "banner", "sponsor", "promo", "pop", "track",
            "click", "count", "stat", "gg", "tanx", "union", "aff", "market")


def fetch(name, url):
    os.makedirs(SRC_DIR, exist_ok=True)
    path = os.path.join(SRC_DIR, name + ".txt")
    if os.path.exists(path) and time.time() - os.path.getmtime(path) < 86400:
        return path
    opener = urllib.request.build_opener(
        urllib.request.ProxyHandler({"http": PROXY, "https": PROXY}))
    req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0 SafeBrowse"})
    with opener.open(req, timeout=120) as r:
        data = r.read()
    with open(path, "wb") as f:
        f.write(data)
    return path


def norm_host(h):
    h = h.strip().lower().lstrip(".")
    if not h or "*" in h or "?" in h:
        return ""
    if h.startswith("http://") or h.startswith("https://"):
        h = h.split("//", 1)[1]
    h = h.split("/", 1)[0].split(":", 1)[0]
    if not HOST_RE.match(h) or "." not in h:
        return ""
    return h


def want_rule(line):
    """粗筛：把明显与我们无关的规则（正则、脚本、脚本来源）丢掉。"""
    if not line or line[0] in "!#[":
        return None
    if "##" in line or "#@#" in line or "#?#" in line or "#$#" in line:
        return None
    if line.startswith("/") and line.endswith("/") and len(line) > 2:
        return None  # 纯正则
    opts = ""
    if "$" in line:
        head, opts = line.split("$", 1)
    else:
        head = line
    low = opts.lower()
    for bad in BAD_OPTS:
        if bad in low:
            return None
    if opts:
        parts = [p.strip().lstrip("~") for p in opts.split(",") if p.strip()]
        for p in parts:
            if p and p not in TYPE_OPTS:
                return None
    return head.strip()


def main():
    os.makedirs(OUT_DIR, exist_ok=True)
    hosts, allow_hosts = set(), set()
    paths = {}       # host -> set(pattern)
    allow_paths = {}  # host -> set(pattern)
    generic_paths = set()
    cos_generic = set()
    cos_site = {}    # host -> set(selector)

    stats = {}
    for name, url in SOURCES.items():
        p = fetch(name, url)
        kept = 0
        with open(p, "r", encoding="utf-8", errors="ignore") as f:
            for raw in f:
                line = raw.strip()
                if not line:
                    continue
                # ---- 元素隐藏规则 ----
                if "##" in line:
                    left, sel = line.split("##", 1)
                    sel = sel.strip()
                    if not sel or "{" in sel or "}" in sel or len(sel) > 180:
                        continue
                    if ":has(" in sel or ":style(" in sel or ":remove(" in sel:
                        continue
                    if sel.startswith("^") or "@" in sel:
                        continue
                    if left:
                        doms = [d.strip().lower() for d in left.split(",")]
                        if any(not d or d.startswith("~") or "*" in d for d in doms):
                            continue
                        for d in doms:
                            cos_site.setdefault(d, set()).add(sel)
                    else:
                        cos_generic.add(sel)
                    continue
                head = want_rule(line)
                if not head:
                    continue
                is_exc = head.startswith("@@")
                if is_exc:
                    head = head[2:]
                head = head.strip()
                if not head or len(head) > 260:
                    continue

                host = ""
                pat = ""
                if head.startswith("||"):
                    rest = head[2:]
                    cut = len(rest)
                    for ch in "^/?$":
                        i = rest.find(ch)
                        if i != -1 and i < cut:
                            cut = i
                    host = norm_host(rest[:cut])
                    pat = rest[cut:]
                    if not host:
                        continue
                    pat = pat.rstrip("^")
                    if pat and pat[0] in "?&":
                        continue
                    if not pat or pat == "^":
                        (allow_hosts if is_exc else hosts).add(host)
                        kept += 1
                    else:
                        if not pat.startswith("/"):
                            pat = "/" + pat if not pat.startswith("^") else pat
                        pat = pat.replace("^", "*")
                        tgt = allow_paths if is_exc else paths
                        tgt.setdefault(host, set()).add(pat)
                        kept += 1
                elif head.startswith("|http"):
                    rest = head.lstrip("|")
                    if "://" not in rest:
                        continue
                    scheme, rest = rest.split("://", 1)
                    cut = len(rest)
                    for ch in "/?":
                        i = rest.find(ch)
                        if i != -1 and i < cut:
                            cut = i
                    host = norm_host(rest[:cut])
                    pat = rest[cut:].replace("^", "*")
                    if not host:
                        continue
                    if not pat:
                        (allow_hosts if is_exc else hosts).add(host)
                    else:
                        (allow_paths if is_exc else paths).setdefault(host, set()).add(pat)
                    kept += 1
                elif head.startswith("/") and not is_exc:
                    # 通用路径规则：保守处理，只留带广告特征的
                    pat = head.replace("^", "*")
                    if len(pat) < 6 or len(generic_paths) >= 900:
                        continue
                    low = pat.lower()
                    if not any(t in low for t in AD_TOKEN):
                        continue
                    if "*" in pat and pat.count("*") > 2:
                        continue
                    generic_paths.add(pat)
                else:
                    continue
        stats[name] = kept
        print(f"{name}: 采用 {kept} 条", flush=True)

    # 通用选择器太多，按"短 + 命中广告特征"筛一遍，避免注入几百 KB CSS
    generic_sel = []
    for sel in cos_generic:
        low = sel.lower()
        if len(sel) > 90:
            continue
        if not any(t in low for t in ("ad", "banner", "sponsor", "promo", "popup", "gg")):
            continue
        generic_sel.append(sel)
    generic_sel.sort(key=len)
    generic_sel = generic_sel[:2500]

    def dump_lines(path, items):
        with open(path, "w", encoding="utf-8", newline="\n") as f:
            for it in sorted(items):
                f.write(it + "\n")

    def dump_map(path, mapping):
        lines = []
        for h, pats in mapping.items():
            for p in pats:
                lines.append(f"{h}\t{p}")
        with open(path, "w", encoding="utf-8", newline="\n") as f:
            for it in sorted(lines):
                f.write(it + "\n")

    dump_lines(os.path.join(OUT_DIR, "hosts.txt"), hosts)
    dump_lines(os.path.join(OUT_DIR, "allow_hosts.txt"), allow_hosts)
    dump_lines(os.path.join(OUT_DIR, "generic_paths.txt"), generic_paths)
    dump_map(os.path.join(OUT_DIR, "paths.txt"), paths)
    dump_map(os.path.join(OUT_DIR, "allow_paths.txt"), allow_paths)
    dump_lines(os.path.join(OUT_DIR, "cosmetic_generic.txt"), generic_sel)

    site_lines = []
    for h, sels in cos_site.items():
        for s in sels:
            site_lines.append(f"{h}\t{s}")
    with open(os.path.join(OUT_DIR, "cosmetic_site.txt"), "w", encoding="utf-8", newline="\n") as f:
        for it in sorted(set(site_lines)):
            f.write(it + "\n")

    meta = {
        "built": time.strftime("%Y-%m-%d %H:%M:%S"),
        "sources": {k: v for k, v in SOURCES.items()},
        "counts": {
            "hosts": len(hosts),
            "allow_hosts": len(allow_hosts),
            "path_rules": sum(len(v) for v in paths.values()),
            "allow_paths": sum(len(v) for v in allow_paths.values()),
            "generic_paths": len(generic_paths),
            "cosmetic_generic": len(generic_sel),
            "cosmetic_site": len(set(site_lines)),
        },
        "adopted": stats,
    }
    with open(os.path.join(OUT_DIR, "meta.json"), "w", encoding="utf-8") as f:
        json.dump(meta, f, ensure_ascii=False, indent=2)
    print(json.dumps(meta["counts"], ensure_ascii=False), flush=True)
    total = sum(os.path.getsize(os.path.join(OUT_DIR, n)) for n in os.listdir(OUT_DIR))
    print("规则包体积 %.2f MB" % (total / 1024 / 1024), flush=True)


if __name__ == "__main__":
    sys.exit(main())
