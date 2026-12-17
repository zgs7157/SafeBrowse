# -*- coding: utf-8 -*-
"""
内置广告 / 追踪拦截引擎（网络层 + 元素隐藏）

规则包是 tools/build_adrules.py 从 AdGuard Base、EasyList、EasyList China、
EasyPrivacy 编译出来的紧凑文本，落在 data/adrules/ 里，可以直接用记事本改。

为什么不用商城里的 AdGuard / AdBlock：它们的核心就是这张过滤列表 + 一个匹配器，
塞进安装包之后浏览器自己就能拦，不用装驱动、不用开常驻服务、也不用买授权。

匹配策略（按代价从低到高）：
1. 域名后缀集合：||ads.example.com^ 这种整站规则，查表 O(标签数)
2. 例外集合：@@ 白名单，命中就直接放行
3. 带路径的规则：按域名后缀取该站自己的规则表，逐条比对
4. 通用路径规则：整体编译成一条正则，几千条也只是一次 search
"""
import os
import re
import threading

from . import settings

RULES_DIR = os.path.join(settings.DATA_DIR, "adrules")

_SKIP_SCHEMES = ("data:", "blob:", "about:", "chrome-extension:", "devtools:",
                 "safe-browse:", "edge:", "javascript:", "ws:", "wss:")


def _suffixes(host):
    """a.b.example.com -> a.b.example.com, b.example.com, example.com"""
    out = []
    parts = host.split(".")
    for i in range(len(parts) - 1):
        out.append(".".join(parts[i:]))
        if len(parts) - i <= 2:
            break
    return out


def _wild_to_regex(pat):
    """把 EasyList 的 * 通配转成正则片段（其余字符转义）"""
    pieces = [re.escape(p) for p in pat.split("*")]
    return ".*".join(pieces)


class Engine(object):
    def __init__(self, rules_dir=RULES_DIR):
        self.rules_dir = rules_dir
        self.enabled = False
        self.reason = ""
        self.hosts = set()
        self.allow_hosts = set()
        self.paths = {}        # host -> [(pattern, compiled or None)]
        self.allow_paths = {}  # host -> [(pattern, compiled or None)]
        self.generic = None    # 一条合并正则
        self.cos_generic = ""
        self.cos_site = {}     # host -> css 文本
        self.blocked = 0
        self.popups = 0
        self.hosts_hit = {}    # 被拦得最多的域名，给界面看
        self._lock = threading.Lock()
        self._css_cache = {}
        self._load()

    # ---------- 装载 ----------
    def _read(self, name):
        path = os.path.join(self.rules_dir, name)
        if not os.path.exists(path):
            return []
        with open(path, "r", encoding="utf-8", errors="ignore") as f:
            return [ln.rstrip("\n") for ln in f if ln.strip()]

    def _load(self):
        hosts = self._read("hosts.txt")
        if not hosts:
            self.reason = "未找到规则包 data/adrules/hosts.txt"
            return
        self.hosts = set(hosts)
        self.allow_hosts = set(self._read("allow_hosts.txt"))

        for line in self._read("paths.txt"):
            if "\t" not in line:
                continue
            h, p = line.split("\t", 1)
            self.paths.setdefault(h, []).append(self._compile(p))
        for line in self._read("allow_paths.txt"):
            if "\t" not in line:
                continue
            h, p = line.split("\t", 1)
            self.allow_paths.setdefault(h, []).append(self._compile(p))

        generic = self._read("generic_paths.txt")
        if generic:
            try:
                self.generic = re.compile(
                    "|".join("(?:" + _wild_to_regex(p) + ")" for p in generic))
            except re.error:
                self.generic = None

        sels = self._read("cosmetic_generic.txt")
        if sels:
            self.cos_generic = ",".join(sels) + "{display:none !important}\n"

        site = {}
        for line in self._read("cosmetic_site.txt"):
            if "\t" not in line:
                continue
            h, sel = line.split("\t", 1)
            site.setdefault(h, []).append(sel)
        for h, sels in site.items():
            self.cos_site[h] = ",".join(sels) + "{display:none !important}\n"

        self.enabled = True
        self.reason = "规则 %d 域名 / %d 路径" % (
            len(self.hosts), sum(len(v) for v in self.paths.values()))

    @staticmethod
    def _compile(pat):
        if "*" not in pat:
            return (pat, None)
        try:
            return (pat, re.compile(_wild_to_regex(pat)))
        except re.error:
            return (pat, None)

    # ---------- 匹配 ----------
    @staticmethod
    def _split(url):
        low = url.lower()
        if "://" not in low:
            return "", ""
        rest = low.split("://", 1)[1]
        cut = len(rest)
        for ch in "/?#":
            i = rest.find(ch)
            if i != -1 and i < cut:
                cut = i
        host = rest[:cut].split(":", 1)[0]
        tail = rest[cut:] or "/"
        return host, tail

    def _path_hit(self, table, host, target):
        for suf in _suffixes(host):
            rules = table.get(suf)
            if not rules:
                continue
            for pat, rx in rules:
                if rx is not None:
                    if rx.search(target):
                        return pat
                elif pat in target:
                    return pat
        return None

    def should_block(self, url):
        """返回命中的规则文本（"" 表示放行）"""
        if not self.enabled or not url:
            return ""
        if url[:12].lower().startswith(_SKIP_SCHEMES):
            return ""
        host, tail = self._split(url)
        if not host:
            return ""
        sufs = _suffixes(host)
        for suf in sufs:
            if suf in self.allow_hosts:
                return ""
        hit = self._path_hit(self.allow_paths, host, tail)
        if hit:
            return ""
        for suf in sufs:
            if suf in self.hosts:
                return "||" + suf + "^"
        hit = self._path_hit(self.paths, host, tail)
        if hit:
            return hit
        if self.generic is not None and self.generic.search(tail):
            return "路径规则 " + self.generic.pattern[:40]
        return ""

    def note_block(self, url):
        host, _ = self._split(url)
        with self._lock:
            self.blocked += 1
            if host:
                self.hosts_hit[host] = self.hosts_hit.get(host, 0) + 1

    def note_popup(self):
        with self._lock:
            self.popups += 1

    def popup_should_block(self, url):
        """弹窗判定：只掐明显是广告/推广的，不碰正常链接"""
        if not self.enabled or not url:
            return False
        low = url.lower()
        if low.startswith(_SKIP_SCHEMES):
            return False
        if self.should_block(url):
            return True
        host, tail = self._split(url)
        t = tail.lower()
        flags = ("adurl=", "ad_type=", "adzone", "clickid=", "utm_medium=affiliate",
                 "/popunder", "/popup/ad", "pop_ad", "adserver", "adclick")
        return any(f in t for f in flags)

    def css_for(self, host):
        """该站点要注入的隐藏样式（通用 + 站点专属）"""
        if not self.enabled or not host:
            return ""
        with self._lock:
            cached = self._css_cache.get(host)
        if cached is not None:
            return cached
        extra = ""
        for suf in _suffixes(host):
            css = self.cos_site.get(suf)
            if css:
                extra += css
        out = self.cos_generic + extra
        if len(out) > 400000:      # 兜底，别把页面拖死
            out = out[:400000]
        with self._lock:
            if len(self._css_cache) > 400:
                self._css_cache.clear()
            self._css_cache[host] = out
        return out

    def stats(self):
        with self._lock:
            top = sorted(self.hosts_hit.items(), key=lambda kv: -kv[1])[:8]
            return {"blocked": self.blocked, "popups": self.popups, "top": top,
                    "enabled": self.enabled, "reason": self.reason,
                    "domains": len(self.hosts)}


_engine = None
_engine_lock = threading.Lock()


def engine():
    """全局单例：第一次调用时才读规则，省启动时间"""
    global _engine
    if _engine is None:
        with _engine_lock:
            if _engine is None:
                _engine = Engine()
    return _engine


def enabled():
    return bool(getattr(settings, "ENABLE_ADBLOCK_NET", True)) and engine().enabled
