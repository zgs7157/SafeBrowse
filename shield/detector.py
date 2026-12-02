# -*- coding: utf-8 -*-
"""
威胁检测引擎：黑名单匹配 + 启发式规则，输出统一结论
"""
import os
import threading
from urllib.parse import urlparse

from browser import settings
from shield import dnsguard, rules


class ThreatResult:
    __slots__ = ("level", "reason", "category", "domain", "url", "score",
                 "whitelisted", "evidence")

    def __init__(self, level=0, reason="", category="", domain="", url="", score=0,
                 whitelisted=False, evidence=""):
        self.level = level        # 0 安全 / 1 可疑 / 2 危险
        self.reason = reason
        self.category = category
        self.domain = domain
        self.url = url
        self.score = score
        self.whitelisted = whitelisted   # 命中白名单（v1.6.5：不再等于放行）
        self.evidence = evidence         # 零信任拦截时的证据说明

    @property
    def safe(self):
        return self.level == 0

    @property
    def blocked(self):
        return self.level >= 2

    def __repr__(self):
        return f"<ThreatResult level={self.level} cat={self.category} {self.domain}>"


class ThreatDetector:
    """线程安全的威胁检测器。"""

    def __init__(self):
        self._lock = threading.Lock()
        self._blocklist = set()   # 恶意域名（含子域匹配）
        self._trusted = set()     # 可信主域
        self._gsb = set()         # Google Safe Browsing 命中并固化到本地的域名
        self._feed = set()        # 免费情报源下发的恶意/钓鱼域名
        self._adult = set()       # 色情站点域名库（整表）
        self._gamble = set()      # 赌博站点域名库（整表）
        self._live_ban = set()    # 内容管控永久封杀（走封禁页，不给「仍然访问」）
        self._load_lists()

    # ---------- 列表加载 ----------
    def _load_lists(self):
        self._blocklist = self._read_list(settings.BLOCKLIST_FILE)
        self._trusted = self._read_list(settings.TRUSTED_FILE)
        self._gsb = self._read_list(getattr(settings, "GSB_HITS_FILE", ""))
        self._feed = self._read_list(getattr(settings, "FEED_HITS_FILE", ""))
        self._adult = self._read_list(getattr(settings, "ADULT_HITS_FILE", ""))
        self._gamble = self._read_list(getattr(settings, "GAMBLE_HITS_FILE", ""))
        self._live_ban = self._load_live_ban()

    def _load_live_ban(self) -> set:
        """内容管控封杀名单：独立文件 + 从黑名单里带「内容管控封杀」注释的条目补齐，
        这样旧版本写进 blocklist 的封杀条目升级后同样不可绕过。"""
        out = self._read_list(getattr(settings, "LIVE_BAN_FILE", ""))
        try:
            with open(settings.BLOCKLIST_FILE, "r", encoding="utf-8") as f:
                for line in f:
                    if "内容管控封杀" in line:
                        d = line.split("#", 1)[0].strip().lower()
                        if d:
                            out.add(d)
        except OSError:
            pass
        return out

    @staticmethod
    def _read_list(path):
        out = set()
        try:
            with open(path, "r", encoding="utf-8") as f:
                for line in f:
                    # 支持行内注释：同步器写入的是 "域名  # 威胁类型"
                    line = line.split("#", 1)[0].strip()
                    if not line:
                        continue
                    out.add(line.lower().rstrip("."))
        except OSError:
            pass
        return out

    def reload(self):
        with self._lock:
            self._load_lists()

    # ---------- Google Safe Browsing 命中固化 ----------
    @property
    def gsb_count(self) -> int:
        with self._lock:
            return len(self._gsb)

    @property
    def feed_count(self) -> int:
        with self._lock:
            return len(self._feed)

    @property
    def adult_count(self) -> int:
        with self._lock:
            return len(self._adult)

    @property
    def gamble_count(self) -> int:
        with self._lock:
            return len(self._gamble)

    def add_gsb_hit(self, domain: str, url: str = "", threats=None) -> bool:
        """把一个被 Google 判定为危险的域名写入本地名单并立即生效。
        返回 True 表示是新条目。"""
        domain = (domain or "").lower().strip().rstrip(".")
        if not domain:
            return False
        with self._lock:
            if self._match(domain, self._gsb):
                return False
            self._gsb.add(domain)
            try:
                os.makedirs(os.path.dirname(settings.GSB_HITS_FILE), exist_ok=True)
                with open(settings.GSB_HITS_FILE, "a", encoding="utf-8") as f:
                    stamp = url and f"  # {url}" or ""
                    kinds = ",".join(threats or [])
                    f.write(f"{domain}{('  # ' + kinds) if kinds else ''}\n")
            except OSError:
                pass
        return True

    # ---------- 内容管控命中：永久拉黑域名 ----------
    def ban_domain(self, domain: str, reason: str = "内容管控封杀",
                   detail: str = "") -> bool:
        """把域名写进本地黑名单（blocklist.txt）并立即生效。
        返回 True 表示是新条目。用于色情/赌博直播封杀，重启后依然拦截。

        两道闸门（v1.6.1）：
          1. 必须是合法域名（至少 点 + 2 位后缀），about:blank 之类的伪主机一律拒绝；
          2. 受保护平台（百度、B 站、知乎等）永不拉黑，否则一次误判会连累整个平台。
        """
        domain = (domain or "").lower().strip().rstrip(".")
        if not domain:
            return False
        parts = domain.split(".")
        if len(parts) < 2 or len(parts[-1]) < 2 or not all(parts):
            return False
        for p in getattr(settings, "LIVE_BAN_PROTECTED", ()):
            if domain == p or domain.endswith("." + p):
                return False
        with self._lock:
            if self._match(domain, self._blocklist):
                return False
            self._blocklist.add(domain)
            self._live_ban.add(domain)
            try:
                os.makedirs(os.path.dirname(settings.BLOCKLIST_FILE), exist_ok=True)
                note = reason + (f"（{detail}）" if detail else "")
                with open(settings.BLOCKLIST_FILE, "a", encoding="utf-8") as f:
                    f.write(f"{domain}  # {note}\n")
            except OSError:
                pass
            # 内容管控专属名单：命中后走红色封禁页，不给「仍然访问」
            try:
                lb = getattr(settings, "LIVE_BAN_FILE", "")
                if lb:
                    os.makedirs(os.path.dirname(lb), exist_ok=True)
                    with open(lb, "a", encoding="utf-8") as f:
                        f.write(f"{domain}  # {reason}\n")
            except OSError:
                pass
        return True

    # ---------- 域名匹配 ----------
    @staticmethod
    def _match(domain, entries):
        """逐级向上匹配父域：a.b.example.com 会依次查 a.b.example.com / b.example.com /
        example.com / com。表项为父域时即可命中子域，O(标签数)，承载几十万条名单也不慢。"""
        if not entries:
            return False
        domain = (domain or "").lower().rstrip(".")
        if not domain:
            return False
        if domain in entries:
            return True
        parts = domain.split(".")
        for i in range(1, len(parts) - 1):
            if ".".join(parts[i:]) in entries:
                return True
        return False

    # ---------- 主入口 ----------
    def check_url(self, url: str) -> ThreatResult:
        try:
            host = rules.extract_domain(url)
        except Exception:
            host = None
        if not host:
            return ThreatResult(url=url)
        registrable = rules.registrable_domain(host)

        # 本地主机 / 明确可信 -> 放行
        if host in settings.LOCAL_HOSTS or registrable in settings.LOCAL_HOSTS:
            return ThreatResult(url=url, domain=host)

        # 白名单先算出来：只豁免「没有证据」的域名库/启发式判定（见 v1.6.5 零信任）
        trusted = self._match(registrable, self._trusted)
        zero_trust = bool(getattr(settings, "ENABLE_ZERO_TRUST", True))

        # 内容管控永久封杀（色情/赌博）-> 优先，且走不可绕过的封禁页
        # 零信任：这是「内容证据」，白名单也压不住；只有关闭零信任时才回到老逻辑
        if settings.ENABLE_BLOCKLIST and self._match(host, self._live_ban) \
                and not (trusted and not zero_trust):
            extra = ""
            if trusted:
                extra = "（该域名在白名单里，但已有内容证据 —— 零信任拦截）"
            return ThreatResult(level=2,
                                reason="内容管控永久封杀（色情/赌博站点）" + extra,
                                category="live", domain=host, url=url, score=100,
                                whitelisted=trusted,
                                evidence="live_ban 名单命中" if not trusted else
                                         "白名单 + 内容证据，按零信任优先级拦截")

        # 黑名单 -> 直接危险
        if settings.ENABLE_BLOCKLIST and self._match(host, self._blocklist) and not trusted:
            return ThreatResult(level=2, reason="命中恶意域名黑名单",
                                category="blocklist", domain=host, url=url,
                                score=100)

        # Google Safe Browsing 命中记录（定时同步写入本地，离线也生效）
        if self._match(host, self._gsb):
            return ThreatResult(level=2, reason="Google Safe Browsing 标记为危险站点",
                                category="gsb", domain=host, url=url, score=100)

        # 免费情报源下发的恶意/钓鱼域名（整表下载，无需账号）
        # 社区台账偶有误报，因此允许白名单豁免；Google 的明确判定不在此列
        if self._match(host, self._feed) and not trusted:
            return ThreatResult(level=2, reason="命中威胁情报源（钓鱼/恶意域名台账）",
                                category="feed", domain=host, url=url, score=100)

        # 内容域名库：色情 / 赌博 站点整表（见则封杀，只留白名单一个出口）
        if getattr(settings, "ENABLE_CONTENT_DB", True) and not trusted:
            if self._match(host, self._adult):
                return ThreatResult(level=2, reason="命中色情站点域名库",
                                    category="adult", domain=host, url=url, score=100)
            if self._match(host, self._gamble):
                return ThreatResult(level=2, reason="命中赌博站点域名库",
                                    category="gamble", domain=host, url=url, score=100)

        # DNS 核验（v1.6.5）：解析到已被封杀站点用过的 IP -> 换皮域名，直接封。
        # 只查缓存，不在这里发网络请求（避免阻塞导航）。
        if getattr(settings, "ENABLE_DNS_GUARD", True):
            dns = dnsguard.lookup_cached(host)
            if dns:
                if dns.get("poison"):
                    return ThreatResult(
                        level=2,
                        reason=(f"DNS 核验：该域名解析到已封杀站点用过的 IP "
                                f"（{dns['poison'][0]}），判定为换皮域名"),
                        category="dns", domain=host, url=url, score=95,
                        whitelisted=trusted,
                        evidence="污染 IP：" + "、".join(dns["poison"][:3]))
                if dns.get("hijack") and not trusted:
                    return ThreatResult(
                        level=1,
                        reason=(f"DNS 核验：域名解析到内网/保留地址 "
                                f"（{dns['hijack'][0]}），疑似 DNS 劫持"),
                        category="dns", domain=host, url=url, score=40,
                        evidence="保留地址：" + "、".join(dns["hijack"][:3]))

        # 可信白名单 -> 跳过情报源与启发式低置信规则
        if trusted:
            return ThreatResult(url=url, domain=host, whitelisted=True)

        # 启发式规则
        if settings.ENABLE_HEURISTIC:
            score, reasons, category = rules.evaluate(url, host, registrable)
            if score >= settings.BLOCK_THRESHOLD:
                return ThreatResult(level=2, reason="；".join(reasons) or "触发启发式危险规则",
                                    category=category, domain=host, url=url, score=score)
            if score >= settings.WARN_THRESHOLD:
                return ThreatResult(level=1, reason="；".join(reasons) or "触发可疑规则",
                                    category=category, domain=host, url=url, score=score)
        return ThreatResult(url=url, domain=host)

    # ---------- 下载判定 ----------
    # 文件名伪装用到的常量（v1.6.11）
    RLO_CHARS = ("\u202e", "\u202d", "\u2066", "\u2067", "\u2068", "\u2069")
    DOC_EXTS = {".pdf", ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx",
                ".txt", ".rtf", ".csv", ".jpg", ".jpeg", ".png", ".gif", ".bmp",
                ".webp", ".svg", ".mp3", ".mp4", ".avi", ".mkv", ".zip", ".rar",
                ".7z", ".ts", ".apk", ".iso", ".img"}

    @classmethod
    def inspect_filename(cls, filename: str):
        """只看文件名本身有没有骗人。返回 (risk, reason)
        risk: "high" 直接拦 / "mid" 隔离核验 / "" 正常

        为什么单独看名字：扩展名判定靠的是最后一个点，而诱导下载靠的正是
        「最后一个点后面看起来人畜无害」—— RLO 反转、双扩展名、尾部空格，
        三种手法都能让 report.pdf 落地成 report.pdf.exe。
        """
        name = os.path.basename(filename or "")
        if not name:
            return "", ""

        # 1) 双向文本控制字符（RLO）：exe.pdf 会被浏览器显示成 pdf.exe，最经典
        for ch in cls.RLO_CHARS:
            if ch in name:
                return "high", "文件名含双向文本控制字符（RLO），用于伪装真实扩展名"

        # 2) 尾部空格/点：Windows 保存时会截断，.txt 有可能落成 .exe
        stripped = name.rstrip(" .")
        if stripped != name:
            tail = name[len(stripped):]
            ext_after = os.path.splitext(stripped)[1].lower()
            if ext_after in settings.EXECUTABLE_EXTS:
                return "high", (f"文件名尾部带 {tail!r}，Windows 落地时会截断成 "
                                f"{ext_after}，疑似伪装")
            return "mid", f"文件名尾部带 {tail!r}，落地时会被系统截断"

        # 3) 双扩展名：report.pdf.exe / 照片.jpg.scr
        parts = [p for p in name.lower().split(".") if p]
        if len(parts) >= 3:
            last = "." + parts[-1]
            prev = "." + parts[-2]
            if last in settings.EXECUTABLE_EXTS and prev in cls.DOC_EXTS:
                return "high", (f"双扩展名伪装：{prev}{last}，"
                                f"落地后实际按可执行文件运行")

        # 4) 控制字符，正常文件名不会有
        if any(ord(c) < 32 for c in name):
            return "mid", "文件名含控制字符"

        return "", ""

    def check_download(self, url: str, filename: str):
        """
        返回 (action, reason)
        action: "block"(直接阻止) / "quarantine"(隔离待查) / "allow"(正常)

        v1.6.11 起判四层，顺序即优先级：
          ① 文件名伪装（RLO / 双扩展名 / 尾部截断）—— 名字就在骗人，直接拦
          ② 来源站点情报 —— 站本身是黑名单/色情/赌博/GSB，它下发的任何文件都收
          ③ 文件类型 —— 可执行类默认拦，敏感类且来源未认证先隔离
          ④ 兜底 —— 来源只是"可疑"或文件名有小毛病，一律先隔离再说
        """
        if not settings.ENABLE_DOWNLOAD_SHIELD:
            return "allow", ""

        name = os.path.basename(filename or "") or "download"
        ext = os.path.splitext(name)[1].lower()
        host = rules.extract_domain(url) or ""

        # ① 文件名伪装
        risk, why = self.inspect_filename(name)
        if risk == "high":
            return "block", f"{why}：{name}"
        name_warn = why if risk == "mid" else ""

        # ② 来源站点过情报
        src_level, src_reason = 0, ""
        if getattr(settings, "ENABLE_DOWNLOAD_SOURCE_GATE", True) and host:
            try:
                res = self.check_url(url)
                src_level, src_reason = res.level, res.reason
            except Exception:  # noqa: BLE001 情报出错不该阻断正常下载
                src_level, src_reason = 0, ""
        if src_level >= 2:
            return "block", (f"来源站点已被判定为危险（{src_reason}），"
                             f"不接收它下发的任何文件（{name}）")

        # ③ 文件类型
        action, reason = "allow", ""
        qonly = set(getattr(settings, "QUARANTINE_ONLY_EXTS", set()))
        if getattr(settings, "EXE_QUARANTINE_ONLY", True):
            qonly |= {".exe", ".msi", ".msp"}
        if ext in qonly:
            # 安装包 / apk / iso：不直接拒，但必须过隔离区扫描再放行
            action, reason = "quarantine", (
                f"{ext} 属于只隔离类型，先送隔离区扫描再放行：{name}")
        elif ext in settings.EXECUTABLE_EXTS:
            if settings.BLOCK_EXECUTABLE_DOWNLOAD:
                return "block", f"禁止下载可执行/脚本文件（{ext or '未知类型'}）：{name}"
            action, reason = "quarantine", f"可执行文件已隔离待查：{name}"
        elif ext in settings.SUSPICIOUS_EXTS and not self._match(
                rules.registrable_domain(host), self._trusted):
            action, reason = "quarantine", (
                f"文件类型敏感（{ext}）且来源域名未认证，先隔离：{name}")

        # ④ 兜底：来源可疑 / 文件名有瑕疵
        if action == "allow":
            if name_warn:
                action, reason = "quarantine", f"{name_warn}，先隔离核验：{name}"
            elif src_level == 1:
                action, reason = "quarantine", (
                    f"来源站点可疑（{src_reason}），先隔离：{name}")

        return action, reason

