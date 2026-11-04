# -*- coding: utf-8 -*-
"""
威胁检测引擎：黑名单匹配 + 启发式规则，输出统一结论
"""
import os
import threading
from urllib.parse import urlparse

from browser import settings
from shield import rules


class ThreatResult:
    __slots__ = ("level", "reason", "category", "domain", "url", "score")

    def __init__(self, level=0, reason="", category="", domain="", url="", score=0):
        self.level = level        # 0 安全 / 1 可疑 / 2 危险
        self.reason = reason
        self.category = category
        self.domain = domain
        self.url = url
        self.score = score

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
        self._load_lists()

    # ---------- 列表加载 ----------
    def _load_lists(self):
        self._blocklist = self._read_list(settings.BLOCKLIST_FILE)
        self._trusted = self._read_list(settings.TRUSTED_FILE)

    @staticmethod
    def _read_list(path):
        out = set()
        try:
            with open(path, "r", encoding="utf-8") as f:
                for line in f:
                    line = line.strip()
                    if not line or line.startswith("#"):
                        continue
                    out.add(line.lower().rstrip("."))
        except OSError:
            pass
        return out

    def reload(self):
        with self._lock:
            self._load_lists()

    # ---------- 域名匹配 ----------
    @staticmethod
    def _match(domain, entries):
        domain = (domain or "").lower()
        if domain in entries:
            return True
        for e in entries:
            if domain.endswith("." + e):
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

        # 黑名单 -> 直接危险
        if settings.ENABLE_BLOCKLIST and self._match(host, self._blocklist):
            return ThreatResult(level=2, reason="命中恶意域名黑名单",
                                category="blocklist", domain=host, url=url,
                                score=100)

        # 可信白名单 -> 跳过启发式低置信规则
        if settings.ENABLE_HEURISTIC and self._match(registrable, self._trusted):
            return ThreatResult(url=url, domain=host)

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
    def check_download(self, url: str, filename: str):
        """
        返回 (action, reason)
        action: "block"(直接阻止) / "quarantine"(隔离待查) / "allow"(正常)
        """
        if not settings.ENABLE_DOWNLOAD_SHIELD:
            return "allow", ""
        ext = os.path.splitext(filename or "")[1].lower()
        host = rules.extract_domain(url) or ""

        # 可执行/脚本类：默认阻止（可配置放行）
        if ext in settings.EXECUTABLE_EXTS:
            if settings.BLOCK_EXECUTABLE_DOWNLOAD:
                return "block", f"禁止下载可执行/脚本文件（{ext or '未知类型'}）：{filename}"
            return "quarantine", f"可执行文件已隔离待查：{filename}"

        # 可疑类型（文档/压缩包）+ 非可信域名：先隔离
        if ext in settings.SUSPICIOUS_EXTS and not self._match(
                rules.registrable_domain(host), self._trusted):
            return "quarantine", f"文件类型敏感（{ext}）且来源域名未认证，先隔离：{filename}"

        return "allow", ""
