# -*- coding: utf-8 -*-
"""
免费威胁情报源同步（不需要 Google 账号、不需要 API Key）

做法：定时下载公开的恶意/钓鱼域名列表（纯文本、免注册），解析成域名集合，
合并写入 data\feed_hits.txt，由 ThreatDetector 加载后直接拦截。

和 Google Safe Browsing 的关系：
  - GSB 是按 URL 查（要 Key、有配额），命中后同样落到本地；
  - 这里是整表下载（无需账号），覆盖的是公开的钓鱼/恶意域名台账；
  - 两套名单互不冲突，同时启用时取并集。
"""
import re
import threading
import time
import urllib.error
import urllib.request

# 可用源（实测 2026-11 可访问）。每项：(名称, 地址)
DEFAULT_SOURCES = [
    ("Phishing Army", "https://phishing.army/download/phishing_army_blocklist_extended.txt"),
    ("URLhaus 镜像", "https://malware-filter.gitlab.io/malware-filter/urlhaus-filter-online.txt"),
]

# 内容域名库源：色情域名整表（oisd nsfw，通配语法，约 49 万条）
ADULT_SOURCES = [
    ("oisd nsfw", "https://nsfw.oisd.nl/domainswild"),
]

MAX_DOMAINS = 600000        # 总量上限，防止内存被撑爆
MAX_BYTES = 60 * 1024 * 1024

_DOMAIN_RE = re.compile(r"^(?!-)[a-z0-9\-]{1,63}(\.[a-z0-9\-]{1,63})+$")


def parse_line(line: str):
    """从一行里抠出域名，认不出返回 None"""
    s = line.strip()
    if not s or s[0] in "#!//":
        return None
    # hosts 格式：0.0.0.0 ads.example.com
    if s.startswith(("0.0.0.0 ", "127.0.0.1 ", "::1 ")):
        parts = s.split()
        s = parts[1] if len(parts) > 1 else ""
    # AdBlock 格式：||example.com^
    elif s.startswith("||"):
        s = s[2:].split("^")[0].split("/")[0]
    # 完整 URL
    elif "://" in s:
        s = s.split("://", 1)[1].split("/")[0].split("?")[0]
    s = s.strip().strip("^|").lower().rstrip(".")
    if s.startswith("www."):
        s = s[4:]
    if not s or not _DOMAIN_RE.match(s):
        return None
    return s


def parse_text(text: str):
    """解析整份文本，返回域名集合"""
    out = set()
    for line in text.splitlines():
        d = parse_line(line)
        if d:
            out.add(d)
            if len(out) >= MAX_DOMAINS:
                break
    return out


def parse_adult_line(line: str):
    """内容域名库的单行解析：认 *.example.com（通配）、example.com、||example.com^"""
    s = line.strip()
    if not s or s[0] in "#!//":
        return None
    if s.startswith("*."):
        s = s[2:]
    elif s.startswith("||"):
        s = s[2:].rstrip("^").split("/")[0]
    elif s.startswith(("0.0.0.0 ", "127.0.0.1 ")):
        parts = s.split()
        s = parts[1] if len(parts) > 1 else ""
    s = s.strip("^|*").lower().rstrip(".")
    if not s or not _DOMAIN_RE.match(s):
        return None
    return s


def parse_adult_text(text: str, limit: int = MAX_DOMAINS):
    """解析色情域名整表（去通配前缀、去重、限量）"""
    out = set()
    for line in text.splitlines():
        d = parse_adult_line(line)
        if d:
            out.add(d)
            if len(out) >= limit:
                break
    return out


class FeedSync:
    """定时下载公开情报源，合并成一份本地名单"""

    def __init__(self, sources=None, interval_hours=6, timeout=25.0,
                 on_status=None, hits_file="", parser=None, label="情报源",
                 max_domains=MAX_DOMAINS):
        self.sources = list(sources or DEFAULT_SOURCES)
        self.interval = max(1, int(interval_hours or 6)) * 3600
        self.timeout = float(timeout or 25)
        self.on_status = on_status
        self.hits_file = hits_file
        self.parser = parser or parse_text
        self.label = label or "情报源"
        self.max_domains = int(max_domains or MAX_DOMAINS)

        self._stop = threading.Event()
        self._thread = None
        self._busy = False
        self.status = {
            "state": "idle",      # idle / syncing / ok / error
            "domains": 0,
            "last_sync": 0.0,
            "error": "",
            "sources": [],
        }

    # ---------- 生命周期 ----------
    def start(self):
        if self.running:
            return True
        self._stop.clear()
        self._thread = threading.Thread(target=self._loop, name="feed-sync", daemon=True)
        self._thread.start()
        return True

    def stop(self, timeout=3.0):
        self._stop.set()
        if self._thread and self._thread.is_alive():
            self._thread.join(timeout)

    @property
    def running(self) -> bool:
        return bool(self._thread and self._thread.is_alive())

    def _loop(self):
        self._stop.wait(30)      # 启动后先让浏览器跑起来
        while not self._stop.is_set():
            self.sync_now(blocking=True)
            self._stop.wait(self.interval)

    # ---------- 同步 ----------
    def sync_now(self, blocking=False):
        if self._busy:
            return
        if blocking:
            self._sync_once()
        else:
            threading.Thread(target=self._sync_once, name="feed-once", daemon=True).start()

    def _fetch(self, url):
        req = urllib.request.Request(url, headers={
            "User-Agent": "SafeBrowse/1.3 (+local security tool)"})
        handlers = [urllib.request.ProxyHandler()]
        opener = urllib.request.build_opener(*handlers)
        with opener.open(req, timeout=self.timeout) as r:
            return r.read(MAX_BYTES).decode("utf-8", "ignore")

    def _sync_once(self):
        self._busy = True
        self._set("syncing")
        merged = {}
        errors = []
        try:
            for name, url in self.sources:
                if self._stop.is_set():
                    break
                try:
                    domains = self.parser(self._fetch(url))
                    merged[name] = domains
                except urllib.error.HTTPError as e:
                    errors.append(f"{name}: HTTP {e.code}")
                except Exception as e:  # noqa: BLE001
                    errors.append(f"{name}: {type(e).__name__}")
            if not merged:
                self._set("error", error="；".join(errors) or "全部源不可用")
                return
            all_domains = set()
            for s in merged.values():
                all_domains |= s
            if len(all_domains) > self.max_domains:
                all_domains = set(list(all_domains)[:self.max_domains])
            self._write(all_domains, merged)
            self.status["sources"] = [f"{k}({len(v)})" for k, v in merged.items()]
            self._set("ok", domains=len(all_domains),
                      error="；".join(errors))
        finally:
            self._busy = False

    def _write(self, domains, by_source):
        if not self.hits_file:
            return
        try:
            import os
            os.makedirs(os.path.dirname(self.hits_file), exist_ok=True)
            stamp = time.strftime("%Y-%m-%d %H:%M:%S")
            lines = [f"# SafeBrowse {self.label}快照 {stamp}",
                     "# 每行一个域名，可手工增删；程序会定期覆盖本文件",
                     "# 来源：" + "，".join(f"{k}={len(v)}" for k, v in by_source.items())]
            lines.extend(sorted(domains))
            tmp = self.hits_file + ".tmp"
            with open(tmp, "w", encoding="utf-8") as f:
                f.write("\n".join(lines) + "\n")
            import os
            os.replace(tmp, self.hits_file)
        except OSError as e:
            self.status["error"] = f"写名单失败：{e}"

    def _set(self, state, domains=None, error=None):
        self.status["state"] = state
        if domains is not None:
            self.status["domains"] = domains
        if error is not None:
            self.status["error"] = error
        if state in ("ok", "error"):
            self.status["last_sync"] = time.time()
        if self.on_status:
            try:
                self.on_status(dict(self.status))
            except Exception:  # noqa: BLE001
                pass


def status_text(status: dict, label: str = "情报源") -> str:
    state = status.get("state")
    if state == "syncing":
        return f"{label} 更新中…"
    if state == "error" and not status.get("domains"):
        return f"{label} 更新失败"
    n = status.get("domains", 0)
    ts = status.get("last_sync") or 0
    if not n:
        return f"{label} 未同步"
    if ts:
        return f"{label} {n:,} 条 · {time.strftime('%H:%M', time.localtime(ts))}"
    return f"{label} {n:,} 条"
