# -*- coding: utf-8 -*-
"""
Google Safe Browsing v5 客户端（urls:search）

说明：
  v4 已弃用，现行为 v5。Google 不提供"明文本地黑名单"下载，
  官方方式是查询 URL 是否命中威胁列表（v5/urls:search，单次最多 50 个网址），
  或下载哈希列表（v5/hashLists）在本地做哈希前缀匹配。
  这里实现查询方式：定时批量校验 + 命中固化到本地名单，达到"定时同步 + 本地防御"。

API Key 申请：https://console.cloud.google.com/  -> 启用 "Safe Browsing API" -> 创建 API 密钥
"""
import json
import ssl
import time
import urllib.error
import urllib.parse
import urllib.request

ENDPOINT = "https://safebrowsing.googleapis.com/v5/urls:search"
MAX_URLS_PER_REQUEST = 50


class GsbResult:
    __slots__ = ("ok", "threats", "ttl", "error", "status")

    def __init__(self, ok=False, threats=None, ttl=0, error="", status=0):
        self.ok = ok
        self.threats = threats or {}   # {url: [threatType, ...]}
        self.ttl = ttl                 # 服务端给的缓存秒数
        self.error = error
        self.status = status

    def __repr__(self):
        return f"<GsbResult ok={self.ok} threats={len(self.threats)} err={self.error!r}>"


class SafeBrowsingClient:
    """线程安全（每次请求独立 opener），失败不抛异常，统一返回 GsbResult"""

    def __init__(self, api_key="", proxy="", timeout=8.0, client_id="safebrowse"):
        self.api_key = (api_key or "").strip()
        self.proxy = (proxy or "").strip()
        self.timeout = float(timeout or 8.0)
        self.client_id = client_id
        self._last_error = ""
        self._last_ok_ts = 0.0

    @property
    def configured(self) -> bool:
        return bool(self.api_key)

    @property
    def last_error(self) -> str:
        return self._last_error

    # ---------- 网络 ----------
    def _opener(self):
        handlers = []
        if self.proxy:
            proxy = self.proxy if "://" in self.proxy else "http://" + self.proxy
            handlers.append(urllib.request.ProxyHandler({"http": proxy, "https": proxy}))
        else:
            # 未配置时跟随系统代理（Windows 注册表里的 ProxyServer）
            handlers.append(urllib.request.ProxyHandler())
        ctx = ssl.create_default_context()
        handlers.append(urllib.request.HTTPSHandler(context=ctx))
        return urllib.request.build_opener(*handlers)

    def search(self, urls) -> GsbResult:
        """查询一批网址（>50 自动截断）。返回 GsbResult"""
        urls = [u for u in (urls or []) if u][:MAX_URLS_PER_REQUEST]
        if not self.configured:
            self._last_error = "未配置 API Key"
            return GsbResult(error=self._last_error, status=0)
        if not urls:
            return GsbResult(ok=True)

        # 注意 1：v5 的查询参数名是 urls（可重复），不是文档里写的 urls[]
        # —— 传 urls[] 会被服务端当成未知字段，回 400 Invalid JSON payload
        # 注意 2：v5 默认返回二进制 protobuf，要带 alt=json 才回 JSON
        # —— 不带的话成功时 raw 是 protobuf 字节，json.loads 必然失败
        query = urllib.parse.urlencode(
            {"urls": urls, "key": self.api_key, "alt": "json"}, doseq=True)
        req = urllib.request.Request(f"{ENDPOINT}?{query}", method="GET",
                                     headers={"User-Agent": "SafeBrowse/1.3"})
        try:
            with self._opener().open(req, timeout=self.timeout) as resp:
                raw = resp.read()
                code = resp.status
        except urllib.error.HTTPError as e:
            body = ""
            try:
                body = e.read().decode("utf-8", "ignore")[:200]
            except Exception:  # noqa: BLE001
                pass
            msg = _explain_http_error(e.code)
            hint = _explain_body(body)
            if hint:
                msg = hint
            self._last_error = f"{msg}（HTTP {e.code}）" + (
                "" if hint else (f"：{body}" if body else ""))
            return GsbResult(error=self._last_error, status=e.code)
        except urllib.error.URLError as e:
            self._last_error = f"网络不可达：{e.reason}（国内访问需代理）"
            return GsbResult(error=self._last_error)
        except Exception as e:  # noqa: BLE001
            self._last_error = f"请求失败：{e!r}"
            return GsbResult(error=self._last_error)

        try:
            data = json.loads(raw.decode("utf-8", "ignore") or "{}")
        except ValueError:
            self._last_error = "响应不是合法 JSON"
            return GsbResult(error=self._last_error, status=code)

        threats = {}
        for item in data.get("threats") or []:
            u = item.get("url") or ""
            types = item.get("threatTypes") or []
            if u:
                threats[u] = types
        ttl = _parse_duration(data.get("cacheDuration"))
        self._last_error = ""
        self._last_ok_ts = time.time()
        return GsbResult(ok=True, threats=threats, ttl=ttl, status=code)


def _parse_duration(text) -> int:
    """'300s' / '3.5s' -> 秒（最小 60，避免过于频繁）"""
    if not text:
        return 300
    try:
        sec = int(float(str(text).rstrip("s")))
    except ValueError:
        return 300
    return max(60, sec)


def _explain_body(body: str) -> str:
    """从 Google 的错误正文里认出具体原因（正文是 protobuf 文本，含可读的枚举名）"""
    if not body:
        return ""
    text = body.upper()
    if "API_KEY_INVALID" in text or "API KEY NOT VALID" in text:
        return "API Key 无效（请确认复制完整、没有多余空格）"
    if "API_KEY_SERVICE_BLOCKED" in text:
        return "该 API Key 被限制，不能调用 Safe Browsing API"
    if "SERVICE_DISABLED" in text:
        return "该项目尚未启用 Safe Browsing API"
    if "QUOTA" in text or "RESOURCE_EXHAUSTED" in text:
        return "配额已用尽，请稍后再试或提高配额"
    return ""


def _explain_http_error(code: int) -> str:
    return {
        400: "请求参数有误（检查网址格式）",
        403: "API Key 无效、未启用 Safe Browsing API，或配额用尽",
        429: "请求过于频繁，触发配额限制",
        500: "Google 服务端错误",
        503: "Google 服务暂时不可用",
    }.get(code, "请求被拒绝")


class GsbCache:
    """URL 判定缓存：命中/未命中都按服务端 cacheDuration 缓存"""

    def __init__(self, max_items=4000):
        self._data = {}
        self._max = max_items

    def get(self, url):
        item = self._data.get(url)
        if not item:
            return None
        expire, matched = item
        if expire < time.time():
            self._data.pop(url, None)
            return None
        return matched

    def put(self, url, matched, ttl):
        if len(self._data) >= self._max:
            # 简单淘汰：清掉已过期的
            now = time.time()
            for k in [k for k, v in self._data.items() if v[0] < now]:
                self._data.pop(k, None)
            if len(self._data) >= self._max:
                self._data.clear()
        self._data[url] = (time.time() + max(60, ttl), matched)

    def __len__(self):
        return len(self._data)
