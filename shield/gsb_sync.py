# -*- coding: utf-8 -*-
"""
Google Safe Browsing 定时同步器

做三件事：
  1. 收集浏览过程中访问过的网址（导航时 note_visit）
  2. 按设定间隔批量查询 Google（v5/urls:search，每批最多 50 个）
  3. 命中项写入本地名单（data/gsb_hits.txt），由 ThreatDetector 立即生效，
     离线也能继续拦截

不依赖 Qt，可在任意线程里跑；状态通过回调交给界面。
"""
import threading
import time

from shield import safebrowsing
from shield.rules import extract_domain

BATCH = safebrowsing.MAX_URLS_PER_REQUEST
MAX_BATCHES_PER_SYNC = 4


class GsbSync:

    def __init__(self, client, detector, interval_minutes=30,
                 on_status=None, on_hit=None):
        self.client = client
        self.detector = detector
        self.interval = max(5, int(interval_minutes or 30)) * 60
        self.on_status = on_status
        self.on_hit = on_hit

        self._lock = threading.Lock()
        self._pending = []      # 待校验 URL（按先后）
        self._seen = set()      # 已排队去重
        self._stop = threading.Event()
        self._thread = None
        self._syncing = False
        self.cache = safebrowsing.GsbCache()

        self.status = {
            "state": "idle",     # idle / syncing / ok / error / disabled
            "checked": 0,
            "hits": 0,
            "last_sync": 0.0,
            "error": "",
            "offline_hits": detector.gsb_count,
        }

    # ---------- 生命周期 ----------
    @property
    def running(self) -> bool:
        return bool(self._thread and self._thread.is_alive())

    def start(self):
        if not self.client or not self.client.configured:
            self._set_status("disabled", error="未配置 API Key")
            return False
        if self.running:
            return True
        self._stop.clear()
        self._thread = threading.Thread(target=self._loop, name="gsb-sync", daemon=True)
        self._thread.start()
        return True

    def stop(self, timeout=3.0):
        self._stop.set()
        if self._thread and self._thread.is_alive():
            self._thread.join(timeout)

    def _loop(self):
        # 启动后先等 20 秒（避开浏览器启动忙期），之后按间隔循环
        self._stop.wait(20)
        while not self._stop.is_set():
            self.sync_now(blocking=True)
            self._stop.wait(self.interval)

    # ---------- 收集待查 ----------
    def note_visit(self, url: str):
        url = (url or "").strip()
        if not url.lower().startswith(("http://", "https://")):
            return
        with self._lock:
            if url in self._seen:
                return
            self._seen.add(url)
            self._pending.append(url)
            # 队列上限，避免长期挂着占内存
            if len(self._pending) > 2000:
                dropped = self._pending[:-1000]
                self._pending = self._pending[-1000:]
                for d in dropped:
                    self._seen.discard(d)

    # ---------- 同步 ----------
    def sync_now(self, blocking=False):
        if not self.client or not self.client.configured:
            self._set_status("disabled", error="未配置 API Key")
            return
        if self._syncing:
            return
        if blocking:
            self._sync_once()
        else:
            threading.Thread(target=self._sync_once, name="gsb-sync-once",
                             daemon=True).start()

    def _take_batch(self):
        with self._lock:
            batch = self._pending[:BATCH]
            self._pending = self._pending[BATCH:]
            for u in batch:
                self._seen.discard(u)
            return batch

    def _sync_once(self):
        with self._lock:
            self._syncing = True
        self._set_status("syncing")
        checked = hits = 0
        error = ""
        try:
            for _ in range(MAX_BATCHES_PER_SYNC):
                batch = self._take_batch()
                if not batch:
                    break
                # 已缓存且未命中的不再查询
                todo = [u for u in batch if self.cache.get(u) is None]
                if not todo:
                    continue
                result = self.client.search(todo)
                if not result.ok:
                    error = result.error
                    # 查询失败的这批放回队首，下轮再试
                    with self._lock:
                        self._pending = batch + self._pending
                        for u in batch:
                            self._seen.add(u)
                    break
                checked += len(todo)
                ttl = result.ttl or 300
                hit_keys = set()
                for u in todo:
                    matched = _match_result(u, result.threats)
                    self.cache.put(u, bool(matched), ttl)
                    if matched:
                        hit_keys.add(u)
                        host = extract_domain(u) or ""
                        threats = result.threats.get(u) or []
                        if self.detector.add_gsb_hit(host, u, threats):
                            hits += 1
                            if self.on_hit:
                                try:
                                    self.on_hit(host, u, threats)
                                except Exception:  # noqa: BLE001
                                    pass
                for u in batch:
                    if u not in hit_keys:
                        self.cache.put(u, False, ttl)
        finally:
            with self._lock:
                self._syncing = False
        self._set_status("error" if error else "ok", checked=checked,
                         hits=hits, error=error)

    def _set_status(self, state, checked=None, hits=None, error=None):
        self.status["state"] = state
        if checked is not None:
            self.status["checked"] = checked
        if hits is not None:
            self.status["hits"] = hits
        if error is not None:
            self.status["error"] = error
        if state in ("ok", "error"):
            self.status["last_sync"] = time.time()
        self.status["offline_hits"] = self.detector.gsb_count
        if self.on_status:
            try:
                self.on_status(dict(self.status))
            except Exception:  # noqa: BLE001
                pass


def _match_result(url: str, threats: dict) -> bool:
    """Google 可能返回请求 URL 的父域/路径前缀形式，这里做包含式匹配"""
    if not threats:
        return False
    if url in threats:
        return True
    host = extract_domain(url) or ""
    for hit_url in threats:
        hit_host = extract_domain(hit_url) or ""
        if hit_host and host and (host == hit_host or host.endswith("." + hit_host)
                                  or hit_host.endswith("." + host)):
            return True
    return False


def status_text(status: dict) -> str:
    """状态栏文案"""
    state = status.get("state")
    if state == "disabled":
        return "Google 情报 未启用"
    if state == "syncing":
        return "Google 情报 同步中…"
    if state == "error":
        return "Google 情报 同步失败"
    hits = status.get("offline_hits", 0)
    ts = status.get("last_sync") or 0
    if ts:
        return f"Google 情报 {time.strftime('%H:%M', time.localtime(ts))} · 本地命中 {hits}"
    return f"Google 情报 本地命中 {hits}"
