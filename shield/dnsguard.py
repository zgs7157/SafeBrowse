# -*- coding: utf-8 -*-
"""
DNS 解析核验（v1.6.5）

要解决的是「域名伪装」：赌博/色情站群隔几天换一次域名，但背后的服务器 IP
换得没那么勤。所以做两件事：

  1. 污染 IP 池：凡是内容管控封掉的域名，把它的解析结果记进池子；
     之后任何域名只要解析到池子里的 IP，直接判高危（换皮域名连坐）。
  2. 劫持识别：域名解析到内网/保留地址（10.x、127.x、192.168.x、0.0.0.0）
     时给出「疑似 DNS 劫持」提示——正常站点不会这样解析。

设计约束：
  - 纯逻辑 + 标准库，不依赖 Qt，可在子进程和测试里跑；
  - 判定入口只查缓存，绝不阻塞 UI（解析走后台线程）；
  - 没开 ENABLE_DNS_GUARD 时所有函数退化为空操作。
"""
import ipaddress
import json
import os
import socket
import threading
import time

from browser import settings

_LOCK = threading.RLock()
_CACHE = {}        # host -> {"ips": [...], "ts": float}
_POISON = set()    # 污染 IP
_PENDING = set()   # 正在解析中的 host
_LOADED = False

_PRIVATE_CHECKS = (
    "10.", "127.", "0.", "169.254.", "192.168.", "255.", "224.", "240.",
)


def enabled() -> bool:
    return bool(getattr(settings, "ENABLE_DNS_GUARD", True))


# ---------------------------------------------------------------- 持久化
def _load():
    global _LOADED
    if _LOADED:
        return
    _LOADED = True
    # 污染 IP 池
    try:
        with open(getattr(settings, "DNS_POISON_FILE", ""), "r", encoding="utf-8") as f:
            for line in f:
                line = line.split("#", 1)[0].strip()
                if line:
                    _POISON.add(line)
    except OSError:
        pass
    # 解析缓存
    try:
        with open(getattr(settings, "DNS_CACHE_FILE", ""), "r", encoding="utf-8") as f:
            data = json.load(f)
        if isinstance(data, dict):
            now = time.time()
            ttl = float(getattr(settings, "DNS_CACHE_TTL", 600.0)) * 6  # 冷启动放宽
            for host, item in data.items():
                if not isinstance(item, dict):
                    continue
                ts = float(item.get("ts") or 0)
                if now - ts <= ttl and item.get("ips"):
                    _CACHE[str(host)] = {"ips": list(item["ips"]), "ts": ts}
    except (OSError, ValueError, TypeError):
        pass


def _save_cache():
    path = getattr(settings, "DNS_CACHE_FILE", "")
    if not path:
        return
    try:
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with _LOCK:
            data = {h: {"ips": v["ips"], "ts": v["ts"]} for h, v in _CACHE.items()}
        with open(path, "w", encoding="utf-8") as f:
            json.dump(data, f, ensure_ascii=False, indent=1)
    except (OSError, ValueError):
        pass


def _append_poison(ips):
    path = getattr(settings, "DNS_POISON_FILE", "")
    if not path or not ips:
        return
    try:
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "a", encoding="utf-8") as f:
            for ip in ips:
                f.write(ip + "\n")
    except OSError:
        pass


# ---------------------------------------------------------------- 地址归类
def is_private_ip(ip: str) -> bool:
    """内网 / 保留 / 黑洞地址：正常公网站点不该解析到这里。"""
    ip = (ip or "").strip()
    if not ip:
        return True
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    if addr.is_private or addr.is_loopback or addr.is_link_local:
        return True
    if addr.is_reserved or addr.is_multicast or addr.is_unspecified:
        return True
    return False


def is_ip_literal(host: str) -> bool:
    try:
        ipaddress.ip_address((host or "").strip("[]"))
        return True
    except ValueError:
        return False


# ---------------------------------------------------------------- 解析
def resolve_once(host: str, timeout: float = 0.0) -> list:
    """同步解析（内部用，带超时的调用放到线程里做）。"""
    host = (host or "").strip().lower().rstrip(".")
    if not host:
        return []
    old = socket.getdefaulttimeout()
    try:
        if timeout:
            socket.setdefaulttimeout(timeout)
        out = []
        for item in socket.getaddrinfo(host, None):
            ip = item[4][0]
            if ip and ip not in out:
                out.append(ip)
        return out
    except (OSError, UnicodeError):
        return []
    finally:
        if timeout:
            socket.setdefaulttimeout(old)


def lookup_cached(host: str):
    """只查缓存，绝不发起网络请求。命中返回 dict，否则 None。"""
    if not enabled():
        return None
    _load()
    host = (host or "").strip().lower().rstrip(".")
    with _LOCK:
        item = _CACHE.get(host)
    if not item:
        return None
    ttl = float(getattr(settings, "DNS_CACHE_TTL", 600.0))
    if time.time() - item["ts"] > ttl:
        return None
    return _judge(host, item["ips"])


def _judge(host: str, ips) -> dict:
    ips = list(ips or [])
    poison = [ip for ip in ips if ip in _POISON]
    hijack = []
    if getattr(settings, "DNS_HIJACK_HINT", True) and not is_ip_literal(host):
        hijack = [ip for ip in ips if is_private_ip(ip)]
    return {"host": host, "ips": ips, "poison": poison, "hijack": hijack}


def prime(host: str, callback=None):
    """后台解析并写缓存；解析完调用 callback(result)（在工作线程里执行，
    调用方需要自己把结果扔回主线程）。"""
    if not enabled():
        return
    host = (host or "").strip().lower().rstrip(".")
    if not host or is_ip_literal(host):
        return
    _load()
    with _LOCK:
        item = _CACHE.get(host)
        ttl = float(getattr(settings, "DNS_CACHE_TTL", 600.0))
        if item and time.time() - item["ts"] <= ttl:
            if callback:
                callback(_judge(host, item["ips"]))
            return
        if host in _PENDING:
            return
        _PENDING.add(host)

    def work():
        try:
            ips = resolve_once(host, float(getattr(settings, "DNS_RESOLVE_TIMEOUT", 2.0)))
            with _LOCK:
                _CACHE[host] = {"ips": ips, "ts": time.time()}
            _save_cache()
            result = _judge(host, ips)
        finally:
            with _LOCK:
                _PENDING.discard(host)
        if callback:
            try:
                callback(result)
            except Exception:  # noqa: BLE001
                pass

    threading.Thread(target=work, daemon=True, name="sb-dns").start()


def remember(host: str, ips=None, callback=None):
    """把一个「已经确认有问题」的域名的解析结果登记进污染池。
    被内容管控封杀的站点都应调用一次，后续换皮域名可被 IP 连坐拦下。"""
    if not enabled():
        return
    host = (host or "").strip().lower().rstrip(".")
    if not host:
        return
    _load()

    def work():
        got = list(ips or [])
        if not got:
            got = resolve_once(host, float(getattr(settings, "DNS_RESOLVE_TIMEOUT", 2.0)))
        if not got:
            return
        with _LOCK:
            _CACHE[host] = {"ips": got, "ts": time.time()}
            fresh = [ip for ip in got if ip not in _POISON and not is_private_ip(ip)]
            for ip in fresh:
                _POISON.add(ip)
        _append_poison(fresh)
        _save_cache()
        if callback:
            try:
                callback(host, got, fresh)
            except Exception:  # noqa: BLE001
                pass

    threading.Thread(target=work, daemon=True, name="sb-dns-remember").start()


def poison_count() -> int:
    _load()
    with _LOCK:
        return len(_POISON)


def poison_ips() -> list:
    _load()
    with _LOCK:
        return sorted(_POISON)


def reset_for_tests():
    """测试用：清空内存状态。"""
    global _LOADED
    with _LOCK:
        _CACHE.clear()
        _POISON.clear()
        _PENDING.clear()
        _LOADED = False
