# -*- coding: utf-8 -*-
"""
启发式威胁规则：对 URL 提取结构特征并打分
返回 (风险分, 原因, 分类)。分值与 detector 的阈值配合：
    score >= 10  -> 危险(阻止)
    score >= 5   -> 可疑(提示)
"""
import ipaddress
import re
from urllib.parse import unquote

from browser import settings

# ---------- 常用公共后缀（用于提取注册主域） ----------
PUBLIC_SUFFIX = {
    "com.cn", "net.cn", "org.cn", "gov.cn", "edu.cn", "ac.cn",
    "com.hk", "com.tw", "net.tw", "org.tw", "com.sg", "net.sg",
    "co.uk", "org.uk", "ac.uk", "com.au", "net.au", "co.jp", "ne.jp",
}

# ---------- 品牌关键词 -> 官方主域白名单 ----------
BRAND_OFFICIAL = {
    "bank":   {"bankofchina.com", "icbc.com.cn", "ccb.com", "abchina.com", "boc.cn",
               "cmbchina.com", "cgbchina.com.cn", "spdb.com.cn", "citicbank.com",
               "pingan.com", "bankcomm.com", "cib.com.cn", "cebbank.com",
               "hxb.com.cn", "bankofshanghai.com", "cmbc.com.cn"},
    "icbc":   {"icbc.com.cn"},
    "ccb":    {"ccb.com"},
    "abchina": {"abchina.com"},
    "cmb":    {"cmbchina.com"},
    "pay":    {"alipay.com", "paypal.com", "wechatpay.com", "apple.com", "google.com",
               "stripe.com", "pay.qq.com", "epay.com"},
    "alipay": {"alipay.com"},
    "wechat": {"weixin.qq.com", "wechat.com", "wechatpay.com"},
    "weixin": {"weixin.qq.com"},
    "qq":     {"qq.com"},
    "taobao": {"taobao.com", "tmall.com"},
    "tmall":  {"tmall.com"},
    "jd":     {"jd.com"},
    "pinduoduo": {"pinduoduo.com", "yangkeduo.com"},
    "meituan": {"meituan.com", "dianping.com"},
    "steam":  {"steampowered.com", "steamcommunity.com"},
    "epic":   {"epicgames.com"},
    "paypal": {"paypal.com"},
    "apple":  {"apple.com", "icloud.com"},
    "icloud": {"icloud.com"},
    "microsoft": {"microsoft.com", "office.com", "live.com", "outlook.com",
                  "azure.com", "bing.com"},
    "office365": {"office.com", "microsoft.com"},
    "google": {"google.com", "youtube.com", "gmail.com", "googleusercontent.com"},
    "facebook": {"facebook.com", "messenger.com", "instagram.com"},
    "instagram": {"instagram.com"},
    "twitter": {"twitter.com", "x.com"},
    "amazon":  {"amazon.com", "aws.amazon.com"},
    "netflix": {"netflix.com"},
    "spotify": {"spotify.com"},
    "binance": {"binance.com", "binance.us"},
    "okx":     {"okx.com"},
    "coinbase": {"coinbase.com"},
}

LOGIN_KEYWORDS = ("login", "signin", "sign-in", "verify", "verification",
                  "secure", "account", "password", "wallet", "auth", "sso")
PHISH_KEYWORDS = ("free", "gift", "prize", "lottery", "bonus", "winner",
                  "earn", "invest", "crypto", "mining", "airdrop", "login")

DOMAIN_FROM_STR = re.compile(r"^[a-z0-9-]+(\.[a-z0-9-]+)*$")


def extract_domain(url: str):
    """从 URL 提取主机名（host），失败返回 None"""
    from urllib.parse import urlparse
    try:
        host = urlparse(url).netloc
    except Exception:
        host = ""
    if not host:
        # 尝试 http:// 前缀缺失的情况
        m = re.match(r"^([^/?#]+)", url)
        if m:
            host = m.group(1)
    # 去掉 userinfo
    if "@" in host:
        host = host.rsplit("@", 1)[-1]
    # 去掉端口
    if ":" in host and not host.startswith("["):
        host = host.split(":", 1)[0]
    elif host.startswith("["):  # IPv6
        host = host.strip("[]")
    return host.lower().strip(".") or None


def registrable_domain(host: str) -> str:
    """提取注册主域（二级或公共后缀为三段）。IP 地址原样返回。"""
    if not host:
        return host
    if _is_ip(host):
        return host
    labels = host.split(".")
    if len(labels) <= 2:
        return host
    s2 = ".".join(labels[-2:])
    s3 = ".".join(labels[-3:])
    if s2 in PUBLIC_SUFFIX or s3.split(".", 1)[-1] in PUBLIC_SUFFIX:
        return s3 if len(labels) >= 3 else s2
    return s2


def _is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def _find_brand(domain: str):
    """在域名中查找命中的品牌关键词，返回 (keyword, 官方域名集合或None)"""
    for kw in settings.BRAND_KEYWORDS:
        if kw in domain:
            return kw, BRAND_OFFICIAL.get(kw, set())
    return None, set()


def evaluate(url: str, host: str, registrable: str):
    """
    返回 (score, reasons:list[str], category)
    """
    reasons = []
    category = "normal"
    score = 0
    lower = url.lower()

    # ---- 规则 1: IP 直连（钓鱼/僵尸网络高频特征） ----
    if host and _is_ip(host):
        score += 12
        reasons.append("目标地址为 IP 直连（非域名），常见于钓鱼/僵尸网络")
        category = "ip-direct"

    # ---- 规则 2: @ 伪装（真实主机被 @ 前内容掩盖） ----
    netloc = re.sub(r"^[a-z][a-z0-9+.-]*://", "", lower).split("/")[0]
    if "@" in netloc:
        front = netloc.split("@")[0]
        if any(k in front for k in LOGIN_KEYWORDS) or any(
                k in front for k in settings.BRAND_KEYWORDS):
            score += 12
            reasons.append("URL 使用 @ 伪装，实际主机与显示内容不符")
            category = "url-spoof"
        else:
            score += 6
            reasons.append("URL 使用 @ 语法，实际主机与显示地址不一致")
            category = "url-spoof"

    # ---- 规则 3: punycode / 同形字伪装 ----
    if host and (host.startswith("xn--") or ".xn--" in host):
        score += 10
        reasons.append("检测到国际化域名编码（punycode），常被用于视觉仿冒")
        category = "homograph"

    # ---- 规则 4: 危险端口 ----
    from urllib.parse import urlparse
    try:
        port = urlparse(url).port
    except Exception:
        port = None
    if port is not None and port not in (80, 443):
        score += 5
        reasons.append(f"使用非标准端口 {port}，可能为非正规服务")
        category = "odd-port"

    # ---- 规则 5: 品牌仿冒 ----
    kw, official = _find_brand(registrable)
    if kw:
        main_label, _, main_tld = (registrable or "").partition(".")
        main_label = main_label.lower()
        tidy_tld = main_tld.lower() in ("com", "cn", "net", "org", "com.cn",
                                        "net.cn", "org.cn", "com.hk", "co.jp")
        if official and registrable in official:
            pass  # 官方域名，放行
        elif main_label == kw and tidy_tld:
            pass  # 主域本身就叫这个名字（如 dianping.com），视作品牌自有，不判仿冒
        else:
            # 命中品牌词但不在官方列表：登录/凭据类加重
            extra = 3 if kw in ("bank", "pay", "alipay", "wechat", "paypal",
                                "steam", "apple", "microsoft", "binance") else 1
            score += 10 + extra
            reasons.append(f"域名疑似仿冒品牌「{kw.upper()}」")
            category = "brand-spoof"

    # ---- 规则 6: 高风险新顶级域 + 混杂信号 ----
    if registrable:
        tld = "." + registrable.rsplit(".", 1)[-1]
        if tld in settings.RISKY_TLDS:
            if any(k in registrable for k in PHISH_KEYWORDS):
                score += 8
                reasons.append(f"高风险顶级域 {tld} 且名称含诈骗常用词")
                category = "risky-tld"
            else:
                score += 2  # 仅轻微加分

    # ---- 规则 7: 登录页无 HTTPS ----
    if not lower.startswith("https://") and lower.startswith("http://"):
        if any(k in host or k in lower for k in LOGIN_KEYWORDS):
            score += 6
            reasons.append("登录/账户相关页面未使用 HTTPS 加密")
            category = "no-https"

    # ---- 规则 8: 诈骗关键词堆叠 ----
    hits = [k for k in PHISH_KEYWORDS if k in registrable]
    if len(hits) >= 2:
        score += 6
        reasons.append("域名包含多个诈骗/博彩高频词: " + ", ".join(hits))
        category = "phishing-kw"

    # ---- 规则 9: 疑似短链接服务 ----
    if registrable in ("bit.ly", "t.cn", "goo.gl", "tinyurl.com", "cutt.ly",
                       "is.gd", "suo.im", "url.cn", "dwz.cn") and "/" in url:
        score += 3
        reasons.append("短链接服务，目标地址被隐藏")
        category = "short-link"

    # ---- 规则 10: 混合字符/数字-字母替换（paypa1, goog1e） ----
    if registrable:
        obf = re.sub(r"[0-9]", "i", registrable)
        for kw in ("paypal", "google", "apple", "amazon", "taobao", "steam"):
            if kw in obf and kw not in registrable:
                score += 8
                reasons.append(f"域名疑似数字替换仿冒「{kw}」")
                category = "brand-spoof"
                break

    return score, reasons, category
