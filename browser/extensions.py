# -*- coding: utf-8 -*-
"""
内置扩展库：对标 Edge 商店常见扩展，用 QWebEngineScript 原生注入实现

为什么不用 Edge 的 .crx 扩展：
QtWebEngine 6.11 的 QWebEngineExtensionManager 能安装、能启用 ManifestV3 扩展，
但实测 content script 不会注入页面、service worker 注册失败，装上也改不了网页行为。
所以扩展库改成内核真正支持的方式：把等价逻辑做成可开关的注入脚本。
"""
import json
import urllib.parse

# kind: style=页面样式注入，action=工具栏动作（截图 / 划词翻译）
EXTENSIONS = [
    {
        "id": "adblock",
        "name": "广告拦截（元素隐藏）",
        "ref": "对标 Edge 扩展 Adblock Plus / AdGuard",
        "desc": "隐藏常见广告位、推广横幅、广告 iframe。真正拦请求的是内置过滤引擎"
                "（网络层，规则包 data\\adrules，AdGuard Base + EasyList 系），这一项负责补掉页面上的空位",
        "kind": "style",
        "default": True,
        "css": """
.ad, .ads, .ad-banner, .ad-slot, .ad-container, .sidebar-ad, .text-ad,
.adsbygoogle, ins.adsbygoogle, .advert, .advertisement, .sponsored,
.promo-banner, [id^="google_ads"], [id*="ad-banner"],
iframe[src*="doubleclick"], iframe[src*="googlesyndication"],
iframe[src*="adsystem"], iframe[src*="/ads/"] { display:none !important; }
""".strip(),
    },
    {
        "id": "dark",
        "name": "夜间深色模式",
        "ref": "对标 Edge 扩展 Dark Reader",
        "desc": "把网页反色成深色主题，夜间阅读不刺眼（简化实现，个别页面有色差）",
        "kind": "style",
        "default": False,
        "css": """
html { background:#111214 !important; }
html, body { filter:invert(0.92) hue-rotate(180deg) !important; }
img, video, picture, svg, canvas, iframe { filter:invert(1) hue-rotate(180deg) !important; }
""".strip(),
    },
    {
        "id": "eyecare",
        "name": "护眼模式",
        "ref": "对标 Edge 扩展 Eye Care / Night Mode",
        "desc": "叠加一层暖色滤光，降低蓝光刺激（不改变页面布局）",
        "kind": "style",
        "default": False,
        "css": """
html::after {
  content:""; position:fixed; inset:0; pointer-events:none;
  background:rgba(255,180,90,.12); z-index:2147483646;
}
""".strip(),
    },
    {
        "id": "reading",
        "name": "阅读模式",
        "ref": "对标 Edge 扩展 Reader View / Just Read",
        "desc": "正文限宽居中、放大字号，隐藏侧栏与推荐区，适合长文阅读",
        "kind": "style",
        "default": False,
        "css": """
body { max-width:780px !important; margin:0 auto !important;
       padding:24px 20px !important; font-size:17px !important;
       line-height:1.85 !important; }
nav, aside, .sidebar, .side-bar, .comment-area, .related-posts,
.recommend-list, .recommend-area { display:none !important; }
""".strip(),
    },
    {
        "id": "screenshot",
        "name": "网页截图",
        "ref": "对标 Edge 扩展 Full Page Screenshot",
        "desc": "把当前页面可见区域存成 PNG，保存到下载目录",
        "kind": "action",
        "default": False,
    },
    {
        "id": "translate",
        "name": "划词翻译",
        "ref": "对标 Edge 扩展 Translator / 翻译器",
        "desc": "选中网页文字后，一键在百度翻译里打开译文本",
        "kind": "action",
        "default": False,
    },
    {
        "id": "netdisk",
        "name": "网盘链接提取",
        "ref": "对标网盘下载助手 / 直链嗅探",
        "desc": "在网盘页抓取文件下载直链与当前会话 Cookie，结果面板可复制链接、新标签打开直链或导出 Cookie 文本（仅本机展示，不外传）",
        "kind": "action",
        "default": False,
    },
]

EXTENSION_MAP = {e["id"]: e for e in EXTENSIONS}


def default_enabled_ids():
    """未保存过配置时的默认启用项"""
    return [e["id"] for e in EXTENSIONS if e.get("default")]


def profile_script_name(ext_id):
    """profile 常驻脚本名，用于安装 / 移除"""
    return f"sb-ext-{ext_id}"


def style_script(ext):
    """生成在页面里创建 / 更新样式节点的 JS"""
    css_json = json.dumps(ext["css"], ensure_ascii=False)
    node_id = f"sb-ext-{ext['id']}"
    return (
        "(function(){var id=" + json.dumps(node_id) + ";"
        "var el=document.getElementById(id);"
        "if(!el){el=document.createElement('style');el.id=id;"
        "(document.head||document.documentElement).appendChild(el);}"
        "el.textContent=" + css_json + ";"
        "document.documentElement.setAttribute('sb-ext-" + ext["id"] + "','on');})();"
    )


def removal_script(ext_id):
    """生成移除样式节点的 JS"""
    node_id = f"sb-ext-{ext_id}"
    return (
        "(function(){var id=" + json.dumps(node_id) + ";"
        "var el=document.getElementById(id);if(el&&el.parentNode)el.parentNode.removeChild(el);"
        "document.documentElement.removeAttribute('sb-ext-" + ext_id + "');})();"
    )


def translate_url(text):
    """百度翻译网页链接（原文语言自动识别，目标中文）"""
    return "https://fanyi.baidu.com/#auto/zh/" + urllib.parse.quote(text or "")
