# -*- coding: utf-8 -*-
"""
网盘链接 / 会话信息提取扩展（v1.7.2）

定位：
    在网盘页面注入一段脚本，hook XHR / fetch 与页面媒体/链接，把抓到的
    文件下载直链、文件名收集起来；宿主（原生侧）再结合 cookieStore 里
    累积的当前域 cookie，在结果面板里一并展示，供用户复制或导出。

设计沿用 store_inject 的跨世界通道：
    注入脚本跑在页面主世界，宿主通过 runJavaScript 读隐藏 DOM 节点上的
    data-q（JSON 数组），读完即清空。cookie 分两路：
      - JS 侧 document.cookie（非 HttpOnly，页面可见的那部分）
      - 原生侧 cookieStore.cookieAdded 累积（含 HttpOnly，浏览器进程可见）

隐私边界：
    只在本机结果面板展示 / 复制 / 导出到本地下载目录，不向任何远端上传
    cookie 或直链。
"""
import json

# 常见网盘域名关键词（命中即视为网盘页；未命中也允许手动执行通用抓取）
DISK_HOST_KEYWORDS = [
    "pan.baidu.com", "yun.baidu.com",          # 百度网盘
    "alipan.com", "aliyundrive.com",           # 阿里云盘
    "pan.quark.cn", "quark.cn",                # 夸克网盘
    "115.com", "115cdn.com",                    # 115 网盘
    "pan.xunlei.com", "xunlei.com",            # 迅雷云盘
    "cloud.189.cn", "pan.189.cn",              # 天翼云盘
    "123pan.com", "pan.123pan.com",            # 123 网盘
    "pan.baiduwp.com",
]

# 直链里这些扩展名视为文件/媒体下载地址
FILE_EXT = (
    ".mp4", ".mp3", ".m4a", ".flv", ".mov", ".mkv", ".avi", ".wmv",
    ".mpd", ".m3u8", ".wav", ".flac", ".aac",
    ".pdf", ".zip", ".rar", ".7z", ".tar", ".gz", ".apk", ".exe",
    ".txt", ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx",
)

# 静态资源直链，抓到也不展示
STATIC_EXT = (
    ".css", ".js", ".mjs", ".json", ".woff", ".woff2", ".ttf", ".otf",
    ".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico", ".webp", ".map",
)


def is_disk_url(url: str) -> bool:
    """当前页是否属于网盘站点"""
    u = (url or "").lower()
    return any(k in u for k in DISK_HOST_KEYWORDS)


# ---------------------------------------------------------------- 注入脚本

INJECT_JS = r"""
(function () {
  if (window.__sbxNdReady) return;
  window.__sbxNdReady = true;

  var Q = window.__sbxNdQueue = [];

  function qNode() {
    var n = document.getElementById("__sbx_netdisk_q");
    if (!n) {
      n = document.createElement("div");
      n.id = "__sbx_netdisk_q";
      n.style.display = "none";
      (document.body || document.documentElement).appendChild(n);
    }
    return n;
  }
  function push(item) {
    try {
      var n = qNode();
      var arr = [];
      try { arr = JSON.parse(n.getAttribute("data-q") || "[]"); } catch (e) { arr = []; }
      arr.push(item);
      n.setAttribute("data-q", JSON.stringify(arr.slice(-200)));
    } catch (e) {}
  }

  var SEEN = {};
  function looksLikeFile(u) {
    if (!u || u.indexOf("http") !== 0) return false;
    var low = u.toLowerCase();
    for (var i = 0; i < STATIC_EXT.length; i++) if (low.indexOf(STATIC_EXT[i]) > -1) return false;
    for (var j = 0; j < FILE_EXT.length; j++) if (low.indexOf(FILE_EXT[j]) > -1) return true;
    if (/\/(download|file|stream|redirect|load|dispatch|share\/s)/.test(low)) return true;
    return false;
  }
  function fnameFromUrl(u) {
    try {
      var p = decodeURIComponent(u.split("?")[0].split("/").pop() || "");
      return p.slice(0, 80) || "(未命名)";
    } catch (e) { return "(未命名)"; }
  }
  function addLink(url, from) {
    if (!url || SEEN[url]) return;
    if (!looksLikeFile(url)) return;
    SEEN[url] = 1;
    Q.push({ url: url, name: fnameFromUrl(url), from: from });
    push({ url: url, name: fnameFromUrl(url), from: from });
  }
  function harvestText(text) {
    if (!text) return;
    var re = /https?:\/\/[^\s"'\\<>()\[\]{}，。；]+/g, m;
    while ((m = re.exec(text)) !== null) addLink(m[0], "api");
  }

  // ---- hook XHR ----
  var OX = XMLHttpRequest.prototype.open, OS = XMLHttpRequest.prototype.send;
  XMLHttpRequest.prototype.open = function (method, url) {
    this.__ndUrl = url;
    return OX.apply(this, arguments);
  };
  XMLHttpRequest.prototype.send = function () {
    var self = this;
    this.addEventListener("load", function () {
      try {
        var t = self.responseText;
        if (t) harvestText(t);
      } catch (e) {}
    });
    return OS.apply(this, arguments);
  };

  // ---- hook fetch ----
  var OF = window.fetch;
  if (typeof OF === "function") {
    window.fetch = function () {
      var args = arguments;
      return OF.apply(this, args).then(function (resp) {
        try {
          resp.clone().text().then(harvestText).catch(function () {});
        } catch (e) {}
        return resp;
      });
    };
  }

  // ---- 页面既有媒体 / 链接 ----
  function scanDom() {
    var i, el, u;
    var as = document.querySelectorAll('a[href]');
    for (i = 0; i < as.length; i++) { u = as[i].href; if (u) addLink(u, "link"); }
    var ms = document.querySelectorAll('video[src],audio[src],source[src],embed[src]');
    for (i = 0; i < ms.length; i++) { u = ms[i].src || ms[i].getAttribute("src"); if (u) addLink(u, "media"); }
  }
  scanDom();
  try { new MutationObserver(scanDom).observe(document.documentElement, { childList: true, subtree: true }); } catch (e) {}

  // document.cookie 一并带给宿主（非 HttpOnly 部分）
  push({ cookie: document.cookie || "" });
})();
"""

# 宿主读空队列（读完清空，避免重复展示）
DRAIN_JS = (
    "(function(){"
    "var out=[];"
    "var n=document.getElementById('__sbx_netdisk_q');"
    "if(n){try{out=out.concat(JSON.parse(n.getAttribute('data-q')||'[]')||[]);}"
    "catch(e){}n.setAttribute('data-q','[]');}"
    "return JSON.stringify(out);"
    "})()"
)


def drain_items(raw) -> list:
    """把宿主读到的原始 JSON 解析成条目列表，容错"""
    if not raw:
        return []
    try:
        items = json.loads(raw)
    except (TypeError, ValueError):
        return []
    if not isinstance(items, list):
        return []
    return [it for it in items if isinstance(it, dict)]
