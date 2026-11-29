# -*- coding: utf-8 -*-
"""
Edge 加载项商店注入器（v1.6.6）

需求：
    从扩展库点「浏览 Edge 加载项商店」进去以后，每个扩展卡片、每张详情页上都
    多一个「下载并导入」按钮。点一下就把对应的 .crx 取到本地，交给扩展搬运器
    （porter）导入，不经过那个装得上却不会执行的内核扩展系统。

三段式：
    1. INJECT_JS —— 注入商店页面，扫卡片和详情页、插按钮，点击时把
       {id, name} 推进 window.__sbx_store_queue。
    2. 主程序 600ms 轮询这个队列（读完即清空），见 app.py 的 _store_poll。
    3. 后台线程 download_crx() 取包，再 porter.import_package() 落地。

为什么不用 QWebChannel：
    要额外注入 qtwebchannel.js、还要管对象生命周期，而这里只需要「页面告诉宿主
    一个扩展 id」，一个全局数组 + 定时取用更短也更不容易坏，且完全不受商店
    CSP 限制（QWebEngineScript 注入本来就绕开 CSP）。
"""
import json
import os
import re
import urllib.request

STORE_HOST = "microsoftedge.microsoft.com"
ADDONS_PREFIX = "/addons/"

# Edge 商店的 CRX 直下通道：302 到 msedgeextensions CDN，返回 application/x-chrome-extension
CRX_URL = ("https://edge.microsoft.com/extensionwebstorebase/v1/crx"
           "?response=redirect&x=id%3D{ext}%26installsource%3Dondemand%26uc")

UA = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
      "(KHTML, like Gecko) Chrome/143.0.0.0 Safari/537.36 Edg/143.0.0.0")

MAX_BYTES = 80 * 1024 * 1024       # 单个扩展包上限，防呆
EXT_ID_RE = re.compile(r"^[a-p]{32}$")


def valid_ext_id(ext_id: str) -> bool:
    return bool(EXT_ID_RE.match((ext_id or "").strip().lower()))


def is_store_url(url: str) -> bool:
    """只在这个域名的 addons 路径下才去读队列"""
    u = (url or "").lower()
    return STORE_HOST in u and ADDONS_PREFIX in u


def download_crx(ext_id: str, dest_path: str, timeout: float = 60.0) -> dict:
    """取一个扩展包。返回 {ok, path, size, error}"""
    ext_id = (ext_id or "").strip().lower()
    if not valid_ext_id(ext_id):
        return {"ok": False, "error": "扩展 ID 不合法"}
    try:
        os.makedirs(os.path.dirname(dest_path), exist_ok=True)
    except OSError as e:
        return {"ok": False, "error": f"建目录失败：{e}"}

    req = urllib.request.Request(CRX_URL.format(ext=ext_id), headers={
        "User-Agent": UA,
        "Accept": "*/*",
        "Accept-Language": "zh-CN,zh;q=0.9",
    })
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            ctype = (r.headers.get("Content-Type") or "").lower()
            data = r.read(MAX_BYTES + 1)
    except Exception as e:  # noqa: BLE001  网络层什么都可能抛
        return {"ok": False, "error": f"{type(e).__name__}: {e}"}

    if not data:
        return {"ok": False, "error": "服务器返回空内容"}
    if len(data) > MAX_BYTES:
        return {"ok": False, "error": "包体超过 80 MB，已放弃"}
    head = data[:4]
    if head not in (b"Cr24", b"PK\x03\x04"):
        # 常见于：扩展已下架、地区限制、商店返回了一个 HTML 错误页
        return {"ok": False,
                "error": f"返回的不是扩展包（Content-Type={ctype or '未知'}，开头 "
                         f"{head!r}）"}
    try:
        with open(dest_path, "wb") as f:
            f.write(data)
    except OSError as e:
        return {"ok": False, "error": f"写文件失败：{e}"}
    return {"ok": True, "path": dest_path, "size": len(data), "ctype": ctype}


# ---------------------------------------------------------------- 注入脚本

INJECT_JS = r"""
(function () {
  if (location.hostname !== "microsoftedge.microsoft.com") return;
  if (window.__sbxStoreReady) {
    try { window.__sbxStoreScan && window.__sbxStoreScan(); } catch (e) {}
    return;
  }
  window.__sbxStoreReady = true;

  var Q = window.__sbx_store_queue = window.__sbx_store_queue || [];
  var GREEN = "#1f8f4e", GREEN_D = "#177741", GREY = "#9aa4ad";

  /* 宿主读队列走 DOM 节点：QWebEngineScript 与 runJavaScript 可能不在同一个
     JS 世界里，window 上的自定义变量未必互相可见，但 DOM 一定共享。 */
  function qNode() {
    var n = document.getElementById("__sbx_store_q");
    if (!n) {
      n = document.createElement("div");
      n.id = "__sbx_store_q";
      n.style.display = "none";
      (document.body || document.documentElement).appendChild(n);
    }
    return n;
  }
  function qPush(item) {
    try {
      var n = qNode();
      var arr = [];
      try { arr = JSON.parse(n.getAttribute("data-q") || "[]"); } catch (e) { arr = []; }
      arr.push(item);
      n.setAttribute("data-q", JSON.stringify(arr));
    } catch (e) {}
  }

  function idFromPath(p) {
    var m = /\/addons\/detail\/[^\/?#]+\/([a-p]{32})/.exec(p || "");
    return m ? m[1] : null;
  }
  function idFromButton(b) {
    var m = /^installButton-([a-p]{32})$/.exec(b.id || "");
    return m ? m[1] : null;
  }
  function firstLine(el) {
    try {
      var t = (el && el.innerText || "").trim();
      return t ? t.split("\n")[0].trim().slice(0, 60) : "";
    } catch (e) { return ""; }
  }
  function cardName(cont) {
    var card = cont;
    for (var k = 0; k < 4 && card && card.parentElement; k++) card = card.parentElement;
    if (!card) return "";
    var as = card.querySelectorAll('a[href*="/detail/"]');
    for (var i = 0; i < as.length; i++) {
      var t = firstLine(as[i]);
      if (t) return t;
    }
    return "";
  }
  function send(id, name, btn) {
    if (!id) return;
    Q.push({ id: id, name: name || "" });
    qPush({ id: id, name: name || "" });
    btn.disabled = true;
    btn.textContent = "已发送";
    btn.style.background = GREY;
    btn.style.cursor = "default";
  }
  function mkBtn(label, big) {
    var b = document.createElement("button");
    b.type = "button";
    b.textContent = label;
    b.setAttribute("data-sbx-dl", "1");
    b.style.cssText = [
      "display:block",
      "margin:5px 0 0 0",
      "padding:" + (big ? "9px 20px" : "3px 3px"),
      "width:" + (big ? "auto" : "64px"),
      "font-size:" + (big ? "14px" : "10px"),
      "line-height:1.2",
      "border:0",
      "border-radius:" + (big ? "4px" : "3px"),
      "background:" + GREEN,
      "color:#fff",
      "cursor:pointer",
      "white-space:normal",
      "word-break:keep-all",
      "font-family:inherit",
      "font-weight:600",
      "box-shadow:0 1px 2px rgba(0,0,0,.18)",
      "position:relative",
      "z-index:2147483000"
    ].join(";");
    b.title = "用扩展搬运器导入到 SafeBrowse（不经过内核扩展系统）";
    b.addEventListener("mouseenter", function () {
      if (!b.disabled) b.style.background = GREEN_D;
    });
    b.addEventListener("mouseleave", function () {
      if (!b.disabled) b.style.background = GREEN;
    });
    return b;
  }

  /* 列表 / 搜索结果页：卡片自带 installButton-<id>，id 直接可取 */
  function scanCards() {
    if (idFromPath(location.pathname)) return;   // 详情页交给 scanDetail，别插两遍
    var btns = document.querySelectorAll('button[id^="installButton-"]');
    for (var i = 0; i < btns.length; i++) {
      var ob = btns[i], id = idFromButton(ob);
      if (!id) continue;
      var cont = ob.parentElement;
      if (!cont) continue;
      if (cont.getAttribute("data-sbx-holder") === id) continue;
      if (cont.querySelector('[data-sbx-dl]')) continue;
      cont.setAttribute("data-sbx-holder", id);
      var name = cardName(cont);
      var nb = mkBtn("下载并导入", false);
      nb.setAttribute("data-sbx-for", id);
      (function (x, nm, b) {
        nb.addEventListener("click", function (e) {
          e.preventDefault();
          e.stopPropagation();
          send(x, nm, b);
        });
      })(id, name, nb);
      cont.appendChild(nb);
    }
  }

  /* 详情页：URL 第二段就是 id，按钮贴在「获取」后面 */
  function scanDetail() {
    var id = idFromPath(location.pathname);
    if (!id) return;
    if (document.querySelector('[data-sbx-dl="detail"]')) return;
    var target = null;
    var bs = document.querySelectorAll("button");
    for (var i = 0; i < bs.length; i++) {
      var t = (bs[i].innerText || "").trim();
      if (t === "获取" || t === "获取 " || t === "添加" || t.indexOf("获取") === 0) {
        target = bs[i];
        break;
      }
    }
    if (!target || !target.parentElement) return;
    if (target.parentElement.querySelector('[data-sbx-dl="detail"]')) return;
    var h1 = document.querySelector("h1");
    var name = h1 ? firstLine(h1) : firstLine(target.parentElement);
    var nb = mkBtn("下载并导入此扩展", true);
    nb.setAttribute("data-sbx-dl", "detail");
    nb.style.marginLeft = "10px";
    nb.style.display = "inline-block";
    (function (x, nm, b) {
      nb.addEventListener("click", function (e) {
        e.preventDefault();
        e.stopPropagation();
        send(x, nm, b);
      });
    })(id, name, nb);
    target.insertAdjacentElement("afterend", nb);
  }

  var pending = false;
  function scan() {
    if (pending) return;
    pending = true;
    setTimeout(function () {
      pending = false;
      try { scanCards(); } catch (e) {}
      try { scanDetail(); } catch (e) {}
    }, 200);
  }
  window.__sbxStoreScan = scan;
  scan();
  try {
    new MutationObserver(scan).observe(document.documentElement,
                                      { childList: true, subtree: true });
  } catch (e) {}
  setInterval(scan, 1500);
})();
"""
