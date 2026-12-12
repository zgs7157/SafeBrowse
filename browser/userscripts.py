# -*- coding: utf-8 -*-
"""
内置用户脚本引擎（v1.8.2）

替代「去 Edge 商店装油猴」：.user.js 不再需要扩展宿主，SafeBrowse 自己解析
元数据、自己按 URL 匹配、自己提供 GM_* API，然后在 document-start 注入。

为什么不直接内置 Tampermonkey 扩展包：
    油猴本体依赖 chrome.tabs / chrome.downloads / chrome.webRequest /
    nativeMessaging 一大堆 WebView2 未必给的 API，装进来能跑一半、
    报错一半；而用户真正要的只是「脚本能在页面里跑起来」。

支持：
    @name @namespace @version @description @match @include @exclude
    @run-at（document-start / document-end / document-idle）
    @grant（GM_* 与新版 GM.setValue 风格都认，未声明也给全套）
    GM_setValue / getValue / deleteValue / listValues（按站点分组存 localStorage）
    GM_addStyle / GM_log / GM_info / GM_openInTab / GM_notification
    GM_xmlhttpRequest（页面同源，跨域受 CORS 限制）
    GM_registerMenuCommand（注册后在控制台 __sbxUSMenu 可见）

不支持：
    @require / @resource（外部依赖），需要的话让脚本作者内联
    跨站点共享 GM 存储（localStorage 天然按域隔离，与油猴的差异在此）
"""
import glob
import hashlib
import json
import os
import re
import shutil
import time

from browser import settings
from browser.porter import match_pattern_to_regex

US_DIR = os.path.join(settings.DATA_DIR, "userscripts")
INDEX_FILE = os.path.join(US_DIR, "index.json")
INCOMING_DIR = os.path.join(US_DIR, "_incoming")

HEADER_START = "==UserScript=="
HEADER_END = "==/UserScript=="


# ---------------------------------------------------------------- 元数据

def is_userscript_name(name: str) -> bool:
    return (name or "").lower().endswith(".user.js")


def parse_meta(source: str) -> dict:
    """解析 ==UserScript== 块，返回 {name,namespace,version,desc,run,inc,exc,grants,require}"""
    meta = {
        "name": "", "namespace": "", "version": "", "desc": "",
        "run": "end", "inc": [], "exc": [], "grants": [], "require": [],
    }
    if not source:
        return meta
    head = source
    i = source.find(HEADER_START)
    if i >= 0:
        j = source.find(HEADER_END, i)
        head = source[i:j if j > 0 else i + 8000]
    for line in head.splitlines():
        m = re.match(r"^\s*//\s*@([\w\-:.]+)\s*(.*)$", line)
        if not m:
            continue
        key, val = m.group(1).strip(), m.group(2).strip()
        if key == "name" and not meta["name"]:
            meta["name"] = val
        elif key == "namespace" and not meta["namespace"]:
            meta["namespace"] = val
        elif key == "version" and not meta["version"]:
            meta["version"] = val
        elif key in ("description", "desc"):
            if not meta["desc"]:
                meta["desc"] = val
        elif key == "run-at":
            meta["run"] = ("start" if "document-start" in val
                           else "idle" if "document-idle" in val else "end")
        elif key == "match":
            if val:
                meta["inc"].append(("match", val))
        elif key == "include":
            if val:
                meta["inc"].append(("include", val))
        elif key == "exclude":
            if val:
                meta["exc"].append(val)
        elif key == "grant":
            meta["grants"].append(val)
        elif key == "require":
            meta["require"].append(val)
    if not meta["name"]:
        meta["name"] = "未命名脚本"
    return meta


def _include_to_regex(p: str) -> str:
    """@include 的三种写法：/regex/、通配符、普通前缀"""
    p = (p or "").strip()
    if not p:
        return r"(?!)"
    if len(p) > 2 and p.startswith("/") and p.rstrip("i").endswith("/"):
        body = p[1:p.rindex("/")]
        return "(" + body + ")"
    if p == "*":
        return r"^https?:"
    if "*" in p:
        out = re.escape(p)
        out = out.replace(r"\*\*", "\x00").replace(r"\*", "[^/]*").replace("\x00", ".*")
        return "^" + out
    return "^" + re.escape(p)


def _patterns(meta: dict):
    inc, exc = [], []
    for kind, pat in meta.get("inc") or []:
        inc.append(match_pattern_to_regex(pat) if kind == "match" else _include_to_regex(pat))
    for pat in meta.get("exc") or []:
        exc.append(match_pattern_to_regex(pat) if "/" in pat and pat.startswith(("http", "*://"))
                   else _include_to_regex(pat))
    return inc, exc


# ---------------------------------------------------------------- 存储

def root() -> str:
    os.makedirs(US_DIR, exist_ok=True)
    return US_DIR


def _load_index() -> dict:
    root()
    try:
        with open(INDEX_FILE, "r", encoding="utf-8") as f:
            data = json.load(f)
    except (OSError, ValueError):
        data = {}
    if not isinstance(data, dict):
        data = {}
    data.setdefault("scripts", [])
    return data


def _save_index(data: dict):
    root()
    tmp = INDEX_FILE + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(data, f, ensure_ascii=False, indent=2)
    os.replace(tmp, INDEX_FILE)


def _script_path(sid: str) -> str:
    return os.path.join(root(), sid + ".user.js")


def _slug(text: str) -> str:
    s = re.sub(r"[^a-z0-9]+", "-", (text or "userscript").lower()).strip("-")
    return (s or "userscript")[:32]


def _read(path: str) -> str:
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as f:
            return f.read()
    except OSError:
        return ""


def list_scripts() -> list:
    """[{id,name,version,desc,enabled,file,added,matches,grants,require,run}]"""
    data = _load_index()
    out = []
    for item in data["scripts"]:
        path = _script_path(item["id"])
        if not os.path.exists(path):
            continue
        meta = parse_meta(_read(path))
        inc, _exc = _patterns(meta)
        out.append({
            "id": item["id"],
            "name": item.get("name") or meta["name"],
            "version": item.get("version") or meta["version"] or "?",
            "desc": item.get("desc") or meta["desc"],
            "enabled": bool(item.get("enabled")),
            "file": path,
            "added": item.get("added", 0),
            "matches": inc,
            "raw_matches": [p for _k, p in meta["inc"]],
            "grants": meta["grants"],
            "require": meta["require"],
            "run": meta["run"],
        })
    return out


def import_text(source: str, filename: str = "") -> dict:
    """安装一段 .user.js 源码，同名同命名空间视为升级"""
    if not source or HEADER_START not in source:
        return {"ok": False, "error": "不是有效的用户脚本（缺 ==UserScript== 头）"}
    meta = parse_meta(source)
    key = (meta["name"] + "|" + meta["namespace"]).encode("utf-8")
    sid = hashlib.sha1(key).hexdigest()[:12]
    root()
    with open(_script_path(sid), "w", encoding="utf-8") as f:
        f.write(source)
    data = _load_index()
    exists = None
    for item in data["scripts"]:
        if item["id"] == sid:
            exists = item
            break
    upgraded = exists is not None
    if exists is None:
        exists = {"id": sid, "enabled": True, "added": int(time.time())}
        data["scripts"].append(exists)
    exists.update({
        "name": meta["name"], "version": meta["version"],
        "desc": meta["desc"], "file": os.path.basename(_script_path(sid)),
    })
    _save_index(data)
    return {
        "ok": True, "id": sid, "name": meta["name"], "version": meta["version"],
        "desc": meta["desc"], "upgraded": upgraded,
        "matches": len(meta["inc"]), "require": meta["require"],
    }


def import_file(path: str) -> dict:
    path = os.path.abspath(path or "")
    if not os.path.exists(path):
        return {"ok": False, "error": "文件不存在"}
    name = os.path.basename(path)
    if name.lower().endswith(".zip"):
        return {"ok": False, "error": "暂不支持 zip，请解压后导入 .user.js"}
    res = import_text(_read(path), name)
    if res.get("ok") and os.path.dirname(path) == INCOMING_DIR:
        try:
            os.remove(path)
        except OSError:
            pass
    return res


def set_enabled(sid: str, enabled: bool):
    data = _load_index()
    for item in data["scripts"]:
        if item["id"] == sid:
            item["enabled"] = bool(enabled)
    _save_index(data)


def remove(sid: str):
    data = _load_index()
    data["scripts"] = [x for x in data["scripts"] if x["id"] != sid]
    _save_index(data)
    try:
        os.remove(_script_path(sid))
    except OSError:
        pass


def scan_loose() -> int:
    """把 root 下手工扔进来的 *.user.js 收编（用户直接拷贝文件也能用）"""
    n = 0
    for path in glob.glob(os.path.join(root(), "*.user.js")):
        sid_guess = os.path.splitext(os.path.splitext(os.path.basename(path))[0])[0]
        data = _load_index()
        if any(x["id"] == sid_guess for x in data["scripts"]):
            continue
        res = import_text(_read(path), os.path.basename(path))
        if res.get("ok"):
            n += 1
    return n


def incoming_dir() -> str:
    os.makedirs(INCOMING_DIR, exist_ok=True)
    return INCOMING_DIR


# ---------------------------------------------------------------- 注入脚本

_GM_JS = r"""
function __sbxGMStore(id){
  var pfx='__sbxUS__'+id+'__';
  return {
    set:function(k,v){try{localStorage.setItem(pfx+String(k),JSON.stringify(v));}catch(e){}},
    get:function(k,d){try{var r=localStorage.getItem(pfx+String(k));
      return r===null?d:JSON.parse(r);}catch(e){return d;}},
    del:function(k){try{localStorage.removeItem(pfx+String(k));}catch(e){}},
    keys:function(){var out=[];try{for(var i=0;i<localStorage.length;i++){
      var k=localStorage.key(i);if(k&&k.indexOf(pfx)===0)out.push(k.slice(pfx.length));}}catch(e){}
      return out;}
  };
}
"""

_BOOT_JS = r"""
;(function(){
try{
  if(window.__sbxUSRan) return;
  window.__sbxUSRan=1;
  var __U=__SBX_SCRIPTS__;
  var href=location.href;
  var errors=(window.__sbxUserScriptErrors=window.__sbxUserScriptErrors||[]);

  function matchOne(it){
    var ok=false,i;
    for(i=0;i<it.inc.length;i++){ try{ if(new RegExp(it.inc[i],'i').test(href)){ok=true;break;} }catch(e){} }
    if(!ok) return false;
    for(i=0;i<it.exc.length;i++){ try{ if(new RegExp(it.exc[i],'i').test(href)) return false; }catch(e){} }
    return true;
  }
  function gm(it){
    var st=__sbxGMStore(it.id);
    function addStyle(css){
      try{var s=document.createElement('style');s.setAttribute('data-sbx-us',it.id);
        s.textContent=String(css);(document.head||document.documentElement).appendChild(s);
        return s;}catch(e){return null;}
    }
    function xhr(d){
      try{
        var x=new XMLHttpRequest();
        x.open((d.method||'GET'),d.url,true);
        if(d.headers){for(var k in d.headers){try{x.setRequestHeader(k,d.headers[k]);}catch(e){}}}
        if(d.data!==undefined&&d.data!==null) try{x.send(d.data);}catch(e){x.send(null);} else x.send(null);
        x.onreadystatechange=function(){
          if(x.readyState!==4) return;
          var p={status:x.status,statusText:x.statusText,responseText:x.responseText,
                 response:x.response,finalUrl:d.url,readyState:x.readyState};
          try{ if(d.onload) d.onload(p); }catch(e){}
        };
        x.onerror=function(){try{if(d.onerror)d.onerror({error:'network',status:x.status});}catch(e){}};
        return {abort:function(){try{x.abort();}catch(e){}}};
      }catch(e){ try{if(d.onerror)d.onerror({error:String(e)});}catch(x){} return {abort:function(){}}; }
    }
    function notify(o){
      try{
        var title=(o&&o.title)||it.name, text=(o&&o.text)||'';
        if(window.Notification&&Notification.permission==='granted'){
          new Notification(title,{body:text}); return;
        }
        if(window.Notification&&Notification.permission!=='denied'){ Notification.requestPermission(); }
        console.log('[SafeBrowse 用户脚本] '+title+'：'+text);
      }catch(e){}
    }
    function menu(name,fn){
      try{ (window.__sbxUSMenu=window.__sbxUSMenu||{})[it.id+':'+name]=fn; }catch(e){}
    }
    var G={
      info:{script:{name:it.name,version:it.ver,description:it.desc,namespace:it.ns,
                    runAt:it.run,grant:it.grants},scriptHandler:'SafeBrowse 内置用户脚本',
            version:'1.8.2'},
      setValue:function(k,v){st.set(k,v);}, getValue:function(k,d){return st.get(k,d);},
      deleteValue:function(k){st.del(k);}, listValues:function(){return st.keys();},
      addStyle:addStyle, log:function(){try{console.log.apply(console,['['+it.name+']'].concat([].slice.call(arguments)));}catch(e){}},
      openInTab:function(u){try{window.open(u,'_blank');}catch(e){}},
      notification:notify, xmlHttpRequest:xhr, registerMenuCommand:menu
    };
    return {
      info:G.info, setValue:G.setValue, getValue:G.getValue, deleteValue:G.deleteValue,
      listValues:G.listValues, addStyle:G.addStyle, log:G.log, openInTab:G.openInTab,
      notification:G.notification, xmlHttpRequest:G.xmlHttpRequest,
      registerMenuCommand:G.registerMenuCommand, GM:G, unsafeWindow:window
    };
  }
  function run(it){
    var a;
    try{ a=gm(it); }catch(e){ errors.push(it.name+': GM 初始化失败 '+e); return; }
    try{
      it.code.call(window, a.info, a.setValue, a.getValue, a.deleteValue, a.listValues,
                   a.addStyle, a.log, a.openInTab, a.notification, a.xmlHttpRequest,
                   a.registerMenuCommand, a.GM, a.unsafeWindow);
    }catch(e){ errors.push(it.name+': '+(e&&e.message?e.message:e)); if(window.console)console.warn('[SafeBrowse 用户脚本] '+it.name,e); }
  }
  for(var i=0;i<__U.length;i++){
    var it=__U[i];
    if(!matchOne(it)) continue;
    if(it.run==='start'){ run(it); }
    else if(document.readyState==='loading'){
      (function(script){
        document.addEventListener('DOMContentLoaded',function(){run(script);},{once:true});
      })(it);
    } else { run(it); }
  }
}catch(e){ if(window.console)console.warn('[SafeBrowse 用户脚本] 引擎异常',e); }
})();
"""


def _js_str(text: str) -> str:
    return json.dumps(text or "", ensure_ascii=False)


def bootstrap_js() -> str:
    """把所有启用脚本编成一段 document-start 注入代码（无脚本时返回空串）"""
    items = []
    for it in list_scripts():
        if not it["enabled"]:
            continue
        src = _read(it["file"])
        if not src.strip():
            continue
        meta = parse_meta(src)
        inc, exc = _patterns(meta)
        if not inc:
            inc = [match_pattern_to_regex("<all_urls>")]
        items.append({
            "id": it["id"], "name": it["name"], "ver": it["version"],
            "ns": meta.get("namespace", ""), "desc": it["desc"],
            "run": meta["run"], "grants": meta["grants"],
            "inc": inc, "exc": exc,
            "src": src.replace("</script", "<\\/script"),
        })
    if not items:
        return ""

    parts = ["(function(){", _GM_JS, _BOOT_JS]
    body = []
    for it in items:
        body.append(
            "{id:" + _js_str(it["id"]) +
            ",name:" + _js_str(it["name"]) +
            ",ver:" + _js_str(it["ver"]) +
            ",ns:" + _js_str(it["ns"]) +
            ",desc:" + _js_str(it["desc"]) +
            ",run:" + _js_str(it["run"]) +
            ",grants:" + json.dumps(it["grants"], ensure_ascii=False) +
            ",inc:" + json.dumps(it["inc"], ensure_ascii=False) +
            ",exc:" + json.dumps(it["exc"], ensure_ascii=False) +
            ",code:function(GM_info,GM_setValue,GM_getValue,GM_deleteValue,GM_listValues,"
            "GM_addStyle,GM_log,GM_openInTab,GM_notification,GM_xmlhttpRequest,"
            "GM_registerMenuCommand,GM,unsafeWindow){\n" + it["src"] + "\n}}")
    code = "\n".join(parts) + "\n})();"
    code = code.replace("__SBX_SCRIPTS__", "[\n" + ",\n".join(body) + "\n]")
    return code


def stats() -> dict:
    items = list_scripts()
    return {"total": len(items), "enabled": sum(1 for x in items if x["enabled"])}


def clear_all():
    shutil.rmtree(US_DIR, ignore_errors=True)