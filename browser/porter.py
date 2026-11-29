# -*- coding: utf-8 -*-
"""
扩展搬运器（Extension Porter，v1.6.4）

背景（已实测确认）：
    QtWebEngine 6.11 的 QWebEngineExtensionManager 能 install / load / enable 扩展
    （isEnabled 真的会变 True），但 content script 不会注入页面。
    而商店扩展几乎全部靠 content script 改页面 —— 装上也白装。

做法：
    不装，直接搬。读取扩展包里的 manifest.json，把 content_scripts 的 JS / CSS
    用 QWebEngineScript 注入（这条通道在本项目里长期验证可用），
    并补一层最小的 chrome.* 兼容层（storage / runtime / i18n）。

支持：
    .crx（CRX3）、.zip、解包目录
    只搬 content_scripts；依赖 background service worker 的部分不搬（UI 里标明）
"""
import glob
import json
import os
import re
import shutil
import struct
import zipfile

from browser import settings

# ---------------------------------------------------------------- manifest

CRX_MAGIC = b"Cr24"


def _read_crx_zip(path: str) -> bytes:
    """从 CRX3 / CRX2 里取出内部的 zip 字节"""
    with open(path, "rb") as f:
        data = f.read()
    if data[:4] != CRX_MAGIC:
        return data          # 直接就是 zip
    version = struct.unpack("<I", data[4:8])[0]
    if version == 3:
        header_len = struct.unpack("<I", data[8:12])[0]
        return data[12 + header_len:]
    if version == 2:
        pubkey_len = struct.unpack("<I", data[8:12])[0]
        sig_len = struct.unpack("<I", data[12:16])[0]
        return data[16 + pubkey_len + sig_len:]
    raise ValueError(f"未知的 CRX 版本：{version}")


def extract_package(src: str, dest_dir: str) -> str:
    """把 .crx / .zip / 目录统一解到 dest_dir，返回扩展根目录"""
    os.makedirs(dest_dir, exist_ok=True)
    if os.path.isdir(src):
        for name in os.listdir(src):
            s = os.path.join(src, name)
            d = os.path.join(dest_dir, name)
            if os.path.isdir(s):
                shutil.copytree(s, d, dirs_exist_ok=True)
            else:
                shutil.copy2(s, d)
        return dest_dir
    raw = _read_crx_zip(src)
    tmp_zip = os.path.join(dest_dir, "_pkg.zip")
    with open(tmp_zip, "wb") as f:
        f.write(raw)
    try:
        with zipfile.ZipFile(tmp_zip) as z:
            for member in z.infolist():
                name = member.filename.replace("\\", "/")
                if name.startswith("/") or ".." in name.split("/"):
                    continue          # 目录穿越防护
                z.extract(member, dest_dir)
    finally:
        try:
            os.remove(tmp_zip)
        except OSError:
            pass
    return _find_manifest_root(dest_dir)


def _find_manifest_root(root: str) -> str:
    """manifest.json 可能在一层子目录里"""
    if os.path.exists(os.path.join(root, "manifest.json")):
        return root
    for d in os.listdir(root):
        p = os.path.join(root, d)
        if os.path.isdir(p) and os.path.exists(os.path.join(p, "manifest.json")):
            return p
    return root


def read_manifest(ext_dir: str) -> dict:
    path = os.path.join(ext_dir, "manifest.json")
    with open(path, "r", encoding="utf-8-sig") as f:
        return json.load(f)


# ---------------------------------------------------------------- 匹配规则

SCHEME_MAP = {"*": r"(https?)", "http": "http", "https": "https", "file": "file", "ftp": "ftp"}


def match_pattern_to_regex(pattern: str) -> str:
    """Chrome match pattern -> JS 正则（匹配整个 URL）"""
    p = (pattern or "").strip()
    if p in ("<all_urls>", "*://*/*"):
        return r"^(https?|file|ftp):\/\/.+$"
    m = re.match(r"^(\*|https?|file|ftp)://([^/]*)(/.*)$", p)
    if not m:
        return r"(?!)"          # 永不匹配
    scheme, host, path = m.groups()
    scheme_re = SCHEME_MAP.get(scheme, r"(https?)")
    if host == "*":
        host_re = r"[^/]+"
    elif host.startswith("*."):
        host_re = r"(?:[a-z0-9-]+\.)*" + re.escape(host[2:]).replace(r"\.", r"\.")
    else:
        host_re = re.escape(host).replace(r"\*", r"[^/]*")
    host_re += r"(?::\d+)?"          # 允许端口：match pattern 本身不含端口
    path_re = re.escape(path).replace(r"\*", ".*")
    return f"^{scheme_re}://{host_re}{path_re}$"


def matches(patterns, url: str) -> bool:
    for p in patterns or []:
        try:
            if re.match(match_pattern_to_regex(p), url, re.I):
                return True
        except re.error:
            continue
    return False


# ---------------------------------------------------------------- 兼容性判定

BACKEND_PERMS = (
    "tabs", "webRequest", "webRequestBlocking", "declarativeNetRequest",
    "webNavigation", "alarms", "cookies", "scripting", "nativeMessaging",
    "debugger", "proxy", "management", "history", "bookmarks", "downloads",
)


HEAVY_APIS = (
    "chrome.declarativeNetRequest", "declarativeNetRequest",
    "chrome.webRequest", "webRequest",
    "chrome.tabs.executeScript", "chrome.scripting",
    "chrome.nativeMessaging", "nativeMessaging",
    "chrome.debugger", "chrome.cookies",
)


def analyze(manifest: dict, ext_dir: str) -> dict:
    """返回搬运结论：能不能搬、搬什么、哪些能力会缺"""
    mv = manifest.get("manifest_version", 3)
    cs = manifest.get("content_scripts") or []
    bg = manifest.get("background") or {}
    has_sw = bool(bg.get("service_worker") or bg.get("scripts") or bg.get("page"))

    js_files, css_files, patterns = [], [], []
    for item in cs:
        for j in item.get("js") or []:
            if j not in js_files:
                js_files.append(j)
        for c in item.get("css") or []:
            if c not in css_files:
                css_files.append(c)
        for p in item.get("matches") or []:
            if p not in patterns:
                patterns.append(p)

    missing = [f for f in js_files if not os.path.exists(os.path.join(ext_dir, f))]
    missing += [f for f in css_files if not os.path.exists(os.path.join(ext_dir, f))]

    heavy = []
    blob = json.dumps(manifest, ensure_ascii=False)
    for api in HEAVY_APIS:
        if api in blob:
            heavy.append(api)
    # permissions 里声明的后台权限（MV2 常写成 "tabs" / "alarms" 这种裸名字）
    perms = list(manifest.get("permissions") or []) + list(manifest.get("host_permissions") or [])
    for name in BACKEND_PERMS:
        if name in perms and name not in heavy:
            heavy.append(name)

    if not cs:
        verdict = "unsupported"
        why = "没有 content_scripts，全部逻辑在后台服务里，搬不了"
    elif not js_files and not css_files:
        verdict = "unsupported"
        why = "content_scripts 里没有可注入的文件"
    elif missing:
        verdict = "broken"
        why = "缺少脚本文件：" + "、".join(missing[:3])
    elif has_sw:
        verdict = "partial"
        why = "带后台服务（background page / service worker），页面侧脚本能跑，但依赖后台下发配置、跨页判断的功能不会生效"
    elif heavy:
        verdict = "partial"
        why = "依赖后台/网络类 API（" + "、".join(sorted(set(heavy))[:3]) + "），这部分不会生效"
    else:
        verdict = "ok"
        why = "纯前端内容脚本，可完整搬运"

    return {
        "manifest_version": mv,
        "verdict": verdict,
        "why": why,
        "js": js_files,
        "css": css_files,
        "patterns": patterns,
        "has_background": has_sw,
    }


# ---------------------------------------------------------------- 生成注入脚本

SHIM_JS = r"""
(function(){
  var C = {};
  var KEY='__sbx_store__';
  function loadAll(){ try { return JSON.parse(localStorage.getItem(KEY)||'{}'); } catch(e){ return {}; } }
  function saveAll(o){ try { localStorage.setItem(KEY, JSON.stringify(o)); } catch(e){} }
  function area(name){
    return {
      get: function(keys, cb){
        var all=loadAll()[name]||{}, out={};
        if (keys===null||keys===undefined) out=all;
        else if (typeof keys==='string') { if (keys in all) out[keys]=all[keys]; }
        else if (Object.prototype.toString.call(keys)==='[object Array]') {
          keys.forEach(function(k){ if (k in all) out[k]=all[k]; });
        } else {
          Object.keys(keys).forEach(function(k){ out[k]=(k in all)?all[k]:keys[k]; });
        }
        if (cb) { try{ cb(out); }catch(e){} }
        return Promise.resolve(out);
      },
      set: function(items, cb){
        var db=loadAll(); db[name]=db[name]||{};
        Object.keys(items||{}).forEach(function(k){ db[name][k]=items[k]; });
        saveAll(db);
        if (cb) { try{ cb(); }catch(e){} }
        return Promise.resolve();
      },
      remove: function(keys, cb){
        var db=loadAll(); db[name]=db[name]||{};
        (typeof keys==='string'?[keys]:keys||[]).forEach(function(k){ delete db[name][k]; });
        saveAll(db);
        if (cb) { try{ cb(); }catch(e){} }
        return Promise.resolve();
      },
      clear: function(cb){ var db=loadAll(); db[name]={}; saveAll(db);
        if (cb) { try{ cb(); }catch(e){} } return Promise.resolve(); }
    };
  }
  var listeners = [];
  C.storage = { local: area('local'), sync: area('sync'), session: area('session') };
  C.runtime = {};
  C.runtime.id = __SBX_ID__;
  C.runtime.getManifest = function(){ return __SBX_MANIFEST__; };
  C.runtime.getURL = function(p){ return 'safebrowse-ext://' + __SBX_ID__ + '/' + String(p||'').replace(/^\//,''); };
  C.runtime.sendMessage = function(msg, cb){
    var reply = undefined;
    listeners.forEach(function(fn){ try { var r = fn(msg, {}, function(x){ reply = x; }); if (r !== undefined) reply = r; } catch(e){} });
    if (cb) { setTimeout(function(){ cb(reply); }, 0); }
    return Promise.resolve(reply);
  };
  C.runtime.connect = function(){ return { postMessage: function(){}, disconnect: function(){}, onMessage: { addListener: function(){} } }; };
  C.runtime.onMessage = {
    addListener: function(fn){ if (listeners.indexOf(fn) < 0) listeners.push(fn); },
    removeListener: function(fn){ var i = listeners.indexOf(fn); if (i >= 0) listeners.splice(i,1); }
  };
  C.runtime.lastError = undefined;
  C.runtime.onConnect = { addListener: function(){}, removeListener: function(){} };
  var MSGS = __SBX_I18N__;
  C.i18n = {};
  C.i18n.getMessage = function(k){ return MSGS[k] || ''; };
  C.i18n.getUILanguage = function(){ return 'zh-CN'; };
  return C;
})()
""".strip()


def _read_text(path: str, limit: int = 4 * 1024 * 1024) -> str:
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as f:
            return f.read(limit)
    except OSError:
        return ""


def _load_i18n(ext_dir: str) -> dict:
    """读 _locales/zh_CN/messages.json（没有就退回 en）"""
    for loc in ("zh_CN", "zh", "en", "en_US"):
        p = os.path.join(ext_dir, "_locales", loc, "messages.json")
        if os.path.exists(p):
            try:
                with open(p, "r", encoding="utf-8-sig") as f:
                    raw = json.load(f)
                return {k: (v.get("message") or "") for k, v in raw.items()}
            except (OSError, ValueError):
                continue
    return {}


def localize(text, ext_dir: str):
    """把 manifest 里的 __MSG_xxx__ 占位符换成 _locales 里的真名。

    商店扩展几乎全用 __MSG_name__ 做名称，不解析的话导进来就叫这个名字。
    Chrome 的占位符匹配不区分大小写。
    """
    if not isinstance(text, str) or "__MSG_" not in text:
        return text
    msgs = {str(k).lower(): v for k, v in _load_i18n(ext_dir).items()}

    def sub(m):
        return msgs.get(m.group(1).lower(), m.group(0))

    return re.sub(r"__MSG_([A-Za-z0-9_]+)__", sub, text)


def display_name(man: dict, ext_dir: str, fallback: str) -> str:
    name = localize(man.get("name") or "", ext_dir)
    if not name or "__MSG_" in name:
        return fallback
    return name


def build_content_script(ext_id: str, ext_dir: str, manifest: dict,
                         info: dict, include_css: bool = True) -> str:
    """把扩展的 content_scripts 打包成单段可注入 JS（带域名守卫 + chrome shim）"""
    inc = [match_pattern_to_regex(p) for p in info["patterns"]] or [r"^(https?|file):\/\/.+$"]
    exc = [match_pattern_to_regex(p) for p in (manifest.get("exclude_matches") or [])]

    parts = []
    parts.append("(function(){")
    parts.append("function __sbxErr(where,e){try{(window.__sbx_errors=window.__sbx_errors||[]).push("
                 "String(where)+': '+((e&&e.message)?e.message:String(e)));}catch(x){}"
                 "if(window.console)console.warn('[SafeBrowse 扩展]',where,e);}")
    parts.append("try{")
    parts.append("var __u=location.href;")
    parts.append("var __inc=[" + ",".join("/" + r.replace("/", r"\/") + "/i" for r in inc) + "];")
    if exc:
        parts.append("var __exc=[" + ",".join("/" + r.replace("/", r"\/") + "/i" for r in exc) + "];")
    else:
        parts.append("var __exc=[];")
    parts.append("var __ok=false;for(var i=0;i<__inc.length;i++){if(__inc[i].test(__u)){__ok=true;break;}}")
    parts.append("for(var j=0;j<__exc.length;j++){if(__exc[j].test(__u)){__ok=false;break;}}")
    parts.append("if(!__ok){return;}")

    # chrome.* 兼容层：先给局部 chrome（保证扩展脚本一定能用），再尽力挂到 window
    shim = (SHIM_JS.replace("__SBX_ID__", json.dumps(ext_id))
            .replace("__SBX_MANIFEST__", json.dumps(manifest, ensure_ascii=False))
            .replace("__SBX_I18N__", json.dumps(_load_i18n(ext_dir), ensure_ascii=False)))
    parts.append("var chrome=" + shim + ";")
    parts.append("try{if(!window.chrome){window.chrome=chrome;}else{"
                 "['storage','runtime','i18n'].forEach(function(k){"
                 "try{Object.defineProperty(window.chrome,k,{value:chrome[k],writable:true,configurable:true});}"
                 "catch(e){} });}}catch(e){}")

    # CSS
    if include_css and info["css"]:
        css_all = []
        for c in info["css"]:
            css_all.append(_read_text(os.path.join(ext_dir, c)))
        css_text = "\n".join(css_all)
        parts.append(
            "try{(function(){var s=document.getElementById('__sbx_css_" + re.sub(r'[^a-z0-9]', '', ext_id.lower()) + "');"
            "if(!s){s=document.createElement('style');s.id='__sbx_css_" + re.sub(r'[^a-z0-9]', '', ext_id.lower()) + "';"
            "(document.head||document.documentElement).appendChild(s);}"
            "s.textContent=" + json.dumps(css_text, ensure_ascii=False) + ";})();}catch(e){__sbxErr('css',e);}")

    # 原始 JS：逐个文件独立执行，单个出错不拖累后续
    for j in info["js"]:
        parts.append("/* ---- " + j + " ---- */")
        parts.append("try{" + _read_text(os.path.join(ext_dir, j)) + "\n}catch(e){__sbxErr("
                     + json.dumps(j) + ",e);}")

    parts.append("}catch(e){__sbxErr('guard',e);}")
    parts.append("})();")
    return "\n".join(parts)


# ---------------------------------------------------------------- 安装 / 列表

def _slug(name: str, fallback: str = "ext") -> str:
    s = re.sub(r"[^a-z0-9_\-]", "", (name or "").lower().replace(" ", "-"))
    return (s or fallback)[:40]


def installed_root() -> str:
    root = getattr(settings, "PORTED_EXT_DIR", "")
    os.makedirs(root, exist_ok=True)
    return root


def list_installed() -> list:
    """扫描已导入扩展，返回 [{id,name,version,dir,verdict,why,enabled}]"""
    out = []
    root = installed_root()
    for d in sorted(glob.glob(os.path.join(root, "*"))):
        if not os.path.isdir(d):
            continue
        try:
            man = read_manifest(d)
        except (OSError, ValueError):
            continue
        ext_id = os.path.basename(d)
        info = analyze(man, d)
        out.append({
            "id": ext_id,
            "name": display_name(man, d, ext_id),
            "version": man.get("version") or "?",
            "dir": d,
            "verdict": info["verdict"],
            "why": info["why"],
            "enabled": ext_id in getattr(settings, "ENABLED_PORTER_EXTS", []),
            "manifest": man,
        })
    return out


def import_package(src: str) -> dict:
    """导入一个 .crx / .zip / 目录，返回 {ok, id, name, verdict, why}"""
    src = os.path.abspath(src)
    if not os.path.exists(src):
        return {"ok": False, "error": "文件不存在"}
    tmp_id = "_tmp_" + _slug(os.path.splitext(os.path.basename(src))[0])
    root = installed_root()
    dest = os.path.join(root, tmp_id)
    if os.path.isdir(dest):
        shutil.rmtree(dest, ignore_errors=True)
    try:
        real_root = extract_package(src, dest)
        man = read_manifest(real_root)
    except (OSError, ValueError, zipfile.BadZipFile) as e:
        shutil.rmtree(dest, ignore_errors=True)
        return {"ok": False, "error": f"解析失败：{type(e).__name__}: {e}"}

    name = display_name(man, real_root, os.path.basename(src))
    final_id = _slug(name, tmp_id)
    final_dir = os.path.join(root, final_id)
    if os.path.isdir(final_dir):
        shutil.rmtree(final_dir, ignore_errors=True)
    try:
        if real_root == dest:
            os.rename(dest, final_dir)
        else:
            # manifest 在子目录里：把那一层提上来
            shutil.move(real_root, final_dir)
            shutil.rmtree(dest, ignore_errors=True)
    except OSError:
        final_dir = dest
        final_id = tmp_id

    info = analyze(man, final_dir)
    return {"ok": True, "id": final_id, "name": name,
            "verdict": info["verdict"], "why": info["why"],
            "version": man.get("version") or "?", "dir": final_dir}


def remove_extension(ext_id: str) -> bool:
    d = os.path.join(installed_root(), ext_id)
    if not os.path.isdir(d):
        return False
    shutil.rmtree(d, ignore_errors=True)
    return True


def build_all_scripts() -> list:
    """为所有启用中的已导入扩展生成注入源码 -> [(name, source, run_at), ...]"""
    out = []
    for ext in list_installed():
        if not ext["enabled"]:
            continue
        if ext["verdict"] not in ("ok", "partial"):
            continue
        try:
            man = ext["manifest"]
            info = analyze(man, ext["dir"])
            src = build_content_script(ext["id"], ext["dir"], man, info)
            run_at = "ready"
            for item in man.get("content_scripts") or []:
                if (item.get("run_at") or "") == "document_start":
                    run_at = "start"
                    break
            out.append((f"sb-porter-{ext['id']}", src, run_at))
        except (OSError, ValueError):
            continue
    return out



