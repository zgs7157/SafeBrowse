# -*- coding: utf-8 -*-
"""扩展搬运器测试（自带 main，直接 python tests\\test_porter.py）"""
import json
import os
import shutil
import struct
import sys
import tempfile
import zipfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from browser import porter, settings  # noqa: E402

PASS = 0
FAIL = 0


def ok(cond, name, extra=""):
    global PASS, FAIL
    if cond:
        PASS += 1
        print(f"[PASS] {name}")
    else:
        FAIL += 1
        print(f"[FAIL] {name}  {extra}")


print("=== 1. match pattern ===")
ok(porter.matches(["*://*.example.com/*"], "https://a.b.example.com/x?y=1"), "通配子域命中")
ok(porter.matches(["*://*.example.com/*"], "http://example.com/"), "裸域命中")
ok(not porter.matches(["*://*.example.com/*"], "https://example.com.evil.net/x"), "后缀伪造不命中")
ok(porter.matches(["<all_urls>"], "https://any.site/p"), "<all_urls> 命中 https")
ok(not porter.matches(["*://*.example.com/*"], "https://other.org/"), "其它站点不命中")
ok(porter.matches(["https://news.ycombinator.com/*"], "https://news.ycombinator.com/item?id=1"),
   "精确主机命中")

print()
print("=== 2. CRX3 解包 ===")
tmp = tempfile.mkdtemp(prefix="sb_porter_")
inner = os.path.join(tmp, "inner")
os.makedirs(inner)
with open(os.path.join(inner, "manifest.json"), "w", encoding="utf-8") as f:
    json.dump({"manifest_version": 3, "name": "CrxTest", "version": "1.0",
               "host_permissions": ["<all_urls>"],
               "content_scripts": [{"matches": ["<all_urls>"], "js": ["c.js"]}]}, f)
with open(os.path.join(inner, "c.js"), "w", encoding="utf-8") as f:
    f.write("window.__fromCrx=1;")

zip_path = os.path.join(tmp, "pkg.zip")
with zipfile.ZipFile(zip_path, "w") as z:
    for fn in ("manifest.json", "c.js"):
        z.write(os.path.join(inner, fn), fn)
with open(zip_path, "rb") as f:
    zip_bytes = f.read()
header = b'{"crx_id":"x"}'
crx_path = os.path.join(tmp, "pkg.crx")
with open(crx_path, "wb") as f:
    f.write(b"Cr24" + struct.pack("<I", 3) + struct.pack("<I", len(header)) + header + zip_bytes)

out_dir = os.path.join(tmp, "out")
root = porter.extract_package(crx_path, out_dir)
ok(os.path.exists(os.path.join(root, "manifest.json")), "CRX3 能解出 manifest")

print()
print("=== 3. 兼容性判定 ===")
good = {"manifest_version": 3, "name": "G", "version": "1",
        "content_scripts": [{"matches": ["<all_urls>"], "js": ["c.js"]}]}
info = porter.analyze(good, inner)
ok(info["verdict"] == "ok", "纯 content script -> ok", info)

no_cs = {"manifest_version": 3, "name": "N", "version": "1",
         "background": {"service_worker": "bg.js"}}
ok(porter.analyze(no_cs, inner)["verdict"] == "unsupported", "只有后台服务 -> unsupported")

partial = {"manifest_version": 3, "name": "P", "version": "1",
           "permissions": ["declarativeNetRequest"],
           "content_scripts": [{"matches": ["<all_urls>"], "js": ["c.js"]}]}
ok(porter.analyze(partial, inner)["verdict"] == "partial", "依赖 DNR -> partial")

with_sw = {"manifest_version": 3, "name": "S", "version": "1",
           "background": {"service_worker": "bg.js"},
           "content_scripts": [{"matches": ["<all_urls>"], "js": ["c.js"]}]}
info_sw = porter.analyze(with_sw, inner)
ok(info_sw["verdict"] == "partial" and "后台" in info_sw["why"], "带后台服务 -> partial 且说明原因")

broken = {"manifest_version": 3, "name": "B", "version": "1",
          "content_scripts": [{"matches": ["<all_urls>"], "js": ["missing.js"]}]}
ok(porter.analyze(broken, inner)["verdict"] == "broken", "缺文件 -> broken")

print()
print("=== 4. 注入脚本生成 ===")
src = porter.build_content_script("demo", inner, good, porter.analyze(good, inner))
ok("__inc" in src and "if(!__ok){return;}" in src, "含域名守卫")
ok("__sbx_store__" in src, "含 chrome.storage 兼容层")
ok("runtime.getManifest" in src and "runtime.sendMessage" in src, "含 runtime 兼容层")
ok("window.__fromCrx=1;" in src, "原始脚本已内联")

print()
print("=== 5. 导入 / 列表 / 删除 ===")
old_root = getattr(settings, "PORTED_EXT_DIR", "")
old_en = getattr(settings, "ENABLED_PORTER_EXTS", [])
settings.PORTED_EXT_DIR = os.path.join(tmp, "exts")
settings.ENABLED_PORTER_EXTS = []

res = porter.import_package(zip_path)
ok(res.get("ok") and res["verdict"] == "ok", "zip 导入成功", res)
items = porter.list_installed()
ok(len(items) == 1, "列表里有 1 个扩展", items)
ok(items[0]["name"] == "CrxTest", "名字读对了", items[0]["name"])
ok(not items[0]["enabled"], "默认未启用")

settings.ENABLED_PORTER_EXTS = [items[0]["id"]]
scripts = porter.build_all_scripts()
ok(len(scripts) == 1 and scripts[0][0].startswith("sb-porter-"), "启用后能生成注入脚本", scripts)

ok(porter.remove_extension(items[0]["id"]), "删除成功")
ok(len(porter.list_installed()) == 0, "删除后列表为空")

settings.PORTED_EXT_DIR = old_root
settings.ENABLED_PORTER_EXTS = old_en
shutil.rmtree(tmp, ignore_errors=True)

print()
print(f"RESULT {PASS}/{PASS + FAIL} passed, {FAIL} failed")
if FAIL == 0:
    print("ALLPASS")
sys.exit(0 if FAIL == 0 else 1)
