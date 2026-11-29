# -*- coding: utf-8 -*-
"""v1.6.6 商店注入器 / 下载 / 本地化名称 测试"""
import json
import os
import shutil
import sys
import tempfile
import zipfile

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from unittest.mock import patch

from browser import porter, store_inject

PASS = 0
FAIL = 0
FAILS = []


def check(name, cond, extra=""):
    global PASS, FAIL
    if cond:
        PASS += 1
        print(f"[PASS] {name}")
    else:
        FAIL += 1
        FAILS.append(name)
        print(f"[FAIL] {name} {extra}")


# ---------------------------------------------------------------- 假响应
class FakeResp:
    def __init__(self, data, ctype="application/x-chrome-extension"):
        self._data = data
        self.headers = {"Content-Type": ctype}

    def read(self, n=-1):
        return self._data

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


def test_ext_id():
    check("合法 id", store_inject.valid_ext_id("nffknjpglkklphnibdiadeeeeailfnog"))
    check("大写也能过（内部转小写）", store_inject.valid_ext_id("NFFKNJPGLKKLPHNIBDIADEEEEAILFNOG"))
    check("太短拒绝", not store_inject.valid_ext_id("abcdef"))
    check("含非 a-p 字符拒绝", not store_inject.valid_ext_id("zffknjpglkklphnibdiadeeeeailfnog"))
    check("空值拒绝", not store_inject.valid_ext_id(""))
    check("含路径注入拒绝", not store_inject.valid_ext_id("../etc/passwd"))


def test_store_url():
    check("商店搜索页", store_inject.is_store_url(
        "https://microsoftedge.microsoft.com/addons/search/ublock?hl=zh-CN"))
    check("商店详情页", store_inject.is_store_url(
        "https://microsoftedge.microsoft.com/addons/detail/ublock/nffknjpglkklphnibdiadeeeeailfnog"))
    check("商店首页", store_inject.is_store_url(
        "https://microsoftedge.microsoft.com/addons/?hl=zh-CN"))
    check("别的站点不算", not store_inject.is_store_url("https://example.com/addons/x"))
    check("同域名非 addons 不算", not store_inject.is_store_url(
        "https://microsoftedge.microsoft.com/support"))


def test_download_ok():
    tmp = tempfile.mkdtemp()
    dest = os.path.join(tmp, "x.crx")
    payload = b"Cr24" + b"\x00" * 100

    def fake_urlopen(req, timeout=0):
        return FakeResp(payload)

    with patch.object(store_inject.urllib.request, "urlopen", fake_urlopen):
        r = store_inject.download_crx("nffknjpglkklphnibdiadeeeeailfnog", dest)
    check("下载成功", r.get("ok") is True, r)
    check("落盘大小一致", os.path.getsize(dest) == len(payload))
    with open(dest, "rb") as f:
        check("落盘内容一致", f.read() == payload)
    shutil.rmtree(tmp, ignore_errors=True)


def test_download_zip_form():
    """有的 CDN 直接给 zip（不带 Cr24 头）也得认"""
    tmp = tempfile.mkdtemp()
    dest = os.path.join(tmp, "y.crx")
    with patch.object(store_inject.urllib.request, "urlopen",
                      lambda req, timeout=0: FakeResp(b"PK\x03\x04" + b"\x00" * 50)):
        r = store_inject.download_crx("nffknjpglkklphnibdiadeeeeailfnog", dest)
    check("PK zip 也接受", r.get("ok") is True, r)
    shutil.rmtree(tmp, ignore_errors=True)


def test_download_html():
    tmp = tempfile.mkdtemp()
    dest = os.path.join(tmp, "z.crx")
    with patch.object(store_inject.urllib.request, "urlopen",
                      lambda req, timeout=0: FakeResp(b"<!DO", "text/html")):
        r = store_inject.download_crx("nffknjpglkklphnibdiadeeeeailfnog", dest)
    check("HTML 错误页被拒", r.get("ok") is False)
    check("错误信息点明不是扩展包", "不是扩展包" in (r.get("error") or ""))
    check("失败时不落盘", not os.path.exists(dest))
    shutil.rmtree(tmp, ignore_errors=True)


def test_download_network_error():
    tmp = tempfile.mkdtemp()
    dest = os.path.join(tmp, "w.crx")

    def boom(req, timeout=0):
        raise TimeoutError("timed out")

    with patch.object(store_inject.urllib.request, "urlopen", boom):
        r = store_inject.download_crx("nffknjpglkklphnibdiadeeeeailfnog", dest)
    check("网络异常被捕获", r.get("ok") is False and "TimeoutError" in (r.get("error") or ""))
    shutil.rmtree(tmp, ignore_errors=True)


def test_download_too_big():
    tmp = tempfile.mkdtemp()
    dest = os.path.join(tmp, "big.crx")
    huge = b"Cr24" + b"\x00" * (store_inject.MAX_BYTES + 8)
    with patch.object(store_inject.urllib.request, "urlopen",
                      lambda req, timeout=0: FakeResp(huge)):
        r = store_inject.download_crx("nffknjpglkklphnibdiadeeeeailfnog", dest)
    check("超大包被拦", r.get("ok") is False and "80 MB" in (r.get("error") or ""))
    shutil.rmtree(tmp, ignore_errors=True)


def test_download_bad_id():
    r = store_inject.download_crx("bad", os.path.join(tempfile.gettempdir(), "no.crx"))
    check("非法 id 直接返回失败", r.get("ok") is False)


# ---------------------------------------------------------------- 本地化名称
def _make_ext(root, name="__MSG_extName__", loc_name="Test Extension"):
    os.makedirs(os.path.join(root, "_locales", "zh_CN"), exist_ok=True)
    with open(os.path.join(root, "_locales", "zh_CN", "messages.json"), "w",
              encoding="utf-8") as f:
        json.dump({"extName": {"message": loc_name}}, f, ensure_ascii=False)
    with open(os.path.join(root, "manifest.json"), "w", encoding="utf-8") as f:
        json.dump({
            "manifest_version": 3,
            "name": name,
            "version": "1.2.3",
            "content_scripts": [{"matches": ["<all_urls>"], "js": ["c.js"]}],
        }, f, ensure_ascii=False)
    with open(os.path.join(root, "c.js"), "w", encoding="utf-8") as f:
        f.write("console.log('hi');")


def test_localize():
    tmp = tempfile.mkdtemp()
    _make_ext(tmp)
    check("__MSG_ 解析成真名",
          porter.localize("__MSG_extName__", tmp) == "Test Extension")
    check("大小写不敏感", porter.localize("__MSG_EXTNAME__", tmp) == "Test Extension")
    check("无占位符原样返回", porter.localize("Plain", tmp) == "Plain")
    check("非字符串原样返回", porter.localize(None, tmp) is None)
    man = porter.read_manifest(tmp)
    check("display_name 用本地化名",
          porter.display_name(man, tmp, "fb") == "Test Extension")
    shutil.rmtree(tmp, ignore_errors=True)


def test_localize_missing_returns_fallback():
    tmp = tempfile.mkdtemp()
    _make_ext(tmp, loc_name="")            # 本地化文件里是空串
    man = porter.read_manifest(tmp)
    check("本地化为空时用 fallback", porter.display_name(man, tmp, "fallback") == "fallback")
    shutil.rmtree(tmp, ignore_errors=True)


def test_import_uses_localized_name():
    """导入一个 name 是 __MSG_ 的 zip 包，最终名字和目录都该是解析后的"""
    tmp = tempfile.mkdtemp()
    src = os.path.join(tmp, "pkg")
    _make_ext(src, loc_name="Localized Name")
    zpath = os.path.join(tmp, "pkg.zip")
    with zipfile.ZipFile(zpath, "w") as z:
        for base, _d, files in os.walk(src):
            for fn in files:
                fp = os.path.join(base, fn)
                z.write(fp, os.path.relpath(fp, src))

    backup = porter.settings.PORTED_EXT_DIR
    root = os.path.join(tmp, "ported")
    porter.settings.PORTED_EXT_DIR = root
    try:
        res = porter.import_package(zpath)
        check("导入成功", res.get("ok") is True, res)
        check("名称已本地化", res.get("name") == "Localized Name", res.get("name"))
        check("目录名是 slug", res.get("id") == "localized-name", res.get("id"))
        check("判定可搬运", res.get("verdict") == "ok", res.get("verdict"))
        listed = porter.list_installed()
        check("列表里名字也本地化",
              listed and listed[0]["name"] == "Localized Name")
    finally:
        porter.settings.PORTED_EXT_DIR = backup
        shutil.rmtree(tmp, ignore_errors=True)


# ---------------------------------------------------------------- 注入脚本自检
def test_inject_js_shape():
    js = store_inject.INJECT_JS
    check("注入脚本有域名守卫", 'location.hostname !== "microsoftedge.microsoft.com"' in js)
    check("从卡片按钮 id 取扩展 id", 'installButton-' in js)
    check("从详情页路径取 id", 'addons\\/detail\\/' in js and '[a-p]{32}' in js)
    check("插的是 data-sbx-dl 按钮", 'data-sbx-dl' in js)
    check("走 DOM 节点回传", '__sbx_store_q' in js)
    check("有 MutationObserver 跟随 SPA", 'MutationObserver' in js)
    check("有定时兜底扫描", 'setInterval(scan' in js)
    check("详情页不再走卡片扫描", 'idFromPath(location.pathname)) return' in js)
    check("按钮文案正确", '下载并导入' in js)
    check("括号配平", js.count("(") == js.count(")"), f"{js.count('(')} vs {js.count(')')}")
    check("花括号配平", js.count("{") == js.count("}"))


def test_porter_unchanged():
    """确认改本地化没破坏原有的 match pattern 逻辑"""
    check("match pattern 通配", porter.match_pattern_to_regex("*://*/*") == r"^(https?|file|ftp):\/\/.+$")
    check("matches 命中", porter.matches(["https://example.com/*"], "https://example.com/a"))
    check("matches 不命中", not porter.matches(["https://example.com/*"], "https://other.com/a"))


def main():
    print("=" * 60)
    test_ext_id()
    test_store_url()
    test_download_ok()
    test_download_zip_form()
    test_download_html()
    test_download_network_error()
    test_download_too_big()
    test_download_bad_id()
    test_localize()
    test_localize_missing_returns_fallback()
    test_import_uses_localized_name()
    test_inject_js_shape()
    test_porter_unchanged()
    print("=" * 60)
    print(f"RESULT {PASS}/{PASS + FAIL} passed, {FAIL} failed")
    if FAIL:
        print("FAILED:", FAILS)
    else:
        print("ALLPASS")


if __name__ == "__main__":
    main()
