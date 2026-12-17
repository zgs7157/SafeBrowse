# -*- coding: utf-8 -*-
"""
UI 模板：起始页与威胁警告页（内嵌 HTML）
"""
import html as _html
import re

_SHIELD_SVG = (
    '<svg viewBox="0 0 100 120" width="120" height="144">'
    '<path d="M50 4 L92 18 V54 C92 82 74 104 50 116 C26 104 8 82 8 54 V18 Z" '
    'fill="none" stroke="currentColor" stroke-width="7" stroke-linejoin="round"/>'
    '<path d="M50 4 L92 18 V54 C92 82 74 104 50 116 C26 104 8 82 8 54 V18 Z" '
    'fill="currentColor" opacity="0.14"/>'
    '<circle cx="50" cy="52" r="17" fill="none" stroke="currentColor" stroke-width="6"/>'
    '<path d="M41 52 L47 58 L60 44" fill="none" stroke="currentColor" stroke-width="7" '
    'stroke-linecap="round" stroke-linejoin="round"/></svg>'
)


_SEARCH_NAMES = {
    "bing.com": "必应", "baidu.com": "百度", "google.com": "Google",
}


def start_page_html(search_url: str = "https://www.bing.com/search?q={q}") -> str:
    """起始页（search_url 为搜索模板，{q} 处替换关键词；不含 {q} 则不显示搜索框）"""
    links = [
        ("百度", "https://www.baidu.com"),
        ("必应", "https://www.bing.com"),
        ("GitHub", "https://github.com"),
        ("B站", "https://www.bilibili.com"),
        ("知乎", "https://www.zhihu.com"),
        ("豆包", "https://www.doubao.com"),
    ]
    link_html = "".join(
        f'<a class="chip" href="{_html.escape(u)}">{_html.escape(t)}</a>' for t, u in links
    )

    # 本机功能入口（不动网，交给应用自己处理 safe-browse:// 伪协议）
    # 图标用内联 SVG，不用 emoji：猴子是油猴的品牌吉祥物，摆在自家浏览器里容易被误认
    _script_icon = (
        '<svg viewBox="0 0 24 24" width="15" height="15" fill="none" stroke="currentColor" '
        'stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round">'
        '<path d="M7 3h7l4 4v14H7z"/><path d="M14 3v4h4"/>'
        '<path d="M10.6 12.4 8.8 14l1.8 1.6"/><path d="M13.4 12.4 15.2 14l-1.8 1.6"/></svg>'
    )
    _ext_icon = (
        '<svg viewBox="0 0 24 24" width="15" height="15" fill="none" stroke="currentColor" '
        'stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round">'
        '<rect x="3.5" y="3.5" width="7" height="7" rx="1.6"/>'
        '<rect x="13.5" y="3.5" width="7" height="7" rx="1.6"/>'
        '<rect x="3.5" y="13.5" width="7" height="7" rx="1.6"/>'
        '<rect x="13.5" y="13.5" width="7" height="7" rx="1.6"/></svg>'
    )
    local_html = (
        '<a class="chip local" href="safe-browse://userscripts/">'
        + _script_icon + '<span>用户脚本</span></a>'
        '<a class="chip local" href="safe-browse://extensions/">'
        + _ext_icon + '<span>扩展库</span></a>'
    )

    # 防护自测链接（黑名单拦截 / 启发式拦截）
    test_links = [
        ("黑名单拦截测试（Google 官方恶意测试域）", "http://malware.testing.google.test/"),
        ("仿冒品牌拦截测试（.xyz 高风险域）", "http://secure-bank-login.xyz/"),
        ("IP 直连拦截测试", "http://61.135.169.125/"),
    ]
    test_html = "".join(
        f'<li><a href="{_html.escape(u)}">{_html.escape(t)}</a></li>' for t, u in test_links
    )

    # 搜索框：模板拆成 action + 参数名（必应/Google 用 q，百度用 wd）
    search_html = ""
    if "{q}" in search_url:
        before = search_url.split("{q}")[0]
        action, param = before, "q"
        m = re.search(r"[?&]([A-Za-z0-9_]+)=$", before)
        if m:
            param = m.group(1)
            action = before[:m.start()].rstrip("?&")
        engine = "自定义引擎"
        for domain, name in _SEARCH_NAMES.items():
            if domain in action:
                engine = name
                break
        search_html = (
            '<form class="search" action="' + _html.escape(action) + '" method="get">'
            '<input type="search" name="' + _html.escape(param)
            + '" placeholder="输入关键词，使用' + _html.escape(engine) + '搜索" autofocus>'
            '<button type="submit">搜索</button></form>'
        )

    return f"""<!DOCTYPE html>
<html lang="zh-CN"><head><meta charset="utf-8">
<title>SafeBrowse 起始页</title>
<style>
  body {{ margin:0; min-height:100vh; background:#0f1420; color:#e8edf7;
        font-family:"Microsoft YaHei","Segoe UI",sans-serif;
        display:flex; align-items:center; justify-content:center; }}
  .wrap {{ max-width:640px; padding:40px 24px; text-align:center; }}
  .shield {{ color:#3ddc97; }}
  h1 {{ font-size:34px; margin:18px 0 8px; letter-spacing:2px; }}
  h1 b {{ color:#3ddc97; }}
  p.sub {{ color:#8fa0b8; margin:0 0 22px; font-size:14px; }}
  .search {{ display:flex; gap:8px; margin:0 0 26px; }}
  .search input {{ flex:1; min-width:0; background:#141b2a; border:1px solid #2a3550;
                  border-radius:22px; padding:11px 18px; color:#e8edf7; font-size:14px; outline:none; }}
  .search input:focus {{ border-color:#3ddc97; }}
  .search button {{ background:#3ddc97; color:#0b0f16; border:0; border-radius:22px;
                   padding:11px 22px; font-size:14px; font-weight:600; cursor:pointer; }}
  .search button:hover {{ background:#35c988; }}
  .chips {{ display:flex; flex-wrap:wrap; gap:10px; justify-content:center; margin-bottom:30px; }}
  .chip {{ color:#e8edf7; text-decoration:none; background:#1b2334; padding:9px 20px;
          border-radius:20px; font-size:14px; border:1px solid #2a3550;
          display:inline-flex; align-items:center; gap:6px; }}
  .chip svg {{ display:block; }}
  .chip:hover {{ background:#25304a; border-color:#3ddc97; }}
  .chip.local {{ border-color:#2f5d4a; color:#9fe3c3; }}
  .chip.local:hover {{ background:#1d3a2e; border-color:#3ddc97; }}
  .localtitle {{ font-size:12px; color:#5f6f8a; margin:-18px 0 10px; letter-spacing:1px; }}
  .chips.local {{ margin-bottom:30px; }}
  .test {{ text-align:left; background:#141b2a; border:1px solid #2a3550; border-radius:10px;
          padding:14px 18px; font-size:13px; color:#8fa0b8; }}
  .test h3 {{ margin:0 0 8px; color:#f0b35e; font-size:14px; }}
  .test li {{ margin:4px 0; }}
  .test a {{ color:#e8edf7; }}
  .tip {{ margin-top:16px; font-size:12px; color:#5f6f8a; }}
</style></head>
<body><div class="wrap">
  <div class="shield">{_SHIELD_SVG}</div>
  <h1>Safe<b>Browse</b></h1>
  <p class="sub">沙箱隔离 · 威胁拦截 · 下载检疫 · 应急熔断</p>
  {search_html}
  <div class="chips">{link_html}</div>
  <div class="localtitle">本机功能</div>
  <div class="chips local">{local_html}</div>
  <div class="test">
    <h3>防护自测（点击验证拦截，不会真正访问目标）</h3>
    <ul>{test_html}</ul>
  </div>
  <div class="tip">所有下载先进入隔离区扫描；看门狗实时监控浏览器进程，异常时自动熔断。</div>
</div></body></html>"""


def banned_page_html(url: str, domain: str, reason: str, hits=None,
                     skin: float = 0.0, stamp: str = "",
                     kind: str = "live") -> str:
    """内容管控封禁页（与威胁警告页不同：没有"仍然访问"，不给绕过的口子）

    kind: live（直播画面命中） / adult（色情域名库） / gamble（赌博域名库）
    """
    safe_url = _html.escape(url or "")
    safe_domain = _html.escape(domain or "")
    safe_reason = _html.escape(reason or "")
    hit_text = _html.escape("、".join(list(hits or [])[:8]) or "—")
    skin_text = f"{skin:.0%}" if skin else "—"
    if kind == "adult":
        sub = "命中色情站点域名库，不做「仍然访问」放行"
        action = "该域名属于色情站点封杀名单，只有加入白名单才能放行"
        tip = ("名单来自公开的成人站点台账（定时整表更新），域名一出现就拦，"
               "页面根本不会加载。<br>若属于误封，请把站点加入白名单。")
        extra = ""
    elif kind == "gamble":
        sub = "命中赌博站点域名库，不做「仍然访问」放行"
        action = "该域名属于赌博站点封杀名单，只有加入白名单才能放行"
        tip = ("赌博域名库随程序内置，命中即封，页面根本不会加载。<br>"
               "若属于误封，请把站点加入白名单。")
        extra = ""
    elif kind == "dns":
        sub = "DNS 核验命中，不做「仍然访问」放行"
        action = "该域名解析到已封杀站点用过的 IP，按换皮域名处理"
        tip = ("色情/赌博站群常靠换域名续命，但服务器 IP 换得没那么勤。<br>"
               "这里把「同 IP」当作证据：解析结果与已封杀站点重合即封，且该域名一并拉黑。")
        extra = ""
    elif kind == "blob":
        sub = "blob: 内存文档承载违规内容，不做「仍然访问」放行"
        action = "页面没有独立域名可查，按内容证据封杀"
        tip = ("blob: 是浏览器内存里拼出来的页面，域名库和黑名单在这种页面上天然失效。<br>"
               "所以这类页面一律按画面与文字判定，命中即封；承载它的站点域名也已拉黑。")
        extra = ""
    else:
        sub = "命中直播内容管控规则，不做「仍然访问」放行"
        action = "域名已在永久封杀名单（data\\live_ban.txt），重启后依然拦截"
        tip = ("判定由独立守卫进程完成（每 2 秒抽查一次画面与页面文字）。<br>"
               "若属于误封，可在 设置 → 内容管控 调整豁免词，或把站点加入白名单。")
        extra = (f'    <div><span class="k">命中特征：</span>'
                 f'<span class="hits">{hit_text}</span></div>\n'
                 f'    <div><span class="k">画面裸露占比：</span>{skin_text}</div>\n')
    return f"""<!DOCTYPE html>
<html lang="zh-CN"><head><meta charset="utf-8">
<title>已封杀 - SafeBrowse</title>
<style>
  body {{ margin:0; min-height:100vh; background:#160b0e; color:#f6e9ec;
        font-family:"Microsoft YaHei","Segoe UI",sans-serif;
        display:flex; align-items:center; justify-content:center; }}
  .wrap {{ max-width:620px; padding:36px 24px; text-align:center; }}
  .shield {{ color:#ff4d4d; }}
  .badge {{ display:inline-block; background:#ff4d4d; color:#160b0e; font-weight:800;
           padding:5px 16px; border-radius:14px; font-size:13px; letter-spacing:2px; }}
  h1 {{ font-size:27px; margin:16px 0 6px; letter-spacing:1px; }}
  .sub {{ color:#c98f99; font-size:13px; margin-bottom:18px; }}
  .domain {{ color:#ff9b9b; word-break:break-all; font-size:17px; margin:8px 0 18px; }}
  .box {{ background:#241216; border:1px solid #5a222b; border-radius:12px;
         padding:16px 20px; text-align:left; font-size:14px; margin-bottom:20px; }}
  .box div {{ margin:7px 0; line-height:1.5; }}
  .k {{ color:#ffb3b3; }}
  .hits {{ color:#ffd9a0; word-break:break-all; }}
  .btns {{ display:flex; gap:12px; justify-content:center; }}
  .btn {{ text-decoration:none; padding:10px 24px; border-radius:8px; font-size:14px;
         color:#160b0e; background:#ff4d4d; font-weight:700; border:1px solid #ff4d4d; }}
  .tip {{ margin-top:16px; font-size:12px; color:#8f6f78; line-height:1.6; }}
</style></head>
<body><div class="wrap">
  <div class="shield">{_SHIELD_SVG}</div>
  <div class="badge">已封杀</div>
  <h1>该站点已被 SafeBrowse 永久封杀</h1>
  <p class="sub">{sub}</p>
  <div class="domain">{safe_domain}</div>
  <div class="box">
    <div><span class="k">判定原因：</span>{safe_reason}</div>
{extra}    <div><span class="k">原始地址：</span>{safe_url}</div>
    <div><span class="k">处置：</span>{action}</div>
  </div>
  <div class="btns">
    <a class="btn" href="about:blank">返回安全页</a>
  </div>
  <div class="tip">{tip}</div>
</div></body></html>"""


def warning_page_html(url: str, domain: str, reason: str, category: str,
                      score: int, level_label: str) -> str:
    """威胁警告页。url 用于"仍然访问"按钮。"""
    safe_url = _html.escape(url)
    safe_domain = _html.escape(domain or "")
    safe_reason = _html.escape(reason)
    safe_cat = _html.escape(category)
    force_href = _html.escape(url + "#__safebrowse_force__")
    return f"""<!DOCTYPE html>
<html lang="zh-CN"><head><meta charset="utf-8">
<title>已拦截 - SafeBrowse</title>
<style>
  body {{ margin:0; min-height:100vh; background:#1a0f12; color:#f3e9ec;
        font-family:"Microsoft YaHei","Segoe UI",sans-serif;
        display:flex; align-items:center; justify-content:center; }}
  .wrap {{ max-width:600px; padding:36px 24px; text-align:center; }}
  .shield {{ color:#ff5a5a; }}
  .badge {{ display:inline-block; background:#ff5a5a; color:#1a0f12; font-weight:700;
           padding:4px 14px; border-radius:14px; font-size:13px; letter-spacing:1px; }}
  h1 {{ font-size:26px; margin:16px 0 6px; }}
  .domain {{ color:#ff8a8a; word-break:break-all; font-size:16px; margin:8px 0 20px; }}
  .box {{ background:#241318; border:1px solid #4a2430; border-radius:12px; padding:16px 20px;
         text-align:left; font-size:14px; margin-bottom:22px; }}
  .box div {{ margin:6px 0; }}
  .k {{ color:#ffb3b3; }}
  .btns {{ display:flex; gap:12px; justify-content:center; }}
  .btn {{ text-decoration:none; padding:10px 22px; border-radius:8px; font-size:14px;
         border:1px solid; }}
  .back {{ color:#f3e9ec; border-color:#5a3540; background:#2a1820; }}
  .force {{ color:#1a0f12; background:#ff5a5a; border-color:#ff5a5a; font-weight:600; }}
  .tip {{ margin-top:16px; font-size:12px; color:#8f6f78; }}
</style></head>
<body><div class="wrap">
  <div class="shield">{_SHIELD_SVG}</div>
  <div class="badge">{level_label}</div>
  <h1>访问已被 SafeBrowse 拦截</h1>
  <div class="domain">{safe_domain}</div>
  <div class="box">
    <div><span class="k">原因：</span>{safe_reason}</div>
    <div><span class="k">分类：</span>{safe_cat}（风险评分 {score}）</div>
    <div><span class="k">地址：</span>{safe_url}</div>
  </div>
  <div class="btns">
    <a class="btn back" href="javascript:history.back()">返回上一页</a>
    <a class="btn force" href="{force_href}">仍然访问（风险自担）</a>
  </div>
  <div class="tip">本页面由本地防护引擎生成，未加载任何远程内容。</div>
</div></body></html>"""
