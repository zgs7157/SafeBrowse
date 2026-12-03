# -*- coding: utf-8 -*-
"""生成「SafeBrowse 域名情报库」单页 HTML（数据内联，gzip+base64）。

用法： python tools\gen_domain_page.py
输出： dist\_web\domains.html
"""
import base64
import os
import struct
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SRC = os.path.join(ROOT, "android", "app", "src", "main", "assets", "domains.dat")
OUT_DIR = os.path.join(ROOT, "dist", "_web")
OUT = os.path.join(OUT_DIR, "domains.html")

packed = open(SRC, "rb").read()
b64 = base64.b64encode(packed).decode("ascii")

TEMPLATE = r"""<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1,viewport-fit=cover">
<title>SafeBrowse 域名情报库</title>
<style>
:root{
  --bg:#0B0E13; --card:#12161F; --card2:#171C26; --line:#232A38;
  --fg:#E8EEF7; --dim:#8A94A6; --pri:#2F6BFF;
  --adult:#F0526B; --gamble:#F5A524; --bad:#9B6BFF; --manual:#22C58B;
}
*{box-sizing:border-box;-webkit-tap-highlight-color:transparent}
html,body{margin:0;height:100%;background:var(--bg);color:var(--fg);
  font-family:-apple-system,BlinkMacSystemFont,"Segoe UI","PingFang SC","Microsoft YaHei",sans-serif}
body{display:flex;flex-direction:column;overflow:hidden}

header{position:sticky;top:0;z-index:10;background:rgba(11,14,19,.92);
  backdrop-filter:blur(12px);border-bottom:1px solid var(--line);
  padding:14px 16px 10px;flex:0 0 auto}
.brand{display:flex;align-items:center;gap:10px}
.mark{width:26px;height:26px;border-radius:8px;background:linear-gradient(135deg,#2F6BFF,#7A5CFF);
  display:flex;align-items:center;justify-content:center;font-size:14px;font-weight:700;color:#fff}
h1{font-size:16px;margin:0;font-weight:600;letter-spacing:.3px}
.sub{font-size:11px;color:var(--dim);margin-left:auto;font-variant-numeric:tabular-nums}

.searchbar{margin-top:10px;position:relative}
input[type=search]{width:100%;height:40px;border-radius:10px;border:1px solid var(--line);
  background:var(--card);color:var(--fg);padding:0 38px 0 36px;font-size:14px;outline:none}
input[type=search]:focus{border-color:var(--pri);box-shadow:0 0 0 3px rgba(47,107,255,.15)}
input[type=search]::-webkit-search-cancel-button{display:none}
.ico{position:absolute;left:12px;top:11px;width:18px;height:18px;opacity:.55}
.clear{position:absolute;right:8px;top:8px;width:24px;height:24px;border:0;border-radius:50%;
  background:#232A38;color:var(--dim);font-size:14px;line-height:1;cursor:pointer;display:none}

.chips{display:flex;gap:8px;overflow-x:auto;margin-top:10px;padding-bottom:2px;scrollbar-width:none}
.chips::-webkit-scrollbar{display:none}
.chip{flex:0 0 auto;height:28px;padding:0 12px;border-radius:999px;border:1px solid var(--line);
  background:var(--card);color:var(--dim);font-size:12px;display:flex;align-items:center;gap:6px;cursor:pointer}
.chip b{color:var(--fg);font-weight:600;font-variant-numeric:tabular-nums}
.chip.on{background:rgba(47,107,255,.16);border-color:rgba(47,107,255,.5);color:var(--fg)}
.dot{width:6px;height:6px;border-radius:50%}

.meta{display:flex;align-items:center;gap:8px;padding:8px 16px;font-size:11px;color:var(--dim);
  border-bottom:1px solid var(--line);background:var(--bg);flex:0 0 auto}
.meta strong{color:var(--fg);font-variant-numeric:tabular-nums;font-weight:600}

.list{flex:1 1 auto;overflow-y:auto;overscroll-behavior:contain;position:relative}
.spacer{position:relative;width:100%}
.rows{position:absolute;left:0;right:0;top:0}
.row{height:36px;display:flex;align-items:center;gap:8px;padding:0 16px;
  border-bottom:1px solid rgba(35,42,56,.55);cursor:pointer}
.row:active{background:var(--card2)}
.idx{width:52px;flex:0 0 auto;color:#5A6478;font-size:10px;font-variant-numeric:tabular-nums;text-align:right}
.dom{flex:1 1 auto;font-size:13px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;
  font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace}
.tag{flex:0 0 auto;font-size:10px;padding:2px 6px;border-radius:4px;background:#1D2432;color:var(--dim)}
.tag.adult{color:var(--adult);background:rgba(240,82,107,.12)}
.tag.gamble{color:var(--gamble);background:rgba(245,165,36,.12)}
.tag.bad{color:var(--bad);background:rgba(155,107,255,.12)}
.tag.manual{color:var(--manual);background:rgba(34,197,139,.12)}

.empty{padding:60px 24px;text-align:center;color:var(--dim);font-size:13px;line-height:1.9}
footer{flex:0 0 auto;padding:8px 16px calc(8px + env(safe-area-inset-bottom));font-size:10px;
  color:#5A6478;border-top:1px solid var(--line);display:flex;gap:10px;justify-content:space-between}

.loading{position:fixed;inset:0;background:var(--bg);display:flex;flex-direction:column;
  align-items:center;justify-content:center;gap:14px;z-index:99;transition:opacity .25s}
.loading.hide{opacity:0;pointer-events:none}
.spin{width:34px;height:34px;border-radius:50%;border:3px solid #232A38;border-top-color:var(--pri);
  animation:sp .8s linear infinite}
@keyframes sp{to{transform:rotate(360deg)}}
.lt{font-size:12px;color:var(--dim)}
.toast{position:fixed;left:50%;bottom:64px;transform:translateX(-50%) translateY(10px);
  background:#1D2432;border:1px solid var(--line);color:var(--fg);font-size:12px;
  padding:8px 14px;border-radius:999px;opacity:0;transition:.2s;z-index:120;pointer-events:none}
.toast.show{opacity:1;transform:translateX(-50%) translateY(0)}
</style>
</head>
<body>

<header>
  <div class="brand">
    <span class="mark">S</span>
    <h1><span>SafeBrowse 域名情报库</span></h1>
    <span class="sub" id="total">—</span>
  </div>
  <div class="searchbar">
    <svg class="ico" viewBox="0 0 24 24" fill="none" stroke="#8A94A6" stroke-width="2">
      <circle cx="11" cy="11" r="7"/><path d="M20 20l-3.5-3.5"/></svg>
    <input id="q" type="search" placeholder="搜索域名，如 adult、bet、.top" autocomplete="off" spellcheck="false">
    <button class="clear" id="clr">×</button>
  </div>
  <div class="chips" id="chips"></div>
</header>

<div class="meta">
  <span>匹配</span><strong id="hit">0</strong><span id="hitnote">条</span>
  <span style="margin-left:auto" id="ms"></span>
</div>

<div class="list" id="list">
  <div class="spacer" id="spacer"><div class="rows" id="rows"></div></div>
  <div class="empty" id="empty" style="display:none">没有匹配的域名<br>换个关键词或取消分类筛选</div>
</div>

<footer>
  <span id="snap">正在统计…</span>
  <span id="foot">点击任意行复制域名</span>
</footer>

<div class="loading" id="loading">
  <div class="spin"></div>
  <div class="lt" id="lt">正在解压域名索引…</div>
</div>
<div class="toast" id="toast">已复制</div>

<script id="db" type="text/plain">__DATA__</script>
<script>
(function(){
  var ROW = 36;
  var FLAGS = [
    {m:1, n:'色情', c:'adult'},
    {m:2, n:'赌博', c:'gamble'},
    {m:4, n:'钓鱼恶意', c:'bad'},
    {m:8, n:'黑名单', c:'manual'}
  ];
  var doms = [], flg = null, n = 0;
  var view = null, mask = 0, q = '';
  var list = document.getElementById('list');
  var spacer = document.getElementById('spacer');
  var rows = document.getElementById('rows');
  var empty = document.getElementById('empty');
  var hit = document.getElementById('hit');
  var msEl = document.getElementById('ms');

  function toast(t){
    var el = document.getElementById('toast');
    el.textContent = t; el.classList.add('show');
    clearTimeout(el._t); el._t = setTimeout(function(){ el.classList.remove('show'); }, 1200);
  }

  function decodeB64(s){
    var bin = atob(s), len = bin.length, out = new Uint8Array(len);
    for (var i = 0; i < len; i++) out[i] = bin.charCodeAt(i);
    return out;
  }

  async function load(){
    var b64 = document.getElementById('db').textContent.trim();
    var gz = decodeB64(b64);
    var raw;
    if (window.DecompressionStream) {
      var ds = new DecompressionStream('gzip');
      var st = new Blob([gz]).stream().pipeThrough(ds);
      raw = new Uint8Array(await new Response(st).arrayBuffer());
    } else {
      document.getElementById('lt').textContent = '浏览器不支持解压，请用新版 Chrome / Edge 打开';
      return;
    }
    var dv = new DataView(raw.buffer, raw.byteOffset, raw.byteLength);
    var magic = String.fromCharCode(raw[0], raw[1], raw[2], raw[3]);
    if (magic !== 'SBD1') throw new Error('bad magic');
    n = dv.getUint32(4, true);
    doms = new Array(n);
    flg = new Uint8Array(n);
    var off = 8, td = new TextDecoder();
    for (var i = 0; i < n; i++) {
      var f = raw[off];
      var ln = dv.getUint16(off + 1, true);
      off += 3;
      doms[i] = td.decode(raw.subarray(off, off + ln));
      flg[i] = f;
      off += ln;
    }
    document.getElementById('total').textContent = n.toLocaleString() + ' 条';
    document.getElementById('snap').textContent = '快照 ' + n.toLocaleString() + ' 条 · 每日同步上游';
    buildChips();
    apply();
    document.getElementById('loading').classList.add('hide');
  }

  function buildChips(){
    var box = document.getElementById('chips');
    var counts = {1:0,2:0,4:0,8:0};
    for (var i = 0; i < n; i++) for (var k in counts) if (flg[i] & k) counts[k]++;
    var html = '<div class="chip on" data-m="0"><span>全部</span><b>' + n.toLocaleString() + '</b></div>';
    FLAGS.forEach(function(f){
      html += '<div class="chip" data-m="' + f.m + '"><span class="dot" style="background:var(--' +
        f.c + ')"></span><span>' + f.n + '</span><b>' + counts[f.m].toLocaleString() + '</b></div>';
    });
    box.innerHTML = html;
    box.querySelectorAll('.chip').forEach(function(c){
      c.addEventListener('click', function(){
        box.querySelectorAll('.chip').forEach(function(x){ x.classList.remove('on'); });
        c.classList.add('on');
        mask = +c.getAttribute('data-m');
        apply();
        list.scrollTop = 0;
      });
    });
  }

  function apply(){
    var t0 = performance.now();
    if (!mask && !q) {
      view = null;
      hit.textContent = n.toLocaleString();
      document.getElementById('hitnote').textContent = '条 · 全部';
    } else {
      var out = [];
      for (var i = 0; i < n; i++) {
        if (mask && !(flg[i] & mask)) continue;
        if (q && doms[i].indexOf(q) < 0) continue;
        out.push(i);
      }
      view = out;
      hit.textContent = out.length.toLocaleString();
      document.getElementById('hitnote').textContent = '条';
    }
    var len = view ? view.length : n;
    spacer.style.height = (len * ROW) + 'px';
    empty.style.display = len ? 'none' : 'block';
    msEl.textContent = (performance.now() - t0).toFixed(0) + ' ms';
    render();
  }

  var lastStart = -1;
  function render(){
    var len = view ? view.length : n;
    var top = list.scrollTop;
    var start = Math.max(0, Math.floor(top / ROW) - 6);
    var count = Math.ceil(list.clientHeight / ROW) + 12;
    if (start > len) start = Math.max(0, len - count);
    rows.style.transform = 'translateY(' + (start * ROW) + 'px)';
    lastStart = start;
    var end = Math.min(len, start + count);
    var buf = [];
    for (var k = start; k < end; k++) {
      var i = view ? view[k] : k;
      var f = flg[i], tags = '';
      for (var j = 0; j < FLAGS.length; j++) {
        if (f & FLAGS[j].m) tags += '<span class="tag ' + FLAGS[j].c + '">' + FLAGS[j].n + '</span>';
      }
      buf.push('<div class="row" data-d="' + doms[i] + '"><span class="idx">' + (k + 1) +
        '</span><span class="dom">' + doms[i] + '</span>' + tags + '</div>');
    }
    rows.innerHTML = buf.join('');
  }

  list.addEventListener('scroll', render, {passive:true});
  window.addEventListener('resize', render);

  list.addEventListener('click', function(e){
    var r = e.target.closest('.row');
    if (!r) return;
    var d = r.getAttribute('data-d');
    var done = function(){ toast('已复制 ' + d); };
    if (navigator.clipboard && navigator.clipboard.writeText) {
      navigator.clipboard.writeText(d).then(done, function(){ toast(d); });
    } else {
      var ta = document.createElement('textarea');
      ta.value = d; document.body.appendChild(ta); ta.select();
      try { document.execCommand('copy'); done(); } catch(err) { toast(d); }
      document.body.removeChild(ta);
    }
  });

  var timer = null;
  var input = document.getElementById('q');
  var clr = document.getElementById('clr');
  input.addEventListener('input', function(){
    clr.style.display = input.value ? 'block' : 'none';
    clearTimeout(timer);
    timer = setTimeout(function(){
      q = input.value.trim().toLowerCase();
      apply();
      list.scrollTop = 0;
    }, 140);
  });
  clr.addEventListener('click', function(){
    input.value = ''; clr.style.display = 'none';
    q = ''; apply(); list.scrollTop = 0; input.focus();
  });

  load().catch(function(err){
    document.getElementById('lt').textContent = '数据加载失败：' + err.message;
  });
})();
</script>
</body>
</html>
"""

html = TEMPLATE.replace("__DATA__", b64)
os.makedirs(OUT_DIR, exist_ok=True)
with open(OUT, "w", encoding="utf-8", newline="\n") as f:
    f.write(html)

count = struct.unpack("<I", open(SRC, "rb").read()[0:0] or b"\x00\x00\x00\x00")[0]
print("packed bytes:", len(packed))
print("html bytes  :", len(html.encode("utf-8")))
print("输出:", OUT)
