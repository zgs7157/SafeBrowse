# -*- coding: utf-8 -*-
"""
HTML5 视频兜底（v1.7.3）

背景：
    内置 QtWebEngine（官方 PySide6 wheel）编译时未编入 H.264/AAC 专有解码器，
    MSE、WebM/VP9、音频正常，但走 H.264 的 MP4 点播解不了。视频站探测不到
    可用解码器后，往往直接返回「不支持 HTML5 播放器」占位页或黑屏。

本模块做两件事（不改内核能力，只改善体验）：
    1. 注入脚本监听页面 <video>，一旦判定源不可解（error 3/4，或 mp4 源遇上
       H.264 不可解），在页面顶部插一条提示条，说明原因并给出「在系统浏览器
       打开」按钮；
    2. 按钮点击把当前页 URL 写进隐藏节点；原生侧定时 drain，读到后用系统
       默认浏览器打开当前页（沿用右键菜单的 QDesktopServices.openUrl）。

隐私边界：
    只在本机提示 / 拉起系统浏览器，不向任何远端上传页面地址或媒体信息。
"""

# ---------------------------------------------------------------- 注入脚本

INJECT_JS = r"""
(function () {
  if (window.__sbxVfReady) return;
  window.__sbxVfReady = true;

  // 探测内核是否支持 H.264（avc1）。canPlayType 返回空串 = 不支持。
  var probe = document.createElement('video');
  var H264_OK = probe.canPlayType('video/mp4; codecs="avc1.42E01E"') !== '';
  // 内核能解 H.264 时，本模块不介入。
  if (H264_OK) return;

  function fbNode() {
    var n = document.getElementById('__sbx_video_fb');
    if (!n) {
      n = document.createElement('div');
      n.id = '__sbx_video_fb';
      n.style.display = 'none';
      (document.body || document.documentElement).appendChild(n);
    }
    return n;
  }

  var BAR_ID = '__sbx_vf_bar';
  var shown = false;

  window.__sbxVfShowBar = function () {
    showBar();
  };

  function showBar() {
    if (shown) return;
    shown = true;
    var host = document.body || document.documentElement;
    var bar = document.createElement('div');
    bar.id = BAR_ID;
    bar.setAttribute('style',
      'position:fixed;top:0;left:0;right:0;z-index:999999;' +
      'display:flex;align-items:center;gap:12px;' +
      'padding:10px 16px;background:#1b2430;color:#e8eef5;' +
      'font:14px/1.5 "Microsoft YaHei UI",system-ui,sans-serif;' +
      'box-shadow:0 2px 10px rgba(0,0,0,.35);');
    var text = document.createElement('div');
    text.style.flex = '1';
    text.innerHTML =
      '<div style="font-weight:600;margin-bottom:2px;">视频无法在当前浏览器内核播放</div>' +
      '<div style="font-size:12px;color:#9fb2c4;">该视频点播采用 H.264 编码，内置内核未编入 H.264 解码器；可在系统浏览器打开观看。</div>';
    var btn = document.createElement('button');
    btn.textContent = '在系统浏览器打开';
    btn.setAttribute('style',
      'flex:none;border:0;border-radius:8px;padding:8px 14px;cursor:pointer;' +
      'background:#2ecc8b;color:#06281a;font-weight:600;font-size:13px;');
    btn.onmouseenter = function () { btn.style.background = '#37d997'; };
    btn.onmouseleave = function () { btn.style.background = '#2ecc8b'; };
    btn.onclick = function () {
      var n = fbNode();
      n.setAttribute('data-open', location.href || '');
    };
    bar.appendChild(text);
    bar.appendChild(btn);
    host.appendChild(bar);
  }

  function judge(media) {
    if (!media || !media.tagName || media.tagName.toLowerCase() !== 'video') return;
    // 只在明确解码/源错误时提示：3=DECODE，4=SRC_NOT_SUPPORTED。
    // 弱网 stalled / 刚加载不判失败，避免误报。
    var err = media.error;
    if (err && (err.code === 3 || err.code === 4)) showBar();
  }

  function watch(video) {
    if (!video || video.__sbxVfWatched) return;
    video.__sbxVfWatched = true;
    video.addEventListener('error', function () { judge(video); });
    judge(video);
  }

  function scanDom() {
    var v = document.querySelectorAll('video');
    for (var i = 0; i < v.length; i++) watch(v[i]);
  }
  scanDom();
  try {
    new MutationObserver(scanDom).observe(document.documentElement,
      { childList: true, subtree: true });
  } catch (e) {}
})();
"""

# 宿主读取外部打开请求（读完清空，避免重复拉起）
DRAIN_JS = (
    "(function(){"
    "var n=document.getElementById('__sbx_video_fb');"
    "var url='';"
    "if(n){url=n.getAttribute('data-open')||'';n.setAttribute('data-open','');}"
    "return url;"
    "})()"
)


def external_url(raw) -> str:
    """解析宿主读到的原始 URL，容错；空串表示无外部打开请求"""
    if not raw:
        return ""
    return str(raw).strip()
