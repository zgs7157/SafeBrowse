# -*- coding: utf-8 -*-
"""
网络加载状态判定与文案（纯逻辑，UI 在 app.py，测试直接对这个模块断言）

判定规则：耗时超阈值 或 进度停滞超阈值，任一命中即提示（两者结合，误报更少）。
"""

STATE_IDLE = "idle"
STATE_LOADING = "loading"
STATE_SLOW = "slow"
STATE_STALLED = "stalled"
STATE_DONE = "done"

COLORS = {
    STATE_IDLE: "#2e9e63",
    STATE_LOADING: "#6b7280",
    STATE_SLOW: "#b8860b",
    STATE_STALLED: "#d03b3b",
    STATE_DONE: "#2e9e63",
}


def judge(elapsed, stalled_for, slow_seconds=None, stall_seconds=None):
    """加载中判定：返回 STATE_LOADING / STATE_SLOW / STATE_STALLED"""
    from browser import settings
    slow_s = settings.NET_SLOW_SECONDS if slow_seconds is None else slow_seconds
    stall_s = settings.NET_STALL_SECONDS if stall_seconds is None else stall_seconds
    # 刚起步的 2 秒内不判停滞，避免把 DNS/TLS 握手慢误报成卡死
    if elapsed >= 2.0 and stalled_for >= stall_s:
        return STATE_STALLED
    if elapsed >= slow_s:
        return STATE_SLOW
    return STATE_LOADING


def label_text(state, percent=0, elapsed=0.0, stalled_for=0.0):
    """状态条文案 + 颜色"""
    if state == STATE_LOADING:
        return f"加载中 {percent}% · {elapsed:.1f}s", COLORS[STATE_LOADING]
    if state == STATE_SLOW:
        return f"加载偏慢 {elapsed:.1f}s · 点击查看建议", COLORS[STATE_SLOW]
    if state == STATE_STALLED:
        return f"网络可能卡住 · {stalled_for:.1f}s 无进展", COLORS[STATE_STALLED]
    if state == STATE_DONE:
        return f"加载完成 {elapsed:.1f}s", COLORS[STATE_DONE]
    return "网络正常", COLORS[STATE_IDLE]


def need_hint(state):
    """是否需要给用户弹建议"""
    return state in (STATE_SLOW, STATE_STALLED)


def hint_text(state, elapsed=0.0, stalled_for=0.0):
    """返回 (标题, 正文, 建议列表)"""
    if state == STATE_STALLED:
        title = "网络可能卡住了"
        body = (f"本页已用 {elapsed:.1f} 秒，且连续 {stalled_for:.1f} 秒没有新的加载进展。"
                "通常是网络丢包、被限速，或站点资源节点临时不可用。")
    elif state == STATE_SLOW:
        title = "网络加载偏慢"
        body = (f"本页已加载 {elapsed:.1f} 秒，明显慢于正常水平。"
                "大站（B 站 / 抖音 / GitHub）资源多，弱网时更容易卡。")
    else:
        title = "网络状态正常"
        body = "当前页面加载速度正常，无需处理。"

    tips = [
        "临时切换到手机流量或热点，确认是不是当前宽带的问题",
        "测一下实时网速：点下方「测一下网速」打开测速网",
        "重新加载页面：有时是资源节点临时故障，重试即可恢复",
        "视频站（B 站 / 抖音）卡顿：设置 → 浏览控制 → 页面性能档位选「流畅优先」",
    ]
    return title, body, tips
