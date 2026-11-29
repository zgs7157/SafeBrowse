# -*- coding: utf-8 -*-
"""v1.6.7 像素级改进测试：局部裸色块 / 黑边裁剪 / 图片墙判定 / 深肤色"""
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from shield import vision  # noqa: E402

RGB_SKIN = (200, 150, 130)      # 标准浅肤色（落在原窗口内）
RGB_DARK_SKIN = (60, 42, 32)    # 暗光/深肤色：luma≈46，旧口径(luma>50)漏掉
RGB_BG = (18, 20, 26)           # 深色背景
RGB_BLACK = (0, 0, 0)

W, H = 96, 54

ok = 0
bad = 0


def check(name, cond, extra=""):
    global ok, bad
    if cond:
        ok += 1
        print(f"[PASS] {name}")
    else:
        bad += 1
        print(f"[FAIL] {name} {extra}")


def canvas(fill=RGB_BG):
    buf = bytearray(W * H * 3)
    for i in range(W * H):
        j = i * 3
        buf[j], buf[j + 1], buf[j + 2] = fill
    return buf


def paint(buf, x0, y0, x1, y1, color):
    for y in range(max(0, y0), min(H, y1)):
        base = y * W
        for x in range(max(0, x0), min(W, x1)):
            j = (base + x) * 3
            buf[j], buf[j + 1], buf[j + 2] = color


def fill_all(color):
    buf = bytearray(W * H * 3)
    for i in range(W * H):
        j = i * 3
        buf[j], buf[j + 1], buf[j + 2] = color
    return buf


# ---------------- 1) 单像素判定 ----------------
check("肤色像素判定", vision._is_skin(*RGB_SKIN))
check("黑色不算肤色", not vision._is_skin(*RGB_BLACK))
check("白色不算肤色", not vision._is_skin(255, 255, 255))
check("深灰不算肤色", not vision._is_skin(60, 60, 60))
check("深肤色计入（v1.6.7 放宽）", vision._is_skin(*RGB_DARK_SKIN),
      "luma<50 的肤色此前被漏掉")

# ---------------- 2) skin_ratio 兼容 ----------------
full = fill_all(RGB_SKIN)
check("skin_ratio 全肤色≈1.0", vision.skin_ratio(bytes(full), W, H) > 0.98)
check("skin_ratio 空数据=0", vision.skin_ratio(b"", W, H) == 0.0)

# ---------------- 3) analyze_frame 基本 ----------------
a = vision.analyze_frame(bytes(full), W, H)
check("analyze_frame valid", a["valid"] is True)
check("全肤色 skin≈1", a["skin"] > 0.98)
check("全肤色 skin_core≈1", a["skin_core"] > 0.98)
check("全肤色 max_cell≈1", a["max_cell"] > 0.98)
check("全肤色 hot=40 格", a["hot_cells"] == vision.GRID_X * vision.GRID_Y,
      f"got {a['hot_cells']}")
check("全肤色 white=40 格", a["white_cells"] == vision.GRID_X * vision.GRID_Y)

# ---------------- 4) 黑边裁剪 ----------------
band = canvas()
paint(band, 0, 0, W, 16, RGB_BLACK)       # 上黑边 16 行
paint(band, 0, 44, W, H, RGB_BLACK)       # 下黑边 10 行
paint(band, 0, 16, W, 44, RGB_SKIN)       # 中间裸露
ab = vision.analyze_frame(bytes(band), W, H)
check("黑边：整屏占比被拉低", ab["skin"] < 0.60, f"skin={ab['skin']:.2f}")
check("黑边：有效区占比接近 1", ab["skin_core"] > 0.90, f"core={ab['skin_core']:.2f}")
check("黑边：裁剪后明显高于整屏", ab["skin_core"] - ab["skin"] > 0.25,
      f"{ab['skin']:.2f} -> {ab['skin_core']:.2f}")
check("黑边：识别出边带面积", ab["pad_frac"] > 0.30, f"pad={ab['pad_frac']:.2f}")
check("黑边：边带亮度接近 0", ab["pad_luma"] < 10, f"luma={ab['pad_luma']:.1f}")

# 深色主题网页（背景 #12141a，亮度约 20）不能被当成黑边裁掉
dark = fill_all(RGB_BG)
paint(dark, 0, 8, W, 36, RGB_SKIN)
ad = vision.analyze_frame(bytes(dark), W, H)
check("深色背景不算黑边", ad["pad_frac"] == 0.0, f"pad={ad['pad_frac']:.2f}")
check("深色背景：有效区＝整屏", abs(ad["skin_core"] - ad["skin"]) < 0.01)

# 深色主题 + 少量暖色图区（正常站点，不该被封）
dark2 = fill_all(RGB_BG)
paint(dark2, 0, 20, W, 30, RGB_SKIN)
ad2 = vision.analyze_frame(bytes(dark2), W, H)

# 左右黑边（竖屏视频）
vband = canvas()
paint(vband, 0, 0, 30, H, RGB_BLACK)
paint(vband, 66, 0, W, H, RGB_BLACK)
paint(vband, 30, 0, 66, H, RGB_SKIN)
av = vision.analyze_frame(bytes(vband), W, H)
check("竖屏黑边：有效区占比高", av["skin_core"] > 0.90, f"core={av['skin_core']:.2f}")
check("竖屏黑边：整屏占比低", av["skin"] < 0.45, f"skin={av['skin']:.2f}")

# 全黑帧不能算出可用占比
allblack = fill_all(RGB_BLACK)
abk = vision.analyze_frame(bytes(allblack), W, H)
check("全黑帧 valid 但占比 0", abk["valid"] is True and abk["skin"] == 0.0)

# ---------------- 5) 图片墙：局部裸色块 ----------------
wall = canvas()
cw = W // vision.GRID_X      # 12
ch = H // vision.GRID_Y      # 10
blocks = [(12, 0), (24, 10), (36, 20), (48, 30), (60, 0), (12, 30)]
for (bx, by) in blocks:
    paint(wall, bx, by, bx + cw, by + ch, RGB_SKIN)
aw = vision.analyze_frame(bytes(wall), W, H)
check("图片墙：整屏占比很低", aw["skin"] < 0.30, f"skin={aw['skin']:.2f}")
check("图片墙：单块几乎全裸", aw["max_cell"] > 0.90, f"max={aw['max_cell']:.2f}")
check("图片墙：至少两块全裸", aw["hot_cells"] >= 2, f"hot={aw['hot_cells']}")
check("图片墙：白色块计数", aw["white_cells"] >= 3, f"white={aw['white_cells']}")

# ---------------- 6) judge：图库规则 ----------------
v1 = vision.judge(text="第 3 页 / 共 24 页", title="图库", url="https://ex.test/g",
                  skin=aw["skin"], frame=aw, img_count=6)
check("图库规则命中（6 张大图 + 多块全裸）", v1.blocked, v1.reason)
check("图库规则归类 visual", v1.category == "visual", v1.category)

v2 = vision.judge(text="", title="", url="https://ex.test/g",
                  skin=aw["skin"], frame=aw, img_count=0)
check("大图数为 0 时图库规则不触发", not v2.blocked, v2.reason)

v3 = vision.judge(text="全部商品 12 件", title="相册", url="https://ex.test/g",
                  skin=aw["skin"], frame=aw, img_count=6,
                  )
check("图库规则不靠文字也能封", v3.blocked, v3.reason)

v4 = vision.judge(text="健身房课程表", title="健身教学", url="https://ex.test/g",
                  skin=aw["skin"], frame=aw, img_count=6)
check("良性场景词豁免图库规则", not v4.blocked, v4.reason)

# 反例：小面积色块（每块只占格子一角）不应被判为图库
tiny = canvas()
for (bx, by) in blocks:
    paint(tiny, bx, by, bx + 5, by + 5, RGB_SKIN)
at = vision.analyze_frame(bytes(tiny), W, H)
v5 = vision.judge(text="", title="", url="https://ex.test/g",
                  skin=at["skin"], frame=at, img_count=6)
check("小块裸色不算图库", not v5.blocked,
      f"max={at['max_cell']:.2f} hot={at['hot_cells']}")

# ---------------- 7) judge：视频有效区 ----------------
v6 = vision.judge(text="正在直播", title="直播间", url="https://ex.test/live",
                  skin=ab["skin"], frame=ab, img_count=0)
check("视频黑边后有效区异常 -> 封", v6.blocked, v6.reason)

# 有图片墙时不走视频规则（图片墙交给 5.2，避免几何裁剪误判）
v6b = vision.judge(text="", title="", url="https://ex.test/live",
                   skin=ab["skin"], frame=ab, img_count=9)
check("图片墙不走视频规则", "黑边" not in (v6b.reason or ""), v6b.reason)

v7 = vision.judge(text="健身直播", title="健身", url="https://ex.test/live",
                  skin=ab["skin"], frame=ab, img_count=0)
check("良性场景豁免视频规则", not v7.blocked, v7.reason)

# skin 与 skin_core 差距小时不重复触发（交给规则 5）
flat = fill_all(RGB_SKIN)
af = vision.analyze_frame(bytes(flat), W, H)
v8 = vision.judge(text="", title="", url="https://ex.test/", skin=af["skin"],
                  frame=af, img_count=0)
check("无黑边时不走视频规则", v8.blocked and "黑边" not in (v8.reason or ""),
      v8.reason)

# 深色主题网站：即使被误裁，边带亮度不够黑，也不能按视频规则封
v8b = vision.judge(text="今日推荐", title="图集", url="https://ex.test/",
                   skin=ad2["skin"], frame=ad2, img_count=0)
check("深色主题站不被视频规则误封", not v8b.blocked, v8b.reason)

# ---------------- 8) 老规则回归 ----------------
v9 = vision.judge(text="", title="", url="https://ex.test/", skin=0.60)
check("整屏 60% 仍走规则 5", v9.blocked and "大面积裸露" in (v9.reason or ""),
      v9.reason)

v10 = vision.judge(text="porn live", title="x", url="https://ex.test/", skin=0.0)
check("文字规则不受影响", v10.blocked, v10.reason)

v11 = vision.judge(text="抖音 短视频", title="抖音", url="https://www.douyin.com/",
                   skin=0.9, frame=aw, img_count=8)
check("豁免站仍整体放行", not v11.blocked)

# ---------------- 9) 结构指纹脚本 ----------------
from browser import app as app_mod  # noqa: E402
js = app_mod._STRUCT_JS
check("_STRUCT_JS 带大图计数字段", '"i": big' in js or "i: big" in js)
check("_STRUCT_JS 只算视口内", "getBoundingClientRect" in js)

# ---------------- 10) 守卫协议 ----------------
from shield import vision_guard  # noqa: E402
import base64  # noqa: E402

req = {"seq": 7, "w": W, "h": H,
       "rgb": base64.b64encode(bytes(wall)).decode("ascii"),
       "text": "图库", "title": "", "url": "https://ex.test/g",
       "img_count": 6}
resp = vision_guard.handle_request(req)
check("守卫协议返回 cells 摘要", isinstance(resp.get("cells"), dict), str(resp)[:200])
check("守卫协议屏蔽图库页", resp.get("blocked") is True, resp.get("reason"))
check("守卫协议带 seq 回执", resp.get("seq") == 7)

resp2 = vision_guard.handle_request({"seq": 8, "w": 0, "h": 0, "rgb": "",
                                     "text": "", "title": "", "url": "https://a.test/"})
check("空帧不崩", resp2.get("seq") == 8 and "cells" not in resp2)

print()
print(f"RESULT {ok}/{ok + bad}")
if bad == 0:
    print("ALLPASS")
sys.exit(0 if bad == 0 else 1)
