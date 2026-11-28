# -*- coding: utf-8 -*-
"""生成 SafeBrowse 盾牌图标 app.ico（输出到项目 assets 目录）"""
import os
from PIL import Image, ImageDraw

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
OUT = os.path.join(ROOT, "assets", "app.ico")

SIZE = 256
img = Image.new("RGBA", (SIZE, SIZE), (0, 0, 0, 0))
d = ImageDraw.Draw(img)

# 盾牌外轮廓（深绿底）
shield = [(128, 18), (236, 52), (236, 142), (204, 200), (128, 240), (52, 200), (20, 142), (20, 52)]
d.polygon(shield, fill=(26, 116, 74, 255))

# 内层亮绿盾
shield2 = [(128, 34), (218, 62), (218, 138), (190, 190), (128, 224), (66, 190), (38, 138), (38, 62)]
d.polygon(shield2, fill=(46, 204, 113, 255))

# 白色对勾（安全/防护通过）
d.line([(62, 132), (108, 178), (194, 84)], fill=(255, 255, 255, 255), width=22,
       joint="curve")

# 保存多尺寸 ico
img.save(OUT,
         sizes=[(256, 256), (128, 128), (64, 64), (48, 48), (32, 32), (16, 16)])
print("icon saved:", OUT)
