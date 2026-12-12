# -*- mode: python ; coding: utf-8 -*-
import os

import pythonnet
from PyInstaller.utils.hooks import collect_dynamic_libs

PN_DIR = os.path.dirname(os.path.abspath(pythonnet.__file__))
WV_DIR = os.path.join(os.path.abspath('.'), 'vendor', 'webview2')

# WebView2 托管程序集 + 原生加载器：必须保持目录结构，运行时按同路径查找
wv_files = ([(os.path.join(WV_DIR, f), 'vendor/webview2')
             for f in os.listdir(WV_DIR)] if os.path.isdir(WV_DIR) else [])

a = Analysis(
    ['main.py'],
    pathex=[],
    binaries=collect_dynamic_libs('clr_loader'),
    datas=[('assets/app.ico', 'assets')] + wv_files + [
        (os.path.join(PN_DIR, 'runtime', 'Python.Runtime.dll'), 'pythonnet/runtime'),
        (os.path.join(PN_DIR, 'runtime', 'Python.Runtime.deps.json'), 'pythonnet/runtime'),
    ],
    hiddenimports=['clr', 'pythonnet', 'pythonnet.runtime', 'clr_loader',
                   'clr_loader.ffi', 'clr_loader.util'],
    hookspath=[os.path.join(PN_DIR, '_pyinstaller')],
    hooksconfig={},
    runtime_hooks=[],
    excludes=[],
    noarchive=False,
    optimize=0,
)
pyz = PYZ(a.pure)

exe = EXE(
    pyz,
    a.scripts,
    [],
    exclude_binaries=True,
    name='SafeBrowse',
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=True,
    console=False,
    disable_windowed_traceback=False,
    argv_emulation=False,
    target_arch=None,
    codesign_identity=None,
    entitlements_file=None,
    icon='D:/SafeBrowse/assets/app.ico',
)
coll = COLLECT(
    exe,
    a.binaries,
    a.datas,
    strip=False,
    upx=True,
    upx_exclude=[],
    name='SafeBrowse',
)