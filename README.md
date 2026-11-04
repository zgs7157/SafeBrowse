# SafeBrowse — 沙箱防护浏览器

一款自带**沙箱隔离 + 威胁拦截 + 下载检疫 + 应急熔断**的浏览器。
即使误入危险网站、电脑即将中病毒，防护也会**自动启动并阻断**，而不是等病毒发作后才反应。

- 开源仓库：<https://github.com/zgs7157/SafeBrowse>
- 项目位置：`D:\SafeBrowse`
- 运行环境：Windows + Python 3.14（本机 `C:\Python314`）
- 浏览器内核：Chromium（QtWebEngine / PySide6 6.11.2，自带多进程沙箱）

---

## 一、安装（推荐给其他人使用）

**安装程序位置：`D:\SafeBrowse\installer\`**
- `SafeBrowseSetup.exe` —— 安装程序（约 13 MB）
- `SafeBrowse\` —— 程序源文件（安装程序会把它复制到目标路径）

**安装步骤：**
1. 把整个 `installer\` 文件夹拷给需要的人（或直接在本机双击 `SafeBrowseSetup.exe`）；
2. 安装界面可**自定义安装路径**（默认 `%LOCALAPPDATA%\Programs\SafeBrowse`，无需管理员权限）；
3. 安装完成后自动在**桌面和开始菜单创建快捷方式**，双击即可启动；
4. 卸载：控制面板「程序和功能」里找到 SafeBrowse，或运行安装目录里的 `SafeBrowseSetup.exe --uninstall`，会删除程序、快捷方式与注册表项。

命令行选项：`SafeBrowseSetup.exe --install-to <路径>`（静默安装）、`--uninstall`（静默卸载）。

---

## 二、快速开始

**方式 1（推荐）：打包版 exe，无黑框、内置 Python 环境**
1. 双击 `D:\SafeBrowse\dist\SafeBrowse\SafeBrowse.exe`（根目录 `start.bat` 会自动优先启动 exe）；
2. Python 与 Chromium 运行环境已全部打进 exe，无需安装任何依赖；
3. **启动时不再弹出黑色控制台窗口**（windowed 打包，看门狗也以无窗口模式运行）；
4. 规则文件在 exe 同目录 `data\`（blocklist.txt / trusted.txt），改完点工具栏「⟳规则」生效；
5. 引擎自检：命令行 `SafeBrowse.exe --selftest`，结果写入 exe 同目录 `logs\selftest.txt`。

**方式 2：源码运行（开发/调试用）**
双击 `D:\SafeBrowse\start.bat`（源码模式）或
```bat
"C:\Python314\python.exe" D:\SafeBrowse\main.py
```

**方式 2：源码运行（开发/调试用）**
双击 `D:\SafeBrowse\start.bat`（源码模式）或
```bat
"C:\Python314\python.exe" D:\SafeBrowse\main.py
```

启动后会自动完成两件事：
1. 打开 SafeBrowse 浏览器窗口；
2. 通过 Windows 计划任务启动一个**独立的看门狗进程**（与浏览器进程树完全分离），
   即使用户误入恶意站点导致浏览器进程被整树攻破/强杀，看门狗也能存活并执行应急熔断。

浏览器关闭后，看门狗检测到正常退出标记会自动退出并清理计划任务，无残留。

---

## 二、防护架构（三层）

### 第 1 层：内核沙箱（Chromium 原生）
- 每个标签页/渲染进程独立、低权限隔离，网页代码无法直接接触系统；
- 独立浏览器配置目录 `profile\`（Cookie 不持久化，浏览不留痕）；
- 启动时注入加固参数：禁用插件/PDF 插件、禁用同步与后台联网。

### 第 2 层：威胁检测引擎（导航前实时拦截）
每次导航（含子框架、新窗口、地址栏输入）在发起前都会经过本地检测：

| 检测项 | 说明 |
|---|---|
| 恶意域名黑名单 | `data\blocklist.txt`，命中即拦截（含子域） |
| IP 直连 | 目标为 IP 地址而非域名，钓鱼/僵尸网络高频特征 |
| punycode 伪装 | `xn--` 国际化域名编码，视觉仿冒 |
| @ 伪装 | URL 中 `@` 前内容与实际主机不符 |
| 品牌仿冒 | 域名含 bank / paypal / alipay / steam 等品牌词但非官方域 |
| 数字替换仿冒 | paypa1、goog1e 等 |
| 高风险顶级域 | `.zip/.xyz/.top` 等配合诈骗词命中才拦截 |
| 登录页无 HTTPS | 账户/登录相关页面未加密 |
| 短链接 | 目标被隐藏，提示可疑 |

拦截结果分三级：**安全（绿） / 可疑（黄，状态栏提示） / 危险（红，整页警告并阻止访问）**。
警告页提供「仍然访问（风险自担）」入口（可在 `browser\settings.py` 关闭）。

### 第 3 层：下载检疫 + 应急熔断
- **下载检疫**：所有下载先进 `quarantine\` 隔离区，静态扫描（文件头、脚本特征、熵值、扩展名伪装），
  可疑文件自动加 `.blocked` 后缀并设为只读，安全文件才放行到 `downloads\`；
  可执行/脚本类（exe/scr/vbs/ps1 等）默认直接阻止。
- **应急熔断（看门狗）**：独立进程每秒监控浏览器心跳与隔离区。
  当浏览器异常崩溃/被攻破/心跳超时（默认 15 秒）时自动执行：
  封锁隔离区全部威胁文件 → 终止浏览器进程树 → 清理浏览器临时缓存 → 写入事件记录。

---

## 三、防护自测

打开浏览器起始页，点击「防护自测」区链接即可验证（均为本地拦截，不会真正访问目标）：

- 黑名单拦截：`http://malware.testing.google.test/`（Google 官方恶意测试域名）
- 仿冒品牌拦截：`http://secure-bank-login.xyz/`
- IP 直连拦截：`http://61.135.169.125/`

命令行自测（无 GUI，验证检测引擎）：
```bat
"C:\Python314\python.exe" D:\SafeBrowse\tests\selftest.py
```

---

## 四、自定义黑名单 / 白名单

- **图形界面方式（推荐）**：点击浏览器工具栏「⚙设置」，在「黑名单」「白名单」页
  直接增删域名，「防护参数」页调整拦截阈值与开关；保存后立即生效并持久化
  （写入 `data\config.json`，重启后保持）。
- 手动编辑：恶意域名黑名单 `data\blocklist.txt`，每行一个域名（`#` 为注释），
  命中该域名及其任意子域。改完点工具栏「⟳规则」或「⚙设置」保存即可生效，无需重启。
- 可信白名单：`data\trusted.txt`，命中跳过仿冒类启发式检查，减少误报。
- 灵敏度 / 开关：`browser\settings.py` 中 `SENSITIVITY`、`ENABLE_*`、`ALLOW_FORCE_VISIT` 等
  （也可在「⚙设置 → 防护参数」里改，效果相同）。

---

## 五、日志与事件记录

| 位置 | 内容 |
|---|---|
| `logs\incidents\blocked.log.jsonl` | 每次被拦截的访问（时间/URL/域名/原因/评分） |
| `logs\incidents\quarantine.log.jsonl` | 下载检疫记录（判定/文件/SHA-256） |
| `logs\incidents\incident_*.json` | 应急熔断事件（浏览器异常时生成） |
| `logs\watchdog.log` | 看门狗运行轨迹 |

---

## 六、常见问题

### 窗口黑屏 / 空白怎么办？
SafeBrowse 默认**自动渲染模式**：本地会话自动开启硬件加速（动画/滚动更流畅），
远程桌面、ToDesk 等远程会话自动回退软件渲染（避免 GPU 合成失败导致黑屏）。
若特殊环境下自动判断不准确，可修改 `browser\settings.py` 中 `ENABLE_GPU`：
`None`=自动（默认）、`True`=强制硬件加速、`False`=强制软件渲染。

---

## 七、防护边界（请务必了解）

1. 检测基于**本地黑名单 + 启发式规则**，不联网查云端病毒库，对新出现的高级攻击存在漏报可能；
   请保持定期更新 `blocklist.txt`，或将关键业务站点加入白名单以平衡误报。
2. 内核沙箱大幅降低网页攻击面，但**不等于免疫**；下载检疫是静态扫描，
   无法替代专业杀毒软件。建议与杀毒软件（如 Windows Defender）配合使用。
3. 本工具定位是"上网防护 + 应急处置"，**不是**对已感染系统的查杀工具；
   若系统已被攻破，请先离线查杀。
4. 看门狗依赖 Windows 计划任务服务；若被禁用或权限不足，将退化为树内监控（基础防护仍有效）。

---

## 九、目录结构

```
D:\SafeBrowse\
├── main.py              启动入口（自动拉起看门狗 + 打开浏览器；含 --watchdog / --selftest 模式）
├── start.bat            双击启动脚本（优先启动打包 exe）
├── browser\             浏览器主程序（app/settings/ui）
├── shield\              防护引擎（detector/rules/quarantine/watchdog）
├── data\                黑名单与白名单
├── logs\                日志与事件记录（自动生成）
├── quarantine\          下载隔离区（自动生成）
├── downloads\           检疫放行目录（自动生成）
├── profile\             浏览器独立配置（自动生成）
├── tests\               检测引擎自测脚本
└── dist\SafeBrowse\     打包产物（SafeBrowse.exe + 内置 Python/Chromium 环境）
```

---

## 十、重新打包为 exe

```bat
cd /D D:\SafeBrowse
"C:\Python314\python.exe" -m PyInstaller --noconfirm --clean --name SafeBrowse --windowed --onedir main.py
xcopy /E /I /Y data dist\SafeBrowse\data
```

- `--windowed`：无控制台黑框；`--onedir`：目录模式，保证 QtWebEngine 沙箱进程与主程序同目录可正常启动；
- 打包后把 `data\` 复制到 exe 同目录（规则文件须在 exe 旁，便于修改热加载）。

---

## 十一、依赖

- Python 3.13+（本机使用 `C:\Python314\python.exe`）
- PySide6（含 QtWebEngine），已安装：`pip install PySide6`
