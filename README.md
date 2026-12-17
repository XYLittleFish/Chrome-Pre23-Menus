# Chrome Pre23 Menus

[English](#english) | [简体中文](#简体中文)

<table>
  <tr>
    <th>Before (Chrome 158 Glow Up)</th>
    <th>After (App Menu)</th>
    <th>After (Context Menu)</th>
  </tr>
  <tr>
    <td valign="top"><img src="assets/before-glowup.png" alt="Before: Chrome 158 Glow Up" /></td>
    <td valign="top"><img src="assets/after-app-menu.png" alt="After: Pre-2023 App Menu" /></td>
    <td valign="top"><img src="assets/after-context-menu.png" alt="After: Pre-2023 Context Menu" /></td>
  </tr>
</table>

---

## English

Restores pre-2023 desktop menus in Windows x64 Google Chrome: sharp corners, compact row height, thin separators, no decorative icons, and classic rows for Chrome 158+ Glow Up (`#app-menu-glow-up`).

Single standalone `wtsapi32.dll` (zero PDB, no background service, browser main process only).

### Usage

1. Fully exit Chrome.
2. Download `chrome-pre23-menus-win-x64.zip` from [Releases](https://github.com/XYLittleFish/Chrome-Pre23-Menus/releases).
3. Copy `wtsapi32.dll` (and optional `chrome_pre23_menus.ini`) next to `chrome.exe` — **not** inside the version subfolder:
   ```text
   C:\Program Files\Google\Chrome\Application\
   ```
4. Launch Chrome.

To uninstall, exit Chrome and delete `wtsapi32.dll` (and `chrome_pre23_menus.ini`).

### Configuration (`chrome_pre23_menus.ini`, optional)

| Key | Default | Description |
| :--- | :--- | :--- |
| `itemVerticalMargin` | `4` | Item vertical padding in px (`-1..12`, stock `6`, `-1` = stock) |
| `menuCornerRadius` | `0` | Corner radius in px (`-1..16`, `0` = sharp, `-1` = stock) |
| `showOuterBorder` | `1` | 1 px outer border when `menuCornerRadius=0` |
| `separatorMaxHeight` | `3` | Max separator height in px (`-1..20`, stock `16–17`, `-1` = stock) |
| `stripDecorativeIcons` | `1` | Hide monochrome decorative icons (keeps favicons, folders, extensions, checkmarks) |
| `alignIconlessItemsLeft` | `1` | Left-align iconless items in mixed submenus |
| `simplifyGlowUpMenu` | `1` | Remove Chrome 158+ Glow Up headers, cards, and indents |
| `glowUpTopButtons` | `restore` | Top 3 buttons: `restore` / `remove` / `original` |
| `glowUpFooterBar` | `restore` | Bottom bar: `restore` / `original` |
| `enableLog` | `0` | Log to `chrome_pre23_menus.log` or `%TEMP%\chrome_pre23_menus.log` (`1` = on, `0` = off) |

### Build

Windows (MSVC):
```powershell
pwsh -ExecutionPolicy Bypass -File .\build.ps1 -Verify
```

Linux cross-compile (MinGW-w64):
```bash
sudo apt install g++-mingw-w64-x86-64-win32
make
```

Tested on Windows x64 Chrome `159.0.8154.59`. [MIT License](LICENSE).

---

## 简体中文

为 Windows 64 位 Google Chrome 恢复 2023 年之前的原生菜单风格：直角外框、紧凑行高、细分隔线、去掉无意义的装饰图标，并将 Chrome 158+ 新版三点菜单（`#app-menu-glow-up`）还原为经典列表。

单个 `wtsapi32.dll`，无需 PDB 符号，无需常驻后台，仅在浏览器主进程加载。

### 使用方法

1. 完全退出 Chrome。
2. 在 [Releases](https://github.com/XYLittleFish/Chrome-Pre23-Menus/releases) 下载 `chrome-pre23-menus-win-x64.zip`。
3. 将 `wtsapi32.dll`（及可选的 `chrome_pre23_menus.ini`）放到 `chrome.exe` 同级目录（**不要**放进版本号子文件夹）：
   ```text
   C:\Program Files\Google\Chrome\Application\
   ```
4. 启动 Chrome。

卸载：退出 Chrome 后删除 `wtsapi32.dll`（和 `chrome_pre23_menus.ini`）即可。

### 配置（`chrome_pre23_menus.ini`，可选）

| 键名 | 默认值 | 说明 |
| :--- | :--- | :--- |
| `itemVerticalMargin` | `4` | 菜单项上下边距 px（`-1..12`，原版 `6`，`-1` 保持原版） |
| `menuCornerRadius` | `0` | 外框圆角 px（`-1..16`，`0` 为直角，`-1` 保持原版） |
| `showOuterBorder` | `1` | 直角模式下显示 1 px 外框线 |
| `separatorMaxHeight` | `3` | 分隔线最大高度 px（`-1..20`，原版 `16~17`，`-1` 保持原版） |
| `stripDecorativeIcons` | `1` | 去除单色装饰图标（保留 Favicon、书签文件夹、扩展图标、勾选框） |
| `alignIconlessItemsLeft` | `1` | 混排子菜单中无图标项左对齐 |
| `simplifyGlowUpMenu` | `1` | 去除 Chrome 158+ Glow Up 大标题、卡片与缩进 |
| `glowUpTopButtons` | `restore` | 顶部三块大按钮：`restore` 还原 / `remove` 删除 / `original` 原版 |
| `glowUpFooterBar` | `restore` | 底部栏：`restore` 还原 / `original` 原版 |
| `enableLog` | `0` | 日志输出至同目录或 `%TEMP%\chrome_pre23_menus.log`（`1` 开启，`0` 关闭） |

### 编译

Windows（MSVC）：
```powershell
pwsh -ExecutionPolicy Bypass -File .\build.ps1 -Verify
```

Linux 交叉编译（MinGW-w64）：
```bash
sudo apt install g++-mingw-w64-x86-64-win32
make
```

已在 Windows x64 Chrome `159.0.8154.59` 验证。[MIT 协议](LICENSE)。
