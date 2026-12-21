# v2helper

轻量级 **v2rayN** 辅助工具，提供本地布隆过滤器 PAC 分流、TUN 模式自动退让、双模式实时域名流与物理网卡 UDP 防火墙规则管理。

> **项目定位说明**：本项目旨在补齐当前桌面端代理分流调试与防泄露的体验缺口。未来如果 **v2rayN 官方的 Web 控制台与规则调试能力成熟**，即可不再需要本工具。

## 核心功能

- **布隆过滤器本地 PAC**：直接离线解析 v2rayN 本地的 `geosite.dat`（如 `CN`、`APPLE-CN`），将 10 万+ 大陆域名压缩至 ~340 KB（远低于 Chromium 1 MB PAC 上限），0.01% 误判率，支持一键强制代理/直连并秒级生效。
- **TUN 模式自动联动**：监听系统网卡变化，开启 v2rayN TUN 时自动清空系统 PAC 退让，避免双重代理；关闭 TUN 后自动恢复 PAC。
- **双模式实时域名流**：
  - **PAC 模式**：实时追踪 `Vaccess_*.txt`，一键将误走代理的国内域名加入直连。
  - **TUN 模式**：自动切换追踪 `Verror_*.txt` 的嗅探路由日志，同时展示国内外域名与出站结果，方便给 v2rayN 调试路由规则。
- **物理网卡 UDP 防火墙防漏**：支持任意程序（Chrome、Edge、桌面客户端等），仅拦截所选**物理网卡**的出站 UDP（防 WebRTC / QUIC 泄露），不影响 TUN 虚拟网卡；规则统一带 `V2Helper_NoPhysUDP_` 前缀，可一键停用或删除。
- **零配置目录探测**：启动时自动探测运行中的 `v2rayN.exe` 所在目录，也支持在网页控制台一键修改并热重载。

## 目录结构

```text
v2helper/
├── src/        # C# (.NET 10 + WebView2) 正式版源码（推荐）
├── python/     # Python 托盘原型版（备用/轻量调试）
└── ui/         # 前后端共用的 Web 控制台界面
```

## 快速开始

### 方式一：C# 单文件版（推荐，Windows 10/11）

1. 从 [Releases](https://github.com/unfly93/v2helper/releases) 或 [Actions](https://github.com/unfly93/v2helper/actions) 下载 `v2helper-win-x64.zip` 并解压（确保 `v2helper.exe` 与 `ui/` 文件夹在同一目录）。
2. 双击运行 `v2helper.exe`，双击右下角系统托盘图标打开独立控制台窗口。

### 方式二：Python 原型版

需要 Python 3.10+ 环境（复用根目录的 `ui/index.html`）：

```powershell
pip install -r python/requirements.txt
# 无黑框后台托盘运行（也可直接双击 python/app.pyw）
pythonw python/app.pyw
```

## v2rayN 前置建议设置

1. **系统代理**：设为 `不改变系统代理`，将系统 PAC 控制权完全交给 `v2helper`。
2. **日志与嗅探**（用于 TUN 实时域名流）：在 v2rayN「参数设置 → Core 基础设置」中将日志等级设为 `info`，并在 TUN 设置中开启「流量探测 (Sniffing)」。
3. **安全退出**：关闭工具时请通过托盘右键或网页右上角「安全退出」，程序会自动清理 Windows 注册表中的 `AutoConfigURL` 残留。
