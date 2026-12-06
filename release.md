## Lan2FA {{TAG}}

原生 Windows 11 双因素认证（2FA / MFA）桌面验证器，遵循 Fluent Design System 2，已内置 Windows App Runtime，下载后开箱即用。

### 下载与安装说明（Windows 10 19041+ / Windows 11 x64）

| 安装方式 | 文件名 | 说明 |
| --- | --- | --- |
| **Inno Setup 安装器（推荐）** | `Lan2FA-Setup-{{VERSION}}-x64.exe` | 已内置精简版 Windows App Runtime，离线开箱即用；支持无管理员权限安装，升级自动保留 `%LOCALAPPDATA%\Lan2FA` 本地加密库 |
| **MSIX 安装包（轻量商店版）** | `Lan2FA-{{VERSION}}-x64.msix` | 框架依赖极简包（约 1~2 MB），适合 Microsoft Store 或已安装 Windows App Runtime 2.4 的设备（侧载非商店签名包时需先信任附带的 `.cer` 证书） |
| **免安装便携版** | `Lan2FA-Portable-{{VERSION}}-x64.zip` | 内置精简运行库，解压后直接运行 `Lan2FA.exe` |

### 主要特性
- 原生 WinUI 3 + C++20，支持 Mica / Mica Alt / Acrylic 材质与深浅色实时切换
- 支持 TOTP (RFC 6238)、HOTP (RFC 4226)、Steam Guard（5 位）及 57 家官方深浅色高清 SVG 服务商图标
- 支持截屏框选 / 全屏扫码、摄像头扫码、Google 迁移码、图片拖拽、剪贴板与 `.lanp` AES-256-GCM 加密备份
- 可选 Windows Hello / 应用密码锁与防截屏保护，本地金库由 DPAPI 加密存储
- 独立「同步」页，支持官方云服务（`https://2fa.lanpinggai.top`）及自部署端到端加密云同步

> 文件完整性校验请核对附带的 `SHA256SUMS.txt`。
