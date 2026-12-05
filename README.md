<p align="center">
  <img src="Lan2FA/Assets/logo.svg" width="96" height="96" alt="Lan2FA Logo" />
</p>

<h1 align="center">Lan2FA</h1>

<p align="center">
  原生 Windows 11 双因素认证（2FA / MFA）桌面验证器 · WinUI 3 + C++20 (C++/WinRT) · Fluent Design System 2
</p>

---

## 核心特性

### 原生 Windows 11 Fluent Design System 2
- **材质与主题**：支持 **Mica / Mica Alt / Desktop Acrylic** 背景材质与 **跟随系统 / 浅色 / 深色** 主题实时切换（同步 DWM 深色标题栏与弹窗主题）。
- **丝滑 GPU 合成动效**：基于 Composition API 的 Fluent Decelerate 页面切换、弹窗与悬停动效，自动遵循系统「动画效果」开关。
- **57 家主流服务商高清 SVG 图标**：内置经核实支持 2FA 的 57 家官方矢量 SVG 图标，并提供夜间深色模式专属变体与半透明玻璃底衬；同时支持自定义本地图片与远程域名 Favicon 缓存。
- **简洁统一的排印与倒计时**：系统无衬线字体配合等宽数字对齐（Tabular Numerals），平滑圆形倒计时环（剩余 ≤7 秒琥珀提醒、≤3 秒红色预警，剩余 ≤5 秒预览下一组验证码）。

### 完整的 2FA / MFA 协议与导入方式
- **协议支持**：基于 Windows 原生 CNG（`bcrypt.lib`）实现 **TOTP (RFC 6238)**、**HOTP (RFC 4226)** 与 **Steam Guard（5 位）**，支持 SHA-1 / SHA-256 / SHA-512 及自定义位数与周期。
- **多渠道快速导入**：
  - **框选截屏扫码 (`Ctrl+Shift+S`)** 与 **全屏自动扫描 (`Ctrl+Shift+A`)**：高 DPI 多屏截屏遮罩，自动适配暗色反色二维码。
  - **摄像头实时扫码**：基于 `MediaCapture` + `MediaFrameReader` 实时识别单个或批量迁移二维码。
  - **批量导入**：支持 **Google Authenticator 迁移码 (`otpauth-migration://`)** Protobuf 解码、多选/拖拽二维码图片、剪贴板粘贴 (`Ctrl+V`)、多行 `otpauth://` / `steam://`、`Lan2FA / Aegis / 2FAS JSON` 以及加密备份 **`.lanp`** 文件。

### 端到端加密云同步（独立「同步」页）
- **官方与自部署双模式**：支持官方云同步服务（`https://2fa.lanpinggai.top`，RFC 8252 浏览器 OAuth 2.0 + PKCE `S256`）及自部署 PHP + MySQL 服务（网页 OAuth 或 API Key）。
- **三态跨端应用锁同步策略**（同一设备验证一次后经 DPAPI 加密缓存）：
  - **未开启应用锁**：全程免输密码，通过受保护的每账户密钥本地 AES-256-GCM 加密同步。
  - **仅开启应用密码锁**：直接使用应用锁密码端到端加密同步，修改应用密码自动重加密云端。
  - **任一端启用 Windows Hello**：使用独立同步密码进行跨端零知识端到端加密与验证。
- **双向合并**：基于 `updatedAt` 的 LWW 合并 + 90 天删除墓碑（Tombstones）与跨端自动去重，HTTPS 强制 TLS 1.2/1.3 传输且服务端零明文。

### 本地安全与隐私保护
- **DPAPI 加密存储**：本地金库（`vault.dat`）与同步凭据（`sync_cred.dat`）均由 Windows DPAPI (`CryptProtectData`) 绑定当前用户加密保存至 `%LOCALAPPDATA%\Lan2FA\`，磁盘零明文。
- **可选应用锁**：默认关闭，可在设置中按需开启 **Windows Hello**（生物识别 / PIN）和/或 **应用密码**（PBKDF2-HMAC-SHA256 200,000 次迭代），支持启动锁、最小化锁、空闲自动锁及锁屏立即内存清零（`SecureZeroMemory`）。
- **加密备份 `.lanp`**：仅提供密码加密导出（PBKDF2-HMAC-SHA256 300,000 次 + AES-256-GCM + 40 字节头部 AAD 防篡改）。
- **隐私隐藏模式**：点击复制静默复制且提示栏绝不泄露明文；点击掩码区临时显示 5 秒后自动回隐（失焦、切页、周期切换或二次点击立即隐藏），默认开启防截屏窗口保护（`WDA_EXCLUDEFROMCAPTURE`）。

---

## 构建与运行

### 环境要求
- Windows 10 (19041+) 或 Windows 11
- Visual Studio 2022 / 2026（含 C++ 桌面开发与 Windows 10/11 SDK `10.0.26100.0`）
- Windows App Runtime 2.4

### 命令行构建
```powershell
msbuild Lan2FA\Lan2FA.vcxproj /t:Restore,Build /p:Configuration=Release /p:Platform=x64 /m
```

构建产物位于 `Lan2FA\x64\Release\Lan2FA\Lan2FA.exe`，支持非打包直接运行。

---

## 开源许可

本项目基于 [MIT License](LICENSE) 开源；内置第三方二维码编解码库 [quirc](Lan2FA/ThirdParty/quirc/LICENSE)（ISC）与 [QR-Code-generator](Lan2FA/ThirdParty/qrcodegen/LICENSE.md)（MIT）。
