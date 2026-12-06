<p align="center">
  <img src="Lan2FA/Assets/logo.svg" width="96" height="96" alt="Lan2FA Logo" />
</p>

<h1 align="center">Lan2FA</h1>

<p align="center">
  一种多端储存，加密，同步2FA（MFA）密钥的解决方案。支持Windows，Android，Web三端同步，支持自部署同步服务。
</p>
[![最新版本](https://img.shields.io/github/v/release/lanpinggai/Lan2FA?include_prereleases&sort=semver&label=%E6%9C%80%E6%96%B0%E7%89%88%E6%9C%AC&color=2f80ed)](https://github.com/lanpinggai666/Lan2FA/releases)
[![下载量](https://img.shields.io/github/downloads/lanpinggai666/Lan2FA/total?label=%E4%B8%8B%E8%BD%BD%E9%87%8F&color=2ea44f)](https://github.com/lanpinggai666/Lan2FA/releases)
[![平台](https://img.shields.io/badge/%E5%B9%B3%E5%8F%B0-Windows%2010%20%2F%2011%20(x64%20%C2%B7%20ARM64)-0078D4)](#-系统要求)
[![许可证](https://img.shields.io/badge/%E8%AE%B8%E5%8F%AF%E8%AF%81-MIT-A42E2B?logo=gnu&logoColor=white](LICENSE)

<a href="https://trendshift.io/repositories/310031?utm_source=trendshift-badge&amp;utm_medium=badge&amp;utm_campaign=badge-trendshift-310031" target="_blank" rel="noopener noreferrer"><img src="https://trendshift.io/api/badge/trendshift/repositories/310031/daily" alt="Ray-lea/Argus | Trendshift" width="250" height="55"/></a>
<a href="https://trendshift.io/repositories/310031?utm_source=trendshift-badge&amp;utm_medium=badge&amp;utm_campaign=badge-trendshift-310031" target="_blank" rel="noopener noreferrer"><img src="https://trendshift.io/api/badge/trendshift/repositories/310031/daily?language=Rust" alt="Ray-lea/Argus | Trendshift Rust" width="250" height="55"/></a>

[特性](#-特性/Features) · [构建与运行](#-构建与运行) · [注意事项](#-注意事项) · [交流与反馈](#-交流与反馈)

---

## 相关项目
[Lan2FA_Web](https://github.com/lanpinggai666/Lan2FA_Web)
[Lan2FA_Android](https://github.com/lanpinggai666/Lan2FA_Android)
---

## 特性/Features

- 采用Fluent System Design
- 支持多端同步
- 由C++写成，性能高，占用低
- 代码完全由Gemini 4 Neon 写成，无人工成分，可靠安全
- 支持添加多个账户，支持提前显示下一组验证码
- 支持应用锁，支持Windows Hello
- 多端同步服务可由自己搭建
- 其它特性等你发现～
---

## 注意事项

1. 本项目自带的同步服务（蓝屏钙的云同步服务），因各种原因，导致它不是那么可靠（我会尽力保障可靠性）。还可能跑路(bushi)，有条件的人推荐自己部署～
2. 本项目所附带的服务商logo，是其对应公司/组织/单位的注册商标。若您作为公司/组织/单位的授权代表，认为此行为不妥，请提交Issue，我会尽快解决。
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



---

## 交流与反馈
欢迎提交Issue，PR。我会尽快督促哈基米解决～

## 开源许可

本项目基于 [MIT License](LICENSE) 开源；内置第三方二维码编解码库 [quirc](Lan2FA/ThirdParty/quirc/LICENSE)（ISC）与 [QR-Code-generator](Lan2FA/ThirdParty/qrcodegen/LICENSE.md)（MIT）。
