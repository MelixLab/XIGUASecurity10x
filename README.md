<div align="center">

<img src="new.png" width="120" height="120" alt="HydrogenSecurity">

# HydrogenSecurity

一款面向普通用户的 Windows 安全防护软件

原名 XIGUASecurity（西瓜杀毒）

![Platform](https://img.shields.io/badge/Platform-Windows%2010%20%7C%2011-4a4a4a?style=flat-square)
![License](https://img.shields.io/badge/License-Non--Commercial-8a8a8a?style=flat-square)

[中文](#中文) · [English](#english)

</div>

---

## 版本声明

本仓库中的源代码为**旧版本**（XIGUASecurity 10.x，Tauri + Rust 架构）。

项目已完成整体重写，新版本（HydrogenSecurity）目前**暂不开源**。因此仓库中的代码与技术栈**不代表当前发布版本的实现**，两者在功能、界面与驱动层上均有较大差异。

请以 Releases 中发布的安装包为准。由此带来的阅读不便，敬请谅解。

---

## 中文

### 简介

HydrogenSecurity 是一款面向普通用户的 Windows 杀毒软件。装上之后它做三件事：发现可疑程序、拦住正在干坏事的程序、把已经被改掉的文件捞回来。

- **本地查杀**：自研 Melix 引擎，在本地对 PE 文件做特征分析与机器学习判定，断网也能查，不上传文件内容。
- **实时防护**：内核驱动监控文件与进程行为，程序试图篡改系统文件、写入自启动项、注入其他进程时当场拦下。
- **自动沙盒**：没签名的可疑程序会自动放进沙盒里跑一遍，观察它到底做了什么，再决定是否判定为恶意。
- **勒索回滚**：拦截批量加密写入，并保留文件备份，被加密的文件可以恢复。
- **多层检测**：特征码、YARA、病毒家族规则、脚本扫描、压缩包扫描、云端哈希、云端分析层层叠加，任意一层确认恶意就拦。
- **界面可定制**：二次元风格主题，透明度、背景、图标均可调整。

### 功能

| 功能 | 说明 |
|---|---|
| 病毒查杀 | 特征码 + YARA + 家族规则，支持规则在线更新 |
| 智能引擎 | Melix 本地引擎（PE 特征 + 机器学习模型），另有 ONNX 引擎备选 |
| 实时防护 | 内核驱动 + 进程监控，拦截文件篡改、注册表写入、线程注入 |
| 沙盒分析 | 自动运行可疑程序，记录行为并打分 |
| 勒索防护 | 拦截加密写入，支持文件备份与回滚 |
| 行为分析 | 记录程序行为并串联成行为链，识别完整攻击过程 |
| 脚本与压缩包 | 脚本内容检测，压缩包递归解包检测 |
| 云端联动 | 云哈希查询、云端深度分析、云沙箱 |
| 扫描模式 | 快速扫描、全盘扫描、自定义目录扫描 |
| 系统工具 | 系统修复、垃圾清理、进程管理、弹窗拦截 |
| 多语言 | 英文 / 简体中文 / 繁体中文 |

### 检测流程

一个文件进入检测后，按以下顺序通过各层，任意一层确认为恶意即立即拦截：

1. 云端哈希查询：已知恶意直接拦截，已知安全直接放行
2. 特征码与 YARA 规则匹配
3. 病毒家族规则判定
4. Melix 引擎机器学习判定
5. 脚本内容与压缩包递归检测
6. 云端深度分析
7. 仍无结论且程序未签名时，送入沙盒运行并观察行为

### 技术栈

| 层 | 技术 |
|---|---|
| 界面 | Tauri 2.0、TypeScript、Vite |
| 主程序 | Rust（src-tauri/src，40+ 功能模块） |
| 检测引擎 | Melix TreeEnsemble（纯 Rust 推理，EMBER V3 2568 维特征）、AVModel（ONNX） |
| 内核驱动 | KMDF MiniFilter 套件：XIGUASecurityAntiVirus.sys、XIGUAFileProtect.sys、XIGUASelfProtect.sys、XIGUAEndPoint.sys |
| 服务层 | AVSystem（XIGUASecurityAgent.exe），命名管道通信，HMAC-SHA256 鉴权 |
| 沙盒 | Sandboxie（自动拉起与行为跟踪） |
| 云端 | 病毒情报中心、云哈希库、云沙箱 |

### 项目结构

```text
XIGUASecurity10x/
├── antivirus-ui/            主程序（Tauri 前端 + Rust 后端）
│   ├── src/                 TypeScript 源文件
│   ├── src-tauri/src/       Rust 后端
│   └── src-tauri/engines/   本地模型
├── KMDF Driver/             内核驱动源码
├── Melix-New/               Melix 引擎训练工程
├── AVModel/                 ONNX 备选引擎
├── log-server/              云端日志与威胁平台
├── rules_server/            规则更新服务器
├── extensions/              浏览器防护扩展
├── tools/                   辅助脚本
└── docs/                    文档
```

### 从源码构建

需要准备：Rust 与 Cargo、Node.js 与 npm、Visual Studio 2022（含 C++ 桌面开发工作负载）、Windows SDK 与 WDK。

```bash
git clone https://github.com/MelixLab/XIGUASecurity10x.git
cd XIGUASecurity10x/antivirus-ui
npm install

npm run tauri dev      # 开发模式
npm run tauri build    # 构建发布版本
```

驱动模块需在 Visual Studio 2022 与 WDK 环境下单独编译。加载未签名驱动需开启测试签名模式。

### 使用

1. 打开程序，在首页点击快速扫描或自定义扫描
2. 在设置中启用实时防护与驱动防护
3. 开启沙盒分析后，未签名程序会自动在沙盒中运行并生成行为报告
4. 在设置中调整界面透明度、背景图与图标
5. 在进程管理中查看运行中的进程，可疑项可终止或加入信任

### 隐私

- 云端查询只上传文件哈希与必要元数据，不上传文件内容
- 程序与驱动之间的通信带 HMAC-SHA256 签名，防止本地伪造调用
- 所有拦截与隔离记录保存在本地，可在历史页查看

### 常见问题

**安装后提示驱动未加载**

Windows 默认强制驱动签名。请确认驱动已签名，或在测试环境中临时开启测试签名模式。

**仓库代码和安装后的界面不一样**

见上方版本声明。仓库代码为旧版本，当前发布版本已重写且暂不开源。

### 许可证

XIGUASecurity Non-Commercial License v1.0，仅限非商业使用。再分发与衍生作品发布需获得作者明确书面许可。详见 [LICENSE](LICENSE)。

---

## English

###关于

HydrogenSecurity (formerly XIGUASecurity) is an antivirus application for Windows home users. It detects malicious programs, blocks them while they are running, and restores files that were already modified.

- Local scanning with the in-house Melix engine over PE features and a machine learning model; works offline and never uploads file contents
- Real-time protection through kernel drivers, blocking system file tampering, autorun entries and thread injection
- Automatic sandboxing of suspicious unsigned programs to observe their behaviour
- Ransomware protection with file backup and rollback
- Layered detection: signatures, YARA, family rules, script and archive scanning, cloud hash lookup and cloud analysis
- Customizable anime-style themes

### Notice

The source code in this repository is the **legacy** build (XIGUASecurity 10.x, Tauri + Rust). The current release has been rewritten and is **not open source yet**, so this repository does not reflect the shipping version. Please refer to the installers published under Releases.

### Build

Requires Rust and Cargo, Node.js and npm, Visual Studio 2022 with the C++ desktop workload, Windows SDK and WDK.

```bash
git clone https://github.com/MelixLab/XIGUASecurity10x.git
cd XIGUASecurity10x/antivirus-ui
npm install
npm run tauri dev      # development
npm run tauri build    # release
```

### License

XIGUASecurity Non-Commercial License v1.0. Non-commercial use only. Redistribution and publication of derivative works require explicit written permission from the author. See [LICENSE](LICENSE).
