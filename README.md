# Xiaomi 14 (houji) — UniXNU iOS 26 Port

小米 14 原生 iOS 26 移植实验 / Experimental native iOS 26 port for Xiaomi 14.

本项目尝试在 Qualcomm Snapdragon 8 Gen 3 (SM8650) 上原生启动 iOS 26.6.2 (23G90, arm64e)，并最终运行原版 SpringBoard。欢迎其他开发者阅读源码、交流硬件适配问题及贡献修复。

> **实验项目 / Work in progress.** 尚未进入原版锁屏或桌面，不是可日用 ROM，不提供可直接刷入的完整 iOS 镜像。当前以不写入手机分区的临时启动验证为主。

## 项目进度 / Status

截至 2026-12-17（依据本项目真机测试记录）：

| 功能 | 状态 |
| --- | --- |
| XNU arm64e / PID 1 | 已启动 |
| 原版 launchd、syslogd、notifyd | 已取得运行证据 |
| RAM root / RAM Data | 基础读写已验证 |
| UFS | 真实扇区读取、GPT 校验通过；完整系统卷尚未验证 |
| USB SMMU / DWC3 | 集成与真机调试中 |
| 完整 dyld shared cache | 尚未完成实际映射验证 |
| backboardd / SpringBoard | 尚未完成 |
| 原版锁屏、桌面、触控及 GPU 加速 | 尚未验收 |

详细问题、诊断数据、修复记录及验收条件见：[移植进度与已知问题（中文）](docs/houji-ios26-porting-status-2026-12-17.md)。

## 源码入口 / Public source

本仓库及以下分支均可公开访问。主分支维护项目入口及基础构建输入，正在迭代的存储与 USB 代码保留在开发分支，以免干扰真机试验。

| 内容 | 入口 |
| --- | --- |
| 基础 RAM-only arm64e 构建及补丁 | [ci/houji-public-ram](ci/houji-public-ram) |
| 最新 UFS / USB 开发源码 | [ci/houji-ufs-cache-readonly 分支](https://github.com/yang232138/houji-ios26-build/tree/ci/houji-ufs-cache-readonly) |
| UFS 内核补丁及 USB 驱动、SMMU 租约、DMA、块协议和回执脚本 | [ci/houji-ufs-cache](https://github.com/yang232138/houji-ios26-build/tree/ci/houji-ufs-cache-readonly/ci/houji-ufs-cache) |
| macOS CI 工作流 | [houji-ufs-cache.yml](https://github.com/yang232138/houji-ios26-build/blob/ci/houji-ufs-cache-readonly/.github/workflows/houji-ufs-cache.yml) |
| 构建运行记录 | [Actions](https://github.com/yang232138/houji-ios26-build/actions) |

目标是持续公开可分发的项目自有源码、补丁、构建脚本、测试及脱敏诊断记录。当前公开内容以已推送的文件为准；本地打包工具、完整测试环境及其他尚未同步的修改不应视作已发布。

## 获取源码 / Build inputs

```bash
git clone https://github.com/yang232138/houji-ios26-build.git
cd houji-ios26-build
git switch ci/houji-ufs-cache-readonly
```

当前开发分支使用 GitHub Actions 的 macOS 构建环境。构建入口为 `ci/houji-ufs-cache/build.sh`，依赖固定版本的上游源码、Xcode SDK 及工作流提供的环境变量；请参考对应工作流，不要将此脚本视为可在任意平台独立运行的完整刷机工具。

构建链固定的上游输入（见 `ci/houji-public-ram/assemble.sh`）：

- [lonzzi/UniXNU-houji](https://github.com/lonzzi/UniXNU-houji) — `98bc0960f96076de8e8d16efcfb0c0603b166b85`
- [Apple XNU](https://github.com/apple-oss-distributions/xnu) — `ac9718fb1af618d5ce8678d0dc6e8a58f252216f`
- [Apple HFS](https://github.com/apple-oss-distributions/hfs) — `124b970fd5390f1c2cd6f985478616a04f6eeb1f`
- [superboyyy/hakios-arm64e-dada](https://github.com/superboyyy/hakios-arm64e-dada) — `f1ae906fcc43ba8f763663257724ba938fb820ab`

基础 CI 原始范围为 RAM-only、单 CPU、arm64e 内核及静态 PID 1；开发分支在此基础上扩展存储和 USB 支持。CI 内核产物并不是完整的可刷入系统。

## 当前技术路线

1. 保持已验证的 UFS 只读路由和 RAM 用户空间基线。
2. 为 USB SID 0x40 建立独立 SMMU context 和受限 DMA，接入 DWC3 设备模式及只读块协议。
3. 通过 PC 端完整 HFSX 缓存卷，验证真实 USB 块读取及完整性。
4. 挂载完整缓存卷，验证原版 23G90 dyld cache UUID 和实际映射。
5. 推进 backboardd、SpringBoard、显示与触控。

本项目当前不修改 GPT、不格式化 userdata、不写入手机分区；真机试验需保留恢复路径。其他设备的成功记录仅是参考，并非本项目已经实现的功能。

## 参与开发 / Contributing

欢迎通过 [Issues](https://github.com/yang232138/houji-ios26-build/issues) 反馈具体问题，或提交 Pull Request。建议附上设备、系统版本、源码提交、复现步骤及脱敏后的真实日志。涉及存储和 DMA 的改动应明确资源所有权、边界及回滚方式。

## 上游与许可 / Credits and licensing

感谢 [UniXNU](https://github.com/UniXNU/UniXNU)、[lonzzi/UniXNU-houji](https://github.com/lonzzi/UniXNU-houji)、[HakiOS](https://github.com/superboyyy/hakios-arm64e-dada)、Apple 开源项目及相关开发者。

各上游文件、派生补丁与第三方组件须遵守其原始许可和署名要求。仓库公开访问不等于自动授予所有内容统一的开源许可证；项目自有代码的统一授权及第三方许可清单仍需整理。不得上传无权再分发的 Apple 原厂固件、系统镜像、私有密钥或账户凭据。使用者应自行合法取得所需外部输入。

---

Independent research project. Not affiliated with Apple or Xiaomi. Hardware support is experimental and incomplete.
