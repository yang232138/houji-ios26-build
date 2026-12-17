# Xiaomi 14 (houji) — iOS 26 移植进度与已知问题

**更新日期：2026-12-17**

本记录描述本项目自己的真机测试进展、遇到的问题和待验证的修复，不将其他设备或其他开发者的成果计入本项目。

## 1. 项目目标与环境

- 设备：Xiaomi 14 (houji)，Qualcomm Snapdragon 8 Gen 3 (SM8650)，Adreno 750。
- 目标系统：iOS 26.6.2 (23G90)，arm64e。
- 启动路线：UEFI / DarwinBoot / XNU，当前以 RAM 根卷和临时启动进行验证。
- 当前约束：使用 `fastboot boot`，不修改 GPT、不格式化 userdata、不写入手机分区；保留 Android 恢复路径。
- CI：`ci/houji-ufs-cache-readonly` 分支使用 macOS 构建 XNU。

最终目标是原版 SpringBoard 锁屏或桌面，真实系统时钟正常运行，而非静态画面或仅出现进程名。当前尚未达到该目标。

## 2. 已取得的进展

以下为截至本记录日期的项目真机测试记录摘要；并非对所有功能的完整认证。

| 模块 | 状态 |
| --- | --- |
| XNU arm64e 与 PID 1 | 已启动 |
| 原版 launchd、syslogd、notifyd | 已取得运行证据 |
| RAM root 与 md1 Data | 已完成基础读写验证 |
| UFS 只读访问 | 已取得真实扇区读取及 GPT 校验证据；尚未证明完整系统卷可用 |
| RAM HFSX 缓存样本 | 两个样本已完成读回及哈希验证；不是 USB 或 UFS 完整卷读取证据 |
| USB 块协议 | 主机回环、边界检查已通过；真机传输尚未验证 |
| 完整原厂 dyld cache | 尚未完成真机映射验证 |
| backboardd / SpringBoard / 图形界面 | 尚未完成启动验收 |

## 3. 遇到的问题与处理记录

### 3.1 完整 dyld 共享缓存的存储瓶颈

23G90 完整共享缓存由 84 个文件组成，合计约 4.87 GiB。此前验证的稳定启动内存窗口约 384 MiB，不能直接容纳完整缓存载体。该窗口大小不代表手机实际物理内存容量；缓存文件体积也不等于运行时内存占用。

原版系统进程依赖共享缓存中的大量库。仅验证独立样本可读，不能证明 dyld 已映射完整缓存。此前回执显示 `mapped_23G90_uuid=UNVERIFIED`、`cache_base=0`。

当前方案：PC 保存完整 HFSX 缓存卷，手机以 USB Device 模式向 PC Host 请求只读数据块，再接入 XNU 的 md2 后端，供文件系统及 dyld 使用。该方案旨在避免写入现有 Android userdata。

### 3.2 UFS 与 USB SMMU 资源隔离

UFS 已建立独立的受限 DMA / SMMU 访问路径。USB 使用 SID `0x40`，不能假定已有 UFS 交接项覆盖该 SID。

早期真机预检显示 USB SID 0x40 尚未匹配，DWC3 位于 device mode。需要建立独立的 USB stream slot / context bank 及受限 DMA 映射，并保持 UFS 路由不变。

### 3.3 DWC3 驱动未进入 iOS 26 构建

首次 USB 集成 CI 失败：补丁试图修改 `bsd/dev/houji_usb_debug.c`，但 iOS 26 实际构建树中不存在该文件。旧版 `kernel/overlay` 与当前 `kernel/ios26/overlay` 并不是同一构建输入。

处理：将所需 DWC3 驱动作为当前 iOS 26 构建的实际源码接入，同时更新文件清单及相关补丁。后续真机已出现 USB 后端诊断行，但完整数据传输仍未通过验证。

### 3.4 ADT 设备识别守卫导致驱动早退

旧 `huc_board` 判断要求 ADT 根节点包含 `target-type` 以及设备兼容标识。实际 houji ADT 包含 `xiaomi,houji qcom,sm8650 AppleARM`，但缺少 `target-type`。

处理：依据实际 ADT 契约调整设备识别条件，并增加末屏诊断回放，记录 select/start/stage/lease/layout/attach/wait/witness。后续真机回执确认 USB 启动参数已生效，并进入 SMMU 资源选择阶段。

### 3.5 当前主要阻塞：USB context bank 选择及租约

2026-12-17 10:26 真机诊断摘要：

```text
stage=5 pick=5 lease=-1
ufs_slot=0 ufs_bank=70
free_slots=101 used_banks=2 clean_banks=0
id0=4c017e6b id1=60000047 id2=5111 scr0=2f0406
```

现有诊断表明 SID 槽充足，但旧的全零 context bank 筛选条件未找到候选资源。当前修复假设：已禁用且无活跃流占用的 bank 可能保留旧 TTBR，不能仅凭 TTBR 非零判断其不可用。

处理：依据项目现有 UEFI 交接契约，调整候选 bank 及租约检查，允许符合其他条件的禁用 bank 保留旧 TTBR，继续拒绝启用或被占用的 bank。更新后的主机边界测试已通过。

**状态：待真机验证。** 仍需要确认资源所有权、实际页表及 TLB 同步、独立 DMA 映射、USB 枚举和读块结果。不得强占 UFS bank 70、其他已使用或固件保留资源，亦不得通过关闭 SMMU 绕过问题。

### 3.6 主机测试引用旧头文件

更新租约后，主机边界测试曾错误命中旧逻辑：带引号的 include 优先从测试源文件所在目录搜索，早于额外的 `-I` 路径。

处理：同步 work、CI 与 overlay 中对应版本，重新运行受影响的测试，已通过。后续应记录并校验实际参与构建的源文件及头文件版本，避免源码与测试产物不一致。

### 3.7 构建与诊断限制

- 新试验需要独立构建目录，不能直接复用已存在 inputs 的旧目录；通过只读复用静态输入节省空间，保留旧基线。
- macOS CI 排队及网络连接会影响迭代速度；应优先复用已验证输入、仅执行受变更影响的测试。
- 当前主要依赖手机屏幕照片获取启动日志，后续日志可能覆盖关键错误。USB 稳定后，计划增加独立或可区分的日志通道。

## 4. 下一步验收计划

- [ ] 真机确认 USB 独立 SMMU 租约、DMA 布局、DWC3 attach 均通过，UFS 基线无回归。
- [ ] Windows PC 识别 USB CDC 设备并完成会话。
- [ ] 取得偏移 0 和 4295229440（超过 4 GiB）的真实 USB 数据块 SHA-256 匹配回执；不得以主机回环或 RAM 回退替代。
- [ ] 完整 HFSX 缓存卷只读挂载，接入 `/System/Library/Caches/com.apple.dyld/`。
- [ ] 验证实际进程的 23G90 cache UUID、有效映射地址以及共享库加载。
- [ ] 解决系统服务依赖，推进原版 backboardd、SpringBoard 和实际显示。
- [ ] 真机首次呈现原版 iOS 锁屏及正常运行的系统时钟。

后续还需评估触控、显示合成、GPU 加速和长期稳定性。USB 成功并不等同于 iOS 图形界面已启动。

## 5. 上游参考

- [UniXNU 官方文档](https://unixnu.com/)
- [UniXNU QcomDwc3](https://github.com/UniXNU/QcomDwc3)
- [UniXNU Xiaomi 14 (houji)](https://unixnu.com/devices/houji)
- [UniXNU Redmi K80 (zorn)](https://unixnu.com/devices/zorn)

上游其他 SoC、iOS 版本或设备的实现仅作为技术参考，必须按 houji / SM8650 / iOS 26 的实际契约适配，不能作为本项目真机成功的证据。

---

本文件只记录工程状态及问题，不包含 Apple 固件、密钥、账户凭据或本地私有路径。具体结论以后续真机回执为准。
