# houji A4.7 — containermanagerd 最小依赖闭包与回传重排后的唯一一次真机验证

**基线**：A4.6（`ci/resource-a46`，tip `3a55f0cb635e03fc717a82805c2679deecc105d3`）

**本轮镜像**：`outputs/resource-a47.img`，**52,768,768 B**，SHA-256  
`beb671284096ded955c02cdc8c4cb4a92d5d23ac49e71d970910a28c65bf93c8`

**唯一一次启动**：2026-12-25 09:42:47.212 armed → 09:42:56.109 `fastboot boot` rc=0
→ 09:48:18.569 collector stopped → 09:48:39.095 Android 自动恢复
（`boot_completed=1`）。没有 flash、erase、持久写入，没有重试或第二次启动。

## 0. 结论摘要

1. **A4.6 的 lsd SIGABRT/退出循环本轮没有复现。**
   - A4.6：`S0 l,2,0,1,172217,221815,49598,0,11,66,0,0,15,8`，late_exits=8；
     `V0 late lsd_lines=16`；完整 detail/saved 与 10 帧 CoreServices 容器查询栈。
   - A4.7：`S0 l,1,16,1,164498,231346,66848,0,69,79,0,0,1,0`；
     `C0` 的 lsd detail/saved/str 长度全 0；两次快照中 lsd/um 的
     `userabort` 行数均为 0；没有 lsd 的 K、S1 或 V 栈。
   - lsd PID16 在 164.498 s 首次被看到，一直存活到最后一次轮询
     231.346 s，跨 66.848 s、late 观察 69/79 次，`late_exits=0`。
   - **但这仍不等于“查询实际成功”**：没有拿到 container 结果路径、查询返回值、
     错误域/错误码/错误描述。它也可能只是未 abort 地等待/重试。M6 仍不能判 PASS。
2. **本轮按离线静态依赖补入了 23G90 原版 containermanagerd 闭包**：
   2 个原版二进制、2 个原版 LaunchDaemon plist、31 个 framework 资源/签名文件
   （共 35 文件、6 目录），以及 23 个仅存在于 RAM Data 的空目录骨架。
   没有复制 vendor 二进制到归档，也没有伪造 persona、容器结果或 Mach/XPC 服务。
   但 **containermanagerd 的真实 PID、launchd 注册、MachServices check-in 未被直接采样**；
   因此它对 lsd 的因果作用只能记为“强相关、未经 A/B 或直接证明”。
3. **usermanagerd 原 SIGABRT 仍消失**：PID9 从 73.341 s 到最后轮询 231.346 s，
   polls=79、changes=0、exits=0、X1 u=0。但用户会话初始化仍未有正向证据：
   `R0 uk r=-1`、`R0 ud r=-1`。本轮的 `ustacks`/`applog` 正向证据尝试失败于
   kmsg 回卷：late `log_bytes=131073`，且 `exception_log_seen` 从 1 变为 0，
   说明旧日志已被挤掉；未收到任何 QUS/QSS 帧。M4/M5 仍为 PARTIAL。
4. **回传重排部分达成**：先发 C0/V0，再让 `fd_report` 发 W/F/X/D/Q/S0；
   **W1（265.765 s）和 W2（273.078 s）完整送达**，之后 `MOUNT PASS canonical`
   和 4 条 R0 也都送达。没有 `W! limit`。W3 未出现是因为本轮第三个 waitio
   样本 `on_um_exit` 为空——usermanagerd 没有退出；不是预算不足或丢帧。
5. **新增的负面观察（必须与“lsd 改善”并列报告）**：
   A4.6 的 SpringBoard 是 PID9、late_changes=0、late_exits=0；A4.7 的 SpringBoard
   为 PID28、late_changes=2、late_exits=2，且 W2 中 SpringBoard/backboardd 均为
   absent。D1/D2 的 FB client、IOSurface attempts/creates、swap/copy 仍全为 0。
   该不稳定与新增 containermanagerd/目录的因果性未证实，但本轮不能称为全面改善。

## 1. 本轮改动与离线验证

### 1.1 新诊断内核（真正新建并跑 CI）

- 分支 `ci/resource-a47-kernel`，commit `e56e0d6a593bb71836818e6b0663afc2c6ff577a`，
  GitHub Actions run **51674325997**，completed / success。
- kernel SHA-256 **`6fae645afd4164314ad35b349e5c480615c271d0f252c877a2c66073acd7dc72`**，
  24,195,512 B（A4.6 kernel `1bf70777…`，不复用）。
- 仍仅修改 `user_abort_trace()` 诊断出口，不改控制流/返回值：
  恢复被旧 overlay 删掉的 `printf("\n")`；新增
  `userabort_gregs`（saved-state x21–x24）以及有限长度 `userabort_raw` /
  `userabort_heap`（对 saved x20 做 128 B 分段 `copyin`、hex 与可打印预览）。
  本轮因 lsd/um 没有 abort，这些新记录没有被生成，不能反过来声称取得了错误对象。
- 新 boot args 末尾：
  `ustacks=usermanagerd ustacks_at=160 ustacks_threads=1 ustacks_count=1 applog=1`。
  `ustacks_threads=1` 在 XNU 该实现中的注释及线程遍历含义为“仅主线程”。

### 1.2 helper 重排与补救

helper SHA-256 **`3056188ed7484b737341060b515abf0ee632b44c6200a97bf72a8614bf8f8844`**，
105,232 B，CDHash **`01ae542601203a485e4b32e9f546b3e03d6a4171`**。

- 修正了旧 A4.6 的调度缺陷：原先 C0/V0/K/V1/V2 之后还有四条耗时 R0，导致
  `fd_report` 只来得及发 F0…S0l 就触及 279 s guard，输出 `W! limit`。
- A4.7 `a43_report_life()` 现在只发 C0、V0 和（若有 detail 才发的）紧凑 `S1`
  结构化摘要，然后立刻继续主流程。`a47_report_post()` 才发送：
  K 文本（str→heap→raw→gregs→detail→saved，按独立 per-service 预算）、
  QSS/QUS（独立 session/ustacks 预算）、V1/V2 栈，最后是四条 R0 统计。
- A4.7 的 helper 主机单测通过（`A47_CRITICAL_TESTS_PASS`）：新字段抓取、C0/V0/S1
  顺序、早期不含 K、W 后 K 全字段可达（含 raw/heap/gregs）、Q 会话独立预算、
  空报告与 generic 日志不泄漏。
- **该重排达成了 W1/W2、MOUNT、R0 的顺序与完整性**；但 kmsg 回卷影响了
  `ustacks` 与 session 文本。

### 1.3 containermanagerd 最小原版闭包

- 来源：同主机只读挂载的 23G90（iPhone OS 26.6.2，Build 23G90）原版 System；
  绝没有从 K80/别的设备复制用户数据或容器内容。
- 原版二进制：
  - `/usr/libexec/containermanagerd` — SHA `d1504cb3ec7ce6e9ae954db3c81b4ef56c14fb7187bc93c8d4bf3a645c835613`
  - `/usr/libexec/containermanagerd_system` — SHA `c93727d895b7196b906c5c9e9522b48e053a2933fa3f56e746a385d28461422e`
- 原版 plist（本轮使用 donor 原样文件，未用旧尝试中改过的 822/700 B 版本）：
  - `com.apple.containermanagerd.plist`（675 B，SHA `c3249c0f…`），含
    `com.apple.containermanagerd`、`com.apple.containermanagerd.upcall`。
  - `com.apple.containermanagerd.system.plist`（537 B，SHA `48a5d66d…`），
    System 会话、`com.apple.containermanagerd.system`。
- 35 个文件包括 ContainerManagerCommon 的资源/Info/CodeResources、
  ContainerManagerSystem/User 的 Info/CodeResources 及 6 个 framework/签名目录。
- donor 根中缺少 `/System/Library/FeatureFlags/Domain/containermanagerd.plist`，
  **没有伪造该文件**；这一 ENOENT 来源保持原状。旧 A4.5 systrace 也显示
  SpringBoard 对该路径 open 返回 2。
- 这些文件曾在前代 attempt14–18 加入且 CM 在 persona 修复前反复静默崩溃；
  本轮是在 persona.kb 修复后重新作为单变量补回，且本轮没有声称直接观察到 CM 存活。
  详细文件清单/哈希见 `container-dependency.json`。

### 1.4 Data 空目录与保留项

- 仅在 A4.6 Data 的副本上新增 23 个空目录：
  `containers{,/Data,/Data/System,/Data/Application,/Shared,/Shared/SystemGroup,`
  `.../systemgroup.com.apple.installcoordinationd}`；
  `mobile/Containers{,/Bundle,/Data,/Data/Application}`；
  `installd{,/Library,/Library/Caches}`；`empty`；`Library{,/Caches,/Caches/com.apple.containermanagerd}`；
  `mobile/Library/{Caches,Logs}`；`root/Library/MobileContainerManager{,/System}`。
- 这些目录的 uid/gid/mode 是显式实验设定（root=0、mobile=501、installd=33；
  大多 0755），不是“已恢复原版 Data 元数据”。目录内容为 0，未复制任何用户/设备数据。
- `keybags`(0:0 0700)、`persona.kb`(0:0 0600，133 B，SHA `68a5d13f…`)、
  Applications 空目录及 md2/md3 内容保留。

### 1.5 构建/离线检查

| 项目 | 结果 |
|---|---|
| helper 主机单测 | **PASS**（`A47_CRITICAL_TESTS_PASS`） |
| System/Data fsck | PASS |
| root HFS | 226,492,416 B，SHA-256 `59a2d550350ba26aa3f34bcd81505434da35be9b6008c80cb788440ce3d621d7`，CRC32 `40dc4233` |
| System HFS | SHA-256 `2b7d5d3d0401aa92963edee2fa8971232f306f7d03f26cb69825f16c6e41048a` |
| Data HFS | SHA-256 `35a25831550678e0dbabe69d403c3c1b963ab4c6a8196149775c4fb98ceeadb9` |
| root-lzma wrapper | 42,557,652 B，SHA `f877f79326713aaad97b3594297fe219bfacee69779628f4753a22f6c5c25a28` |
| DarwinBoot | 重建，root CRC 40dc4233 绑定；56,832 B，SHA `76b5a7a0…` |
| preflight | **PASS**；与 A4.6 对比只有 kernel.macho、kernel.macho.adt、restore.lzma、DarwinBoot.efi、unixnu.toml 变化 |
| root 验证 | **PASS**；35 个 CM 文件逐字节哈希一致、23 空目录存在、helper CDHash 01ae…、Applications 空、persona 保持 |
| 发布后 audit | **PASS**；kernel source entries 44，undefined 0，符号存在，kernel/image 一致 |
| gate | **PASS**；预启动 sha 清单 45 条，gate 时效与配对启动器通过 |

## 2. 唯一一次真机运行：时间线

| 阶段 | 相对 boot_result（s） | 时间（+08:00） |
|---|---:|---|
| armed | -8.906 | 09:42:47.212 |
| bootloader_requested | -8.672 | 09:42:47.444 |
| bootloader_verified | -1.391 | 09:42:54.722 |
| boot_result rc=0 | 0.000 | 09:42:56.109 |
| link_closed（ClearCommError，PermissionError 13） | 322.359 | 插值约 09:48:18.46 |
| collector_stopped rc=1 | 322.453 | 09:48:18.569 |
| adb_returned | 338.656 | 09:48:34.771 |
| android_recovered, boot_completed=1 | 342.984 | 09:48:39.095 |

collector 的 rc=1 来自 USB 链路按预期断开（RC 状态自动恢复），不是启动失败。
启动、恢复前后 boot_id 哈希不同，确认确实执行了新的 boot，而不是读取未接通手机的旧状态。

## 3. 回传域与 A4.7 status 帧（共 19 帧，全部完整闭合）

总请求 **6104/6104 全部成对**（io 9400 行=4700 对，status 2808 行=1404 对），
无 unpaired；资源 ACK 32、ack_stats 20 次、最后 `sample_ms=294254`。
全部请求延迟中位数 31 ms、p95 47 ms、最大 1625 ms。没有 `timeout`、`bad_response`、
`queue_full`；`mismatch=0`。

完整帧顺序（相对 boot_result，秒）：

```
226.906 C0 E:l0/0/0:u0/0/0;L:l0/0/0:u0/0/0
234.375 V0 47841,0,0,0,0,1;131073,0,0,0,0,0
242.578 F0 10,222664,2,0,0,0,1,1
244.265 X1 s,10,222658,222664,86000000,6
246.687 D1 added,1,0,0,0,0,1,0,0,0,0,0,0,0
249.047 D2 added,1,0,0,0,0,1,0,0,0,0,0,0,0
251.422 X1 u,0,0,0,0,0
252.453 B0 0,0,0,0,0,0,0,0
253.734 Q5 153377,231346,79,0,19,0,2,0,2,0
256.094 S0 u,1,9,1,73341,231346,158005,9,79,79,0,0,0,0
259.265 S0 s,1,28,1,73341,231346,158005,9,79,79,0,0,2,2
262.515 S0 l,1,16,1,164498,231346,66848,0,69,79,0,0,1,0
265.765 W1 153358 a,10,100,399,13,9,4d09 7,10,30000,2fc,3e,1a,2c52 4,0,10200,2a0,48,1d,1f5b 9,0,20000,161,4e,20,b83
273.078 W2 244588 - - 4,0,60000,42e,fc,b2,34a8 9,0,20000,187,55,24,e0f
277.344 MOUNT PASS canonical
278.906 R0 pk r=0 sz=133 mode=600 uid=0 gid=0
289.719 R0 uk r=-1
290.922 R0 kd r=0 sz=102 mode=700 uid=0 gid=0
296.015 R0 ud r=-1
```

（上表 W1/W2 行的空格代表等待组为：pid,flags,states,pageins,sent,received,cpu。原文字段完整。）

没有 K/S1/QSS/QUS/V1/V2 帧：不是它们被静默删除，而是没有产生 detail（无 abort）
且会话文本/ustacks 未被捕获。没有 `W! limit`。R0 确实在 W1/W2 之后发送。

## 4. lsd：原 abort 循环不再出现，但 query 成功仍未证明

### 4.1 A4.6 → A4.7 对照

| 项目 | A4.6 baseline | A4.7 |
|---|---|---|
| 最终 S0 l | state=2 pid0，first=172217，last=221815，late_exits=8 | state=1 pid16，first=164498，last=231346，late_changes=1，late_exits=0 |
| 快照中的 lsd abort 行 | late lsd_lines=16 | early=0，late=0 |
| K/S1/V abort 记录 | detail+saved，str=0，栈 11 帧 | 无 |
| 直接查询结果/错误 | 未取得 | 仍未取得 |
| 行为 | 反复 SIGABRT/重启 | 观察期内不再退出；仍不能确认 query 返回 |

### 4.2 为什么不能把“无 abort”当作“成功”

- 最后一次 S0 l 是 231.346 s，而主机采集到约 322.36 s；231 s 之后没有 lsd 的后续
  S0。我们只能断言它在一个 66.848 s 的存活窗口及最后一次轮询时存在。
- late kmsg 被填满：`V0 late log_bytes=131073`（128 KiB+1），且
  `exception_log_seen` 由 1 变 0。大量 `applog=1` 文本会把较早的 `userabort`
  （若 164–206 s 间发生）挤出环形缓冲；因此“快照文本里 0 条 abort”本身不充分。
- 独立于日志的 S0 表明 lsd 在首次被看到后没有再次注销/退出；这比文本为零更强。
  但仍没有证明它执行了成功查询，可能停在等待 XPC/重试阶段。
- 本轮新增的 gregs/raw/heap/x21–x24 探针**没有触发**；不能报告任何错误域/码/描述。

## 5. usermanagerd / 用户会话

- `S0 u,1,9,1,73341,231346,158005,9,79,79,0,0,0,0`：PID9 跨 158.005 s 存活，
  polls=79，early/late changes=0，exits=0，X1 u=0。C0 中 u 长度全 0；无 um abort。
- W1（153.358 s）和 W2（244.588 s）时 usermanagerd 均为 PID9、flags0、
  `running=0, waiting=2, uninterruptible=0, other=0`；pageins 353→391，
  sent 78→85，received 32→36。这证明有两个等待线程，**不是**主线程 PC 或 CFRunLoop 的直接证明。
- 会话文件：R0 uk=`r=-1`（`/private/var/keybags/usersession.kb` 不存在），
  R0 ud=`r=-1`（`/private/var/mobile/Library/UserManagement` 不存在），
  都在 R0 296.015 s。原 SIGABRT 已消失，但没有 `DONE` 日志或创建会话的迹象。
- 为补足正向证据而加的 `ustacks=usermanagerd ustacks_at=160`/`applog=1` 没有产生
  可回传的 QUS/QSS。原因线索：late log_bytes 恰好 131073 且早期稳定标记丢失，
  与 128 KiB kmsg 回卷一致；`applog=1` 的 stderr 洪泛可能把 160 s 的 ustacks 和
  stdout DONE 行顶掉。helper 确实尝试读取全部剩余缓冲并追加 ustacks/session 槽，
  但收到的已不含这些行。
- 因此：M4 manifest 加载成功仍无直接日志；M5 会话初始化完成仍未被正向确认。
  不能写 PASS；可确认的只是原 SIGABRT 消失且进程长期存活。

## 6. SpringBoard / backboardd / 显示（负面观察）

- A4.6 `S0 s` 为 state1 PID9、late_changes=0、late_exits=0。
  A4.7 `S0 s` 为 state1 PID28、late_changes=2、late_exits=2；`F0` 报告
  SpringBoard pid10 attempts2、count0、changes1/exits1，`X1 s` 给出 PID10 的退出记录。
- W1 153.358 s：SpringBoard PID10、backboardd PID7、runningboardd PID4、
  usermanagerd PID9 均存在；W2 244.588 s：SpringBoard 与 backboardd 均为 absent，
  runningboardd PID4（waiting=6）、usermanagerd PID9 仍在。S0 s 的最后轮询是
  231.346 s，因此“W2 时已不在”与 231 s 之后退出并不矛盾。
- D1=D2：`added,1,0,0,0,0,1,0,0,0,0,0,0,0`，即 fb published=1、
  IOSurface published=1，但 opens/clients/surface_clients/attempts/creates/bb/sb/
  swaps/copies 全部 0。没有任何首次 FB open 或 IOSurface client。
- 结论：本轮的 lsd 存活改善**伴随** SpringBoard/backboardd 重复退出与 W2 缺席。
  由于同轮还改变了 kernel、boot args 和 23 个 Data 目录，不能把因果归到 CM；
  但这足以否定“全面修复成功”。下一次须把 CM 运行时观测（PID、launchd job、
  MachServices）与 lsd 查询返回值作为真正验收。

## 7. 回传调度验收

- early：C0、V0 两帧首先到达（226.906、234.375 s），比旧轮（C0 206.260 s，
  随后连发到 272 s）留出了充分窗口；随后 `fd_report` 从 F0→S0→W1→W2→MOUNT。
- **W1/W2 完整**（265.765/273.078 s），其 4 个服务的 pid/flags/states/pageins/
  sent/received/cpu 均已解码；`W! limit` 没有出现。W3 在 `fd_report` 中来自
  `life->on_um_exit`，本轮其 guest_ticks=0（usermanagerd 无退出），因此不生成；
  这不是回传丢帧，而是无该事件可报。
- R0 移到 W 之后：四条 R0 在 278.906–296.015 s 全部送达。没有挤掉 W。
- 早段没有 K/S1 是因为无 abort detail，而不是摘要生成失败；S1 逻辑在单测中以
  合成记录验证通过，但本轮无输入。独立 session/ustacks 预算槽因无文本而未消耗。

## 8. M0–M14 独立验收（沿用 A4.6 的定义）

| 项 | 结果 | 依据 |
|---|---|---|
| M0 镜像完整/单次启动 | **PASS** | preflight/gate/audit/root PASS；6104/6104 成对、无 pending；唯一 fastboot rc0，Android 恢复 |
| M1 md2 HFSX+84 文件 | **PASS** | md2_vfs=2、files_matched=84、mismatch=0、6088/6088 grants |
| M2 md3 只读读取 | **PASS** | vfs=2、md3 44/44/44、resource_read=11、8,423,424 B、wait 6 |
| M3 manifest 路径/条件 | **PASS（离线+保留文件）** | A4.6 的 23G90 静态路径分析仍适用；persona.kb 仍为 133 B/0600 |
| M4 manifest 实际加载成功 | **PARTIAL** | 原 abort 未见；没有直接 Loaded 日志或返回值为证 |
| M5 usermanagerd 会话初始化 | **PARTIAL** | PID9 存活 158 s、无 abort；无 DONE/thread stack，usersession.kb 与 UserManagement 仍缺 |
| M6 lsd 查询实际成功/完整错误 | **NOT MET** | 旧 abort 循环消失、lsd 存活；但无成功返回路径、无 error domain/code/description |
| M7 lsd 持续/MachServices | **PARTIAL** | 最后轮询 state1，late_exits=0；无 MachServices/注册证据 |
| M8 LaunchServices/应用注册 | **NOT MET** | 无 DB/注册证据 |
| M9 SpringBoard wait 解除/具体阻塞 | **NOT MET** | W1/W2 有新数据，但无法证明 wait 解除；SB/backboardd 反而在 W2 absent |
| M10 bbd/rbd 实质活动 | **PARTIAL** | W1/W2 完整，给出 waiting 状态；bbd 在 W2 absent；W3 不适用（无 um exit） |
| M11 首次 FB open/IOSurface client | **NOT ACHIEVED** | D1/D2 opens/clients/attempts/creates 全 0 |
| M12 buffer/swap/显示提交 | **NOT ACHIEVED** | D1/D2 swaps/copies 全 0 |
| M13 原版 iOS 界面 | **NOT ACHIEVED** | 无界面证据 |
| M14 Android 恢复/无持久写 | **PASS** | Android 自动恢复 boot_completed=1；只执行 boot/重启恢复操作，无 flash/erase |

## 9. 限制与下一步最小建议（本轮未做第二次启动）

1. **M6 还未闭环**：下一轮（另需授权）应把 lsd 线程栈纳入 `ustacks` 目标，
   或在 lsd 的容器查询返回点/错误对象存活期加入只读探针；必须区分“阻塞”与“成功”。
   不能把本轮无 abort 直接称为容器查询修复。
2. **CM 需要直接运行时证据**：把 containermanagerd/containermanagerd_system
   加入生命周期/线程采样，检查 launchd check-in 与 MachServices；并对
   FeatureFlags 文件缺失这一已知 ENOENT 作后续评估（本轮没有伪造）。
3. **避免 applog 洪泛**：`applog=1` 加文本把 kmsg 挤满。下一轮在更早时间用
   ustacks（线程数=1）或独立小缓冲抓 usermanagerd 主线程，再把结果摘要
   `K`/短 Q 发送；不要等问题被挤掉才发现。
4. **SpringBoard/backboardd 回归调查**：与 A4.6 对比，先做 CM/Data 前后 A/B
   或至少增加它们的退出原因/栈/线程观测；不把“lsd alive”当作全局通过。
5. 继续保留 md2/md3、persona、Applications 的稳定基线；不要在未授权时再启动。

## 10. 证据与构建身份

- 镜像：`outputs/resource-a47.img`（52,768,768 B，SHA `beb67128…c133`）
- 内核：`work/a47/artifact/kernel.macho`（SHA `6fae645a…d7dc72`），
  `kernel-receipt.json`，commit e56e…/run 51674325997
- helper：`work/a47/helper-build/launchd.houji-data`（SHA `3056188e…f8844`，CDHash `01ae…`）
- 根/系统/数据：`work/a47/root.hfs`、`work/a47/system-a47.hfs`、
  `work/a47/data-a47.hfs`；root SHA `59a2d550…d621d7`，CRC `40dc4233`。
- 核验：`work/a47/{preflight.json,root-verification.json,post-publish.json,
  system-install.json,data-install.json,expected.json,commit-map.json}`
- 运行：`outputs/resource-a47/{events.jsonl,timeline.jsonl,io.jsonl,status.jsonl,
  gate.json,all-frames.json,analysis.json,lsd-query.json,
  container-dependency.json,session-analysis.json}`
- 预启动 sha 清单：`outputs/resource-a47.sha256`；最终交付哈希：
  `outputs/resource-a47/delivery.sha256`。

**未上传 vendor 二进制、私有镜像、凭据或设备用户数据。归档仅含源代码/脚本/证据 JSON。**
