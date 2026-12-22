# houji A4.3 — lsd 的真实生命周期：三次启动均以 SIGABRT 退出

唯一一次 300 s RAM-only 真机试验：
`armed 2026-12-22 20:20:25.907` → `fastboot boot` 20:20:36.589 返回 0 →
20:25:59 collector 停止（trial-end）→ 20:26:20 Android 自动恢复。无第二次启动，
无持久分区写入。

## 0. 结论（先给答案）

**P0 取得决定性的新证据：lsd 确实启动了，且不止一次。**

- A4.1 晚段已经捕获但**从未回传**的 8 条流水线事件在本轮完整收到：
  `L1 ... count=8, dropped=0, log_available=1`；`Q5 ... count=8` 与之相符。
- lsd 实际 PID：**14、21、25**；UID/GID 实测 **501/501**（mobile）。
  PID14 的父进程实测 **PPID=1**（launchd），路径由 `find_stock_service`
  的完整路径匹配确认；同一次采样中 `last_bsd` 的 `pbi_status=2`。
- 三个实例均收到 kqueue `EVFILT_PROC` 的 NOTE_EXIT：
  **`flags=0x86000000`，`data=0x00000006`**，三次相同。
  按 XNU 的 `p_xstat`/wait-status 编码，低 7 位 `6` 是 **SIGABRT**，不是正常退出；
  没有退出码（不是 `exit(6)`）。`NOTE_EXIT_DETAIL` 请求已被接受，但高位的
  decrypt-fail/memory/codesign 等类别位没有置位。
- 实际出现三次退出（PID14、21、25），并在前两次退出后看到新的 lsd 实例
  （pid 14→0→21→0→25→0；`late_changes=5`、`late_exits=3`）。
  PID14 后至少发生两次重启；PID25 的退出事件发生在 168.657 s，此后直到
  采样终点 230.938 s 未再观察到 lsd。
- **S0 l 恢复**：state=2、ever=1、first=152.793 s、last=168.329 s、span=15.536 s、
  early_seen=1、late_seen=4、polls=80、early_exits=0、late_changes=5、late_exits=3。
- 第一实例首次被观察在 152.793 s；late watcher 在 153.800 s 重新记录到它。
  PID14 退出事件在 154.803→155.152 s 的 poll 之间；PID21 在 163.251 s 被看到、
  163.289 s 退出；PID25 在 168.329 s 被看到、168.657 s 退出。

**仍未取得的是 SIGABRT 的直接触发原因**（哪一条断言、哪个栈、哪个 Mach/XPC
返回错误）。本轮只得到部分核心日志：一条 99 字符的未闭合 G1 行
`[  152.531882]: lsd[14] triggered unnest of range 0x1f2000000->0x1f6000000 of DYLD shared region`
（表明 lsd[14] 已进入 dyld 共享区域处理），但未取得 ReportCrash 栈、launchd
spawn 直接返回值/errno、触发 lsd 的客户端或 MachServices 注册结果。
因此“退出信号”已证实为 SIGABRT，“为何 abort”仍未定。

**仍未进入桌面。** SpringBoard PID9 始终存活，但从 W1(152.793 s) 到
W2(230.943 s) 只有访问进展，没有显示客户端初始化；D1/D2 的 FB/IOSurface
open/attempts/clients/creates/swaps 全为 0。backboardd、runningboardd 的
CPU/pagein/IPC 计数在 W1→W2 完全不变；usermanagerd 早在 W1 前已 SIGABRT
消失。这不是 GPU/SMMU/显示驱动被证明有故障的形态。

## 1. 基线、镜像与最小变更

- 基线：A4.2 `resource-a42.img`，52,744,192 B，SHA-256
  `b0962b75732a49dff2370514cefeb4cea8524940c56317675f4b3c067269ecca`。
- 本轮镜像：**`outputs/resource-a43.img`，52,760,576 B，SHA-256
  `88752d33db457eaa640a934b32874328c1b72199b16dddcfe10a29688480023f`**。
- 内核不变（同 A4.1/A4.2）：SHA-256
  `38b217d4b6509cd567e03e7d76aa397565850fdba6674a287231f76c2ab7557c`，
  commit `2ac003ff624239acba2ac87f043e8c03d8c546b0`，
  Actions [`50982523335`](https://github.com/yang232138/houji-ios26-build/actions/runs/50982523335)。
  未改队列、a31/a32 内核、UFS/HFSX、dyld、SpringBoard、GPU/SMMU/显示驱动。
  无新云端构建请求。
- 未改原版 lsd 二进制、plist 或签名；未改原版服务；没有伪造 Mach 服务、
  强制成功、强制唤醒/跳过初始化、无限重启或持久写入。
- A4.3 相对 A4.2 的 HFS 只替换 helper；`/Applications` 仍是空目录
  (0:80/0775) 等挂载点，Data 卷不变（SHA
  `7c881c13eead461749eaa1a95721d18d17d754280847caf6dabb6c3f89f751d6`）。
  HFS catalog 比较结果：无增/删条目，唯一 changed 是
  `/usr/appleinternal/sbin/launchd.houji-data`；fsck OK。

### 1.1 观察器最小变更

1. **修复丢事件的实际原因**：A4.2 的 `fd_report()` 调用了 S0 统计，却没有
   调用已存在的晚段事件流水线；A4.1 的 Q5 明明显示 `life->count=8`，所以
   此前“无 PID/退出原因”是**没有回传**，不是没有记录。
2. 修复 late-life 的 labels 只有 `"brusc"` 5 项的缺陷（第 6 项 lsd 对应
   的 `labels[5]` 是 NUL，会截断 E1/Q2/Q3）；改为 `"bruscl"`。
3. `observe_resource_mount()` 移到 `observe_userstate()` **首次采样和
   kqueue watch 建立之后**再执行，仍早于原来的 90 s 循环；因此生命周期
   观察不再排在 md3 挂载之后。
4. 取消 5 条 RM 状态的逐字符回传（它们会消耗约 46 s，甚至越过 lsd 的存活
   窗口）。挂载逻辑、只读标志、文件 SHA 检查原样保留；是否成功由 a32 的
   `vfs/resource_read` 与 root 审计交叉证明。
5. 新增紧凑 L 记录（全部在既有 fd_report 与 `HoujiCacheThawAll()` 之后，
   不让新诊断挡住原 W/D/S0 输出）：
   - `L1`：late 窗口、poll 数、事件 count/dropped、log_available、manifest_failure；
   - `L0 l`：早期 lsd：first/last PID、seen、changes、exits、first/last exit PID、
     watch failures/error、first/last event flags/data；
   - `L2 l`：早期最后一份 BSD 短信息（pid/ppid/status/uid/gid/ruid/rgid）；
   - `L3 l`：late 的 current/watch、lookup errors、launchd mentions、seen polls、
     late changes/exits、first/last seen；
   - `E1 l`：kqueue NOTE_EXIT 事件（previous/ms、PID、flags、data）；
   - `C1 l`：观察到的 PID 变化及退出对象查询结果（bsd_error/path_result）；
   - `G0/G1`：最多读一次 kmsgbuf，只存 1 条匹配的 launchd/lsd 日志。
   事件缓冲仍为原来的容量 12，有界；本轮 `count=8,dropped=0`，无溢出丢失。

A4.3 helper：104,672 B，SHA-256
`213a7f0488bb9ba669f9867bbcd5294517a9243f8557da8aa8427df81bc28d03`，
CDHash `9b2d24f75657dc5c02e4b71c46fcb6daae6e2d3e`（arm64）；源
`work/a43/houji-ram-data-init2.a43.c`（48270 B 入口补丁后的最终源码）。

## 2. 离线编译、预检与镜像身份

- 新 root：226,492,416 B，SHA-256
  `af4599fd9c476f954c9feed84f9b48a810d8034b27ba0889efc483a060bce418`，
  CRC32 `5da059a3`；System SHA-256
  `28e0ef25b2d5870e611b9dbf0b6b7b7a87502919bcae97b2725c8c48b1421f88`。
  LZMA 42,549,861 B，wrapper `HOUJILZ1` SHA-256
  `03b531bcc1a2268839769ed35a2305df21bd09fbfe0ca370dea2e23be1fa376a`。
- DarwinBoot 以新 root CRC 重绑；镜像 fd SHA-256
  `96a11a258be7ecca3f48b02cdcd054c70004f73cf7b3455f2e980b1c242e3bf9`。
- preflight **PASS**：payload 68,153,344 B，SHA-256
  `bb6218ea95ba320142d99af00fb53a0eec84440e745b09df1edb87256c2db699`，
  payload CRC32 `8547afa5`，free clusters 563，guard margin 80,595。
  `device_tested=false` 是打包时状态；随后按 gate 只启动一次。
- audit_after PASS：44 个内核 source entries，无 undefined symbol；A4.1
  kernel receipt 相配。A4.3 gate 以 A4.2 为 prior，只允许
  `Payloads/kernel.macho.adt`、`Payloads/restore.lzma`、
  `Drivers/DarwinBoot.efi` 三项变化；32 项启动前 manifest 通过。
- 最终镜像内独立复核：A1/A2/dyld 原卷未变；`/Applications` 仍为空目录
  (uid0/gid80/0775)；新 helper 0:0/0755，SHA/CDHash 正确；root hash 正确。

## 3. 真机传输与诊断时序

- `armed` 的 boot id 前值 `4adfc497…99ad6c5e1b0`，恢复后
  `31c17910…2dc3d0b`；`boot_completed=1`, device=houji。
- `io.jsonl` 3,568 对 + `status.jsonl` 2,168 对 = **5,736 对**
  request/verified_ack，请求编号 1..5736 连续；另 32 个早期 resource_ack
  (seq/index 0..31)。无 pending，总计 1,503,657,984 B被 ACK。
  host 延迟 median 31 ms、p95 32 ms、max 2281 ms（末段 G1 后系统已
  thaw 并接近 trial-end，未丢任意 ACK）。
- 19 个 ack_stats，最后 `sample_ms=295,314`；最终 `md2_vfs=2`, `vfs=2`,
  `phase=5`, `device=3`, `registration_errno=0`, `resource_verified=32`,
  `files_matched=84`, `mismatch=0`, `queue_full=0`, `timeout=0`,
  `bad_response=0`, `md2/md3_rejected=0`。
- `first_md3_ro_ms=63216`、`md3_first_read_ms=62574`、`resource_read=11`、
  md3 grants=44（33→44）、`md3_bytes=8,423,424`（比 8,388,608 多 34,816 B）。
  md3 waits 仅 1 次（33,680 µs），md3 peak1。A4.3 的挂载未回归且更早：
  A4.2 的 first_md3_ro=78900，本轮 63216（早 15.684 s）。
- md2：requests/queued/dequeued/grants=5475，completed5474，failed0，
  peak5，waits2662，wait_us161,594,399，bytes228,564,726，firstread62309。
  相对 A4.2（waits3472、wait_us218,645,213、peak6）明显减轻；md2 仍稳定。
- **诊断时序优化效果**：S0 的 first sample 为 **72.761 s**，A4.2 为 108.585 s
  （提前 35.824 s），与 A4.1 的 71.425 s 基本一致。新 L 帧的 host 到达为
  263.88–295.81 s，**排在 W1(250.72–256.42)、W2(256.44–262.33)、
  MOUNT PASS(262.34–263.75) 之后**，没有挤掉旧 P2 证据。
- 完整 status 文本帧 26 条。之后的 `G1` 日志帧从 295.828 s 开始，到
  trial-end 前只收到 99 个字符、未收到 End 标记（`frame_decode_errors=
  ['unterminated']`）；全部 5,736 对 ACK 仍完整、无 pending。G0 表明当前
  kmsgbuf 中被本过滤规则匹配 41 行，但只捕获并选择了 1 行。**该 G1 是部分
  文本，不把缺失的余部当成已读取。**

## 4. lsd 生命周期（本轮P0核心证据）

### 4.1 原始 L/E/C 事实

```
S0 l,2,0,1,152793,168329,15536,1,4,80,0,0,5,3
Q5 152798,230939,80,0,8,0,0,2,0,0
L1 152798,230939,80,0,8,0,1,0
L0 l,14,14,1,0,0,0,0,0,0,0,00000000,00000000,00000000,00000000
L2 l,1,14,1,2,501,501,501,501
L3 l,0,14,0,0,0,0,4,5,3,153800,168329
E1 l,154803,155152,14,86000000,00000006
C1 l,154803,155152,14,0,3,0,0,-3
C1 l,162195,163251,0,21,0,0,0,0
E1 l,163251,163289,21,86000000,00000006
C1 l,163251,163289,21,0,3,0,0,-3
C1 l,167326,168329,0,25,0,0,0,0
E1 l,168329,168657,25,86000000,00000006
C1 l,168329,168657,25,0,3,0,0,-3
G0 104108,41,1
G1(partial) [  152.531882]: lsd[14] triggered unnest of range 0x1f2000000->0x1f6000000 of DYLD shared region
```

解码：

- `L2`: valid=1、pid14、ppid1、pbi_status2、uid/gid501/501、ruid/rgid501/501。
  这是实际 UID/GID 与父进程证据，不是按 plist 推断。
- 三条 E1 的 `flags=0x86000000` =
  `NOTE_EXIT (0x80000000) | NOTE_EXITSTATUS (0x04000000) | NOTE_EXIT_DETAIL (0x02000000)`；
  `data=0x00000006`：低 16 位为 wait 风格 `p_xstat`，低 7 位非 0 且非 0x7f
  → **WIFSIGNALED，WTERMSIG=6=SIGABRT**，不是正常 exit code 6。
  `data & 0x70000 == 0`：未携带 `NOTE_EXIT_MEMORY`、`NOTE_EXIT_DECRYPTFAIL`、
  `NOTE_EXIT_CSERROR` 等 detail 位。
- 三条 C1 的 `bsd_error=3`（ESRCH）、`path_result=-3`，是旧 PID 已在
  `proc_pidinfo/proc_pidpath` 不可见后的结果；不能把它的 parent/status0
  当作实际父进程/退出状态。父进程与 UID 采用 `L2` 的存活采样。
- 三个退出事件对应的实际 PID 为 14→21→25，事件时间（lifecycle 时钟）依次
  155.152、163.289、168.657 s。`late_changes=5` 与 0→21、0→25、以及
  三次 PID→0 完全一致。
- **重启观察**：第一个 PID14 明显是 launchd 子进程（PPID1）且有原版按需
  plist；随后新 lsd 实例21、25出现，说明实际发生重启。现有 C1 记录在
  命中新 PID 时没有保存新 PID 的父进程，因此 PID21/25 的 PPID 未实测；
  不把“新实例出现”过度写成“已直接读取 launchd 重启决定”。
- 观察到 PID25 退出后到 230.938 s 无新 lsd；不能推断 300 s 以后。

### 4.2 关键结论与边界

- **已确认**：lsd 的 job 被加载/能被启动（PID14,PPID1;路径匹配；
  plist存在），实际执行到至少 dyld shared region 处理，产生了真实 UID501
  进程，然后三次以 SIGABRT 终止并至少两次重现。
- **未确认**：触发 lsd 的那个 Mach/XPC 客户端；launchd 的 spawn 直接
  返回值/errno；MachServices 是否完成注册；dyld 初始化是否完成并进入
  `_LSServerMain`；abort 断言/栈或 os_reason 细节。`launchd_mentions[lsd]`
  为 0（`L3` 第6字段），原版 kmsgbuf 中没有同时含 `launchd` 与 `lsd` 的
  行；`manifest_failure=0` 只针对旧版明确的 persona manifest 错误串，
  不能解读为 persona/容器正常。
- `E1` 只给信号，不提供 C++/ObjC 断言名；`G1` 的 partial 行只是 dyld
  shared cache unnest 记录，不是崩溃原因。没有 `/usr/libexec/ReportCrash`
  可执行文件（OSAnalytics.framework 存在），本轮也没有获得 crash report。
  因此“lsd 为什么 abort”仍是下一轮直接问题，而不是“lsd 未启动”。

## 5. P1：当前依赖核对与未改动原因

对最终 A4.3 root/Data 的 HFS 独立枚举（详细值在
`work/a43/dependency-audit.json`）：

| 项 | 当前状态 | 结论 |
|---|---|---|
| `/usr/libexec/lsd` | 存在，58,368 B，SHA `8a5c0497…e5ea1` | 原版未改 |
| `/System/Library/LaunchDaemons/com.apple.lsd.plist` | 存在，829 B，SHA `5fdb86a8…d30205` | Label com.apple.lsd；ProgramArguments `/usr/libexec/lsd`；UserName mobile；**无 RunAtLoad/KeepAlive**；14 个 MachServices；ThrottleInterval=1；EnableTransactions=true |
| passwd/group | `mobile` uid501/gid501、`mobile` group501 | 静态用户/组条目存在 |
| required dylibs | MobileCoreServices、Foundation、libobjc、libSystem、CoreServices 全部在当前 dyld cache 清单 | 无缺失的 named required dylib |
| `/private/var/mobile/Library/Preferences` | 存在 | Data 基础目录 |
| `/private/var/db/DarwinDirectory/{local/users,local/groups}` | 存在 | 静态目录在 |
| `/private/var/containers`、`.../mobile/Containers` | **缺失** | 用户/应用容器根缺失 |
| `/private/var/mobile/Library/UserManagement` | **缺失** | 与usermanagerd失败风险相关但因果未证 |
| `/private/var/keybags`、`.../keybags/backup`、`/private/var/PersonaVolumes` | **缺失** | 未在本轮添加（前轮 keybag1 仅离线后停止，且K80参考不支持“补目录=修复”） |
| `.../Library/Caches/com.apple.LaunchServices`（mobile/root） | **缺失** | LaunchServices缓存/DB目录无；未写入未知数据 |
| `/usr/libexec/containermanagerd`（及 _system） | **缺失** | 未在本轮补，缺证 |
| `/usr/libexec/ReportCrash` | 缺失（OSAnalytics framework 在） | 不能获得崩溃栈的一原因；本轮未补 |

这些是真实静态缺口，但未取得它们与本轮 SIGABRT 的因果关系。遵循
“证据不足先补诊断”：A4.3 **没有**补 containermanagerd、没有新建 11 个
数据目录、没有加 keybagd、没有改 lsd plist 的 Load 条件、没有伪造服务。
新确认的实际启动/退出使下一轮可以对“为什么 abort”做单一变量实验，而不是
继续猜缺 lsd。

## 6. P2 / backboardd / usermanagerd 当前等待状态

- SpringBoard：S0 s state1、PID9、first72761、last230938、span158177 ms、
  early_seen9、late_seen80、polls80、changes0、exits0。**它没有退出**；
  “存活”不等于进入桌面。
- W1=152.793 s，W2=230.943 s（本轮没有W3，因为usermanagerd已在late段前
  消失，没有 on_um_exit 样本）：
  - SpringBoard：W1 waiting0/unint1、pageins1065、sent19、recv9、CPU22274；
    W2 waiting3/unint0、pageins2094、sent103、recv16、CPU41685。
    W1→W2：pageins+1029、sent+84、recv+7、CPU+19411。**仍有活动进展，
    不是全期静止**；但没有任何显示客户端打开。
  - backboardd：W1/W2 完全相同：waiting3/unint0、pageins1096、sent62、
    recv26、CPU12903。**在152.793 s 已停止可见进展**。
  - runningboardd：W1/W2 完全相同：waiting3/unint0、pageins925、sent79、
    recv30、CPU10514（本轮也在W1前停止进展）。
  - usermanagerd：S0 u state2、ever1、first72761、last122781、span50020、
    early_seen6、early_changes1、early_exits1、late_seen0；W1/W2 absent。
    另外 `fd_um` 的 X1 u 记录 PID8、时间132782、`flags=0x86000000,
    data=6` → **也是 SIGABRT**。实际退出发生在最后看到122.781 s 到
    132.782 s 事件之间。
- D1/D2：`fb_pub=1`, `surface_pub=1`，但 opens0、clients0、
  surface_clients0、attempts0、creates0、backboard0、SpringBoard0、
  swaps0、copies0；D1与D2完全相同。
- 因此当前最早图形阻塞在**任何 FB open/IOSurface client/create 调用之前**：
  `backboardd`/`runningboardd` 已静止，`usermanagerd` 和 `lsd` 都 SIGABRT。
  目前没有证据指向 GPU/SMMU/帧缓冲驱动失败。不能从 W 的状态位去断言
  精确等待地址或死锁；需要下一步的 crash/stack 或Mach/XPC查询证据。

## 7. P3 挂载策略核对

- `/Applications` 是真实 md3 HFSX 只读挂载，flags 仍为
  RO|NOSUID|NODEV|NOEXEC。A4.2 的 `RM2 mount-ret=0`、`RM3 vfs-ok` 与
  Info.plist SHA 验证成功仍有效；A4.3 移除的是重复的文本回传，不是挂载
  行为或安全限制。
- 原版资源卷只带 Preferences.app（包含可执行文件及其资源/元数据）而非
  完整系统 App 集；当前 root `/Applications` 预置为空 dir，挂载覆盖后
  路径是原版 `/Applications/Preferences.app`。本轮没有观察到 lsd 扫描
  大量应用（md3 在44 requests后停止），也没有可执行文件 exec 尝试。
- **不因存在 noexec 就直接移除**：元数据枚举/Info.plist读取不需要执行；
  没有证据表明 noexec 导致本轮 SIGABRT。保留四项限制；如后续证明需要
  launch app executable，再依据原版卷内容/安全约束另做单变量评估。

## 8. 诊断串行阻塞已显著减轻

| 指标 | A4.2 | A4.3 | 判定 |
|---|---:|---:|---|
| S0 first sample | 108.585s | **72.761s** | 提前35.824s，回到A4.1基线附近 |
| first_md3_ro_ms | 78900 | **63216** | 早15.684s |
| md3 waits | 6 | **1** | 竞争显著降低 |
| md2 waits / wait_us | 3472 / 218,645,213 | 2662 / 161,594,399 | 减轻 |
| md2 grants | 5059 | 5475 | 更多总读，但主事件记录已补齐 |
| 最晚完整 L 结束 | 未回传 | G0 295.81s | 所有8事件无dropped |

关键时序：W1/W2/MOUNT PASS 均在生命周期后置记录前到达；L1..G0 在
263.88–295.81 s 送到，恰好赶在300s前；G1在295.828才开始并仅收到99字符。
下一步若保留日志，要在**不迟于L事件之后立即优先发1条短G1**，或在
fd_report之前发；本次首条lsd事件未被日志挡住。

## 9. M0–M10 本轮更新

| 里程碑 | A4.3 结论 | 依据 |
|---|---|---|
| M0 传输/完整性 | **PASS（有已知尾帧截断）** | 5,736 ACK全连续、0 pending、32 resource_ack；26完整帧；G1部分仅因trial-end，非ACK丢失 |
| M1 md2 只读缓存 | **PASS** | md2_vfs2、84/84、mismatch0、failed0、waits下降 |
| M2 md3注册/打开 | **PASS** | phase5/device3/reg0/verified32；vfs2 |
| M3 md3实际读取+mount | **PASS** | firstread62574、first_vfs2_ro63216、grants44、read11、bytes+34816、md3fail0 |
| M4 普通文件路径/内容SHA | **保持 PASS（A4.2已验；本轮文件读取代码未变但不再逐条RM回传）** | vfs2/read11；Info.plist 路径读+摘要另见A4.2原证据 |
| M5 双卷3:1/无饥饿 | **部分通过** | 真实md3 wait1、md3 44/44完成无timeout/rejected；无逐grant时序，不能证明严格3:1序列 |
| M6 lsd生命周期/退出原因 | **重大进展、部分通过** | 实际PID14/21/25、ppid1、uid/gid501、3次SIGABRT、2次重现；**abort断言/栈与触发客户端仍缺** |
| M7 SpringBoard/daemon等待诊断 | **PASS** | S0/W1/W2完整；PID9存活；usermanagerd SIGABRT；backboardd/runningboardd静止 |
| M8 真实FB/IOSurface客户端创建 | **未通过** | D1/D2 opens clients attempts creates swaps copies全部0 |
| M9 原版SpringBoard桌面可见 | **未通过** | 无可见UI证据，D计数无首次显示访问 |
| M10 Android自动恢复 | **PASS** | 20:26:20 boot_completed1、新boot id、无持久写入 |

**最早未通过环节**：功能链仍卡在用户态。**lsd 的 job/启动已被证实并且每次
以 SIGABRT 退出**；进一步原因未定。图形链最早阻塞仍在任何 FB/IOSurface
客户端调用之前（M8），不存在可据以改GPU/驱动的调用失败证据。

## 10. 证据文件

- 真机：`outputs/resource-a43/{events.jsonl,timeline.jsonl,io.jsonl,
  status.jsonl,analysis.json,all-frames.json,lsd-lifecycle.json,
  gate.json,armed.json,boot-attempt.json,stdout.log,stderr.log}`。
- `analysis.json` 含完整19个ack_stats、5736对账、26帧+partial、结构化
  `lsd_events`。`lsd-lifecycle.json`为精简可读版本。
- 离线：`work/a43/{hfs.json,root-verification.json,preflight.json,
  post-publish.json,firmware-delta.json,dependency-audit.json,verify-a43-root.py,
  evidence.py,houji-ram-data-init2.a43.c,patch-a43.py,final_generated/,...}`。
- 启动前 manifest：`outputs/resource-a43.sha256`；终态归档哈希：
  `outputs/resource-a43/sha256.txt`。
- 唯一一次 boot：`armed.json` + 一份`boot_result`；`link_closed` 的
  `pending=false`，是trial结束，不是中途坏包。
- 云端基线：仓库 `yang232138/houji-ios26-build`；A4.2归档tip
  `63892485c9da9fe7d89c4f656ae3ebc12df9d491`；内核/回执仍为 A4.1
  commit `2ac003ff624239acba2ac87f043e8c03d8c546b0` 和
  [Actions run 50982523335](https://github.com/yang232138/houji-ios26-build/actions/runs/50982523335)。
  A4.3未改内核源，未触发新Actions。
- A4.3归档源提交：branch `ci/resource-a43`，commit
  [`4ff00034f157744dd51e2abd61b7b9cdbf46ce41`](https://github.com/yang232138/houji-ios26-build/commit/4ff00034f157744dd51e2abd61b7b9cdbf46ce41)
  （只加 `ci/houji-resource-a43/**` 源码/脚本/报告/紧凑证据）。

## 11. 下一步最短因果实验

1. **优先获取 lsd abort 详情**：不是再统计“lsd在不在”，而是取得其断言/
   崩溃日志/栈或 os_reason。可评估已有 ReportCrash/OSAnalytics 路径是否
   可用；不要改原版 lsd 二进制，不要强制成功。若需内核观察，先证明现有
   kqueue/data、kernel log、用户态资源不够。
2. 同轮可对照比较：`usermanagerd`（PID8，132.782s SIGABRT）与三个 lsd
   的 abort 是否有同一断言特征；重点是 UserManagement/容器/LaunchServices
   cache 这些已确认缺失目录与真实调用的因果，而非盲补目录。
3. 图形链保持 D1/D2 采样；一旦有 FB open attempt 或 IOSurface client
   attempt，再按实际失败点处理 driver/SMMU。不要现在先改GPU。
4. 若保留 G1 日志：应在 L1/L0/L3/E1/C1 后、时间窗口内**立刻发一条消息**
   或压缩为更短摘要，并设定时间守卫；本轮证明整个 `G1` 130字符在后期
   来不及发完。
