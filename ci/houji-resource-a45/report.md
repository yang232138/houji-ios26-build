# houji A4.5 — usermanagerd 崩溃栈取得；lsd 容器错误文本未取得

唯一一次 A4.5 RAM-only 启动：**2026-12-24 18:03:21.830 armed → 18:03:31.773
`fastboot boot` rc=0 → 18:08:54.294 collector stopped → 18:09:14.872 Android
自动恢复**（`boot_completed=1`，新 boot-id hash `05ca968a…`）。没有 flash、
erase、持久分区写入，也没有第二次启动。

## 0. 一句话结论

- **usermanagerd 的真实崩溃栈已取得**：`exception_log_max_pid=1000` 有效
  （早/晚快照都看到 `exception_log_max_pid` 已启用）。V1E/V2E 给出 PID8
  的 5 个栈字（4 个非零 + 1 个 FP 终止 0）。按 slide `0x2d30000` 解析：
  - `0x102d4ec4c - 0x2d30000 = 0x10001ec4c`，位于 **usermanagerd**
    `0x10001e458` 函数内，是 `0x10001ec48: bl _abort_with_reason` 的
    返回点；
  - 此调用前把 `x2` 指向 **`"Daemon failed to load persona manifest."`**
    （`w0=2, w1=6, x3=0`）；
  - 上一帧 `0x102d86df8 - 0x2d30000 = 0x100056df8`，是会话初始化/主流程
    函数 `0x100056ae0` 内 `0x100056df4: bl 0x10001e458` 的返回；附近有
    `USERMANAGERD SESSION SETUP DONE` 等字面量。
  - 因此 **usermanagerd SIGABRT 的直接路径已确认**：persona manifest
    加载失败分支调用 `_abort_with_reason`，message 即上述字面量。为什么
    manifest 读失败（具体路径、errno、缺失文件）本轮没有捕获，仍是下一层
    未决问题。
- **lsd 的新增错误值/错误描述未取得**。本轮送到 `TL6 userabort_saved:
  lsd[14] x20=0x1010727e0 x19=0x1010719a0`，但全程没有收到
  `userabort_str` 或 `userabort_detail` 文本行；540 字符发送预算在 partial
  TE4（SpringBoard systrace）处耗尽。因而只能确认 lsd 仍走 CoreServices
  容器查询 abort 路径（17条 lsd userabort），**不能把 INVALID_PERSONA 等
  当作本轮已确认事实**。
- **Q5 dropped=11 已修复并验证**：`LateLifeCapacity` 12→64 后
  `Q5 151467,230158,83,0,23,0,0,1,0,2`：count=23、dropped=0（A4.4为
  count=12、dropped=11）。
- 无功能性修复：没有补 persona、containermanagerd 或容器目录，没有改
  原版 abort/服务/查询结果。本轮改的是诊断 helper、boot-arg、以及一处
  仅打印首崩寄存器/字面量的内核诊断 overlay。

## 1. 本轮改动

### 1.1 内核（唯一改动，纯诊断）

- 以 A4.1 内核 commit `2ac003ff…` 为父，在
  `ci/houji-ufs-cache/build.sh` 的 `a32_integrate.py` 之后追加调用
  `a45-abort-regs-overlay.py`；新分支 `ci/resource-a45-kernel`。
- overlay 只改 `osfmk/arm64/user_exception_trace.c` 的 `user_abort_trace()`：
  - 对首个 lsd / usermanagerd 的 `user_abort_trace`，打印：
    - `userabort_detail: <name>[<pid>] pc=… lr=… sp=…`
    - 在 `_abort` 栈帧读取 `fp-16`（保存的 caller x20）和 `fp-8`
      （x19）：`userabort_saved: … x20=0x… x19=0x…`
    - 若保存的 x20 经 `copyinstr` 可读且文本可打印（最多511字节；UTF‑8
      高字节替为 `?`），打印 `userabort_str: <name>[<pid>] "…"`。
  - 不修改信号、返回值、abort 控制流或栈；不跳过原版 abort。
- 编译所用 commit 最后更新为 `942e9e00b68691677162cb6c9abf66251d79e29d`
  （修复了 UTF‑8 箭头误判与 signed char 判定；旧两次构建取消）。  
  新 kernel：24,195,456 B，SHA‑256
  `1bf707774fa4943f20bbc795adb890eff2098a48fedeb996f04266c6eb46a2e8`；
  Actions run **51557962636** 成功（09:57:53Z结束，约15分钟排队+编译），
  receipt commit `942e9e00…`、run `51557962636`。没有第二次云构建。
- 是否真正生效：boot_args 明确含 `exception_log_max_pid=1000`，且 V0
  的早/晚 `exception_log_seen` 都为 **1**（内核启动行 “Logging all
  exceptions where pid < exception_log_max_pid (…)” 在 kmsg 中）。

### 1.2 helper

- 保留 A4.4 的早段 kqueue 安装、静默 md3 挂载、安全 flags、fd_report 顺序；
  新增两个 kmsg 快照：`observe_userstate` 后立即存 `g_a45_early`，
  `observe_late_life` 后再存 `g_a45_late`。两个快照各解析：
  - `userabort:` 的 lsd/usermanagerd（每个服务各保留首条栈）；
  - `usertrap:` 计数/首行（本轮0）；
  - `userabort_detail/saved/str` 行及匹配 container/persona/error/fail 等
    词的内核 kmsg 行（按分数保留最多6条）；
  - `exception_log_max_pid` 启用标记。
- 晚段生命周期 buffer **12→64**。
- 发送：
  - `V0 <early6字段>;<late6字段>`（字节数、lsd行数、um行数、总abort行数、
    usertrap行数、exception_log_seen）；
  - 仅发送 usermanagerd 的栈（早段优先，否则晚段）：`V1E u,pid,slide,n`
    与 `V2E u,pid,<低36位规范地址…>`；最多24帧；
  - 文本按分数排序后以 `T<phase><tag> <chunk>` 发送，**总预算540字符**；
  - 本次早/晚文本发送到 partial TE4，剩余文本未发完（见§4）。
- A4.5 helper：104,832 B，SHA‑256
  `044a5d878b34e5fe5c62171d548339f77e7fcfa2fddc3523a485ed836c424f1a`，
  CDHash `f0b9c72e0d9ca49b51b3988f39738d234c37f463`。已通过A4.5 C测试
  （早/晚捕获、评分排序、V/T帧、预算封顶、priority lsd str）。

### 1.3 镜像与预检

- A4.4 System HFS 上仅替换 helper，A4.4 Data 不变；root 重新压缩、DarwinBoot
  重新绑 root；新 kernel/ADT/TOML 入包。
- `EFI/UniXNU/unixnu.toml` 因 boot_args 改动而变化，此外仅
  `Payloads/kernel.macho`、`Payloads/kernel.macho.adt`、
  `Payloads/restore.lzma`、`Drivers/DarwinBoot.efi` 变化；无其他 payload 文件变化。
- root：226,492,416 B，CRC32 `e329e33f`，SHA‑256
  `d7498ad259f630391465cc3bc627d64b1685e83cf58bb4ca36f2fc1470574bce`；
  System SHA‑256 `f19230c115439bdc355d0a640bcad72abc22fd807861fda114f690b4f86319c8`；
  LZMA wrapper 42,540,688 B，SHA‑256 `cac61872…0e2f6c`。
- 最终镜像：**52,752,384 B，SHA‑256
  `7069025366990dd1e5b33e47e1cd581ebdf2c1c9cb400100c88d7b9df82c57e7`**。
  预检 PASS；独立 gate PASS；root验证 PASS；audit_after PASS。
- boot_args（完整末段）：
  `... systrace=1 systrace_name=SpringBoard exception_log_max_pid=1000`。
  这是相对A4.4唯一新增的boot token。kernel receipt/source hash核对通过,
  `kernel.macho` SHA与receipt一致。
- **真实日志开销**：早段kmsg 52,979 B；晚段114,988 B。A4.4晚段103,958 B，
  本轮晚段多11,030 B（约+10.6%）；此值包含新增内核detail/regs/str行及
  exception_log与两次快照等共同影响，不能单独归因给
  `exception_log_max_pid`。未见因此导致的 md2/md3/ACK 性能失败。

## 2. 真机运行与基线

- timeline：18:03:21.830 armed；18:03:22 bootloader；18:03:31.773 boot_result
  rc0；18:08:54.294 collector stopped；18:09:14.872 Android
  recovered（boot_completed=1）。ADB boot-id hash 前 `256754bf…`、后
  `05ca968a…`。host 采集窗口约322 s（含启动开销）。
- 请求：5,773 个（io 3,604对；status 2,169请求/2,168 ACK）。**5,772 对**完整，
  1 个请求 **5773 未配对**（最后字符 chunk 19996 没获ACK，因采集结束）。
  `resource_ack` 32个（seq1..32）；`ack_stats` 18个；最后
  sample_ms=293,979。延迟 median 31 ms、p95 32 ms、max 2,282 ms（max含
  本轮尾部阻塞/停止附近）。
- 最终快照（sample 293,979）：phase5、device3、registration_errno0、
  resource_verified32；**vfs=2、md2_vfs=2、files_matched84、mismatch0**；
  md3 requests/grants/completed=44、resource_read11、bytes8,423,424、
  waits1/32,912 µs、peak1、first_md3_ro_ms61,881、md3_first_read_ms61,219；
  md2 requests/grants5506、completed5505、waits2692/160,944,150 µs、peak5、
  bytes232,021,744；failed/rejected/timeout/queue_full/bad_response全0。
  map0=map1=0xffffffff、map2=0xfffff。安全/存储基线保持。
- 状态帧：**20 个完整** + 1 个 partial（request5601，TE4，82字节正文；
  没有 end/chunk20001）。解码未发现字符错误。

## 3. usermanagerd：本轮取得真实栈

### 3.1 原始 V 记录

```
V0 52979,0,1,1,0,1;114988,17,1,18,0,1
V1E u,8,f2fc000,5
V2E u,8,24223d640,102d4ec4c,102d86df8,103148c1c,0
```

- V0 early：52,979 B、lsd0、um1、total1、trap0、exc1。
- V0 late：114,988 B、lsd17、um1、total18、trap0、exc1。
- usermanagerd PID8 的5个值：4个非零 + 一个0终止。slide=0xf2fc000
  是shared cache的slide（只用于将第一帧 `0x24223d640` 归到
  `/usr/lib/system/libsystem_kernel.dylib+0x34640`）。

### 3.2 对 usermanagerd 主程序的 slide/调用点核对

`work/a44/usermanagerd.readonly.bin` 的 `__text` 起始
0x1000011a8（随后是auth/objc stubs）。取 usermanagerd 程序 slide
`0x2d30000`（0x4000对齐）：

- `0x102d4ec4c - 0x2d30000 = 0x10001ec4c`；反汇编在
  **0x10001ec48: `bl 0x1000b08d0` → stub `_abort_with_reason`**，
  所以0x10001ec4c是调用后的返回点。
- 紧邻该调用前的代码把 `w0=2, w1=6, x2=<literal>, x3=0`，literal
  为 **`"Daemon failed to load persona manifest."`**。同一函数
  0x10001e458 内还有 `"Loaded persona manifest"`、
  `"Failed to load persona manifest: %{darwin.errno}d"` 等字面量。
- `0x102d86df8 - 0x2d30000 = 0x100056df8`；反汇编
  0x100056df4: `bl 0x10001e458`，因此它是调用后返回；函数起点
  `0x100056ae0`，附近有 `"USERMANAGERD SESSION SETUP DONE"`。
- frame3 `0x103148c1c - 0x2d30000 = 0x100418c1c` 不在 usermanagerd
  任何可执行段（也不在共享cache范围）；不把它冒充代码符号。frame4=0
  是FP终止。

**已确认**：usermanagerd 的首次 SIGABRT 是 `persona manifest` 加载失败
分支调用 `_abort_with_reason`；不是从 `__pthread_kill` 的普通 abort
路径产生，所以A4.4没有normal userabort行。**未确认**：具体manifest
路径真实存在性差异、errno、缺失文件（`Failed to load persona manifest:
errno` 日志其数值没进入host证据），以及第3个栈字。

### 3.3 与A4.4的对照

- A4.4 `U0` usermanagerd=0，A4.5 **1**；`V1E u`与完整调用点确认了新栈。
- A4.4的S0u为 late_exits1/last177518；A4.5为first71424、last166192、
  late_exits1（退出时刻不同但同一模式）。

## 4. lsd：容器错误文本没有取得

- V0 late lsd_lines=17、abort_total=18（um1）、trap0；说明lsd仍持续崩溃
  （S0 l: first151449、last180976、late_changes13、late_exits7）。
- 唯一相关的 lsd 文本行是：

```
TL6 userabort_saved: lsd[14] x20=0x1010727e0 x19=0x1010719a0
```

- **没有收到** `userabort_str: lsd[...]`（本应给出
  container_error_copy_unlocalized_description 的文本），也**没有收到**
  `userabort_detail: lsd[...] pc/lr/sp` T行。因此：
  - 没有足够证据选定 `INVALID_PERSONA`、SYSTEM_PROXY、containermanagerd
    不可用或其他errno中的任一种；
  - x20槽`0x1010727e0`只证明读到了_abort栈帧的保存值，不能从指针恢复字符串；
    内核未将该地址读成可打印用户串（或该行未及回传）；
  - 不能报告 lsds 容器查询的“实际返回值、错误域、错误码、错误描述”。
- 发送时间线：V0 270.03s、V1E 272.81s、V2E 274.03s、TL6 277.39s、
  TE0 281.52s、TE3 286.67s、**TE4 partial 296.78s**（正文只到
  `/System/L`，随后采集结束）。540字符预算/尾部时间在此耗尽，故
  detail/str等后续文本未发出（无法区分它们在数组里还是没有通过内核
  printable判断）。这是本轮最关键的诊断不足。
- 与K80历史对照：同23G90 K80曾定位 `_LSServerMain →
  -[_LSDefaults preSydroFSecurePreferencesFileURL] → -[_LSDefaults
  userContainerURL]` 并归因为INVALID_PERSONA。A4.5 lsd路径/调用和
  A4.4一致，仍是高度一致的**假设**；A4.5没有取得错误码/描述，不能升级为
  已确认。

## 5. 文本/预算结果（哪些实际到达）

完整 T 文本：

1. `TL6 userabort_saved: lsd[14] x20=0x1010727e0 x19=0x1010719a0`
2. `TE0 userabort_saved: usermanagerd[8] x20=0x16d0cf550 x19=0xdc1a0a824223d640`
3. `TE3 systrace: SpringBoard[9] open(0x16f6cfac8, 0x1000104, 0x0,
   0x16f6cfe28) "/System/Library/FeatureFlags/Domain/containermanagerd.plist" = 2`

partial（未完成）：

4. `TE4 systrace: SpringBoard[9] open(… ) "/System/L`（82字节正文）

- 本轮的文本选择把两条 `userabort_saved` 与两条SpringBoard systrace行排在
  实际发送序列中；`userabort_detail` 与`userabort_str` 均未出现。
- `TL6/TE0` 的 tag 是原数组索引（不是排序名次）。TE3/TE4 是从kmsg中
  成功抓到的 SpringBoard open失败行，**不是lsd容器错误**；不能把它当根因。
- **Q5 修复验证**：late-life evidence `Q5` 全值
  `151467,230158,83,0,23,0,0,1,0,2`；count23（容量64）且 dropped0。
  S0 l late_changes13/late_exits7 与um等事件均保存；A4.4 dropped11问题解决。

## 6. SpringBoard / 图形 / usermanagerd

- W1=151.449s：SB waiting0/unint1 pageins1068、sent19、recv9、CPU22330；
  bbd waiting3/pageins1075/sent62/recv26/CPU12917；rbd
  waiting3/pageins922/sent79/recv30/CPU10408。
- W2=230.171s：SB waiting3/unint0 pageins2094/sent103/recv16/CPU42670；
  bbd/rbd 与W1同。
- W3=166.781s：SB waiting1/unint1 pageins1433/sent37/recv14/CPU28887；
  bbd/rbd同W1。
- D1=D2：fb_pub1、surface_pub1，opens/clients/surface_clients/attempts/
  creates/bb/sb/swaps/copies **全部0**。没有首次FB open/IOSurface client/
  create或显示提交证据；图形初始化没有进展。
- usermanagerd的已确认manifest abort是当前用户态链最具体的一处；lsd
  容器失败仍只是延续A4.4路径，具体错误未取。SpringBoard自身上述waiting
  状态持续波动，backboardd/runningboardd计数稳定不变。

## 7. 验收对照

| 目标 | 本轮结果 | 说明 |
|---|---|---|
| 取得 usermanagerd 崩溃栈 | **PASS** | PID8、V1E/V2E，slide/call/literal证实 `_abort_with_reason` + “Daemon failed to load persona manifest.” |
| 查清 manifest加载失败底层errno/路径 | **未达成** | 只到sub原因“manifest load failure”，未获得errno/路径/缺失文件 |
| lsd容器查询实际返回值/错误域/码/描述 | **未达成** | 仅TL6保存的x20/x19指针；无userabort_str/detail；预算在partial TE4耗尽 |
| exception_log_max_pid生效 | **已验证** | boot arg=1000；V0早/晚exception_log_seen=1 |
| 早/晚kmsg snapshot | **PASS** | V0 early52979B/late114988B，早1 um userabort、late17 lsd |
| Q5 dropped=11 | **PASS（修复并实测）** | 23/0，容量64 |
| 与K80成功修复核对 | **部分** | lsd层仍与历史userContainerURL一致；本轮未得错误码，不能确认INVALID_PERSONA；usermanagerd路径现已确认到manifest abort |
| 共同根因 | **未证明** | usermanagerd manifest abort与lsd容器查询有关联假设；无lsd错误码，不能写同根因 |
| 最小修复 | **未实施** | 本轮无用户态改动；不伪造persona/查询；不改abort |
| 图形客户端首次出现 | **未达成** | D1/D2全零，与A4.4同 |
| 传输/完整性 | **部分/终止尾** | 5772/5773请求配对，1 pending；20完整帧+1 partial TE4 |
| 唯一启动/无持久写/Android恢复 | **PASS** | 1次fastboot boot，无flash/erase，18:09:14恢复 |

## 8. 下一步（建议）

1. **先补 lsd 错误文本/errno**：下一轮应优先尝试把 `userabort_detail`/
   `userabort_str` 发送顺序提到最前或缩短/分阶段发送；仅需保持540字符但
   必须先发 `userabort_str`，不要先发generic systrace/kmsg文本；或者缩到只
   发2行，确认container_error文本后再发registry栈。若可取得原版
   `container_error_get_type/get_category/get_posix_errno` 的返回值，则更能
   定位具体分支。禁止伪造结果。
2. **usermanagerd 下一步**：用已知栈定位 `0x10001e458` 中“Failed to load
   persona manifest: errno”的路径/errno；补对应persona manifest或数据
   来源之前必须先有这一errno证据。不能只凭历史日志猜缺某目录。
3. lsd的K80-INVALID_PERSONA仍是假设；只有本轮/下轮的实际error值能确认。
   目前没有依据进行containermanagerd/目录大补。
4. 保持内核/存储/显示基线；本轮只新增诊断overlay，功能修复尚未做。

## 9. 交付与哈希

- 镜像、预检、gate、helper/root：见§1.3。完整summary：
  `outputs/resource-a45/analysis.json`。
- 新内核栈：`outputs/resource-a45/usermanagerd-stack.json`。
- 所有解码帧：`outputs/resource-a45/all-frames.json`（含partial TE4）。
- 编译验证/源：`work/a45/a45-abort-regs-overlay.py`、
  `work/a45/patch-a45.py`、`work/a45/evidence.py`、
  `work/a45/symbolize_usermanagerd.py`、`work/a45/tests/a45_parser_test.c`。
- 内核诊断分支 `ci/resource-a45-kernel`最终commit
  `942e9e00b68691677162cb6c9abf66251d79e29d`，run51557962636。
- A4.4归档保持原样（`ci/resource-a44` tip `b2974ad2…`）。

