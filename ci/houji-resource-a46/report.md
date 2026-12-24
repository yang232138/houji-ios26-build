# houji A4.6 — Persona Manifest 功能修复与真机验证

唯一一次 A4.6 RAM-only 启动：**2026-12-25 05:17:20.526 armed → 05:17:49.293
`fastboot boot` rc=0 → 05:23:11.746 collector stopped → 05:23:32.548
Android 自动恢复**（`boot_completed=1`）。没有 flash、erase、持久写入，
也没有重试。使用的镜像：

**52,744,192 B，SHA-256 `258d44fcd81f4af9cf12d78ff8c7fe827461bd938322d5a40b11c909bf648476`。**

## 0. 本轮结论

1. **找到了 Persona Manifest 的实际失败路径并实施最小修复：**
   - usermanagerd 的加载函数实际读取
     **`/private/var/keybags/persona.kb`**。
   - A4.5 Data 里整个 `/private/var/keybags` 都不存在，路径不存在 →
     `read nil` → 失败状态 2（Darwin **ENOENT**）→
     `"Failed to load persona manifest: ..."` →
     `_abort_with_reason("Daemon failed to load persona manifest.")`。
   - A4.6 按 K80 v23 已有的空 first-boot v1 persona 配方，补上
     `keybags`（0:0, 0700）和 133 B binary plist `persona.kb`
     （0:0, 0600；`UsePersonaManifestVersion=1`、
     `UsePersonaGenerationID=1`、`UserPersonaDictionary={}`）。
2. **usermanagerd 的原 SIGABRT 路径已消除：**
   - 早/晚 V0 的 `um_lines` 都是 **0**（A4.5 为 1/1）；全部 16 条
     userabort 都是 lsd，usermanagerd 为 0。
   - `S0 u,1,8,1,91176,230419,139243,9,66,66,0,0,0,0`：PID8 从 91.176 s
     到最后一次轮询 230.419 s 一直存活，state=1，changes=0、exits=0
     （A4.5 是 state=2、late_exits=1）。`X1 u,0,0,0,0,0` 也没有退出。
   - 这是**行为层面强证实**；但没有直接取得
     `USERMANAGERD SESSION SETUP DONE` 或
     `Loaded persona manifest` 日志，也不存在 `usersession.kb`，
     因此严格按 M4/M5 标准仍只能记 **部分**，不能把“未崩溃”写成
     “会话初始化完成”。
3. **lsd 没有随 Persona Manifest 修复而恢复：**
   - 仍走完全相同的 CoreServices 容器查询 abort 栈（10个规范地址与
     A4.4 精确相同；`__LSServerMain+0x31c`、`_abort+0x94` 等）。
   - 本轮终于取得完整 `userabort_detail`：
     PID13，`pc=0x24f0f81d0 lr=0x1ff07d7dc sp=0x16f2e3220`。
     规范化后 PC=`___pthread_kill+8`、LR=`_pthread_kill+0x10c`。
   - `userabort_str` 仍为 **0**：`C0` 明示 `L:l70/56/0`，没有 `str`
     K记录。saved x20=`0x10134b1d0`、x19=`0x101349950`；该指针在退出
     hook 时不是可打印 C 字符串（很可能是原值已被释放/生命周期结束，
     不能从中恢复错误对象）。
   - **没有取得容器查询的错误域、错误码或错误描述**；不能说 K80 的
     INVALID_PERSONA 在 houji 本轮被证实。Persona Manifest 缺失不是
     lsd 唯一/充分解释；共同根因未证实。
4. **真机其他状态：** D1=D2 的 framebuffer open、IOSurface client/
   create、swap/copy 仍全为 0；SpringBoard PID9 存活到最后；没有桌面
   进展。Q5=34,0（容量64，dropped=0）。
5. 本轮唯一功能性用户态改动是 **Data 中新增 keybags/persona.kb**；
   没有修改 usermanagerd、lsd、SpringBoard 二进制，没有伪造成功、
   补 containermanagerd、改查询结果或跳过 abort。内核未改，复用
   A4.5 kernel/run 51557962636。

## 1. P0 — 控制流分析：实际路径与底层失败条件

### 1.1 Manifest 读取与路径

- usermanagerd `0x100093630` 是 manifest 读取 wrapper
  （包含 "Loaded persona manifest version: ..." 和
  "Failed to read persona manifest file from disk" 日志）。
- 在 `0x10009367c`，它将 `x2` 设为 `__cfstring` 对象 **0x1000dcce8**
  （CFString 数据指针低36位 + image base 解码）、x3=error out，调用
  `0x1000b21c0`。该 CFString 实际内容为
  **`/private/var/keybags/persona.kb`**（31字符）。
- 该调用返回 nil 时，`0x10009379c` 记录
  "Failed to load persona manifest: Failed to read persona manifest file from disk"。

### 1.2 失败如何走到 abort

1. `0x100042f18` 以 error out 指针调用 `0x100093630`；返回 nil 后
   分支到 `0x100043074`，记录 "Failed to load personas: Failed to load
   persona manifest"。
2. 该失败路径在 `0x100043918..0x100043924` 将 `w19=0`、`w8=2` 并
   `str w8,[x20]`；`2` 是 Darwin errno **ENOENT**。
3. 调用者 `0x10001e458` 检查 w0 bit0，为 false 分支到 `0x10001eb78`，
   用该状态值记录 "Failed to load persona manifest: %{darwin.errno}d"；
   随后 `0x10001ec48: bl _abort_with_reason`，x2 指向
   "Daemon failed to load persona manifest."（w0=2,w1=6,x3=0）。
4. A4.5 捕获的 0x102d4ec4c 经 slide 0x2d30000 正是这个
   0x10001ec4c 返回地址；A4.5 证据与新分析一致。

### 1.3 排除项

- **不是权限/沙箱拒绝**：A4.5 Data 根（= `/private/var`）只有
  db、log、mobile、root、run、tmp；`keybags` 目录本身都不存在。
- **不是 manifest 内容/格式错误**：没有可打开的文件，解析器未进入。
- **不是 NSError、内核 Persona 接口或 XPC/Mach 不可用**：失败在
  manifest 读取返回 nil 后立即发生，后面这些调用尚未到达。
- **不是 user session 未建立导致的这一层失败**：会话建立是加载
  manifest 之后的下游步骤。

成功条件：读入非 nil manifest 对象，`0x100042f18` 返回 true、调用者
记录 "Loaded persona manifest"，再进入版本/generation/用户字典处理
和后续 session 创建。

## 2. P1 — 原版 / houji / K80 差异表

| 项目 | 23G90 原版模板 | K80 成功基线 | houji A4.5 | houji A4.6 |
|---|---|---|---|---|
| `/private/var/keybags` | 模板 absent | v23 成功配方创建，0700 root:root | absent | **新增 0700 root:root** |
| `/private/var/keybags/persona.kb` | absent | first-boot seed 后 133 B；后来 usersession.kb=892 B | absent | **新增133 B, 0600 root:root** |
| `UsePersonaManifestVersion` | — | 1 | — | 1 |
| `UsePersonaGenerationID` | — | 1 | — | 1 |
| `UserPersonaDictionary` | — | 空 `{}` | — | 空 `{}` |
| manifest 文件 SHA-256 | — | — | — | `68a5d13f0e3ac61e8e8451ff048b2aee03b0cfabd8ad40f345ef8f175e0c286f` |
| usermanagerd / lsd / SpringBoard | 原版 23G90 | 同原版 | 同原版 | 未改 |
| `/usr/libexec/containermanagerd`、`/private/var/containers` | 供体有其原版 job/布局 | 不由 v23 Persona seed 添加 | 缺失 | **仍未补，未推断为本次 abort 原因** |
| 内核 | — | v23另有 dyld cache 入口权限修正，不能照抄 | A4.5 kernel | 同 A4.5；本轮未改内核 |

依据：UniXNU-houji
`work/ci-src/tools/build-ios26-userland.py::seed_persona_manifest`、
`checks/ios26-root.py`、`docs/device-tests.md` v22/v23（v22 读不到
`/private/var/keybags/persona.kb`；v23 "空 persona v1 清单"成功后
出现 framebuffer 客户端）；以及
`outputs/k80-ios26-built-in-apps-initial-audit.json` 的 `persona.kb`
bytes=133。没有复制 K80 的 user UUID、容器或数据库。

## 3. P2 — 实际功能修复

- 在 A4.5 Data 的复制件上新增：
  - `/keybags`（Data根，即 `/private/var/keybags`）uid=0 gid=0 mode=0700；
  - `/keybags/persona.kb` uid=0 gid=0 mode=0600，133 B,
    `bplist00`，三个键为上述空 first-boot 值。
- Data SHA：`e588922fa8ea1b01808b3e45a801ced801b9deaa18332e2969f54425274cc5d3`
  （A4.5 为 `7c881c13…f751d6`）。
- HFS catalog、fsck、挂载后元数据、133 B payload 全部验证；文件也
  在真机 R0 中读到 `sz=133 mode=600 uid=0 gid=0`。
- 其他修复：无。没有添加 containermanagerd/containers、没有改
  usermanagerd、lsd、SpringBoard、没有假 XPC/Mach 服务、没有改任何
  查询返回值或控制流。
- 本轮 helper 也修改了（见§4），但那是诊断回传改动，不是业务修复。

## 4. P3 — 关键诊断回传：改了什么、实际得到什么

### 4.1 先纠正 A4.5 报告中的诊断归因

对 A4.5 的原始帧重新核对后有两点更正：

- **A4.5 并不是540字符预算耗尽**。V0+两栈+TL6+TE0+TE3+partialTE4 总计
  465 字符，预算还有 75；实际是 **300s 运行时间窗在发送 generic
  TE4 时结束**。
- A4.5 kernel overlay 替换原 `user_abort_trace` 尾部时漏掉了原
  `printf("\n")`，导致 `userabort_detail` 拼在 `userabort:` 头行的
  行尾；A4.5 helper 的 userabort 分支只解析行头栈，所以 detail 从未
  进入文本候选。saved 行是新行，因此可达。A4.6 未改内核，改用
  helper 显式从合并行 `strstr("userabort_detail:")` 取出，已实测成功。
  `userabort_str` 行本应独立成行，它的缺失不是这个换行问题。

### 4.2 A4.6 helper 回传协议

- 每个 early/late 快照增加 per-service 的 detail/saved/str 专用槽
  （lsd/um 分开），不再依赖通用文本分数排序。
- `C0` 摘要最先发送，报告各阶段 lsd/um 的 d/x/r 长度。之后：
  - `V0` 阶段计数；
  - `K<phase><service><kind> <total>,<offset> <chunk>` 文本：带全长/
    偏移，无 End 依赖、可检测完整；去重（early/late 相同内容只发一次）。
  - `V1<Vphase> <service>,pid,slide,nframes`、`V2...`：两个服务都发
    栈（A4.5 只发 usermanagerd）。
  - 之后才发 fd_report/S0等普通记录。
- **服务独立预算**：`A46LsdBudget=780`、`A46UmBudget=780`（含K前缀），
  互不抢占；通用 TE/G/S 不再发送。槽上限 Detail159字节文本、
  Saved127、Str383；最坏单服务 wire 728≤780（离线C测试）。
- C0→V0→K→V 在时间上实际先于旧 fd 报告：C0 206.26 s、V0 213.42、
  K detail 219.22、K saved 234.89、V1/V2 244.58/246.01，
  R0 stat 261.53–272.47，F0/D1/D2/S0 在276–295。
- **结果**：
  - 完整 C0 `E:l0/0/0:u0/0/0;L:l70/56/0:u0/0/0`；
  - `KLld 70,0 userabort_detail: lsd[13] pc=… lr=… sp=…`**已收到**；
  - `KLlx 56,0 userabort_saved: lsd[13] x20=… x19=…`**已收到**；
  - `L:...str=0`，无 `KLlr`/`KLlr` 或其它 `r` 记录，**str未产生**。
  - 总共20个完整帧，无 partial、无解码错误、无 pending；
    请求5946全部成对（A4.5 有1 pending）。
- **代价/不足**：关键报告占用时间后，fd_report 只来得及发
  F0/X1s/D1/D2/X1u/Q5/S0 u,s,l；**W1/W2/W3 未收到**，298.31 s 发
  `W! limit` 后时间结束。无法从其它帧恢复 pageins/IPC 增量；这是
  P3 完成了“关键错误优先”的同时尚未保留全部 W 指标的明确代价。
  下一轮应把四个 R0 stat 放到 W 之后，或把 C0/两栈压缩，避免普通
  W 指标丢失。

## 5. P4 — 真机验证：usermanagerd / lsd

### 5.1 usermanagerd：原 SIGABRT 消失

| 证据 | A4.5 | A4.6 |
|---|---|---|
| V0 early `um_lines` / total | 1 / 1 | **0 / 0** |
| V0 late `um_lines` / total | 1 / 18 | **0 / 16（16全为lsd）** |
| usermanagerd userabort 栈 | `V1E u…` 有 | 无 |
| S0 u | state2, late_exits1 | **state1,pid8, first91176,last230419,exits0** |
| X1 u | 有退出 | `X1 u,0,0,0,0,0` |
| R0 manifest | 无 | `pk r=0 sz=133 mode=600 uid=0 gid=0` |
| usersession.kb / UserManagement dir at report | 无 | **仍 r=-1 / r=-1** |

`S0 u`=state1 且 66 次 late poll 无变化/无退出，说明原来的
manifest-miss abort 已消失；这超过“仅一次捕获 SIGABRT”的标准。
但仍不能从本轮声称 `USERMANAGERD SESSION SETUP DONE` 已打印过：
kmsg 里没有该字符串，且 `/private/var/keybags/usersession.kb` 与
`/private/var/mobile/Library/UserManagement` 在 R0 时仍不存在。
**M5 仍缺正向完成证据；不能仅据此进入桌面阶段验证。**

### 5.2 lsd：仍在同一 CoreServices query 路径 abort

本轮首个（PID13）：

```
userabort_detail: lsd[13] pc=0x24f0f81d0 lr=0x1ff07d7dc sp=0x16f2e3220
userabort_saved: lsd[13] x20=0x10134b1d0 x19=0x101349950
V1L l,13,1c1e0000,11
V2L l,13,1ab2befcc,19d96b390,19d97141c,1da20c1e4,1da2022e0,19d8a3c38,19d8a3adc,19d96b8fc,19d9dd300,19c305c1c,0
```

按 slide=0x1c1e0000 规范化：

- frame0 `0x18f0defcc` = libsystem_c `_abort+0x94`；
- frame1 `0x18178b390` = CoreServices aborting function 返回点；
- 中间经 CoreServices/dispatch，frame8 规范为
  `0x1817fd300` = `__LSServerMain+0x31c`，frame9 dyld；
- 与 A4.4 的10个规范地址 **逐项完全相同**。
- PC `0x24f0f81d0-0x1c1e0000=0x232f181d0` =
  `/usr/lib/system/libsystem_kernel.dylib` offset0xb1d0,
  **`___pthread_kill+0x8`**；LR规范为0x1e2e9d7dc =
  `/usr/lib/system/libsystem_pthread.dylib` offset0x77dc,
  **`_pthread_kill+0x10c`**。SP为普通用户栈地址。
- `C0` 的 str=0，K只有 detail/saved；所以 **查询错误域/码/描述仍未
  取得**。PC/LR只证明普通 SIGABRT 投递点，不能区分
  query_create/get_single_result/get_path/sandbox-token 哪个失败。
- 因此 `manifest 修复 -> lsd恢复` 的假设被真机否定到“非充分修复”；
  两者未必无共享依赖，但共同根因没有证据。**M6/M7 均未达标。**

## 6. P5 — SpringBoard / 图形 / 基线

- S0 s=PID9 state1，first91176,last230419,polls66,exits0；
  S0 l=PID13时 obs；lsd state2, last221815, late_changes15,
  late_exits8（16条lsd userabort）。lsd没有持续运行。
- `D1`/`D2` 都是 `added,1,0,0,0,0,1,0,…`：FB/surface published=1，
  **opens、clients、attempts、creates、bb、sb、swaps、copies全0**。
  M11/M12 未出现；M13无界面证据。没有修改 GPU/SMMU/显示驱动。
- **W1/W2/W3 缺失**（见§4.2），所以本轮不能报告 backboardd/
  runningboardd 的 waiting/pageins/IPC 状态（M10无证据）。
  S0 s 存活只说明未退出，不能证明 wait解除（M9未达成）。
- 稳定存储：最终快照 sample=313,613 ms：
  `vfs=2, md2_vfs=2`, md2 req/grants=5771/5771, completed=5770,
  waits=3961/237,155,776μs, peak5, bytes292,191,443, failed/rejected/
  timeout/queue_full0；md3 req/grants/completed44, waits1/111,509μs,
  resource_read11, bytes8,423,424；files_matched84, mismatch0；
  resource_verified32, registration_errno0。first_md3_ro_ms=81,504,
  md3_first_read_ms=80,900。M0/M1/M2 PASS。
- 传输/统计：io 8856行/4428对，status 3036行/1518对，两类合计 5946 对；
  每个唯一请求1对，**未配对0**；resource_ack32，ack_stats20；
  latency median31ms,p9547ms,max1219ms；`link_closed pending=False`。
  Q5 `171216,230419,66,0,34,0,0,0,0,0` → count34,dropped0。
- Android boot id hash：pre `05ca968a…`，post `4351fb6d…`；自动恢复
  确认。`fastboot boot` rc0，未 flash/erase；300s guest窗口未延长。

## 7. 离线验证与构建

- A4.6 helper SHA-256
  `e3e5d06268ea644ecdcc5dc51e5ad5dfafbfc41ac75de1ac750b94b435b3779b`，
  105,008 B；CDHash `bf64c8c70e7d3e96434a909e37ebdd2c34e75918`；
  arm64, uid0 gid0 0755, linked libSystem。
- 先用A4.5 source在重建stage编译，复现A4.5 helper SHA
  `044a5d87…c424f1a`，证明编译环境/宏一致；再用同环境编译A4.6。
- C测试 `A46_CRITICAL_TESTS_PASS`：
  - 合并行 detail 提取成功（K_lsd=182 B wire212 detail49 saved54 str79）；
  - 80条 generic systrace 未泄漏、未占 K预算；
  - 双服务满载（各 detail159+saved127+str383=669 payload，wire728≤780）
    均完整；总 wire1571；
  - 空快照快速报告6消息/100字符、无K；
  - 200条快速 userabort行解析 lines200/18400B。
- A4.5 helper原C测试仍可复用（capacity64）；A4.6未改 latelife容量。
- system/data HFS fsck PASS；Data catalog `/keybags`=dir0700、
  `/keybags/persona.kb`=file0600 133B；root=SHA
  `fc72d249…ac36b`/CRC32 `52324c58`。
- DarwinBoot rebuilt and verify root binding PASS (CRC52324c58)；
  firmware delta PASS；preflight PASS；独立 gate PASS（37条sha清单）；
  audit_after PASS；root-verification PASS。
- `image` 52,744,192 B；HFS root 226,492,416 B；
  root-lzma 42,535,812 B；
  hfs.json压缩SHA `d3b3b6bb…3e4f`；system SHA `d8a5d740…430b59`；
  data SHA `e588922f…4cc5d3`。
- 内核未改：SHA `1bf70777…`，commit `942e9e00…`，Actions run
  51557962636（未重复编译）。

## 8. M0–M14 独立验收

| # | 状态 | 依据 |
|---|---|---|
| M0 镜像完整/COM3 | **PASS** | preflight/gate/audit/root均PASS；5946/5946成对，无pending |
| M1 md2 HFSX+84文件 | **PASS** | md2_vfs=2, files_matched84, mismatch0 |
| M2 md3只读读取 | **PASS** | vfs2, md3_completed44, resource_read11, bytes8423424 |
| M3 manifest路径/条件/原因 | **PASS（离线+运行时文件可见）** | 0x10009367c→`/private/var/keybags/persona.kb`；A4.5缺失→ENOENT/2；A4.6 R0可见133B |
| M4 manifest真实加载成功 | **PARTIAL** | 文件存在且原abort消失；未取得Loaded log/成功返回 |
| M5 usermanagerd会话初始化、无原SIGABRT | **PARTIAL** | 原SIGABRT消失，PID8存活139s；but usersession.kb/UserManagement仍缺，DONE未观测 |
| M6 lsd实际成功/完整错误 | **NOT MET** | 栈完全相同；无error域/码/描述；str=0 |
| M7 lsd持续/MachServices | **NOT MET** | state2，late_exits8；无MachServices就绪证据 |
| M8 LaunchServices/注册 | **NOT MET** | 无DB/应用注册证据 |
| M9 SB wait解除/具体阻塞 | **NOT ACHIEVED** | SB存活；D1/D2=0；W指标未收到 |
| M10 bbd/rbd实质活动 | **NO EVIDENCE** | W1–W3未送达，仅`W! limit` |
| M11 首次FB open/IOSurface | **NOT ACHIEVED** | D1/D2 opens/clients/attempts/creates=0 |
| M12 buffer/swap/显示提交 | **NOT ACHIEVED** | swaps/copies=0 |
| M13 原版iOS界面 | **NOT ACHIEVED** | 无界面证据 |
| M14 Android恢复/无持久写 | **PASS** | 自动恢复boot_completed=1；仅fastboot boot，无flash/erase |

## 9. 尚未解决与下一轮最小建议

1. **lsd 错误对象仍需取得。** 本轮x20在退出hook处不是可读字符串。
   下一轮最小观察应在描述对象仍有效时取值：例如在
   `0x18178b0e8` 之后的 `container_query_get_last_error`/
   `container_error_copy_unlocalized_description` 返回点捕获x0，或用
   权限受控的 userland diagnostic interpose（只读观察，不改变返回值）
   记录 domain/code/description；或在 abort 前捕获x20的原始字节与
   对象生命周期。当前 exit hook只能给 PC/LR/SP，无法区分哪一条
   container-query 失败分支。
2. **M4/M5 正向证据**：下一轮应捕获 usermanagerd 成功返回或
   `USERMANAGERD SESSION SETUP DONE`、`usersession.kb` 的出现/
   时间及 launchd会话状态。当前 manifest修复已移除原SIGABRT，但
   不能写成完整会话建立；不要在未得到退错码前推断
   containermanagerd/path失败。
3. **P3调度**：本轮R0 stat四次占用了27s，导致W1–W3丢失；下一轮把
   R0放fd_report之后，或精简为两类记录，确保W1–W3先于279s。
   内核overlay仍可复用A4.5（helper已能从合并行取detail），但最好
   恢复原换行以免依赖合并行解析。
4. **无GPU/SMMU/显示证据前继续不动这些驱动**。若lsd实际错误是缺
   containermanagerd/containers，再依据错误对象做最小依赖修复；
   不得继续盲目新增组件或复制K80用户数据。
5. 本轮未实现桌面，M6–M13仍未达成；A4.6内没有可继续保留的
   usermanagerd SIGABRT根因而无需重复诊断该旧故障。

## 10. 交付、证据文件与构建身份

- `outputs/resource-a46/persona-analysis.json`：路径/控制流/
  K80差异/修复离线证据。
- `outputs/resource-a46/usermanagerd-stack.json`：A4.6原abort
  消失结果（保留 A4.5 参考栈）。
- `outputs/resource-a46/lsd-query.json`：detail、saved、10帧符号化
  与 A4.4 对比、str缺失说明。
- `outputs/resource-a46/analysis.json`：帧、ACK、stats、M表与限制。
- `outputs/resource-a46/all-frames.json`、events.jsonl、timeline.jsonl。
- 镜像：`outputs/resource-a46.img` / `.json`；
  `work/a46/hfs.json`、`root-verification.json`、`preflight.json`、
  `gate.json`、`post-publish.json`、`data-seed.json`、
  `persona.kb`、`system-a46.hfs`、`data.hfs`、`root.hfs`。
- 新 helper：`work/a46/launchd.houji-data.a46`（e3e5…）；
  修改脚本 `work/a46/patch-a46.py`，测试 `work/a46/tests/a46_critical_test.c`。
- 内核：未改，复用 A4.5 commit 942e9e00… / run 51557962636 /
  kernel SHA 1bf70777…。
- GitHub 归档分支：`ci/resource-a46`（基于 `ci/resource-a45` tip
  `69914938…`）；初始归档提交 `786ef862b0212e8cb6209e095915a9e16cc7a883`。
  文档更新与最终 tip 见 `outputs/resource-a46/commit.json`。
- 全部验证/证据哈希清单见 `outputs/resource-a46.sha256`（preboot gate
  使用的37条）和交付清单 `outputs/resource-a46/delivery.sha256`。

