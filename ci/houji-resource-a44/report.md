# houji A4.4 — lsd abort 路径定位到 CoreServices 容器查询失败

唯一一次 300 s RAM-only 启动：21:12:52.715 armed，21:13:01.413 `fastboot boot`
返回 0，21:18:23 collector 停止，21:18:44.742 Android 自动恢复
（`boot_completed=1`；boot-id hash 变更为 `256754bf…aaf2c8`）。无持久写入、无重试。

## 0. 结论（先给答案）

**lsd 的具体崩溃调用路径已取得，不再是“只知道 SIGABRT”。**

1. A4.4 通过既有 `user_abort_trace` 从 kmsgbuf 取到 16 条 lsd SIGABRT
   trace。第一条为 PID14，记录 `shared cache slide=0x15c28000` 和 11 个
   返回地址（10 个有效，末尾 1 个为 0）。高低位经低36位规范化后，10/11
   落在已验证的 23G90 dyld cache 可执行映像内。
2. 栈为：
   **`_abort+0x94` → CoreServices 私有函数（0x18178b07c–0x18178b390）→
   CoreServices 私有块/回调 → libdispatch → CoreServices →
   `__LSServerMain+0x31c` → dyld**。
3. CoreServices 的 abort 调用点由反汇编证实：函数末尾
   `0x18178b38c: bl 0x186bda550`，后者是 branch stub，解码为
   `adrp x16,#0x18f0de000; add x16,x16,#0xf38; br x16`，目标正是
   `0x18f0def38` = `_abort`；返回地址 `0x18178b390` 与栈帧完全吻合。
4. 该 aborting 函数直接调用
   **libsystem_containermanager.dylib**：
   `container_query_create`、`container_query_set_class(query, 10)`、
   `container_query_set_persona_unique_string`、
   `container_query_operation_set_flags(query, 0x900000001)`、
   `container_query_get_single_result`、`container_get_path`、
   `container_copy_sandbox_token`、`container_query_free`、
   `container_query_get_last_error`、
   `container_error_copy_unlocalized_description`。
   多个失败分支在记录错误后汇合到同一个 `_abort`：
   `container_query_create==NULL`、`get_single_result==NULL`、
   `container_get_path==NULL`（以及后续 sandbox-token/path 处理失败）。
   因而不是 dyld 故障、也不是普通断言文本可识别的简单 abort；**lsd 在
   CoreServices 的必需容器查询/路径取得失败处理中主动 abort。**
5. 当前 root **没有** `/usr/libexec/containermanagerd`（也没有
   containermanagerd_system 或相关 LaunchDaemon plist）；Data 也没有
   `/private/var/containers`、`/private/var/mobile/Containers` 等目录。
   这构成直接、具体的失败依赖候选：容器库存在，但提供查询服务的 daemon
   不在镜像里。尚未证明本次究竟停在 create、get_single_result、get_path
   还是 token 分支；错误描述/错误码没有现场值，不能凭空补写。

**usermanagerd 具体根因没有取得。** 本轮只再次捕获到它的 SIGABRT：
`X1 u,8,131737,131737,86000000,6`；S0 u 显示两个生命周期段
（early exits=1，late exits=1，last=177518 ms），W1/W2/W3 也都存在。
但新增的 `userabort` 捕获在 kmsgbuf 中找 **0 条 usermanagerd 记录**
（`U0 103958,16,0,16,0`，`U1 u,0,0,0`），因此它的栈、PC、LR、错误未见。
不能再把“再次 SIGABRT”当成完成 M3。

**图形仍未初始化**：D1/D2 的 clients/opens/attempts/creates/swaps/copies
仍全为 0；backboardd/runningboardd 从第一次 W 起所有计数不变。

## 1. 本轮改动（诊断优先，无功能性绕过）

- 不改内核、原版 lsd/usermanagerd/SpringBoard、plist、dyld、GPU/SMMU/存储。
  复用 A4.1 kernel receipt/commit/Actions run。
- helper 保留 A4.3 的早期生命周期 kqueue、静默 RM 挂载时序与 mount 安全标志；
  只把上一轮晚段 L 事件回传改为 `userabort` 栈回传：
  - kmsgbuf 扫描仅收集 `userabort: lsd[...]` 和
    `userabort: usermanagerd[...]`；各保留**首条**样本（PID/slide/最多24个
    返回地址），并统计总行数；
  - **U0**：log 字节数、lsd 行数、usermanagerd 行数、总 trace 行数、usertrap 行数；
  - **U1**：`<service>,pid,slide,nframes`；
  - **U2**：最多前12个地址，按180字节窗口动态分块，不丢地址不全写截断；
  - usertrap 若存在则以 U4 回传（本轮 0）。
  - U 记录放在既有 F0/X1/D1/D2/B0/Q5/S0/W1/W2/W3/MOUNT PASS 之后，
    在 `HoujiCacheThawAll()` 之后发送；不挤掉 SpringBoard/显示关键诊断。
- 回传预算：W1/W2/W3 与 mount 帧约在251–263 s 完成，U0/U1/U2/U1u 在
  **270.31–287.03 s** 内完整送达；不再发生上个 A4.3 的 G1 截断。
  最后一条 U2 是 285.33 s、U1u 为 287.03 s，均早于300 s。
- 因删去旧 L 明细，Q5 中 `count=12, dropped=11` 的旧晚段事件缓冲已满；
  A4.4不再能逐条审计23个晚段 C1/E1。这个事实已明确保留；S0 l 计数
  `late_changes=13, late_exits=7`、以及 kmsgbuf 16 条 userabort 说明
  lsd 实际进入繁重 crash-loop，超过12项缓冲。A4.3的完整 count=8 仅代表
  A4.3窗口，不把A4.4误写为无drop。
- helper 104,896 B，SHA-256
  `da2d6af7071184b72f1055b4d4fe00d33b87c55ef8f5072fed2fd39a4d296352`，
  CDHash `3e8e539f957bdc02b23fac7bf755326efd3e8d11`。

## 2. 离线测试、构建与镜像

- 从最终 helper 源码抽取 `a44_hex_value/a44_store_abort/a43_capture_log/
  a44_send_stack`，在 Linux/gcc `-std=c11 -Wall -Wextra -Werror -O2`
  编译并运行合成 kmsg 测试：**A44_PARSER_TESTS_PASS**。
  覆盖：24地址截到12、uid/slide解析、重复样本只保留首条并计数、
  16位hex地址分块（2个U2行，12个地址无重复/遗漏）、每行<180、
  usermanagerd独立命名空间、无地址/坏hex时优雅结束、无日志时0字节。
  首次测试确实抓到并修复了“snprintf在空间不足时留下半个地址”的边界bug。
- 静态顺序断言通过：`a43_capture_log` 在 `observe_late_life` 后、
  `a43_report_life` 在 `fd_report` 与 `HoujiCacheThawAll` 之后。
  生命周期捕获仍在 S0/挂载前，且 U 报告不依赖帧结束标记即可解析。
- root HFS fsck OK；只替换 helper；独立root检查 PASS，`/Applications`
  仍为空目录(0:80/0775)；root验证/audit_after/PASS。
- 新root：226,492,416 B，CRC32 `e20e90bc`，SHA-256
  `4ce7384d92f8442fcc0bcf95df69cbeae046f7695e1e8b97a389670b547e87cb`；
  System SHA-256 `9242799461cf6498322bfe6fe96bfe0e3b925d6eebd15269bfc38636cfb58560`，
  LZMA wrapper 42,555,756 B（比A4.3大5,895 B），wrapper SHA-256
  `fe58b7f8f5d10ccb80aed99765cf35a71ad83e830c20d5da04694bb172da379e`。
- 最终镜像：**52,764,672 B**，SHA-256
  **`54e99d281d03670c04b929d09785e794db746ee8bd8b7facd37c3779dc7192bd`**。
  preflight PASS：payload 68,153,344 B，SHA-256
  `e76d5a9de3d1d2fa8c91b34ed73d90dd2b62cb64e77bbf701e2e3b8dffe77eca`，
  CRC32 `a3f449c2`，free clusters557，guard margin74,700；
  fd SHA `a2e350904719dbedc6738172ecacdcfd1aade79575540af48962aaeb3bccef6b`。
- 32项启动前 manifest 通过；独立 gate（A4.3作为 prior）只允许预期 ADT/
  restore/DarwinBoot 变化并通过；kernel不变（同A4.1 receipt）。

## 3. 真机通信/存储基线

- `io.jsonl` 3,562对 + `status.jsonl` 1,738对 = **5,300对** ACK，id 1..5300
  连续；32个resource_ack(seq 1..32)；0 pending/bad。
  host延迟 median31ms、p95 32ms、max141ms；18个ack_stats，最后 sample_ms=278275。
- 最终快照：phase5/device3/registration_errno0/resource_verified32，
  `md2_vfs=vfs=2`，`files_matched=84,mismatch=0`，失败/timeout/rejected/
  queue_full/bad_response全部0。
- md3：grants/requests/completed44、resource_read11、
  `md3_bytes=8,423,424`（+34,816），waits1/31,275 µs、peak1；
  `first_md3_ro_ms=62182`、`md3_first_read_ms=61528`。
  md2：requests/grants4997、completed4996、failed0、waits2643/
  162,844,013 µs、peak5、bytes222,698,778。未改 mount flags；A4.3 的
  RO/NOSUID/NODEV/NOEXEC 保持。
- Android恢复成功；自动恢复机制未改。

## 4. 新取得的 lsd 崩溃上下文

### 4.1 原始 U 记录

```
U0 103958,16,0,16,0
U1 l,14,15c28000,11
U2 l,14,b1684501a4d06fcc,35789501973b3390,965b0101973b941c,4d573681d3c541e4,5b5b2901d3c4a2e0,1562c101972ebc38,4515a981972ebadc,f486381973b38fc,63305e0197425300,760eb58195d4dc1c
U2 l,14,500c180000000000
U1 u,0,0,0
```

`U0` 第2字段=16条 lsd userabort、第3字段=0条 usermanagerd。
`U1` 的 nframes=11，而U2合计正好11个token。原始返回地址含高
PAC/tag位；以 `0xfffffffff` 掩码并减去记录的 `0x15c28000` slide
得到10个落在23G90 cache映像中的地址（第11个掩码后为0，视为FP链结束，
不当作函数地址）。这是经验验证的canonical地址恢复，不是PAC密钥恢复，
也没有修改签名指针。

### 4.2 符号化链（`abort-symbols.json`）

|帧|模块|模块内offset|符号/函数|
|---:|---|---:|---|
|0|libsystem_c.dylib|0x76fcc|`_abort+0x94`|
|1|CoreServices|0xfa390|私有函数末尾；所在真实函数 `0x18178b07c–0x18178b390`|
|2|CoreServices|0x10041c|私有函数`0x1817913e4+0x38`|
|3|libdispatch.dylib|0x1b1e4|私有fn `0x1be02c1d4+0x10`|
|4|libdispatch.dylib|0x112e0|私有fn `0x1be0222a8+0x38`|
|5|CoreServices|0x32c38|私有fn `0x1816c3b00+0x138`|
|6|CoreServices|0x32adc|私有fn `0x1816c3a74+0x68`|
|7|CoreServices|0xfa8fc|私有fn `0x18178b8e8+0x14`|
|8|CoreServices|0x16c300|**`__LSServerMain+0x31c`**|
|9|dyld|0x4c1c|私有 `0x18012410c+0x1b10`|
|10|—|—|掩码后0；FP链尾部，非地址|

Apple 的23G90 `LC_SYMTAB` 中许多私有名为字面 `<redacted>`，但模块、
UUID、`LC_FUNCTION_STARTS` 边界及所有可达 import 都已由本地cache解析/
反汇编确认。`symbolize_abort.py` 生成的 `abort-symbols.json` 保存了原始
地址、mask后规范地址、unslid地址、模块base/offset、UUID及函数边界。

### 4.3 abort 调用点与直接失败路径

frame1 的返回地址 `0x18178b390` 落在前一函数末尾之后；该函数是
CoreServices `0x18178b07c–0x18178b390`。其反汇编末尾：

```
18178b35c: mov x0, x19
18178b360: bl  container_query_free
18178b364: bl  __LSDefaultLog
...
18178b388: bl  objc_release_x19
18178b38c: bl  0x186bda550
18178b390: ...
```

`0x186bda550` 的stub是
`adrp x16,#0x18f0de000; add x16,x16,#0xf38; br x16`，目标
`0x18f0def38`=`_abort`。这使frame1返回地址与真正 `bl _abort` 完全对齐。

该函数中的 `libsystem_containermanager.dylib` import由stub逐个解析：
`_container_query_create`、`_container_query_set_class`、
`_container_query_set_persona_unique_string`、
`_container_query_operation_set_flags`、`_container_query_get_single_result`、
`_container_get_path`、`_container_copy_sandbox_token`、`_container_query_free`、
`_container_query_get_last_error`、`_container_error_copy_unlocalized_description`。
反汇编可确认：create返回NULL→失败；`container_query_set_class(...,10)`；
`container_query_operation_set_flags(...,0x900000001)`；
`get_single_result==NULL`→取last_error/错误描述；`get_path==NULL`/后续
sandbox-token处理失败也会记录错误；这些路径都汇合到同一个 `_abort`。
class=10 的公开枚举名称未取得；不要凭名称猜它对应哪个容器。

### 4.4 结论的边界

- 已确认：lsd 的 SIGABRT 发生在 **CoreServices 的容器查询失败处理**，
  不是dyld异常或单纯信号转发；调用路径到 `__LSServerMain`，并实际调用
  libsystem_containermanager 的查询 API。
- 未确认：具体是哪一次API返回NULL、其error code/description/errno，
  以及所有16次abort是否同栈（只保存了首条）。没有捕获到函数调用的
  返回值、x0..x3寄存器或错误字符串，不能把它写成“已确认某文件缺失”。
- 系统确实没有 `/usr/libexec/containermanagerd`、没有相关
  LaunchDaemon/containermanagerd_system，Data也没有containers目录；这是
  一个有具体调用路径支持的候选，但**不能单独作为已证根因**。同一23G90
  的K80历史`.ips`曾把高度相似的崩溃路径解析为 `_LSServerMain ->
  -[_LSDefaults preSydroFSecurePreferencesFileURL] -> -[_LSDefaults
  userContainerURL]` SIGABRT，当时原因是 SYSTEM_PROXY persona 下容器查询
  返回 INVALID_PERSONA，而非单有/单无daemon。本轮栈的CoreServices层数和
  `container_query_set_persona_unique_string` 使用与这一历史路径一致，
  但Apple私有符号为`<redacted>`，未能在本轮独立证明OS方法名。
- 因而下一轮最小验证必须并列区分：**无效persona（例如SYSTEM_PROXY/
  INVALID_PERSONA）**与**缺containermanagerd服务/容器根目录**；不能只补
  daemon就宣称修复。A4.4没有二次启动验证任何修复，不能声称已修复。
- 原版 `/usr/libexec/ReportCrash` 仍缺失。OSAnalytics.framework存在，
  但本轮没有取得ReportCrash/OSA栈；收据来源是既有内核userabort。

## 5. usermanagerd 与两者的关系

- A4.4 `X1 u,8,131737,131737,86000000,6`：PID8、flags含
  EXIT/STATUS/DETAIL、data=6 → SIGABRT（与A4.3一致）。
- S0 u: state2/ever1、first71710、last177518、span105808、polls84、
  early_seen6、late_seen1、early_changes1、early_exits1、late_changes2、
  late_exits1。说明它在观察期内至少经历两个实例/两次退出，晚段重新出现
  并退出（W3 at177812 是on_um_exit采样）。
- **没有usermanagerd栈**：U0 usermanagerd =0；U1 u,0,0,0。
  可能原因包括该次终止不经过 `__pthread_kill(SIGABRT)` 的
  `user_abort_trace()`（例如另一条abort路径），或早于晚段kmsgbuf快照的
  日志已滚动；没有直接证据区分，不能写成已确认原因。
- 相关性：两者都为SIGABRT，lsd的路径明确经过容器查询；历史A4.1日志中
  usermanagerd 报过 persona manifest/磁盘读取 ENOENT（不是A4.4当前
  现场）。这支持共同容器/用户状态依赖的**假设**；本轮未取得
  usermanagerd 调用栈，不能把这写成已证明的同一根因，也没有证明
  两者互为因果。
- 下一步应先补 usermanagerd 的栈（更早读取kmsgbuf、按多个时间点
  保存；或启用已有 `exception_log_max_pid=…` 让退出路径再取一次trace），
  同时在 lsd trace 的同一窗口中保存 container error 字符串/返回码。

## 6. SpringBoard / 图形 / usermanagerd 状态

- W1=151.749s：SpringBoard waiting0/unint1、pageins1053、sent19、recv9、
  CPU22105；backboardd W3 waiting3/pageins1095/sent62/recv26/CPU13185；
  runningboardd W3 waiting3/pageins920/sent79/recv30/CPU10412；u absent。
- W2=230.306s：SpringBoard waiting4/unint0、pageins2095、sent103、recv16、
  CPU41537；backboardd与runningboardd的所有计数/W3状态与W1完全一致；
  u absent。
- W3=177.812s：SpringBoard waiting1/unint1、pageins1734、sent76、recv16、
  CPU34375（由usermanagerd在晚段退出触发）。backboardd/runningboardd
  与W1一致。
- D1=D2：`fb_pub=1,surface_pub=1`，但opens/clients/surface_clients/
  attempts/creates/backboard/SpringBoard/swaps/copies全0。
- 当前最早阻塞仍是在任何FB open/IOSurface client/create调用之前；没有
  用户态驱动证据表明GPU/SMMU故障。backboardd与runningboardd从W1起已
  无状态进展；SpringBoard自身仍在活动（pageins/sent/CPU有增长），但未到
  图形客户端初始化。
- `usermanagerd`未就绪（SIGABRT），`lsd`容器查询失败→abort；
  `containermanagerd`缺失。这是当前用户态链最具体的待修依赖。

## 7. P3 / P4 / P5 状态

- **P3诊断调度**：保留了旧W/S0/D、增加U0/U1/U2；关键U在270–287s全部
  完整到达，较A4.3在295s后才开始G1、最终被截断明显改善。所有ACK仍
  完整；没有因U发送丢包。最后ack_stats是278.275s（U发送期间统计采样
  减少），但所有U均完成。
- **P4根因修复**：本轮没有加入containermanagerd或容器目录、没有改
  plist、没有绕过abort。A4.3已证明仅补账号/挂载不能解决；A4.4的新栈
  给出更精确的下一单变量：补原版containermanagerd服务及必要用户容器
  路径，并同时记录container query返回值/错误描述。不能盲目大补组件。
- **P5 SpringBoard等待**：仍无具体Mach/XPC等待栈；只有W1/W2/W3与计数。
  D1/D2零，usermanagerd缺口与lsd容器查询失败是当前最明确的上游阻塞。
  修复后才可判断SpringBoard等待是否解除；现在不能预设GPU。

## 8. 离线验证 / 回归摘要

- Parser/发送边界C测试通过（见§2）；静态优先级顺序通过；helper-arm64
  CDHash可重算；写入镜像的helper和root哈希一致；A4.3 baseline/其余
  稳定项哈希不变。
- A4.1 内核未重新编译、未改a31/a32；md2 84/84、md3真实挂载与只读flags
  保持；COM3 5300对ACK顺序/配对/长度验证通过。
- 未修改任何持久分区；测试结束Android恢复。A4.3原image/branch保留。

## 9. M0–M12 本轮验收

| 里程碑 | 结论 | 依据 |
|---|---|---|
| M0 镜像/通信完整性 | **PASS** | 5300 ACK连续无pending；18快照；19完整状态帧；32 resource_ack；gate/preflight PASS |
| M1 md2 HFSX 84/84 | **PASS** | md2_vfs2、84 files/mismatch0、失败0 |
| M2 md3真实挂载/普通文件 | **PASS（保持）** | vfs2、first_md3_ro62182、read11、grants44、waits1、无错误 |
| M3 usermanagerd具体崩溃原因 | **未通过** | 仅X1u SIGABRT/S0两轮生命周期；U0 um=0，无栈/错误 |
| M4 lsd具体崩溃原因 | **部分通过** | 取得首条完整返回地址链与CoreServices容器查询abort函数/imports；未取得具体错误码/描述、非首条栈、PCR/LR/SP |
| M5 两服务共同故障/依赖关系 | **未证明** | 两者SIGABRT，lsd具体通向container query；u栈缺失，不能确认同根因/因果 |
| M6 LaunchServices发现/DB注册 | **未通过** | lsd在容器查询失败分支abort；无DB重建/应用发现证据 |
| M7 SpringBoard具体等待 | **部分** | W1/W2/W3及计数增加，但无具体等待服务/栈；最早明确上游仍是用户态容器/manager |
| M8 backboardd/runningboardd初始化进展 | **未通过** | W1/W2/W3三组计数全部不变 |
| M9 首次FB open/IOSurface client/create | **未通过** | D1=D2，全零 |
| M10 buffer create/swap/显示提交 | **未通过** | swaps/copies=0 |
| M11 可见iOS界面 | **未通过** | 无可见UI证据 |
| M12 Android自动恢复/无持久写 | **PASS** | 21:18:44 boot_completed1、新boot-id、未用flash/erase |

最终目标仍未达成。**最早阻碍层级已收敛到用户态容器服务链**：
lsd明确死在CoreServices的容器查询失败分支，usermanagerd也SIGABRT
但缺栈；SpringBoard/backboardd尚未进入图形客户端初始化。

## 10. 交付/归档与下一步最小实验

- 报告：`outputs/resource-a44-report.md`；真机证据
  `outputs/resource-a44/{events.jsonl,timeline.jsonl,io.jsonl,status.jsonl,
  analysis.json,all-frames.json,abort-symbols.json,abort-path.json,
  abort-caller.disasm.txt}`。`work/a44/symbolize_abort.py` 保存可重复的
  共享缓存符号化过程；`work/a44/tests/a44_parser_test.c` 保存C测试。
- 镜像哈希/大小见§2；启动前manifest `outputs/resource-a44.sha256`；
  终态hash清单 `outputs/resource-a44/sha256.txt`。
- 下一步（按优先级）：
  1. 下一候选在**不改变其他基线**前提下只补原版 containermanagerd
     （和其必需的 system daemon/plist/依赖闭包、经原版23G90 donor审计），
     并在同轮优先保存 container_query返回值、last_error、
     unlocalized description/errno；
  2. 修复usermanagerd观测：在早期W/S0窗口、日志尚未滚动前保存其
     kmsgbuf userabort；或开启既有 `exception_log_max_pid`以得到退出路径
     trace。必须验证该参数不引入额外高风险；
  3. 增大/上限化 late-life buffer或只在事件数接近容量时回传首尾摘要，
     避免Q5 `count=12,dropped=11` 这种不完整。
  4. 在上述用户态依赖修复前，不改GPU/显示驱动；保持只读挂载与安全flags。

