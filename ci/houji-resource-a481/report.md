# houji A4.8.1 — 诊断链恢复与 SpringBoard 异常定位

**基线**：A4.8（`ci/resource-a48`，tip `b574387209fc1fb8a814e475aa5419b4bd61007d`）
；已验证诊断对照 A4.7（`ci/resource-a47`，tip `b92a047ad2c3fa0c9d9e0eaa80ea6c1227181186`）。

**本轮镜像**：`outputs/resource-a481.img`，**52,776,960 B**，SHA-256  
`6074471a5188d8dcae28c62a6d8e37c84766b7c2d24c858d55544e27e163340f`

**唯一一次启动**：2026-12-25 11:33:31.783 armed → 11:33:41.291 `fastboot boot` rc=0
→ 11:39:03.769 collector stopped → 11:39:24.318 Android 自动恢复，`boot_completed=1`，
boot_id 改变。没有 `fastboot flash` / `erase`、持久写入、延长窗口或第二次启动。

## 0. 结论摘要

1. **A4.7 的已验证状态回传能力已恢复。**  
   本轮收到 **21 个完整状态文本帧**（0 decode error、0 partial）：
   `H0,H1,F0,X1 s,X1 u,D1,D2,Q5,S0×5,W1,W2,MOUNT,U2,R0×4`。
   首个独立存活记录 **H0** 于 host **56.750 s** 到达；报告入口 **H1** 于 **225.375 s**
   到达；最后状态帧结束于 **288.593 s**。A4.8 的 0 帧/无状态回归没有重现。

2. **SpringBoard 的退出生命周期比 A4.7 更清楚，但 root cause 仍未取得。**  
   - `X1 s,10,225067,225067,86000000,6`：PID10 于 guest **225067 ms** 退出，
     wait-status **0x86000000**、data=6 → **SIGABRT**。
   - `F0 10,225069,2,0,0,0,1,1`：`fd_sb.trace.count=0, bad=0`，**没有 F1/F2/F3**
     （无 PC/LR/SP/FP、无栈、无 abort reason）；本次不伪造、不推断栈。
   - `S0 s,1,26,75575,230521,1,1`：PID10 退出后，新 SpringBoard PID26 出现并活到
     最后一次轮询 **230521 ms**；总 changes=1、exits=1。
   - `W2 236790` 中 SpringBoard 与 backboardd 均为 `absent`，而 runningboardd PID4、
     usermanagerd PID9 仍在。由 S0 last-alive 230521 到 W2 236790 之间，PID26 也在
     循环结束后消失；其退出时间、signal 与栈未被当前 `fd_sb`（只锁首个 PID10）捕获。
   - 目前能确认的是 **SIGABRT 退出 + 重启到 PID26 + 之后再次消失**；**不能确认**
     abort 的 PC/LR/调用栈或具体 root cause，也没有证据把退出归咎于 containermanagerd。

3. **关键用户态服务有新观测（S0，真实快照）。**
   - `S0 u,1,9,75575,230521,0,0`：usermanagerd PID9 存活到最后轮询，exits=0。
     W1/W2 均为同一 PID、waiting=2；但没有 QUS/PC 证据，不能把“存活/等待”当
     session 已就绪。`R0 uk=-1, ud=-1` 仍无 usersession.kb / UserManagement。
   - `S0 m,2,0,65193,223880,11,6`：containermanagerd 被实际观测到，期间 changes=11、
     exits=6，最后已不在；`S0 n,0,0,0,0,0,0`：containermanagerd_system 本轮从未观测到。
   - `S0 l,1,16,167134,230521,1,0`：lsd PID16 存活到末尾，exits=0。
   - `D1 == D2`，FB opens/clients、IOSurface attempts/creates、swap/copy 仍全部 0；
     本轮没有图形客户端调用证据（因为没有触发）。

4. **存储基线健康到最后一个有效快照；本轮不是 300 s 终态快照。**  
   全部 **5981/5981** 请求成对（io 4703 对 + status 1278 对），resource_ack=32，
   ack_stats=19，最后 `sample_ms=278500`（host 273.234 s）：
   `files_matched=84, mismatch=0`，`md3=44/44/44`，`resource_read=11`，
   `vfs=2, md2_vfs=2`，无 timeout/bad_response/queue_full；
   md2 该活跃快照为 requests=5877、grants=5876、completed=5875、depth=1（有一个在途，
   不是排空终态）。最后状态帧在 288.593 s 完成，下一次周期 ack 快照未及发出；
   因此只声明“至最后快照健康”，不再做终态断言。

5. **A4.8 回归的具体单点仍未确认；确认的是回退修复范围与效果。**  
   A4.8 的 0 帧回归在 A4.8.1 移除 A4.8-only helper 路径后消失（见第 1 节）。
   同步 `bootstrap_look_up` 和 `a48_append_unique` 均被移除；前者与后者的静态
   疑点仍是疑点，不能写成已确认根因。A4.8.1 同时关闭了 applog 并调整了
   ustacks_at，因此也不是严格的单变量 A/B。

## 1. A4.8 诊断链回归：回退内容与剩余疑点

- **移除**：`a48_probe_mach`/`bootstrap_look_up` 调用；每轮 late poll kmsg 的
  `a48_poll_kmsg`；`a48_append_unique` 与 SB/CM/session 持久缓冲；
  4 槽 SpringBoard 事件数组、上下文环；Z0/Z1/Z2、QUS/QSBX 等 A4.8 新报告协议。
- **恢复**：以 A4.7 helper 为基线。保留 A4.7 的 S0、X1、Q5、W1/W2/W3 触发、
  D1/D2、MOUNT、R0 路径；SPRINGBOARD 解析只做最小扩展。
- **保留**：A4.8 的诊断内核（commit `9b2a8fbf…`，见第 6 节；相对 A4.7 只有
  `user_exception_trace` 诊断 overlay 差异）、8 服务列表（增加
  containermanagerd 与 containermanagerd_system）、CM/Data 闭包与 A4.7 用户态系统。
- **boot args 变化**：移除 `applog=1`（避免 kmsg 回卷）；保留 `ustacks=usermanagerd`，
  改 `ustacks_at=220`，加 `ustacks2=lsd`。然而本轮 `U2;u,-;l,-`：捕获到的
  kmsg 快照无任何 `ustacks:` 行，无法判断是定时器未发、日志淘汰还是其他原因；
  不把 U2 缺失写成服务未运行。
- **仍可能的原因**：A4.8 在首个 Z0 前同步 `bootstrap_look_up`（observer 继承的
  bootstrap 上下文可能无法回复而阻塞）；或 `a48_append_unique` 在缓冲区边界
  的无符号下溢。没有设备侧 A4.8 helper 日志，两者均未单独证实。A4.8.1 的成功
  只能证明回归位于被回退的 A4.8 诊断路径或其启动参数交互内。

## 2. 本轮最小修复（A4.7 → A4.8.1）

- `houji-faultdiag-parse.h`：只增加 `userabort: SpringBoard[pid]`（复用
  `fd_abort_line`）与 `userabort_detail: SpringBoard[pid] pc/lr/sp/fp` 的解析；
  `fd_result` 增 `fp`，`fd_parse` 只在已有唯一 header 上合并 detail；原有
  `usertrap` 解析保持不变。
- `houji-faultdiag-report.h`：`F1` 改为固定有界但完整的单帧
  `pid,slide,pc,lr,sp,fp,nframes,frame0..3`（最长远小于 179；异常 code 仅在
  非零时发 `F3`）；成功时用 F1，不再另发 F2；解析失败仍发 F0。
  `S0` 改为紧凑的 `label,state,pid,first,last,changes,exits`，并加入 m/n
  （containermanagerd / containermanagerd_system）。移除 A4.7 的 C0/V0/B0 与 B0 路径
  以释放首帧报告预算。
- helper：在 observer 的校验/挂载完成后、所有可选诊断之前立即发送
  `H0 helper entered`；报告入口先发 `H1 report start`；`a43_report_life` 不再发
  C0/V0；`a47_report_post` 移除 SS/QUS 大文本原发送，改为一个最多两值的
  `U2` 摘要（本轮显示 u/l 都未捕获）；R0 四条路径统计保持不变。
- **没有** `bootstrap_look_up`/`bootstrap_port`，没有新增同步服务探测、等待
  containermanagerd/lsd/usermanagerd 就绪、新增 report 锁或可取消线程。
  代码中无 `a48_append_unique`/`a48_poll_kmsg`/`a48_probe_mach`。

## 3. 离线验收（真机前全部通过）

| 检查 | 结果 |
|---|---|
| 编译 helper（clang, -Werror） | 通过，105,296 B |
| `a481_parse_test_asan` (ASan/UBSan) | `A481_PARSE_TESTS_PASS`：有效 SB abort+detail、错误 PID、缺 detail、重复记录、usertrap 回归、所有前缀截断、1 MiB 日志、2500 轮随机 fuzz |
| `a481_ustack_test_asan` (ASan/UBSan) | `A481_USTACK_SUMMARY_TESTS_PASS`：双目标/缺目标、截断和随机 4KB 文本，输出始终 <180 |
| `a481_report_test_asan` (ASan/UBSan) | `A481_REPORT_TESTS_PASS`：真实 `fd_report` 产生 F1/X1/D1/D2/X1u/Q5/S0×5/W1/W2/MOUNT；服务全零（无响应）仍产生 F1/S0(0)/D missing/MOUNT；F1 失败回退 F0，D1/D2/W1/W2 也在 |
| `offline_checks.py` | `A481_OFFLINE_CHECKS_PASS`：A4.7 真实 D1/D2/W1/W2 完整性断言；新序列最大帧 107；按 A4.7 实测帧耗时估计结束 293.133 s，余量 6.867 s |
| root verification / firmware delta / preflight / gate / audit | PASS；gate 有效期内在唯一启动前使用 |

离线测试不替代真机通信验收。H0/H1 的实际收到情况见第 0 节与 `analysis.json`。

## 4. 关键用户态状态（S0 与本轮实际生命周期）

| 服务 | S0 state/pid/first/last/changes/exits | 说明 |
|---|---|---|
| usermanagerd | `1,9,75575,230521,0,0` | 活跃至末尾；W1/W2 同 PID9 waiting=2；无 U2/QUS PC 证据 |
| SpringBoard | `1,26,75575,230521,1,1` | PID10→PID26；W2 236790 已 absent；见第 3 节 |
| lsd | `1,16,167134,230521,1,0` | 活跃至末尾，无退出记录 |
| containermanagerd | `2,0,65193,223880,11,6` | 曾被观测，最终已退出/不在；6 次退出、11 次变化 |
| containermanagerd_system | `0,0,0,0,0,0` | 本轮从未观测 |

`S0 state`：0=never，1=current PID 在最后一次轮询，2=曾出现后退出，3=曾出现但末尾
不在且无 exit 事件（本表无 3）。`Q5 = 155685,230522,80,0,29,0,2,0,0,0`；
`W3` 未出现是因为 usermanagerd 没有退出（X1u=0），不是丢帧；无 `W! limit`。

## 5. SpringBoard 实际证据与判断边界

```
S0 s,1,26,75575,230521,1,1
X1 s,10,225067,225067,86000000,6
F0 10,225069,2,0,0,0,1,1
W1 155669 a,10,100,391,...          (PID10 仍在，与 usermanagerd PID9 waiting=2)
W2 236790 - - ...                   (SpringBoard、backboardd absent；rbd4/um9 在)
```

- PID10 的 `data=6` 是 WAIT 状态中的 signal 6 **SIGABRT**；flags=`0x86000000`。
  这不是 SIGSEGV(11) 或 SIGKILL(9)。`F0` 的 `trace.count=0,bad=0` 说明本次快照里
  没有可解析的 SpringBoard abort/trap 栈，**F1/F2/F3 全部缺席**。
- 本轮 `fd_sb` 在 PID10 退出前尚无该 target 记录：`X1 s` 的 `seen_tick` 与
  `exit_tick` 同为225067；S0 的 `first_seen=75575` 来自 lifecycle 采样。
  退出时尝试读 kmsg 两次（attempts=2），均未解析到 abort 记录，不能据此断言
  “无 abort reason 字符串存在”，只能断言没有送达可解析的栈/寄存器。
- 从 `S0` last-alive PID26@230521 到 `W2`@236790 可知第二个退出发生在
  230521 ms 之后、236790 ms 之前（仅此区间）；其 signal/栈未捕获，因为
  `fd_sb` 只锁首个 PID10，且循环结束后不再 poll。不要将其写成确认的第二
  次 SIGABRT，除非取得对应 X1/E 记录。
- 剩余诊断假设：项目内核在 `__pthread_kill()` 收到 SIGABRT 时调用
  `user_abort_trace()`；若 SpringBoard 由另一条 signal 投放路径（如外部
  kill/不同异常路径）得到 SIGABRT，就不会有 userabort 站。这只是后续排查
  假设，不是本轮确认的 root cause。没有把 containermanagerd 的失败/退出
  与 SpringBoard 直接归因。

## 6. 镜像/内核/构建身份

- A4.8.1 image：`outputs/resource-a481.img`，SHA-256
  **`6074471a5188d8dcae28c62a6d8e37c84766b7c2d24c858d55544e27e163340f`**，
  52,776,960 B；preflight/gate PASS；root CRC32 `0ad6b9c7`。
- **复用 A4.8 诊断内核**（未新跑 Actions）：分支 `ci/resource-a48-kernel`，
  commit `9b2a8fbf243e1071f78f510ac7258ee50fed0176`，Actions run
  `51709618946`（success），kernel SHA-256
  `07faa1f8f43a79b748a7bb5a883ef0ef5378f825c0ced2bbca523f8ce2cbd6a0`。
  相对 A4.7 内核（`e56e0d6a…`，run `51674325997`）的 GitHub compare 仅显示
  `ci/houji-ufs-cache/a45-abort-regs-overlay.py` 一个路径的修改；与 A4.7
  同一 Build/source，仅诊断输出扩展（SpringBoard/backboardd/runningboardd/CM、
  2 次/服务、fp、可选 ustacks2），无控制流或返回值修改。A4.8 的该 kernel 已
  在当时实际启动过；本轮再次使用同一个 receipt。
- helper SHA-256
  `82f1b400d94aae92b579a7ccff65bf36b2e20bc3cb87c99c1a2bcc1abe9aadd7`
  （105,296 B），CDHash `9d6f537b01f541ca636a231f0372f1d43a2e8882`。
- System SHA-256 `c19c3bc915a9791f2bf83abafa0169d53e338e2f4ae3126eda548c9e64bb2f52`；
  Data 与 A4.7 字节相同 `35a25831…`；root SHA-256
  `e62c90df6d49edbfd6994fee47b5df415fdc79a05aa932bba837a18c3ec57660`；
  root-lzma SHA `3020519d…`；DarwinBoot.efi SHA `695e9788…`。
- 本轮无新内核构建；A4.8.1 归档 branch `ci/resource-a481` 及其 tip 记录于
  `outputs/resource-a481/commit.json`。构建/内核原始 receipt 位于
  `work/a481/artifact/kernel-receipt.json` 与 `work/a481/kernel-run.json`。

## 7. M0–M10 独立验收

| 条件 | 判定 |
|---|---|
| M0 镜像完整性/COM3 | **PASS**：preflight/gate PASS，boot rc0，USB hello，5981/5981 请求成对 |
| M1 md2/md3 存储基线 | **PASS（至最后快照）**：files 84、mismatch0、md3 44/44/44、无错误；last md2 depth=1，不是排空终态 |
| M2 独立 helper 存活记录 | **PASS**：H0 56.750s（H1 225.375s）均实际接收 |
| M3 基础状态文本帧 | **PASS**：21个完整帧，0 errors / 0 partial |
| M4 S0/X1/Q5 | **PASS**：S0×5、X1s/X1u、Q5 均收到并可解析 |
| M5 W1/W2、D1/D2 | **PASS**：D1=D2（FB/IOSurface 全0），W1/W2 完整；W3 因用户态无退出未触发，不是丢帧 |
| M6 SpringBoard 生命周期/退出原因 | **PARTIAL**：PID10 SIGABRT@225067、PID26 重启、W2 前再次消失；PC/LR/SP/FP/栈/abort reason 未取得 |
| M7 u/CM/lsd 实际状态 | **PASS（在观测范围内）**：u PID9 存活，lsd PID16 存活，CM 有 11 changes/6 exits 的 S0；CM.system 未观测，U2 没有 PC/LR |
| M8 A4.7 用户态成果保持 | **PASS**：S0 u 无退出、lsd 存活、R0 与 A4.7 相同（pk 133B/600、kd 102B/700、uk/ud=-1） |
| M9 图形客户端调用真实证据 | **无调用触发 / 无证据**：D1/D2 仍全0；不声称图形成功 |
| M10 Android 自动恢复/无持久写入 | **PASS**：boot_completed=1，boot_id 改变，唯一一次 fastboot boot，无 flash/erase |

**总评**：本轮最低目标（可靠诊断链恢复）达到；SpringBoard 的 root cause 仍未达到。
没有用“存活”冒称“就绪”，没有伪造栈或把未触发写成丢帧。

## 8. 产物

- `outputs/resource-a481-report.md`
- `outputs/resource-a481/analysis.json`
- `outputs/resource-a481/helper-regression.json`
- `outputs/resource-a481/springboard-exit.json`
- `outputs/resource-a481/session-analysis.json`
- `outputs/resource-a481/lsd-query.json`
- `outputs/resource-a481/events.jsonl`、`timeline.jsonl`、`all-frames.json`
- `outputs/resource-a481/gate.json`、`delivery.sha256`、`commit.json`

不包含 vendor 二进制、镜像、donor 文件、用户数据或密钥。
