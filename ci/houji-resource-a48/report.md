# houji A4.8 — SpringBoard abort/CM/lsd 诊断尝试（唯一一次 RAM-only boot；未取得状态帧）

**基线**：A4.7（`ci/resource-a47`，tip `b92a047ad2c3fa0c9d9e0eaa80ea6c1227181186`）

**本轮镜像**：`outputs/resource-a48.img`，**52,776,960 B**，SHA-256  
`7f5a3dff903d90974e39eddc6b8d18832dd8e1595907ea605dba6dba06262d54`

**唯一一次启动**：2026-12-25 10:44:12.869 armed → 10:44:22.403 `fastboot boot` rc=0
→ 10:49:44.864 collector stopped → 10:50:05.429 Android 自动恢复，`boot_completed=1`，
boot_id 改变。没有 `fastboot flash` / `erase`、持久写入、重试或第二次启动。

## 0. 结论摘要（本次是诊断链回归，不能当作功能改善）

1. **启动、USB、存储初期路径正常；但 A4.8 的状态帧为 0 个。**  
   A4.7 的 19 个文本帧从 host 226.906 s 开始；A4.8 没有任何 `20000/20001` 文本块，
   因而没有 `Z0/Z1/Z2/W1/W2/D1/D2/U2/QSS/QUS/QSBX`。所有新的 SpringBoard abort、
   usermanagerd/lsd ustacks、CM 生命周期、Mach lookup 与 session 证据均**没有送达 host**。

2. **host 最后收到数据的时间是 265.844 s，早于 300 s 窗口。**  
   - 普通请求：4,634 对（`io.jsonl` 9,268 行），状态请求：2 对（请求 142/143；
     两次的 chunk 是 20016/20017，不是帧文本）。合计 **4,636 个 request ID，1…4636 连续，
     全部成对、无缺口**，`verified_ack` 长度均为 262144。  
   - 最后一次 io 是 request 4636，host **265.844 s**；最后一次 `ack_stats` 是
     `sample_ms=270148`，host **265.594 s**。之后到 322.4 s 链路关闭前没有任何设备数据。
   - 因此停止点不是 300 s 试次结束后的自然收尾，也不是“只缺 W 排序”这一旧问题。

3. **停止前最后一次存储快照仍健康，但不是 300 s 终态。**  
   `md2_requests=md2_grants=4742, md2_completed=4741, md2_depth=0, md2_failed=0,
   md2_timeouts=0, md2_queue_full=0`；`md3_requests=md3_grants=md3_completed=44`，
   `resource_read=11`，`files_matched=84`，`mismatch=0`，`vfs=2, md2_vfs=2`，
   `registration_errno=0`，`resource_verified=32`。  
   由于 host 在 265.844 s 后失去一切新数据，**不能把本轮称为完整 300 s 的存储终态验证**。

4. **A4.8 没有取得 SpringBoard 新退出原因。**  
   A4.7 已有的 PID10 `222664 ms` 退出、wait-status `86000000`、data=6（SIGABRT）和
   两次退出/最终 PID28 仍是**历史基线**，不是本轮新观测。本轮 kernel overlay 的
   SpringBoard allowlist 和 helper 的持久 kmsg 捕获没有实际送达 host；M10 未推进。

## 1. 本轮改了什么（离线已完成并验证）

- **新内核**：分支 `ci/resource-a48-kernel`，commit
  `9b2a8fbf243e1071f78f510ac7258ee50fed0176`，Actions run `51709618946`，
  kernel SHA-256 `07faa1f8f43a79b748a7bb5a883ef0ef5378f825c0ced2bbca523f8ce2cbd6a0`。
  - `user_abort_trace` 的 detail allowlist 扩到 SpringBoard、backboardd、runningboardd、
    containermanagerd、containermanagerd_system；原有 lsd/usermanagerd 保留；每服务前 2 次。
  - detail 增加 `fp`；gregs/raw/heap/saved 沿用 A4.7 的只读诊断输出。
  - 增加可选 `ustacks2` 目标（本轮参数为 `ustacks2=lsd`），与 `ustacks=usermanagerd` 同一次
    `ustacks_at=180` 快照。内核修改仍只在 abort 或一次性 ustacks 路径；没有改控制流返回值。
- **helper**：SHA-256 `8ab5b7e833923fd41e467c11fc1d48da658f84c438da47488028de19b61c750f`
  （122,560 B），CDHash `4308ee3e10b07581f9cc1256471e4616e3f5e5d0`。
  - 每个 late 采样循环和报告入口调用 `proc_kmsgbuf`，持久保存 SpringBoard
    `userabort*`（detail/saved/gregs/raw/heap/str/8 行上下文）、`ustacks`、
    session 文本、containermanager 日志；配套 4 个事件槽、24 帧和上下文环。
  - 新服务槽 `containermanagerd` / `containermanagerd_system`；8 服务 lifecycle 观测。
  - 早段用 `Z0/Z1/Z2` 代替旧 `C0/V0/F0/X1/Q5/S0`，只保留 `D1/D2/W1-3`；
    报告尾再发 `U2`（usermanagerd+lsd 主线程栈摘要）、`QSS`（session 文本）、
    `QSBX`（SpringBoard 额外栈/上下文）、CM 文本、紧凑 R1。
  - 新增 `bootstrap_look_up` 对六个 Mach 名（CM、CM.system、lsd.xpc/lsd.mapdb/lsd.open、
    usermanagerd.xpc）的注册结果，计划写入 Z0 的 `k...` 字段。
- **System/Data**：System 只替换 helper，SHA-256
  `0e7aecb774ab20c6fdf97d9b8881cea3296bd71a3d95a49771bf8d496e1be767`；
  Data 与 A4.7 字节相同 `35a25831…`；root SHA `5204df1f…`，CRC32 `00c6ba8a`；
  root-lzma SHA `ba929ae0…`；DarwinBoot.efi SHA `830db69d…`。
  CM 35 文件/6 目录与 23 个 Data 空目录未增加，仍为 A4.7 的原版闭包。
- **离线验证通过**：helper 编译通过；`a48_poll_test`（SB 捕获、kmsg 回卷后保留、第二 PID、
  ustacks摘要）→ `A48_POLL_TESTS_PASS`；`a48_report_test`（真实新 summary/post 代码、
  帧长<180、Z0 状态/CM/lsd/Mach结果、U2/QSS/QSBX）→ `A48_REPORT_TESTS_PASS`。
  preflight、gate、root verification、firmware delta、kernel receipt/post-publish 全 PASS。

## 2. 停止点与根因边界

**已观测事实**

- 0 个状态文本帧；status trace 只有 62.484 s / 62.563 s 的两个早期非文本请求。
- 最后普通请求与最后 ack_stats 都在 265.6–265.8 s；之后 56 s 没有数据，322.4 s 链路关闭。
- 本轮 4,636 个请求全部有 request/verified_ack 成对记录；没有主机侧丢 ACK 或缺号。
- 本轮 boot 成功且 Android 自动恢复，因此不是持久写入、fastboot 拒绝或恢复失败。

**代码层疑点（未在设备上直接取证，不能当作已定根因）**

1. `a48_probe_mach()` 在 `a43_report_life()` 开头、首个 Z0 之前调用 6 次同步
   `bootstrap_look_up()`。observer 是 launchd 之前 fork 的子进程，其 `bootstrap_port`
   可能不是可回复的 bootstrap 服务终点；若同步发送在该上下文等待，就会在报告第一帧前停住。
2. `a48_append_unique()` 在缓冲区恰剩最后 1 字节时存在
   `cap - used - 2` 无符号下溢/越界写风险（CM/session 缓冲若恰好填满）。本轮未能确认
   是否触发，也没有 helper 现场栈可作区分。
3. 其他新 poll/缓冲路径未被排除。没有设备侧 `kmsg`、panic 或 host 可见的异常回执可供进一步定位。

因此本轮结论是：**“A4.8 新诊断 helper 未能进入/完成状态发送；原因未在设备上确认。”**
这不意味着 usermanagerd/lsd/SpringBoard 的旧行为已改变，也不意味着 A4.4–A4.7 的旧证据失效。

## 3. M0–M17（本轮只按实际收到的主机证据判定）

| 项 | 本轮判定 |
|---|---|
| M0 镜像/COM3 | **PASS**：boot_result rc=0；USB hello；成对请求 |
| M1 md2 84/84 | **至最后快照健康**（4742 requests/grants、84 matched、0 mismatch）；无 300 s 终态 |
| M2 md3 | **至最后快照健康**（44/44/completed、resource_read 11）；无 300 s 终态 |
| M3 Persona 无回归 | 未取得本轮 R0；A4.7 root 闭包未变但本轮未重新观测 |
| M4 usermanagerd session | **NOT OBSERVED**（无 Z0/U2/QSS） |
| M5 CM 真启动/注册 | **NOT OBSERVED**（无 Z0/CM 文本/k 字段） |
| M6 容器客户端连接/请求 | **NOT OBSERVED** |
| M7 lsd 查询 | **NOT OBSERVED**（无 U2/Mach lookup） |
| M8 lsd 原 SIGABRT 不回归 | **无法判定**；本轮没有 lsd 诊断帧，不能拿“没观测到”当成功 |
| M9 LaunchServices 初始化 | **NOT OBSERVED** |
| M10 SpringBoard 新退出原因 | **未推进**；Z2/QSBX 未送达，A4.7 的 SIGABRT 仍是历史事实 |
| M11 修复 SpringBoard | 未取得新原因，未做新修复 |
| M12 backboardd/runningboardd 进展 | **NOT OBSERVED**（无 W/D/Z0） |
| M13 关键异常/成功事件 + W1/W2 + D1/D2 | **本轮未送达**（0 帧） |
| M14 首次 FB open/IOSurface | **NOT OBSERVED**；D1/D2 未送达 |
| M15 buffer/swap/display submit | 未到 |
| M16 iOS 界面 | 未到 |
| M17 Android 自动恢复/无持久写 | **PASS**：boot_completed=1，boot_id 改变；唯一 `fastboot boot` |

## 4. 交接与下一步（不二次启动）

1. **不要再自动 boot**。本轮已使用授权的唯一一次；在获得新的明确授权前只做离线分析。
2. 首选离线修复：不要在 launchd 之前的 observer 中直接同步 `bootstrap_look_up`；若继续该探测，
   应在能取得有效 bootstrap send right 的进程/时机做，或先把 lookup 结果放最后并使用显式超时。
3. 同时修 `a48_append_unique` 的边界检查（`used + 2 >= cap` 时直接返回，不做减法），
   并给每个新 poll/缓冲路径加有界、可证明不会越界的长度检查。
4. 下一轮应先做最小化改动的“Z0可送达”回归：一次只恢复最少报告（先不接 bootstrap 探测、
   不开新缓冲集合），确认至少一个状态帧，再逐项启用 SpringBoard/ustacks/CM 捕获。
5. 这不是“A4.8 验证成功”的退出；A4.7 归档保持原样，A4.8 证据与失败边界见
   `outputs/resource-a48/` 和本报告。

## 5. 本轮必需产物

- `outputs/resource-a48/analysis.json`
- `outputs/resource-a48/regression-analysis.json`
- `outputs/resource-a48/springboard-exit.json`
- `outputs/resource-a48/session-analysis.json`
- `outputs/resource-a48/container-dependency.json`
- `outputs/resource-a48/lsd-query.json`
- `outputs/resource-a48/events.jsonl`
- `outputs/resource-a48/timeline.jsonl`
- `outputs/resource-a48/all-frames.json`（0 帧，errors=[]）
- `outputs/resource-a48/delivery.sha256`

不包含 vendor 二进制、镜像、donor 文件、用户数据或密钥。
