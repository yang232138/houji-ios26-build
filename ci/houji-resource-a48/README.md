# houji A4.8 — 诊断 helper 未能发送状态帧的唯一一次 RAM-only 尝试

基线：`ci/resource-a47` tip `b92a047ad2c3fa0c9d9e0eaa80ea6c1227181186`。

镜像（不归档）：`outputs/resource-a48.img`，52,776,960 B，SHA-256
`7f5a3dff903d90974e39eddc6b8d18832dd8e1595907ea605dba6dba06262d54`。

## 本轮事实

- 2026-12-25 10:44:12.869 armed → 10:44:22.403 `fastboot boot` rc=0
  → 10:49:44.864 collector stopped → 10:50:05.429 Android recovered
  (`boot_completed=1`, boot_id 改变)。没有 `fastboot flash`/`erase`/持久写入/第二次启动。
- **状态文本帧 0 个**；status trace 仅有 62.484/62.563 s 的两个早期非文本请求（chunk
  20016/20017）。没有 Z0/Z1/Z2、W1/W2、D1/D2、U2、QSS、QUS 或 QSBX。
- 4,636 个请求 ID 1…4636 全部成对（普通 4,634 对 + 状态 2 对），无缺号；
  最后一次普通请求 host 265.844 s，最后一次 `ack_stats` host 265.594 s
  (`sample_ms=270148`)。此后到 322.4 s 链路关闭前没有设备数据。
- 最后存储快照仍健康：md2 4742/4742 grants，completed 4741，depth 0，failed
  timeout queue_full 0；md3 44/44/44；resource_read=11；files_matched=84；
  mismatch=0；vfs=2/md2_vfs=2。但这不是 300 s 终态。
- **没有取得 A4.8 的 SpringBoard 退出/栈/原因，也没有取得 usermanagerd、CM、lsd、
  MachServices、session 或图形进展**。A4.7 的 SpringBoard SIGABRT 及两次退出仍是历史
  基线，不得写成 A4.8 新结果。M10–M16 未推进；M17 Android 自动恢复 PASS。

## 新诊断链与失败边界

- 新内核 `ci/resource-a48-kernel`，commit
  `9b2a8fbf243e1071f78f510ac7258ee50fed0176`，run `51709618946`，SHA-256
  `07faa1f8f43a79b748a7bb5a883ef0ef5378f825c0ced2bbca523f8ce2cbd6a0`；
  abort allowlist 加入 SpringBoard/backboardd/runningboardd/CM(+system)，每服务前2次，
  detail 增加 fp；新增可选 `ustacks2=lsd`（与 usermanagerd 同一次 at=180 snapshot）。
- helper SHA `8ab5b7e833923fd41e467c11fc1d48da658f84c438da47488028de19b61c750f`，
  122,560 B，CDHash `4308ee3e10b07581f9cc1256471e4616e3f5e5d0`。
  新增每秒 kmsg poll/持久捕获、8 服务 lifecycle、Z0/Z1/Z2 与 U2/QSS/QSBX；
  bootstrap_look_up 查询六个 Mach 服务名。
- 根因没有设备侧证据。代码级首要疑点：`a48_probe_mach()` 在首个 Z0 之前同步调用
  `bootstrap_look_up`，observer 的 bootstrap 上下文可能无法回复导致阻塞。
  另有 `a48_append_unique()` 在 used==cap-1 时的无符号下溢潜在越界。两者均未现场证实，
  不得把任一写成事实。无第二次 boot 授权，本轮未重试。

## 离线验证

helper 编译通过；`tests/a48_poll_test.log`=`A48_POLL_TESTS_PASS`；
`tests/a48_report_test.log`=`A48_REPORT_TESTS_PASS`（SB 捕获与 kmsg 回卷、
Z0 状态/CM/lsd/Mach、帧长<180、U2/QSS/QSBX）。preflight、gate、root verification、
firmware delta、kernel receipt、post-publish PASS。

## 归档

- `evidence/`：analysis、regression-analysis、springboard-exit、session-analysis、
  container-dependency、lsd-query、events、timeline、all-frames、gate、delivery.sha256
- `identity/`：expected、kernel receipt/commit-map/run、preflight、root-verification、
  system/data install、donor closure、hfs、firmware delta、post-publish、DarwinBoot header
- helper 源/补丁/overlay、pack/build/gate/once/audit/verify/decoder/host 脚本与测试

不包含 vendor 二进制、镜像、donor 文件、用户数据或密钥。
