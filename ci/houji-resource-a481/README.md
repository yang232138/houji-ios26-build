# houji A4.8.1 — 诊断链恢复（21帧）与 SpringBoard 生命周期的唯一一次真机验证

基线：A4.8 失败归档（`ci/resource-a48` tip
`b574387209fc1fb8a814e475aa5419b4bd61007d`）；已验证 A4.7 诊断对照
`ci/resource-a47` tip `b92a047ad2c3fa0c9d9e0eaa80ea6c1227181186`。

镜像（不归档）：`outputs/resource-a481.img`，52,776,960 B，SHA-256
`6074471a5188d8dcae28c62a6d8e37c84766b7c2d24c858d55544e27e163340f`。

## 真机结果

- 2026-12-25 11:33:31.783 armed，11:33:41.291 `fastboot boot` rc=0，
  11:39:03.769 collector stopped，11:39:24.318 Android 自动恢复
  (`boot_completed=1`，boot_id 改变)。唯一一次启动；无 flash/erase/持久写入。
- **21 个完整状态文本帧**：`H0 helper entered`（host 56.750 s）、`H1 report start`
  （225.375 s）、F0、X1 s、X1 u、D1、D2、Q5、S0×5、W1、W2、MOUNT、U2、R0×4；
  decoder errors=[]、partial=None。
- 5981/5981 请求成对；last ack_stats `sample_ms=278500`，`files_matched=84`,
  `mismatch=0`，md3 44/44/44，`resource_read=11`。最后快照 md2 depth=1，非排空终态。
- **SpringBoard**：PID10 在 225067 ms 以 wait-status data=6 **SIGABRT** 退出；
  `F0 10,225069,2,0,0,0,1,1` → trace_count=0，无 PC/LR/SP/FP/栈/abort reason。
  S0 s: state1/pid26/changes1/exits1，最后存活 230521 ms；W2 236790 ms 中
  SpringBoard、backboardd absent。PID26 在 230521–236790 ms 之间消失，第二次退出
  时间/signal/栈未捕获。**M6 仅 PARTIAL；没有把根因归咎于 containermanagerd。**
- 服务：`u,1,9,75575,230521,0,0`；`l,1,16,167134,230521,1,0`；
  `m,2,0,65193,223880,11,6`；`n,0,0,0,0,0,0`。U2=`U2;u,-;l,-`（未捕获 ustacks）。
  D1=D2；FB/IOSurface 全 0（无图形客户端证据）。
- 修复链：回到 A4.7 helper 基线，移除 A4.8 的 bootstrap_look_up 探测、每轮 kmsg poll、
  a48_append_unique/持久缓冲和 Z/Q 新协议；只保留最小 SpringBoard parser/F1、紧凑 S0、
  H0/H1、U2 PC/LR 摘要（实际未捕获）。保留 A4.8 kernel 与 8-service CM 观测。
- **A4.8 回归单点未确认**：bootstrap 同步调用与 append 边界疑点均被移除；回归随回退
  消失，但 A4.8 没有设备侧 helper 日志，且本轮也关闭了 applog 并改 ustacks_at=220，
  不能做单变量归因。详见 `evidence/helper-regression.json`。

## 离线验收

`compile helper` 通过；`A481_PARSE_TESTS_PASS`（ASan/UBSan，含1MiB日志、全前缀截断、
2500轮随机fuzz）；`A481_USTACK_SUMMARY_TESTS_PASS`；`A481_REPORT_TESTS_PASS`
（真实 fd_report 对正常/服务全无响应/F1失败F0回退，D/W保持）；`A481_OFFLINE_CHECKS_PASS`
（A4.7 D1/D2/W1/W2 完整性；新序列最大帧107；按A4.7实测耗时估计293.133s）。
preflight、gate、root verification、firmware delta、audit、post-publish PASS。

## 归档

- `evidence/`：analysis、helper-regression、springboard-exit、session-analysis、
  lsd-query、events、timeline、all-frames、gate、delivery.sha256
- `identity/`：kernel receipt/run/commit map、expected、preflight、hfs、
  root-verification、system/data install、donor closure、firmware delta、post-publish
- `stage-a481/` + `final_generated/`：实际构建使用的全部helper headers；
  `houji-ram-data-init2.a481.c` 是实际helper源码；另有 A4.7 原源用于对照
- pack/build/gate/once/audit/verify/decoder/host/补丁与 tests，完整离线验收记录

不包含 vendor 二进制、镜像、donor 文件、用户数据或密钥。
