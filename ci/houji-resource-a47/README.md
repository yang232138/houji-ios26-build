# houji A4.7 — containermanagerd 最小依赖闭包 / W 回传重排后的唯一一次真机验证

基线：`ci/resource-a46` 的 tip `3a55f0cb635e03fc717a82805c2679deecc105d3`。
A4.7 仅执行一次 300 s RAM-only fastboot boot；没有 flash、erase、持久写入、延长
时间或第二次启动。

镜像：`outputs/resource-a47.img`，52,768,768 B，SHA-256
`beb671284096ded955c02cdc8c4cb4a92d5d23ac49e71d970910a28c65bf93c8`（不入库）。

## 本轮改动

1. 新内核诊断（`ci/resource-a47-kernel`，commit
   `e56e0d6a593bb71836818e6b0663afc2c6ff577a`，Actions run 51674325997）：
   kernel SHA `6fae645afd4164314ad35b349e5c480615c271d0f252c877a2c66073acd7dc72`。
   只扩充 abort 诊断出口：恢复换行，读取 saved-state x21–x24，对 saved x20 做
   128 B 分段 copyin 输出 raw hex / printable preview。没有输出任何 abort detail
   就说明 lsd/usermanagerd 没走旧的 SIGABRT 路径。
2. helper `3056188ed7484b737341060b515abf0ee632b44c6200a97bf72a8614bf8f8844`
   （105,232 B，CDHash `01ae542601203a485e4b32e9f546b3e03d6a4171`）：
   早段只发 C0/V0/可选 S1；W1/W2、F/X/D/Q/S0 完整发送后，再发 K 文本、Q 会话、
   栈，最后才发 R0。R0 不再挤占 W。单测 `A47_CRITICAL_TESTS_PASS`。
3. 原版 23G90 System 的 containermanagerd 闭包：2 个二进制、2 个 LaunchDaemon
   plist、31 个 framework 资源/签名文件（35 文件、6 目录）；Data 增加 23 个空目录。
   donor 缺少的 `FeatureFlags/Domain/containermanagerd.plist` 未伪造。
4. boot args 末尾新增
   `ustacks=usermanagerd ustacks_at=160 ustacks_threads=1 ustacks_count=1 applog=1`。

## 真机结果（2026-12-25）

09:42:47 armed → 09:42:56 fastboot rc0 → 09:48:18 collector stopped（USB link
close；300 s RAM-only 窗口自然结束）→ 09:48:39 Android 自动恢复
`boot_completed=1`。6104/6104 请求成对，资源 ACK 32，ack_stats 20，最后
sample_ms=294254；md2_vfs=2、md3 44/44/44、resource_read=11、files_matched=84、
mismatch=0；无 timeout/bad_response/queue_full。

- **lsd**：A4.6 `state=2 pid13, late_exits=8, 16 条 userabort` → A4.7
  `S0 l,1,16,1,164498,231346,66848,0,69,79,0,0,1,0`。本轮无 lsd userabort
  记录，lsd 在观察窗内存活。**但没有拿到查询成功结果，也没有错误域/码/描述**；
  因此不能把“未 abort”写成 container query 已成功。
- **usermanagerd**：PID9 从 73.341 s 到 231.346 s 存活（span 158.005 s），
  polls=79、changes=0、exits=0；原 SIGABRT 仍消失。W1/W2 显示两个等待线程，
  但没有主线程 PC/CFRunLoop 直接证据；usersession.kb、UserManagement 仍不存在。
  M4/M5 仍 PARTIAL。
- **回传**：W1/W2 均在（265.765/273.078 s），没有 `W! limit`；W3 是
  `on_um_exit` 样本，usermanagerd 未退出所以无 W3，不是丢帧。R0 在 W 后到达。
- **负面观察**：A4.6 SpringBoard 为 PID9、late_changes=0/exits=0；A4.7 为
  PID28、late_changes=2/exits=2，W2 中 SpringBoard 和 backboardd 均 absent。
  D1/D2 的 FB open/client、IOSurface attempts/creates、swaps/copies 仍全 0。
  与新增 CM/目录的因果性未证实。
- **applog 导致正向证据丢失**：late kmsg 饱和为 131073 B 且
  `exception_log_seen` 1→0，160 s 的 ustacks 和 stdout DONE 行在 late 快照前被
  挤出；没有 QUS/QSS 帧。不是 usermanagerd 的会话完成证据。

当前 M0/M1/M2/M3/M14 PASS；M4/M5/M6/M7/M10 部分或未证实；M8/M9/M11/M12/M13
未达成。详见 `report.md` 与 `evidence/*.json`。

## 归档内容

- 报告、原始 events/timeline、19 个完整 status 帧解码、analysis、lsd-query、
  container-dependency、session-analysis
- helper 源/patches/tests/verify/preflight/gate/audit/once/pack 输入脚本
  （`patch-a47.py`、`a47-abort-regs-overlay.py`、`tests/a47_critical_test.c` 等）
- identity：expected、kernel receipt/commit map、preflight、root verification、
  system/data install、hfs、post-publish、firmware delta
- `compile-helper.sh`、`rebuild-darwinboot.sh`、host 脚本

**不包含 vendor 二进制、镜像、drivers、凭据或设备用户数据。**
