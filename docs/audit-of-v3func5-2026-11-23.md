# v3func5 审计记录（缪斯，2026-11-23）

**结论：全绿，可刷。** 基线 = v3func4g-fix1；五件组合包（配对诊断 / 显示修复 / t=8 分流 / rgframes 重武装 / 缓存延迟清）+ fix1a 两项遗留（清屏日志、门禁 4→16 字）。组装方 Antigravity（首轮交付）。

## 一、产物亲验（审计包内实物，逐个自算 MD5）

| 件 | 大小 | MD5（缪斯亲验，与交付说明一致） |
|---|---|---|
| cphudd.new | 903,908 B | `69db3eea9cc81968efd06f0c2b1ce77f` |
| libiAP2.func.so | 444,416 B | `3161b95b3ea59dbfb69c54e74deb4ff1` |
| blob_arm.bin | 18,432 B | `637aa8e791fad5c14edc56f6dc8fdd3d` |
| init.sh | 6,317 B | `4dbd5090a189e28b5949b3d68494dbf5`（boot tag `pkg-v3func5`） |
| rg_map.h / rg_udp.h | — | `0b150217…` / `dd067f04…`（冻结未动） |

- blob 全文逐字节嵌在 lib 内（`lib.find(blob) >= 0` 亲验）。
- cphudd 体检：仅 `GLIBC_2.4` 符号版本、无 `__isoc99`、构建串 `…+sdcopy2+v3func5` 正确。
- **svp.bin 本体不在审计包内**：171,738,706 B / `b46ea68a50765d26b7166a4be9e9adaa` 为组装方报数（与 fix1 轮同口径）；组装底 func3u 钉子 `7171fc2a…` 在脚本内未动、脚本 diff 仅输出文件名一行。刷前由车主自核 svp + svp.bin.md5 成对（旁车 42 B，内容与本体 MD5 一致为组装方报数）。
- marker 纪律（本轮要求不在）：交付说明明示 U 盘根不得有 selftest.run / laneprobe.run / hudreplay.txt / cphudd.new——刷机盘其余 14 件沿用，仅成对替换 svp 两件。

## 二、diff 完整性（缪斯自算全量 diff 与分项 diff 对照）

- iap2_rg_blob.c 296 行、cphudd.c 448 行改动，全部落入五件 + 接收端打印 + 构建串范围，无越界改动。
- init.sh 仅 boot tag 一行；abs_gate.py / build_blob_arm.py 各仅 `i+5 → i+17` 一行；assemble 脚本仅输出名一行。
- blob.ld、iap2_rg_stubs.S、md5.h、rg_map.h、rg_udp.h 零改动。

## 三、五件语义（逐件读真源码核对）

1. **配对诊断**：LC16 在缓存写成功后才发（drop 路径 return 在前、不打），带 store_ix / raw_fidx（缺失 = 0xFFFF）/ fallback 标志 / 当时指针 / 图案；LC17 在 miss 窗口开始、窗内缓存变化、窗口结束三点发全缓存清单（槽号 + 图案，空缓存打 valid=0）。纯发射、无行为改动；存卡键计算仅重构为暴露 raw_fidx、语义与 fix1 逐字等价。
2. **显示修复**：窗口内 1 Hz 重发在 poll 循环排空 UDP 后由 `lane_resend_tick` 执行，仅 `active && lane_valid` 时发 `sh->lane8` 原字节；清屏后 lane_valid=0，重发自动停，全零帧从不重发；清屏时机/次数未动。清屏日志：VALID 1→0 分支 `send_lane(zero8)` 后 `lane_n++` 再打 `lane #N 00…00 clear`，与转发分支共用计数器、先增后打口径一致；hide 分支不打此行。
3. **t=8 分流**：成为 current 的首帧 5201 快照 0x03（去尾 NUL、上限 64 B）；`rg_t8_maybe_lock` 仅当当前机动类型 = 8 时定型一次——内联 6 字节比对 `"匝道"`（E5 8C 9D E9 81 93，无 .rodata 字面量）→ 7、其他非空 → 5、缺失/空 → 7；整段机动不翻转（机动切换或 hide 才复位）；定型发 stage 18（T8）诊断一次；5201/5202 两入口都调 lock 以覆盖类型经 5202 才知晓的情形。静态 rg_map.h 未动。
4. **rgframes 重武装**：写失败入 REC_REARM（REC_STOP 仅留 40,000 帧上限）；`rp_uptime_s()` 读 /proc/uptime 单调秒（手写解析、免疫 GPS 校时跳变）；5 秒节奏按现行 /proc/mounts 重解析、开机窗口 600 秒，耗尽入 REC_SLEEP 后由 `apply_frame` 新会话钩子立即重试；tick 由主循环既有调用点驱动；同盘 O_APPEND 续录、盘名漂移切新盘并注 NEW mount；帧格式 38 B / 2 Hz / cap 40000 与热加载器未动；仅状态迁移打日志。
5. **缓存延迟清**：`RG_LC_FLUSH_DEFER_MS = 10000`；rg_hide 不再立即清，改记 `lc_flush_at`（已记不刷新）；到期检查三处齐——`rg_on_tick()` 首行、`rg_handle_5204()` 入口（存卡前）、`rg_pending_tick()` 入口（覆盖 5201/5202)；顺序规则落实：任何入口先判到期清旧、未到期才可 spare；spare 两点（5201 st∈{1,2,5,6} 分支、5204 存卡成功后——drop 的卡不 spare）；0x14==0 硬结束立即清 + 清零 lc_flush_at + hclr 计数；LC10 追加 spare= / dclr= / hclr= / pend=（c2、c4 高低半字、flags bit2 编码与 cphudd 打印端逐项对齐）。

## 四、门禁（movw/movt 白名单）

- 门禁脚本自验复跑：func4g blob **FAIL 且唯一违规 0x6bc58**、fix1 **PASS**、v3func5 **PASS**（白名单 {0x6c4f0, 0x6c708, 0x6c800}）。
- 缪斯 capstone 独立扫描 v3func5 blob：绝对目标恰为三件套——0x6c4f0（handler)、0x6c708（map)、0x6c800（state)，与 blob_arm.meta.json 的 handler/map/state vaddr 逐一对齐，无第四个目标。

## 五、桌面自测（缪斯独立重建重跑，不用交付方二进制）

- rg_dump_test（ziglang cc 自建，真源码 include）：**ALL PASS (0 failures)**，91 条 ok 行与交付 `rg_dump_test.output.txt` 逐行一致。关键场景在内：事故重放 9.1（三窗全 HIT、clear=0、spare=1)、真结束 9.2（10 s 到期清）、硬结束 9.3（立即清、无二次清）、新路线 9.4（spare + 新卡不被旧槽顶替）、静默陷阱 9.6a（on_tick 静默期到期清、新卡存活）、9.6b（5204 先清旧后存新、首帧 5201 不误清）；t=8 四分支；配对诊断错号/回落/未发三场景；基线 59 项（含 7c 按延迟清更新）全过。
- cphudd_host_test（自建自跑）：**ALL PASS**，输出与交付 `cphudd_host_test.output.txt` 逐字节一致（14 窗回放重发 408/408、清屏 14 行共享计数、重武装删盘/改名/同盘/睡醒四场景）。

## 六、如实备注（不拦刷，下轮改进）

1. 交付说明 §三项数报数与附件 output 的 ok 行数对不上：rg 写 89 项、附件实 91 条 ok；host 写 18 项、附件实 17 条 ok。附件 output 本身经重跑逐行属实，纯属说明文字的数字口径毛刺——下轮交付按 output 实际行数报。
2. cphudd_host_test 是真源码的"镜像复刻"（手抄 apply_frame / resend / 重武装逻辑）而非直接编译真 cphudd.c，证据等级低于 rg_dump_test。本轮 cphudd 两件已由缪斯逐行读真源码 diff 补足，结论不受影响；建议下轮 host test 改为真源码编译。

## 七、上车验收（明早通勤，照交付说明 §六 + 显示基线三口径）

- 身份：boot 见 `pkg-v3func5`、build 串 `…+v3func5`。
- 延迟清硬指标：段切换处 LC10 `clear=0`、`spare≥1`；中央大道 idx1 / 海滨大道 idx2 / 盘桥 idx3 三窗命中上线（空窗 3→0）；逐组核无错卡串卡。
- 诊断：LC16/LC17 在位（核渤海十路早卡归属，待车主实地横断面真值合判）。
- 显示：pcap 窗内 725d 约 1 Hz、清屏全零每轮恰一次；日志每轮清屏恰一行 `lane #… clear`；与基线比三件（空窗数、未见组最长在屏、看见组最短在屏）。
- t=8：去程 S11 辅路 T8 定型行 + icon=5；回程"匝道"处 icon=7。
- rgframes：本趟 rgframes.bin 非空、帧数 >0。
- 回退链：v3func5 → fix1 → func4f → func4e → func4d → func4c。
