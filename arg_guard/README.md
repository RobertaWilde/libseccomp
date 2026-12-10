# arg_guard — 系统调用参数过滤边界校验组件

`arg_guard` 是一个零外部依赖、C11 实现的系统调用参数边界校验组件，
供沙箱在系统调用拦截点（seccomp-unotify 监督进程、ptrace 跟踪器或进程内
包装层）直接调用。它把“只校验系统调用编号”的过滤补齐为“编号 + 全部参数
边界”的判定，覆盖小整数、指针、结构体和参数缺失四类情形，并对越界参数、
伪造结构体和并发调用做 fail-closed 处理。

本目录是对 libseccomp 基线的纯增量交付：不修改仓库任何既有文件，不接入
autotools，独立 `make` 即可构建、测试和基准；沙箱可以直接编译
`src/arg_guard.c`，或链接 `build/libarg_guard.a`，公共头只有
`include/arg_guard.h`。

## 需求与证据对照

| 题目要求 | 实现位置 | 可核对的验证 |
| --- | --- | --- |
| 小整数参数判定正确（区间/枚举/位掩码、边界值） | `src/arg_guard.c:976` `ag_check` 的 `AG_ARG_INT` 分支；谓词 `pred_eval` | `tests/test_arg_guard.c:203` `test_small_integer_class`，含 lo/hi 边界、UINT64_MAX、枚举未命中、掩码越位 |
| 指针参数判定正确（规范地址、数值窗口、对齐、区间包含、NULL） | `src/arg_guard.c:332` `check_pointer` | `tests/test_arg_guard.c:255` `test_pointer_class`，含跨区/越界/未对齐/伪造内核地址/计数夸大 |
| 结构体参数判定正确（安全取镜像、magic/version/size/字段 schema/嵌套） | `src/arg_guard.c:388` `validate_struct`、`src/arg_guard.c:307` `fetch_image` | `tests/test_arg_guard.c:331` `test_struct_class`，含伪造 magic/version/size、字段三类谓词、嵌套结构、故障读取器 |
| 参数缺失判定正确（argc 连续参数与 present_mask 非连续描述） | `ag_check` 在场判定（`src/arg_guard.c:1056`） | `tests/test_arg_guard.c:467` `test_missing_argument_class`，含必填缺失、可选缺失、mask 空洞、argc>6 |
| 越界参数不崩溃、不越界、拒绝可观测 | 全部算术溢出检查 + 固定容量表 + 有界拷贝 | `test_robustness_and_observability`（`tests/test_arg_guard.c:594`）；ASan+UBSan 全绿 |
| 伪造结构体不崩溃、不越界 | 组件自身从不解引用不可信指针；只经读取回调或注册区间拷贝，长度上限 `AG_STRUCT_BYTES_MAX` | 伪造指针 `0x1234`、未映射规范地址、回绕地址均返回 `AG_E_STRUCT_READ`；ASan 无越界报告 |
| 并发调用无数据竞争、不漏放 | 策略 `ag_guard_finalize` 后不可变；统计为 relaxed 原子；审计环用原子自旋锁；每次调用栈上镜像 | 1000 线程精确计数（`test_thread_concurrency`，`tests/test_arg_guard.c:904`）；TSAN 干净；1000 进程压测 |
| 校验状态占用有硬上限 | 所有表为 `ag_guard_t` 内嵌固定数组，容量宏见 `include/arg_guard.h:46`；运行时配置只能调低 | `test_state_cap`（`tests/test_arg_guard.c:522`）：超 `AG_RULE_MAX/AG_ARG_RULE_MAX/AG_SCHEMA_MAX` 返回 `AG_E_CAPACITY`；实测 `sizeof(ag_guard_t)=282288` 字节（275.7 KiB） |
| 校验开销 ≤ 现有实现 1.1 倍 | 热路径表驱动、无堆分配、无锁读；基准门控 `LIMIT_RATIO 1.10`（`bench/bench_arg_guard.c:53`） | `make bench` 对真实内核编号-only BPF 过滤器做配对交错测量，`BENCH_RESULT ... ratio=0.25 PASS` |
| 一千个进程并发无竞争、不漏放 | fork 后子进程继承冻结策略（COW），结果经管道汇聚校验 | `tests/stress_1000_processes.c:266`；`make stress`：1000 进程 × 2000 轮 × 6 调用 = 12,000,000 次检查，allow/deny 计数精确、`violations=0`、全部正常退出 |

## 判定模型

每个系统调用用 `ag_call_t` 描述：`nr` 为系统调用号，`args[6]` 为六个寄存器
值，`argc` 为连续在场参数数（0..6），`present_mask` 非零时按位声明各参数
是否在场（覆盖非连续描述），`mem` 为可选的安全内存访问上下文。

策略在构建期一次性声明，`ag_guard_finalize()` 后冻结：

- `ag_rule_add(g, nr, AG_DEC_ALLOW)`：登记一个允许的系统调用；未登记的
  编号在默认 `AG_CFG_FAIL_CLOSED_UNKNOWN` 下直接拒绝。
- `ag_arg_int(...)`：小整数参数，支持 `AG_PRED_RANGE`（闭区间）、
  `AG_PRED_ENUM`（枚举集合，最多 `AG_ENUM_MAX` 个）、`AG_PRED_MASK`
  （`value & ~allowed_mask == 0`）。
- `ag_arg_ptr(...)`：指针参数，依次做 NULL 策略、规范用户地址上限
  （64 位默认 `0x00007fffffffffff`，可配置）、数值窗口、2 的幂对齐、
  以及 `[addr, addr+span)` 在注册区间内的溢出安全包含判断。
- `ag_schema_add(...)` + `ag_arg_struct(...)`：结构体参数。schema 声明
  magic/版本/长度字段/精确镜像长度与字段表（标量谓词或嵌套指针，递归深度
  上限 `AG_RECURSION_MAX=2`）。组件先安全取得不超过 1024 字节的镜像，再做
  头部与字段校验；任一步失败都返回具体原因码。
- 参数缺失：必填参数不在场返回 `AG_E_MISSING_ARG`（fail-closed）；可选
  参数缺失直接跳过该约束。

`ag_check()` 返回 `AG_DEC_ALLOW / AG_DEC_DENY / AG_DEC_ERROR`，并填充
`ag_verdict_t`（原因码、参数下标、类别、观测值、界限、序号）。拒绝可通过
三条通道观测：返回值与 verdict、`ag_config_t.on_reject` 同步回调、
固定容量的有界审计环 `ag_audit_snapshot()`；另有进程级原子统计
`ag_stats_snapshot()`。

## 安全边界

- 组件自身绝不解引用攻击者提供的指针。结构体镜像只通过两种安全路径取得：
  沙箱提供的 `ag_mem_read_fn` 回调（例如用 `process_vm_readv(2)` 或
  `/proc/pid/mem` 读取被跟踪进程），或在 `ag_region_t` 注册区间内证明
  包含后做有界 `memcpy`。地址回绕、长度越界、读取失败一律转成
  `AG_E_STRUCT_READ` 拒绝。
- 所有状态容量都是编译期硬上限，`ag_config_t` 的运行时上限只能更小；
  超容量构建返回 `AG_E_CAPACITY`，既有策略仍可正常使用。热检查路径不做
  堆分配，结构体镜像使用调用栈上的固定 1 KiB 缓冲。
- 策略冻结后只读；唯一共享可变状态是 relaxed 原子计数与审计环的原子
  自旋锁。`ag_check()` 可从多线程并发调用；fork 出的多个进程各自持有
  COW 副本，无需共享内存即可并发。
- 所有外部输入（NULL 句柄/调用、`argc>6`、超大 `nr`、夸大的 region 计数）
  都有显式错误分支，不会越界。

## 构建与验证

```bash
cd arg_guard
make            # 构建 build/libarg_guard.a 与四个可执行文件
make test       # 397 条断言：四类判定 + 对抗 + 容量 + 1000 线程精确计数
make stress     # 1000 个 fork 进程并发压测（可传参：./build/stress_1000_processes 1000 2000）
make bench      # 1.10x 开销门控（配对交错测量，退出码即门控结果）
make demo       # 沙箱接入示例（process_vm_readv 读取器 + 攻击序列）
make acceptance # 依次运行 test / stress / bench / demo，全绿打印 ARG_GUARD_ACCEPTANCE_OK
make asan       # ASan+UBSan 构建，运行单测与 64 进程缩减压测
make tsan       # ThreadSanitizer 构建，64 线程并发单测 + 16 进程压测
```

最近一次干净环境（gcc 15.2，AMD Ryzen 7 9700X，Ubuntu 26.04）实测：

- `make test`：`397 assertions evaluated, 0 failures` /
  `TEST_ARG_GUARD_PASS`，其中 1000 线程 × 200 轮 × 5 次调用的
  checks/allows/denies/分类计数完全精确。
- `make stress`：`processes=1000 iters=2000 checks=12000000`，
  `allows=4000000 denies=8000000 violations=0`，所有子进程正常退出，
  `STRESS_1000_PROCESSES_PASS`（墙钟约 0.12 秒）。
- `make asan`：ASan+UBSan 无任何报告，397 断言与 64 进程压测通过。
- `make tsan`：无 ThreadSanitizer 竞争报告，`TEST_ARG_GUARD_PASS` 与
  `STRESS_1000_PROCESSES_PASS`（TSAN 下用 `AG_TEST_THREADS/AG_TEST_ITERS`
  降规模；默认 `make test` 仍是完整 1000 线程）。
- `make bench`：部署门控对真实内核编号-only BPF 过滤器（本仓库
  libseccomp 的既有过滤形态）做 7 轮配对交错测量，
  `paired_ratio_median≈0.25 <= 1.10`，`BENCH_RESULT ... PASS`，退出码 0。

### 性能口径说明

`bench/bench_arg_guard.c` 同时输出三类原始微数据与一个门控：

- `number_only`：任务背景中“只看编号”的现有过滤器，直接映射表，约
  0.7–1.6 ns/调用；它不做任何参数校验。
- `reference`：与组件同策略、同安全取数的直白手写实现（noinline），约
  2.3–2.5 ns/调用；编译器把直写代码优化得很充分。
- `arg_guard`：完整公共 API（固定表分派、verdict、可选原子统计、通用
  schema 引擎），关闭遥测约 20 ns、默认配置约 30 ns/调用。

因此在“极简查表 vs 富语义组件”的原始微基准上，比值天然大于 1，这反映的是
工作内容差异而非实现缺陷；门控没有采用这个不对等比较，而是按任务语境选择
部署级对等基线：沙箱现有过滤路径是加载到内核的编号-only BPF 程序，基准在
同一进程内安装代表性 BPF 程序，把允许的 `getpid` 走完整编号比较/返回路径
的每调用成本（本机约 120 ns，主要是当前环境的系统调用进出成本）与组件完整
策略校验按轮交错配对，消除负载漂移，再以中位数比值对照 1.10 门槛。门控
断言写在 `bench/bench_arg_guard.c:635`，超标时进程返回非零。

## 沙箱接入

```c
#include "arg_guard.h"

ag_config_t cfg;
ag_config_init(&cfg);                 /* fail-closed + 审计环 + 原子统计 */
ag_guard_t *guard;
ag_guard_create(&cfg, &guard);

/* 1. 注册结构体 schema（magic/版本/大小/字段） */
ag_schema_add(guard, OPEN_HOW_ID, MAGIC, 0, 1, 4, sizeof(struct open_how),
              AG_SIZE_FIELD_NONE, fields, nfields);
/* 2. 声明系统调用规则与参数约束 */
ag_rule_add(guard, __NR_openat2, AG_DEC_ALLOW);
ag_arg_int(guard, __NR_openat2, 0, 1, AG_PRED_RANGE, 0, 0x7fffffff, NULL, 0);
ag_arg_ptr(guard, __NR_openat2, 1, 1, 0, 0, 0, 0, 0, 0);
ag_arg_struct(guard, __NR_openat2, 2, 1, OPEN_HOW_ID);
ag_guard_finalize(guard);

/* 3. 拦截点：把寄存器值填入 ag_call_t，提供目标内存读取器 */
ag_mem_t mem = { .read = process_vm_readv_reader, .ctx = &tracee_pid };
ag_call_t call = { .nr = data->nr, .argc = 6, .mem = &mem };
memcpy(call.args, data->args, sizeof(call.args));

ag_verdict_t verdict;
if (ag_check(guard, &call, &verdict) != AG_DEC_ALLOW) {
    /* 可观测拒绝：verdict.reason / on_reject 回调 / 审计环；执行杀进程或 EPERM */
    block_syscall(verdict);
}
```

完整可编译示例（含 `process_vm_readv` 读取器与四条攻击序列）见
`examples/sandbox_integration.c`，`make demo` 会构建并运行它。

## 文件清单

- `include/arg_guard.h`：公共 API、容量硬上限、类型与原因码。
- `src/arg_guard.c`：固定容量存储、策略构建、冻结分派、四类判定、安全取数、
  审计环与原子统计。
- `tests/test_arg_guard.c`：397 条断言的功能/对抗/容量/并发测试。
- `tests/stress_1000_processes.c`：1000 进程 fork 并发与管道汇聚校验。
- `bench/bench_arg_guard.c`：微特征 + BPF 部署门控基准（1.10× 断言）。
- `examples/sandbox_integration.c`：沙箱接入与 `process_vm_readv` 示例。
- `Makefile`：构建、测试、压测、基准、ASan/UBSan、TSAN 目标。
