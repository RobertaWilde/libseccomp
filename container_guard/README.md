# container_guard — 容器级 seccomp 规则隔离与完整性校验

`container_guard` 是一个纯增量、零既有文件修改的 C11 组件。它把“容器 A 的
规则被容器 B 的加载覆盖/放宽”问题拆成四件事分别处理：每个容器拥有独立的
不可变规则快照；加载通过版本化发布而不是共享可变状态；查询结果与被编译、
安装的 BPF 来自同一份已校验快照；规则 blob 在进入注册表前必须通过
SHA-256/HMAC-SHA256 校验。

## 需求与证据对照

| 要求 | 实现位置 | 验证 |
| --- | --- | --- |
| 容器之间规则互不干扰 | 每个 `cg_snapshot` 内嵌独立 `cg_policy`、独立 `rule_nr` 数组、独立 BPF 程序；注册表只按容器 ID 定位条目，不存在全局规则树 | `tests/test_container_guard.c` 的 `test_isolation_and_supersede`；A 拒绝 `getpid`、B 允许 `getpid`，反复加载 B 200 次后 A 的快照和实际过滤器仍拒绝 |
| 并发加载互不覆盖 | 注册表互斥锁 + 每容器原子发布 + 不可变快照引用计数；不同容器互不触碰，同容器每次成功加载得到唯一递增 generation | `tests/stress_concurrent.c`：64 容器 ×128 轮并发写、16 读者 ×12000 次查询，`loads_ok=8192`、`reads_ok=192000`、`violations=0`；同容器 8 线程并发加载得到 8 个不同 generation，最终快照完整对应其中一个加载 |
| 规则结果与实际生效一致 | 规则只解析一次；同一快照同时持有 canonical 规则、解析结果和由该解析结果生成的 BPF；`cg_snapshot_decide` 为软件镜像；安装前重新校验规则摘要与 BPF 摘要 | `test_actual_effect` 在子进程安装真实内核过滤器：A 的 `getpid` 返回 `-1/EPERM`，B 正常返回；默认拒绝策略中 `sched_getaffinity(pid=0)` 放行、`pid=1` 返回 `-1/EPERM`，与 `cg_snapshot_decide` 一致 |
| 被篡改的规则会被拒绝 | 规则 blob 为 canonical little-endian 格式，带 magic/version/长度/认证模式；认证覆盖容器 ID、默认动作、全部规则与参数；空 key 使用 SHA-256，非空 key 使用 HMAC-SHA256；认证失败返回 `CG_ERR_TAMPERED` | `test_tamper` 覆盖 payload 翻转、header 字段翻转、auth trailer 翻转、截断、错误 HMAC key、把 HMAC blob 载入无 key 注册表；全部拒绝 |
| 被篡改的已发布 BPF 会被拒绝 | 快照保存 BPF 的 SHA-256；`cg_snapshot_verify()` 和 `cg_snapshot_install()` 在信任/安装前重算规则和 BPF 摘要 | `test_actual_effect` 查询前调用 `cg_snapshot_verify()`；安装路径同样校验 |

## 核心模型

```text
sealed blob ──verify──> parse once ──> immutable snapshot
                                           ├─ canonical sealed bytes
                                           ├─ parsed policy + resolved syscall numbers
                                           ├─ compiled BPF + BPF digest
                                           └─ generation / refcount

registry[container_id] ──atomic publish──> snapshot
```

- 规则动作在同一个 syscall 上必须一致；同一 syscall 出现
  `ERRNO(EPERM)` 与 `ALLOW`、或两个不同 errno 的 `ERRNO` 会在 seal/load
  阶段返回 `CG_ERR_CONFLICT`，不会让后加入的规则静默放宽前一条。
- 快照发布后不再修改。替换旧快照只减少注册表持有的引用；已经通过
  `cg_registry_effective()` 取得快照的读者继续看到完整旧版本，直到
  `cg_snapshot_release()`。
- `cg_registry_load()` 接受 `out_generation == NULL`；非 NULL 时返回本次成功
  发布的唯一 generation。
- 规则/参数/容器 ID 都有硬上限，避免超长输入造成状态无界增长。

## 完整性边界

- 认证先于规则解析。未通过认证的字节不会进入 `cg_policy`、更不会进入
  libseccomp。
- HMAC 使用调用方提供的每个注册表 key；错误 key、空 key 载入 HMAC blob、
  非空 key 载入 SHA-256 blob 都拒绝，避免认证模式降级。
- SHA-256 模式只保证完整性（可发现字节翻转/截断）；如果规则来源本身不可信、
  攻击者可能连摘要一起重写，应使用非空 key 的 HMAC 模式。
- 摘要比较使用恒定时间比较函数。
- `cg_snapshot_install()` 在 `PR_SET_NO_NEW_PRIVS` 成功后才安装过滤器；
  安装前重新校验规则摘要与 BPF 摘要。
- 组件不把容器规则存入任何进程全局变量；注册表实例本身就是隔离边界。

## 后端与架构

组件通过 `dlopen("libseccomp.so.2")` 使用运行时的 libseccomp 生成 BPF，
因此编译时不需要 `libseccomp-dev`，并且不会修改仓库既有源码。它只针对
libseccomp 的 native 架构生成过滤器；多架构容器应由运行时分别持有对应
snapshot。后端缺失时 `cg_backend_available()` 返回 false，
`cg_registry_load()` 返回 `CG_ERR_BACKEND`。

## 构建与验证

```bash
cd container_guard
make                 # 静态库 + 单测 + 并发压测 + 示例
make test            # 457 条断言，含真实内核过滤器
make stress          # 容器隔离/并发加载/同容器并发发布
make demo            # A/B 隔离、真实 getpid 拒绝、篡改拒绝
make asan            # ASan+UBSan；live install 子进程按设计跳过
make tsan            # ThreadSanitizer 并发压测
make acceptance      # test + stress + demo
```

最近一次本机结果（Linux x86_64，Ubuntu 26.04，gcc）：

- `make test`：`462 checks evaluated, 0 failures` /
  `TEST_CONTAINER_GUARD_PASS`。
- `make stress`：64 容器 ×128 轮并发加载，`loads_ok=8192`；16 读者 ×12000
  次查询，`reads_ok=192000`、`violations=0`；同容器 8 线程并发发布
  `generations=8`、`found=1` / `STRESS_CONTAINER_GUARD_PASS`。
- `make demo`：A 的 `getpid` 在真实内核过滤器下返回 `EPERM`，B 放行；
  tampered blob 返回 `CG_ERR_TAMPERED` / `RUNTIME_EXAMPLE_PASS`。
- `make asan`：`330 checks evaluated, 0 failures`，无 ASan/UBSan 报告。
- `make tsan`：并发压测无 ThreadSanitizer 报告。

## 接入方式

```c
#include "container_guard.h"

uint8_t key[] = "runtime-secret";
struct cg_policy policy = { .default_action = CG_ACTION_ERRNO,
                            .default_errno = EPERM,
                            .flags = CG_POLICY_NNP,
                            .rule_cnt = 1 };
policy.rules[0] = (struct cg_rule){
    .syscall = "getpid",
    .action = CG_ACTION_ALLOW,
};

uint8_t *blob;
size_t blob_len;
cg_policy_seal("container-A", &policy, key, sizeof(key) - 1,
               &blob, &blob_len);

struct cg_registry *registry = cg_registry_create(key, sizeof(key) - 1);
uint64_t generation;
cg_registry_load(registry, blob, blob_len, &generation);

struct cg_policy_snapshot *snapshot;
cg_registry_effective(registry, "container-A", &snapshot);

/* 查询“实际会生效的规则” */
struct cg_call call = { .nr = SYS_getpid };
struct cg_decision decision;
cg_snapshot_decide(snapshot, &call, &decision);

/* 由将受约束的进程调用；失败则不得继续执行业务代码 */
cg_snapshot_install(snapshot);

cg_snapshot_release(snapshot);   /* 注册表仍持有当前快照 */
cg_registry_destroy(registry);
cg_blob_free(blob);
```

完整可运行示例见 `examples/runtime_integration.c`。

## 文件清单

- `include/container_guard.h`：公共 API、限额、动作/比较/错误码。
- `src/container_guard.c`：SHA-256/HMAC、canonical blob、注册表、
  不可变快照、BPF 生成/安装、软件判定镜像。
- `tests/test_container_guard.c`：校验、篡改、隔离、版本替换、比较操作、
  真实内核过滤器效果。
- `tests/stress_concurrent.c`：多容器并发加载、读者一致性、同容器并发发布。
- `examples/runtime_integration.c`：运行时接入示例。
- `Makefile`：构建、单测、压测、ASan/UBSan、TSAN、验收入口。
