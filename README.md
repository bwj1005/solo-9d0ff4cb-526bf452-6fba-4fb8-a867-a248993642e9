# 管道排查台（pipe hand-off & broken-pipe inspector）

光谱仪导出程序写完报告后，报告管道的写端经 Unix 域套接字（`SCM_RIGHTS`）
交给辅助进程；入库端只看到“正文已到、但一直没有 EOF”，因此一直等下去。
另外还有一类更常见的故障：**入库中途管道断开，两版导出程序在值班员终端里
都报 `141`**，但一个是被 `SIGPIPE` 信号杀死，另一个是程序自己 `exit(141)`。

这个网页把两类排查都做成可重复的实测实验：

* **管道写端交接排查**：把交接过程拆成三步，逐步放行，每一步展示 `/proc`
  实测到的状态（原有功能）。
* **断管试验**：可选随附的两版 Linux ELF 导出样例，支持“导出中直接断开
  入库”和“暂停读取、看到管道积压后再断开”；结果列出**实读字节数**与
  **断开时丢掉的未读字节数**，并按进程的真实 wait 状态区分
  **SIGPIPE 终止**与**主动退出 141**（本次新增）。

## 结构

| 路径 | 内容 |
| --- | --- |
| `sample/report_writer.c` | 交接样例 ELF 源码：写一行 `B07 OK`，把管道写端经套接字交给辅助进程后退出 |
| `sample/fd_helper.c` | 辅助进程：监听 Unix 域套接字接收写端，可领取、持有、关闭写端 |
| `sample/break_exporter.c` | 断管试验的两版导出程序**共用源码**，`make` 以 `-DEXP_VARIANT=0/1` 编译出两个 ELF |
| `sample/exporter_sigpipe` | **版本一** ELF：保持 SIGPIPE 默认处置，断管后被信号 13 终止（shell 报 141） |
| `sample/exporter_exit141` | **版本二** ELF：忽略 SIGPIPE，`write` 收到 EPIPE 后主动 `return 141` |
| `web/app.py` | 网页服务与两套实验编排；状态全部来自 `/proc`、`FIONREAD` 与 wait 实测 |
| `web/static/index.html` / `app.js` / `break.js` / `style.css` | 页面（HTML/CSS/JS，无外部依赖）；`app.js` 管交接页，`break.js` 管断管页 |
| `tests/test_api.py` | 交接流程端到端测试 |
| `tests/test_break_pipe.py` | 断管试验端到端测试（含 7/64 与两种终止状态的断言、ELF 直连与 shell 管道验证） |
| `Dockerfile` / `docker-compose.yml` / `docker/entrypoint.sh` | 容器化启动，多阶段编译全部四个 ELF |

## 启动

```sh
docker compose up --build
# 打开 http://localhost:8080/ ，顶部切换到「断管试验 · 141 的两种死因」
# 也可直接访问 http://localhost:8080/#break （或 /break）
```

容器分两阶段：`gcc:12-bookworm` 编译样例（含两版断管导出程序），
`debian:bookworm-slim` 运行网页服务；运行时只带 Python 与编译好的 ELF，
无需在宿主机装编译器。

本机直接运行：

```sh
make -C sample            # 编译四个样例 ELF
PORT=8080 python3 web/app.py
```

---

## 断管试验（141 的两种死因）

### 两版 ELF 为什么都“报 141”

| | 版本一 `exporter_sigpipe` | 版本二 `exporter_exit141` |
| --- | --- | --- |
| SIGPIPE 处置 | 强制恢复 `SIG_DFL` | 启动时 `signal(SIGPIPE, SIG_IGN)` |
| 断管后发生什么 | 下一次 `write()` 触发内核发 `SIGPIPE(13)`，进程被终止 | `write()` 返回 `-1/EPIPE`，程序记录日志后 `return 141` |
| 真实 wait 状态 | `WIFSIGNALED`，`WTERMSIG=13`（Python `returncode = -13`） | `WIFEXITED`，`WEXITSTATUS=141`（Python `returncode = 141`） |
| shell 里的 `$?` | `128 + 13 = 141`（并打印 Terminated） | `141` |

值班员在终端看到的都是 `141`，但网页解码子进程的真实 wait 结果，
在结果卡片与时间线里明确给出 `sigpipe_terminated` 或 `exit_141` 判定，
并附上样例自己的 stderr 日志（版本二会打印 `Broken pipe (32)` 与
`exits with status 141 by itself`；版本一在致命 `write` 中被信号杀死，
没有最后一行日志）。

### 两种断管方式

页面上先选样例版本（两张 ELF 卡片），再选方式：

* **导出时直接断开入库（`direct`）**：服务创建管道并启动所选 ELF，
  入库读取线程持续排空管道，样例按 100 ms 间隔写 64 字节报告块。
  值班员随时点「④ 断开入库」：服务先冻结读取，在持有读取临界区时用
  `FIONREAD` 读出管道中尚未被读走的字节数，然后关闭读端 —— 这些字节
  被内核丢弃，即“断开时丢掉的未读字节数”。随后样例的下一次写触发
  SIGPIPE/EPIPE，服务回收进程并给出终止判定。
* **暂停读取，看到管道积压后再断开（`pause`，确定性脚本）**：
  1. 入库端用**逐字节读取**恰好读完状态行 `B07 OK\n` = **7 字节**后挂起
     （即使 64 字节积压已到达同一内核缓冲，也不会多读）；
  2. 样例写完状态行后写入恰好 **64 字节**的固定积压块，然后阻塞在一条
     额外的口令管道（`--control-fd`）上等待；
  3. 页面轮询 `FIONREAD`，看到积压稳定为 **64**、阶段变为
     “积压就绪 · 请断开”；
  4. 点「断开入库」：服务记录 **实读 7 / 积压 64 / 丢失 64**，关闭数据
     管道读端，再关闭口令写端释放样例；样例向已断开的管道写下一笔，
     按各自版本的方式终止。

  因为样例在 64 字节后阻塞等待口令，积压数与断开时机**没有竞态**：
  无论选哪一版 ELF，暂停场景的结果都必定是 **7 和 64**；两版唯一的
  差异是终止状态。页面上的「一键复现暂停场景（7 / 64）」按钮直接调用
  服务端编排的 `/api/break/run`，跑完返回完整结果。

### 结果里的数字

每个完成的试验返回并在页面三张指标卡上展示：

* `read_bytes` —— 入库读取线程实际从管道读走的字节数（实读）；
* `backlog_at_disconnect` —— 关闭读端前一刻 `FIONREAD` 实测的管道积压；
* `lost_unread_bytes` —— 断开时丢掉的未读字节数（暂停脚本中等于积压 64；
  直接断开时通常为 0 或当时的瞬时积压）；
* `process` —— `pid`、`returncode`（Python 对 wait 状态的解码）、
  `termination`（`signaled`/`exited`）、`signal`/`signal_name`、
  `exit_code`、`shell_status`（两版均为 141）、`verdict`、stderr 尾部；
* `events` —— 带相对秒数的实测时间线（start / line_read / pause /
  disconnect / measure / cue / exit）。

页面底部「排查记录」表格保留本服务最近 30 次断管结果。

### 断管试验 HTTP API

除页面使用的接口外，也可用脚本驱动（`/api/broken-pipe` 是
`/api/break` 的同义前缀）：

```
GET    /api/break/samples                       两版 ELF 元数据与是否存在
GET    /api/break/sessions                      当前试验 + 历史记录
GET    /api/break/sessions/{id}                 实时状态（计数器/积压/进程/结果/时间线）
GET    /api/break/history                       最近结果
POST   /api/break/sessions          {variant:"sigpipe"|"exit141",
                                     mode:"pause"|"direct",
                                     backlog_bytes?:64}   新建并启动
POST   /api/break/sessions/{id}/pause           暂停入库读取（direct 可手动；
                                                pause 脚本读完行后自动挂起）
POST   /api/break/sessions/{id}/resume          恢复读取（脚本化 pause 流程返回 409）
POST   /api/break/sessions/{id}/disconnect      断开、计量、回收进程，返回 result
POST   /api/break/run               {variant, mode, settle_ms?}
                                                服务端一次跑完（暂停场景自动等待
                                                7 字节行与 64 积压再断开）
DELETE /api/break/sessions/{id}                 清理当前试验
```

未知会话返回 404；非法 variant/mode 返回 400；在已结束的试验上重复
操作等顺序错误返回 409，且不会改变已记录的结果。

最小复现（命令行）：

```sh
# 版本一：应得到 read=7 lost=64，termination=signaled/SIGPIPE，shell_status=141
curl -s -X POST localhost:8080/api/break/run \
  -H 'Content-Type: application/json' \
  -d '{"variant":"sigpipe","mode":"pause"}' | python3 -m json.tool
# 版本二：同样 7/64，但 termination=exited、exit_code=141
curl -s -X POST localhost:8080/api/break/run \
  -H 'Content-Type: application/json' \
  -d '{"variant":"exit141","mode":"pause"}' | python3 -m json.tool
```

---

## 管道写端交接排查（原有功能）

### 页面上的操作

* **新建实验**：启动一个辅助进程，准备一次交接。
* **① 放行并交出写端**：创建管道，启动样例 ELF；它写入 `B07 OK`、用
  `SCM_RIGHTS` 把写端送上套接字、关闭自己的副本并退出。此时套接字里有一个
  **未被领取**的描述符：页面上显示“**在途**”。
* **② 辅助进程领取**：辅助进程真正 `recvmsg` 领取描述符。页面列出**实际
  持有写端**的进程号和描述符（`/proc/PID/fd` + `fdinfo` 实测，只读端不计，
  单独列在“被排除的只读端”里）。
* **③ 关闭持有的写端**：辅助进程关闭写端，入库端读到 EOF，页面显示“完成”。
* **一次跑完并回看**：连续执行三步，每步都会留下当时的实测快照，可逐条回看。

入库端面板显示的是入库线程**实际读到的正文**。收齐整行后字节计数与“收齐
整行”会变为是，但只要还没读到 EOF，状态仍是“等待”；只有读到 EOF 才显示
“完成”。

### 实测方式

* **写端持有者**：扫描所有 `/proc/PID/fd`，找到指向同一 `pipe:[inode]`
  的描述符，再用 `fdinfo` 的 `flags` 低两位区分读端/写端，只把写端计入
  持有者。
* **在途**：辅助进程的控制协议 `PEEK` 用 `FIONREAD` 检查交接套接字的
  接收队列是否还有未领取的字节（`SCM_RIGHTS` 附带 2 字节负载），有则说明
  描述符在套接字中、尚无进程持有。
* **入库端正文 / EOF**：服务自己就是入库端，读取线程把读到的字节和 EOF
  记录下来；关闭步骤会等待该线程真正读到 EOF 才判定完成。
* **断管字节计量**：见上节，`FIONREAD` 在关闭读端前、读取临界区内采样。

### 控制协议（辅助进程）

`SOCK_STREAM`，每行一条命令，回一行 JSON：

```
PING   -> {"pong":true}
PEEK   -> {"queued":bool,"readable":N,"held":N,"connected":bool,...}
RECV   -> {"received":1,"fd":N,"sender_pid":N} 或 {"received":0,...}
STAT   -> {"held":[{"fd":N,"sender_pid":N}...],"count":N}
DRAIN  -> {"drained":N}
QUIT   -> {"drained":N}，随后退出
```

### 交接 HTTP API

```
POST   /api/sessions                      新建实验
GET    /api/sessions/{id}                 当前状态（含实时快照与各步快照）
POST   /api/sessions/{id}/steps/release   ①
POST   /api/sessions/{id}/steps/claim     ②
POST   /api/sessions/{id}/steps/close     ③
POST   /api/sessions/{id}/run             一次跑完
DELETE /api/sessions/{id}                 清理
GET    /api/health
```

顺序错误返回 409，且不会改变已记录的状态。

## 测试

```sh
make -C sample test     # 编译全部样例，依次运行 tests/test_api.py 与 tests/test_break_pipe.py
# 或单独运行：
python3 tests/test_api.py
python3 tests/test_break_pipe.py        # 可用 TEST_BREAK_PORT 改端口（默认 8132）
```

两个测试都会自行编译样例、启动服务，并在断言中使用独立于服务的测量
（`/proc` 扫描、直接驱动 ELF 的管道编排、真实 bash 管道的 `$?`）交叉验证。
`tests/test_break_pipe.py` 同时提供 `test_break_pipe_e2e`，可被 pytest 收集。

## 说明

* 服务只需自身及其子进程的 `/proc` 与普通管道/ioctl，Compose 中不启用特权
  模式、不挂载宿主机路径、不需要 Docker socket。
* 交接实验与断管实验各自只保留最近一个会话；新建实验会先清理上一次的进程
  与管道。断管结果历史在服务进程内保留最近 30 条。
* 四个 ELF 均可单独在命令行使用，例如：

  ```sh
  ./sample/exporter_sigpipe --pipe-fd 3 --control-fd 4 \
      --backlog-bytes 64 --interval-ms 100
  ./sample/exporter_exit141 --pipe-fd 3
  ```
