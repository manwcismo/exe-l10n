# exe-l10n · 通用桌面应用汉化流水线 / Generic Desktop-App Localisation Pipeline

扫描 Windows PE 可执行文件，抽取界面文案生成翻译表，再按翻译表**原位回写**
（不改变文件长度、不移动偏移），带备份、回滚与 dry-run 报告。
纯 Python 标准库，零依赖。

Scan a Windows PE executable, extract likely UI strings into a JSON
translation table, and write translations back **in place** (same
offsets, same file length), with backup, rollback and dry-run
reporting. Pure Python standard library, zero dependencies.

> 本项目源于作者 [copilot-zh](https://github.com/manwcismo) 汉化
> Tauri 应用时积累的经验（解包 `.rdata` 内嵌压缩资源、抽取界面文案、
> 原位回写、修补资源索引），代码为通用化重写。
> This project generalises the author's experience localising a Tauri
> app in copilot-zh; the code is a fresh, generic rewrite.

## ⚠️ 风险声明 / Disclaimer

- **仅用于自己有权修改的软件**（自有软件、开源软件、或许可证明确允许
  修改的软件）。修改前请确认目标软件的许可协议与所在地法律。
- **修改前务必备份**原文件。`--in-place` 会自动生成 `<exe>.bak`，
  但请另外保留一份独立副本。
- 任何修改都会使数字签名（Authenticode）失效，部分软件会因此拒绝
  运行或触发杀毒软件报警。风险自负。
- Use only on software you have the right to modify. Back up first.
  Any edit invalidates the Authenticode signature.

## 功能 / Features

- **PE 解析**：DOS/COFF/可选头、节表、数据目录、资源目录树
  （类型/名称/语言三级），报告机器类型、节、资源、签名状态。
- **字符串定位**：可打印 ASCII/UTF-8 串与 UTF-16LE 串，带偏移、
  长度、所在节；界面文案启发式过滤（`--all` 关闭过滤）。
- **内嵌压缩资源定位**：
  - zlib / gzip 流：魔数扫描 + 实际解压验证（标准库）；
  - Tauri 式资源表：连续 32 字节 `(key_ptr, key_len, data_ptr,
    data_len)` 记录、键形如 `/assets/...` 时识别，blob 多为 Brotli。
    Brotli 无魔数且不在标准库中：装有可选模块 `brotli` 时可解压/
    回写，未装时仍能定位并报告 blob，只是读不出里面的文案。
- **抽取翻译表**：JSON，原文 → 译文，带每处出现的位置/长度/编码/
  所在压缩包信息；同一原文多处出现合并为一条。
- **原位回写**：逐处校验原文与文件现状一致（译表过期直接报错，
  不乱写）；压缩包内文案先解压替换再重压，重压后必须不大于原
  blob，并修补资源表的 `data_len`。
- **长度约束**：译文编码后不得超过原文节长（见下）。
- **备份与回滚**：`--in-place` 先备份 `.bak`（已有备份绝不覆盖，
  除非 `--force-backup`）；`rollback` 从备份恢复。
- **dry-run**：`extract` / `apply` / `rollback` 均支持 `--dry-run`，
  只报告计划、不写任何文件。

## 安装 / Install

需要 Python 3.10+，无第三方依赖。克隆后直接在仓库目录里跑，
或装成命令 `exe-l10n`：

```bash
git clone https://github.com/manwcismo/exe-l10n.git
cd exe-l10n
python3 -m exe_l10n --help        # 免安装
pip install .                     # 可选：装成 exe-l10n 命令
exe-l10n --help
```

## 用法 / Usage

```bash
cd exe-l10n

# 1. 扫描：看结构、字符串数、内嵌压缩包
python3 -m exe_l10n scan app.exe
python3 -m exe_l10n scan app.exe --strings   # 附带全部字符串清单

# 2. 抽取翻译表（默认只留疑似界面文案；--all 全留）
python3 -m exe_l10n extract app.exe -o table.json
python3 -m exe_l10n extract app.exe --dry-run   # 只看条数

# 3. 编辑 table.json，把 "translation" 填上译文，然后先 dry-run
python3 -m exe_l10n apply app.exe table.json --dry-run

# 4. 回写：默认生成 app.localized.exe，不动原文件
python3 -m exe_l10n apply app.exe table.json
#    或原地覆盖（自动备份 app.exe.bak）
python3 -m exe_l10n apply app.exe table.json --in-place

# 5. 回滚
python3 -m exe_l10n rollback app.exe
```

翻译表格式（`extract` 生成，可直接编辑）：

```json
{
  "version": 1,
  "source_file": "app.exe",
  "source_sha256": "…",
  "entries": [
    {
      "source": "Open File",
      "translation": "打开",
      "encoding": "utf-8",
      "occurrences": [
        {"kind": "plain", "offset": 1024, "length": 9, "section": ".rdata"}
      ]
    }
  ]
}
```

也接受简写映射 `{"Open File": "打开"}`（见
`examples/translations.example.json`），此时出现位置靠在二进制里
搜索原文定位。译表格式不对（`entries` 不是列表、译文不是字符串、
编码名不存在、偏移不是非负整数等）会直接报错，不会静默跳过或
写坏文件。

安全护栏：`apply -o` 若指向输入 exe 本身或它的 `.bak` 备份会被
拒绝（想原地改请用 `--in-place`，它会先备份）；`-o` 与
`--in-place` 不能同时用；`extract -o` 也不能指向输入 exe。
`scan` / `extract` 的 `--min-length` 默认为 4，可调小到 1
（字符串越短噪音越多）。

### 长度约束与超长策略 / Length constraint

原位回写不能撑大文件：**译文编码后的字节数必须 ≤ 原文字节数**。
例如 `Open File` 是 9 字节，`打开` 是 6 字节（UTF-8）可以，
`打开文件` 是 12 字节就不行。译文较短时用填充补齐到原长：
默认 `--pad nul`（NUL 填充，适合 C 字符串，等于提前结束）；
长度前缀型文本（如压缩包里的 JS 字面量）建议 `--pad space`
（空格填充，保持长度语义）。

超长时 `--on-overflow` 三选一（默认 `error`）：

| 策略 | 行为 |
| --- | --- |
| `error`（默认） | 报错，**什么都不写** |
| `skip` | 跳过该条，其余照常回写，报告中列明 |
| `truncate` | 按字符边界截断后填充（可能截出半句话，慎用） |

## 测试 / Tests

没有真实 exe 样本：测试用代码构造合成 PE32+ 样本（含 ASCII/UTF-16
字符串、资源目录、独立 zlib 流、Tauri 式资源表；Brotli 不在标准库，
用 zlib 模拟压缩 blob 并在此注明），覆盖扫描、抽取、回写往返、
超长三种策略、过期译表、备份与回滚、CLI 全流程。

```bash
python3 -m unittest discover -s tests   # 20 tests
```

## 已知限制 / Limitations

- 只做**原位**回写：不追加新节、不重建资源、不更新 PE CheckSum。
  译文普遍比原文长时，需要更完整的重打包方案（不在本工具范围）。
- 抽取只识别 ASCII/UTF-8 可打印串与 UTF-16LE 串；源语言本身是非
  ASCII（如日文 UTF-8）时抽不到。
- 界面文案过滤是启发式的，会漏会误；请人工过一遍译表，尤其注意
  参与逻辑比较的字符串（译了可能导致判等失败）。
- Brotli blob 的解压/回写依赖可选模块 `brotli`（非本项目依赖，
  `pip install brotli` 自行安装）；没有它时只能定位、不能改内容。
- 资源表识别靠结构启发式（≥3 条连续记录、键以 `/` 开头），非
  Tauri 或魔改过的布局可能识别不到，此时退化为魔数扫描。
- 压缩包重压后若大于原 blob，`error` 策略下整体报错、`skip`
  策略下跳过该包；不做扩容。
- 修改后数字签名失效；带完整性自检的软件可能拒绝运行。

## 许可证 / License

MIT © manwcismo
