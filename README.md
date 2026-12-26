# Safe File Dedupe · 安全重复文件查找器

> Find identical files locally, without deleting a single byte.
>
> 通过文件大小 + SHA‑256 查找重复文件，只生成报告，不删除、不移动、不修改文件。适合清理下载目录、照片备份、文档归档前做核对。

![Python 3.10+](https://img.shields.io/badge/Python-3.10%2B-3776AB) ![License MIT](https://img.shields.io/badge/License-MIT-green)

## 为什么做这个工具？

同名文件不一定重复，不同名文件也可能完全一样。简单按文件名或大小清理，容易误删。此工具先按大小挑选可能重复的文件，再比较 SHA‑256 内容摘要，并区分物理文件与硬链接。它不会把同一份物理文件的多个硬链接当成多份独立文件。

- **只读**：没有删除、移动、隔离或修改权限的功能；不会调用外部服务。
- **分组**：按内容摘要和大小分组，支持跨子目录查找。
- **节省时间**：只哈希具有相同大小的独立文件，流式读取（每次 1 MiB），不用加载整份大文件。
- **避免明显的扫描风险**：跳过符号链接、Windows 重解析点、特殊文件和已经访问的目录；记录硬链接别名。
- **变化检测**：哈希前、打开后、哈希后与报告生成前核对标识、大小及时间戳；发现候选文件变化则排除并警告。
- **报告**：普通文本、JSON 或 CSV；支持筛掉小文件。

## 快速开始

需要 Python 3.10 或更新版本，无第三方运行依赖，下载仓库后直接执行：

```bash
python3 safe_file_dedupe.py ./Downloads
```

Windows PowerShell（将路径替换为实际目录）：

```powershell
py -3 .\safe_file_dedupe.py "$HOME\Downloads"
```

仅检查至少 1 MiB 的文件，并保存机器可读报告：

```bash
python3 safe_file_dedupe.py ./Downloads --min-size 1048576 --format json > report.json
python3 safe_file_dedupe.py ./Downloads --format csv > duplicates.csv
```

**建议将报告保存到扫描目录之外。** 在命令行重定向后，shell 会提前创建报告文件，扫描本身可能把它也列入检查。在 Windows PowerShell 5.1 中，如需以 UTF‑8 写入文件，可用 `| Out-File -Encoding utf8 duplicates.csv`，较新 PowerShell 默认使用 UTF‑8。

可选本地安装（安装构建工具依赖 `setuptools`，工具本身不依赖第三方库）：

```bash
python3 -m pip install .
safe-file-dedupe ./Downloads --format json
```

## 参数

| 参数 | 作用 |
|---|---|
| `directory` | 需递归检查的真实目录，不接受符号链接作为根目录 |
| `--min-size BYTES` | 最小字节数，默认 0（包含空文件） |
| `--format text/json/csv` | 报告格式，默认 text |
| `--strict` | 如果存在无法访问或候选文件发生变化的警告，返回退出码 2 |
| `--version` / `--help` | 版本 / 帮助 |

### 示例（在临时测试目录）

假设目录内有三个大小相同的文件，其中 `a.txt` 和 `backup/b.txt` 内容一致，`c.txt` 内容不同：

```text
Scanned: '/tmp/demo'
Files: 3 | unique physical files: 3 | hashed: 3 | hardlink aliases: 0
Groups: 1 | potential duplicate bytes: 5
Skipped: 0 symlinks/reparse points, 0 special files, 0 below minimum

[1] 5 bytes x 2 physical files
    SHA-256: 2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824
    '/tmp/demo/a.txt'
    '/tmp/demo/backup/b.txt'

Read-only report. No files were deleted or moved.
```

每个 JSON / CSV 分组包含 SHA‑256、单文件大小、独立物理文件数及潜在重复字节数。CSV 每行对应一份**物理文件**，其硬链接别名以 JSON 数组放在单元格里；同组数字会重复出现，汇总时请按组去重。JSON 附完整扫描统计与警告；CSV 的警告输出在 stderr。

### 安全边界和限制

- 潜在重复字节数按 `大小 × (独立物理文件数 - 1)` 估算，并不是保证可释放磁盘空间。压缩、稀疏文件、写时复制、链接到扫描范围之外以及文件系统分配方式都会影响实际空间。
- SHA‑256 相同且大小一致是强内容一致性判断，但并不进行最终逐字节二次复核；此报告不应被视作删除授权。先备份并人工核对，特别是软件目录、数据库、同步盘。
- 不保证抵御恶意进程在扫描时重命名目录、替换父路径、操纵文件系统元数据等所有竞态。请在可信静态目录扫描。权限不足或变化的候选文件会被排除；唯一大小的文件不进行哈希。
- 内容读取可能由操作系统更新文件访问时间（atime），脚本本身不写文件、不改变属性。速度取决于磁盘、同大小文件数量。
- 若出现警告，视报告为可能不完整。`--strict` 能让脚本或 CI 检出这种情况。
- 当前测试在 Linux 完成；Windows/macOS 的兼容逻辑按标准库设计，未实际验证。极少数文件系统不提供有效 inode，硬链接识别能力可能受限。
- 报告包含绝对文件路径，请不要直接公开含敏感路径的报告。

退出码：0 表示报告生成（默认仍可能含警告）；2 表示参数/目录错误或 strict 模式有警告；130 表示用户中断；1 表示输出管道提前关闭。

## English quickstart

Safe File Dedupe is a dependency-free, read-only duplicate file finder for Python 3.10+. It groups regular files by size and SHA-256, recognizes hardlink aliases, skips symlinks/reparse points and special files, and checks changing duplicate candidates before reporting.

```bash
python3 safe_file_dedupe.py /path/to/folder
python3 safe_file_dedupe.py /path/to/folder --min-size 1048576 --format json > report.json
python3 safe_file_dedupe.py /path/to/folder --format csv --strict > report.csv
```

No data is deleted, moved, uploaded, or modified by the program. Reads can update OS-managed access times. The estimate assumes one unique physical copy is retained and is **not** guaranteed disk savings; hardlinks outside the scanned root, filesystem allocation, sparse files or copy-on-write can change actual usage. This is a point-in-time report for trusted directories, not a secure sandbox or a guarantee against hostile concurrent filesystem changes. Review the results before any manual cleanup.

## Tests / 测试

```bash
python3 -m unittest discover -s tests -v
```

测试仅在临时目录创建小文件，覆盖实际 CLI 的 JSON、CSV、文本报告，大小筛选，SHA‑256 分组，硬链接计数，符号链接循环，特殊文件，变化检测，以及退出码。

## License

MIT © 2026 Yao
