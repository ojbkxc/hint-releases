# hint Windows 发布

**Windows 10 / 11 · x64**　|　当前发布：**v1.2.16**（2026-12-11）

### [下载 Windows x64](https://github.com/ojbkxc/hint-releases/releases/download/v1.2.16/hint_1.2.16_x64-setup.exe)

[本版改动](https://github.com/ojbkxc/hint-releases/releases/tag/v1.2.16) · [本版 SHA256SUMS.txt](https://github.com/ojbkxc/hint-releases/releases/download/v1.2.16/SHA256SUMS.txt) · [最新发布页](https://github.com/ojbkxc/hint-releases/releases/latest) · [历史版本](https://github.com/ojbkxc/hint-releases/releases)

上面的安装包和校验文件来自同一个固定版本。下载其他版本时，请在对应发布页下载两份文件，不要混用不同版本。应用源码不公开，不在本仓库。

## 安装前校验

把安装包和同一发布页的 `SHA256SUMS.txt` 放在同一目录。请同时检查文件哈希和 Windows 显示的发布者身份：SHA-256 一致不能证明发布者可信。

<details>
<summary>查看 PowerShell / Python 校验步骤</summary>

Windows PowerShell 自带校验命令，无需下载额外工具。请在下载目录运行以下命令；如果下载的是其他版本或别名，请把 `$file` 换成实际文件名：

```powershell
$file = 'hint_1.2.16_x64-setup.exe'
$pattern = '^(?<sha>[0-9A-Fa-f]{64})[ \t]+\*?' + [regex]::Escape($file) + '$'
$entries = @(Select-String -LiteralPath .\SHA256SUMS.txt -Pattern $pattern -ErrorAction Stop)
if ($entries.Count -ne 1) { throw 'Expected exactly one checksum entry' }
$expected = $entries[0].Matches[0].Groups['sha'].Value
$asset = Get-Item -LiteralPath (Join-Path . $file) -ErrorAction Stop
if ($asset.PSIsContainer -or $asset.Length -eq 0) { throw 'Expected a nonempty installer file' }
$actual = (Get-FileHash -Algorithm SHA256 -LiteralPath $asset.FullName -ErrorAction Stop).Hash
if ($actual -ne $expected) { throw 'SHA-256 mismatch' }
Write-Output "OK: $file"
```

也可以在已有 Python 3 的环境中，使用仓库的脚本自动比较（退出码非零表示未成功）：

```powershell
py -3 .\verify_release.py "C:\path\to\downloads" --file hint_1.2.16_x64-setup.exe
```

省略 `--file` 时，脚本校验清单中列出的所有安装包。请等下载完成再校验；如果 Python 工具检测到文件在读取期间发生变化，会拒绝给出通过结果。空安装包即使哈希与清单相符也会被拒绝；校验只读取文件，不运行安装程序。发布人员请使用下方的严格模式。

**校验值一致不代表发布者身份已验证。** SHA-256 可以发现文件与校验表不一致，但不能替代数字签名。请只从上述官方发布页获取文件；如 Windows 显示签名无效或来源不可信，不要绕过警告。

如果已从独立可信来源保存该版本的 SHA-256，可在单文件校验命令末尾加 `--expected-sha256 <64位十六进制值>`。此时清单值也必须与可信值一致，脚本仍会读取安装包核验实际内容。不要把同一份下载清单当成这个独立值。

若该版本应当有签名，可在 Windows PowerShell 运行以下命令检查（把文件名替换为实际名称）：

```powershell
$sig = Get-AuthenticodeSignature -LiteralPath .\hint-latest-setup.exe
$sig | Format-List Status, StatusMessage
$sig.SignerCertificate | Format-List Subject, Thumbprint
```

确认 `Status` 为 `Valid`，且证书发布者或指纹能与独立可信的发布方信息匹配。若为 `NotSigned`、状态非 `Valid`，或无法核实发布者，哈希一致也不能补足身份验证。参阅 [Microsoft Authenticode 验证说明](https://learn.microsoft.com/powershell/module/microsoft.powershell.security/get-authenticodesignature)。

</details>

## 发布自查

发布新版后，同步更新 README 顶部的版本、日期、固定下载链接及校验示例，使安装包与清单保持同版。

把本次发布的两个安装包与清单放在单独的目录，并以实际发布标签运行严格校验：

```powershell
py -3 .\verify_release.py "C:\path\to\release" --release-version v1.2.16
```

严格模式只接受与标签对应的 `hint_<版本>_x64-setup.exe` 和 `hint-latest-setup.exe`，要求两者的清单哈希相同，再独立核验两个文件。目录里遗漏或混入其他 `.exe` 也会报错，可避免把旧安装包或错误别名一并发布。若发布记录中已有可信哈希，也可以加 `--expected-sha256` 同时约束两个文件。

- 确认标签、版本号、安装包架构和更新说明一致，且固定版本和 `latest` 别名是同一份安装程序。
- 如已配置发布签名，先签名并在干净的 Windows 环境验证，再对最终资产生成 `SHA256SUMS.txt`。不要用测试证书伪装成正式签名。
- 在发布之前，确保校验表只包含实际上传的安装程序；上传完成后重新下载验证全部文件。
- 安装、升级、回滚和卸载的验证应在发布前的 Windows 环境完成。本仓库脚本不替代这些步骤。

维护者测试：`python3 -m unittest discover -s tests -v`。

GitHub Actions 会在推送到 `main` 和针对 `main` 的拉取请求上，使用 Linux 和 Windows 运行这些测试。测试用临时生成的合成文件检查严格校验，Windows 还会运行上面的 PowerShell 校验示例。工作流不会下载、运行或发布任何安装包。
