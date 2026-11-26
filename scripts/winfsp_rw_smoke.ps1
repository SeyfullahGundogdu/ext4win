<#
Windows-side smoke test for a read-write ext4win mount.

  1. Copy a TEST image (never a real disk):  Copy-Item test.img scratch.img
  2. Mount it:   ext4win mount scratch.img R: --rw --stop-file stop.flag
  3. Run:        powershell -File scripts\winfsp_rw_smoke.ps1 -Drive R -Source C:\path\to\some-file.bin
  4. Unmount:    New-Item stop.flag
  5. Check:      ext4win verify scratch.img

Expected: every line prints a value (no "ERR"), and step 5 reports
"all checksums OK" and "no problems found".
#>
param(
    [string]$Drive = 'R',
    [Parameter(Mandatory = $true)][string]$Source
)
$ErrorActionPreference = 'Continue'
$R = "${Drive}:"
function T($name, [scriptblock]$b) { try { $r = & $b; "{0,-44} {1}" -f $name, $r } catch { "{0,-44} ERR {1}" -f $name, $_.Exception.Message } }

T 'volume' { $d = [IO.DriveInfo]::new($Drive); "$($d.DriveFormat) ready=$($d.IsReady) free=$($d.AvailableFreeSpace)" }
T 'create + write text file' { [IO.File]::WriteAllText("$R\hello.txt", "written from Windows`r`n"); [IO.File]::ReadAllText("$R\hello.txt").Trim() }
T 'append' { [IO.File]::AppendAllText("$R\hello.txt", "second line"); (Get-Content "$R\hello.txt").Count }
T 'mkdir nested' { [IO.Directory]::CreateDirectory("$R\newdir\sub\deeper") | Out-Null; (Get-ChildItem "$R\newdir" -Recurse -Directory).Count }
T 'copy source file in' { $t = Measure-Command { Copy-Item $Source "$R\newdir\big.bin" }; "$([int]$t.TotalMilliseconds) ms" }
T 'hash of copied file matches' { ((Get-FileHash "$R\newdir\big.bin").Hash -eq (Get-FileHash $Source).Hash) }
T 'rename file' { Rename-Item "$R\hello.txt" 'greeting.txt'; Test-Path "$R\greeting.txt" }
T 'move file across dirs' { Move-Item "$R\greeting.txt" "$R\newdir\sub\greeting.txt"; Test-Path "$R\newdir\sub\greeting.txt" }
T 'case-only rename' { Rename-Item "$R\newdir\sub\greeting.txt" 'Greeting.TXT'; (Get-ChildItem "$R\newdir\sub" -File).Name }
T 'rename directory' { Rename-Item "$R\newdir\sub\deeper" 'deepest'; Test-Path "$R\newdir\sub\deepest" }
T 'set read-only attribute' { Set-ItemProperty "$R\newdir\sub\Greeting.TXT" -Name IsReadOnly -Value $true; (Get-Item "$R\newdir\sub\Greeting.TXT").IsReadOnly }
T 'clear read-only attribute' { Set-ItemProperty "$R\newdir\sub\Greeting.TXT" -Name IsReadOnly -Value $false; (Get-Item "$R\newdir\sub\Greeting.TXT").IsReadOnly }
T 'set modified time' { (Get-Item "$R\newdir\sub\Greeting.TXT").LastWriteTime = '2001-02-03 04:05:06'; (Get-Item "$R\newdir\sub\Greeting.TXT").LastWriteTime.ToString('s') }
T 'truncate via SetLength' { $f = [IO.File]::Open("$R\newdir\big.bin", 'Open', 'ReadWrite'); $f.SetLength(1000); $f.Close(); (Get-Item "$R\newdir\big.bin").Length }
T 'random-access overwrite' { $f = [IO.File]::Open("$R\newdir\big.bin", 'Open', 'ReadWrite'); $null = $f.Seek(500, 'Begin'); $b = [Text.Encoding]::ASCII.GetBytes('MIDDLE'); $f.Write($b, 0, $b.Length); $f.Close(); $f = [IO.File]::OpenRead("$R\newdir\big.bin"); $null = $f.Seek(500, 'Begin'); $r = New-Object byte[] 6; $null = $f.Read($r, 0, 6); $f.Close(); [Text.Encoding]::ASCII.GetString($r) }
T 'names Windows forbids are refused' { try { [IO.File]::WriteAllText("$R\bad?.txt", 'x'); 'created(!)' } catch { 'refused' } }
T 'delete file' { [IO.File]::Delete("$R\newdir\sub\Greeting.TXT"); Test-Path "$R\newdir\sub\Greeting.TXT" }
T 'delete non-empty dir refused' { try { [IO.Directory]::Delete("$R\newdir", $false); 'deleted(!)' } catch { 'refused' } }
T 'delete empty dir' { [IO.Directory]::Delete("$R\newdir\sub\deepest"); Test-Path "$R\newdir\sub\deepest" }
T 'unicode file name' { $n = "$R\m" + [char]0xFC + 'zik ' + [char]0x2603 + ' ' + [char]::ConvertFromUtf32(0x1F600) + '.txt'; [IO.File]::WriteAllText($n, 'unicode'); [IO.File]::ReadAllText($n) }
T 'many small files' { $t = Measure-Command { 1..300 | ForEach-Object { [IO.File]::WriteAllText("$R\newdir\f$($_).txt", "file $_") } }; "$((Get-ChildItem "$R\newdir" -File).Count) files in $([int]$t.TotalMilliseconds) ms" }
T 'free space' { [IO.DriveInfo]::new($Drive).AvailableFreeSpace }
T 'listing' { (Get-ChildItem "$R\" -Force).Count }
