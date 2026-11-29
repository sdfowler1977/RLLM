param(
  [Parameter(Mandatory = $true)][string]$Path
)
$ErrorActionPreference = "Stop"
Add-Type -TypeDefinition @"
using System;
using System.Runtime.InteropServices;
public class RllmIconCheck {
  public delegate bool EnumProc(IntPtr module, IntPtr type, IntPtr name, IntPtr param);
  [DllImport("kernel32", CharSet = CharSet.Unicode, SetLastError = true)]
  public static extern IntPtr LoadLibraryEx(string name, IntPtr file, uint flags);
  [DllImport("kernel32", SetLastError = true)]
  public static extern bool FreeLibrary(IntPtr module);
  [DllImport("kernel32", SetLastError = true)]
  public static extern bool EnumResourceNames(IntPtr module, IntPtr type, EnumProc proc, IntPtr param);
  [DllImport("kernel32", SetLastError = true)]
  public static extern IntPtr FindResource(IntPtr module, IntPtr name, IntPtr type);
  [DllImport("kernel32", SetLastError = true)]
  public static extern IntPtr LoadResource(IntPtr module, IntPtr res);
  [DllImport("kernel32", SetLastError = true)]
  public static extern IntPtr LockResource(IntPtr res);
  [DllImport("kernel32", SetLastError = true)]
  public static extern uint SizeofResource(IntPtr module, IntPtr res);
  public static int Groups(string path) {
    IntPtr module = LoadLibraryEx(path, IntPtr.Zero, 2);
    if (module == IntPtr.Zero) return -1;
    int count = 0;
    EnumProc proc = delegate(IntPtr mod, IntPtr type, IntPtr name, IntPtr param) { count++; return true; };
    EnumResourceNames(module, (IntPtr)14, proc, IntPtr.Zero);
    FreeLibrary(module);
    return count;
  }
  public static byte[] Group(string path) {
    IntPtr module = LoadLibraryEx(path, IntPtr.Zero, 2);
    if (module == IntPtr.Zero) return null;
    IntPtr found = FindResource(module, (IntPtr)1, (IntPtr)14);
    if (found == IntPtr.Zero) { FreeLibrary(module); return null; }
    IntPtr loaded = LoadResource(module, found);
    IntPtr locked = LockResource(loaded);
    uint size = SizeofResource(module, found);
    byte[] data = new byte[size];
    System.Runtime.InteropServices.Marshal.Copy(locked, data, 0, (int)size);
    FreeLibrary(module);
    return data;
  }
}
"@
if (-not (Test-Path -LiteralPath $Path)) {
  Write-Error "Icon check could not find $Path"
  exit 1
}
$count = [RllmIconCheck]::Groups($Path)
if ($count -lt 1) {
  Write-Error "No icon group is embedded in $Path (count=$count). Link platform\windows\rllm.rc."
  exit 1
}
$group = [RllmIconCheck]::Group($Path)
if ($null -eq $group -or $group.Length -lt 6) {
  Write-Error "Icon group 1 is missing in $Path. Link platform\windows\rllm.rc."
  exit 1
}
$images = [BitConverter]::ToUInt16($group, 4)
$need = @(16, 20, 24, 32, 40, 48, 64, 96, 128, 256)
$have = @()
for ($i = 0; $i -lt $images; $i++) {
  $at = 6 + 14 * $i
  if ($at + 1 -ge $group.Length) { break }
  $width = [int]$group[$at]
  if ($width -eq 0) { $width = 256 }
  $have += $width
}
$missing = @($need | Where-Object { $have -notcontains $_ })
if ($missing.Count -gt 0) {
  Write-Error "Icon group 1 in $Path is missing sizes $($missing -join ', '). Have $($have -join ', ')."
  exit 1
}
Write-Output "$Path icon groups: $count sizes: $($have -join ',')"
exit 0
