# -*- coding: utf-8 -*-
"""使用 Windows 内置 .NET Framework 4.x csc.exe 编译轻量无界面内嵌宿主 ClaudeToolsHost.exe。"""
import os
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
OUT_EXE = HERE.parent / "WorkspaceHost.exe"


def build_claude_host(out_path: Path | None = None) -> Path:
    out = out_path or OUT_EXE
    windir = Path(os.environ.get("WINDIR", r"C:\Windows"))
    csc = windir / r"Microsoft.NET\Framework64\v4.0.30319\csc.exe"
    if not csc.exists():
        csc = windir / r"Microsoft.NET\Framework\v4.0.30319\csc.exe"
    if not csc.exists():
        raise FileNotFoundError(f"未找到系统内置 C# 编译器：{csc}")

    cs_files = [
        HERE / "ClaudeSwitcher.cs",
        HERE / "Desktop.cs",
        HERE / "Server.cs",
        HERE / "Extras.cs",
        HERE / "Usage.cs",
        HERE / "Live.cs",
        HERE / "Proxy.cs",
        HERE / "EmbedStub.cs",
    ]
    cmd = [
        str(csc),
        "/nologo",
        "/codepage:65001",
        "/target:winexe",
        "/optimize+",
        f"/out:{out}",
        f"/win32icon:{HERE / 'app.ico'}",
        f"/resource:{HERE / 'ui.html'},ui.html",
        f"/resource:{HERE / 'app.ico'},app.ico",
        f"/resource:{HERE / 'icon-256.png'},logo.png",
        f"/resource:{HERE / 'fonts' / 'zcool-kuaile.woff2'},font.woff2",
        "/r:System.Windows.Forms.dll",
        "/r:System.Drawing.dll",
        "/r:System.Core.dll",
        "/r:System.Web.Extensions.dll",
        "/r:System.Management.dll",
        "/r:System.Security.dll",
        *(str(p) for p in cs_files),
    ]
    r = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", errors="replace")
    if r.returncode != 0:
        raise RuntimeError(f"ClaudeToolsHost 编译失败:\n{r.stdout}\n{r.stderr}")
    print(f"OK -> {out} ({out.stat().st_size / 1024:.1f} KB)")
    return out


if __name__ == "__main__":
    try:
        build_claude_host()
    except Exception as exc:
        print(exc, file=sys.stderr)
        sys.exit(1)
