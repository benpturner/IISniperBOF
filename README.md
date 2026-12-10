# IISniper BOF

BOF (Beacon Object File) implementation of [IISniper](https://github.com/ynsmroztas/IISniper) for PoshC2.

Exploits CVE-2026-142748 — IIS pre-auth RCE via ASP.NET cookieless session path traversal — to achieve code execution on IIS + ASP.NET Framework 4.x targets without credentials.

## Modes

| Mode | Usage | Description |
|------|-------|-------------|
| CHECK | `iisniper <url>` | Confirm target is vulnerable |
| EXEC | `iisniper <url> exec:<command>` | Run a command via cmd.exe, return stdout |
| SHELLCODE | `iisniper <url> shellcode:<b64>` | Inject raw shellcode (VirtualAlloc RWX + CreateThread) |
| SHELLCODE (file) | `iisniper <url> shellcode-file:<path>` | Same as above, reads shellcode from file on C2 |

## Build

```bash
./PreMakefile.sh   # compile sc_runner.cs and embed in iisniper.c
make               # compile BOF and deploy to PoshC2
```

## Blue Team Detections

The BOF prints an IOC summary after each run. Key indicators:

| Indicator | Detail |
|-----------|--------|
| **IIS Logs** | GET requests containing cookieless session tokens `/(X(A))/` with `/.../...` path traversal to WinSxS or Framework ASP.NET paths |
| **Process Chain** | `w3wp.exe` spawns `vbc.exe` (ASP.NET dynamic page compilation) — unusual in production |
| **Process Chain (EXEC)** | `w3wp.exe` spawns `cmd.exe` |
| **Process Chain (SHELLCODE)** | `w3wp.exe` allocates RWX memory and creates a thread |
| **HTTP Headers** | Custom headers `X-S` (shellcode/assembly chunks) and `X-C` (command) in inbound requests |
| **Temp Files** | New entries in `%WINDIR%\Microsoft.NET\Framework64\v4.0.30319\Temporary ASP.NET Files\` from dynamic compilation |
| **URL Pattern** | Encoded VB.NET code in the URL path with Unicode characters (U+201C, U+201D, U+2028) |
| **App Pool Recycling** | Repeated compilations (>15) trigger `numRecompilesBeforeAppRestart`, recycling the IIS app pool |

## Credits

Based on [IISniper](https://github.com/ynsmroztas/IISniper) by [@ynsmroztas](https://github.com/ynsmroztas).
