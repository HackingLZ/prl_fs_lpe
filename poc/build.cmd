@echo off
REM Build the prl_fs LPE PoC for Windows on ARM64 (run inside a VS "arm64" dev prompt,
REM or this script will locate vcvarsall.bat for VS 2022 BuildTools).
setlocal
set VC="C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools\VC\Auxiliary\Build\vcvarsall.bat"
if not exist %VC% set VC="C:\Program Files\Microsoft Visual Studio\2022\Community\VC\Auxiliary\Build\vcvarsall.bat"
call %VC% arm64
cl /nologo /O1 prlfs_lpe.c /Fe:prlfs_lpe.exe /link advapi32.lib kernel32.lib
cl /nologo /LD /O1 payload.c /Fe:payload.dll /link advapi32.lib kernel32.lib user32.lib
echo.
echo Built: prlfs_lpe.exe + payload.dll
endlocal
