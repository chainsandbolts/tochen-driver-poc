@echo off
rem build.bat - native x64, MSVC
cl /nologo /W4 /O2 /MT host_loader.c
if errorlevel 1 (
    echo build failed
    exit /b 1
)
echo build OK: host_loader.exe
