@echo off
REM Build kernel_module_inspect.exe.
REM
REM Read-only diagnostic probe over the documented IOCTL surface of
REM \\.\JRSUKD25.  Links against the static library produced by
REM ../device_session/build.bat.  If cl.exe isn't on PATH, this script
REM sources vcvars64 from a typical Visual Studio install location and
REM tries again.  Style matches index_accessor/build.bat.

setlocal EnableDelayedExpansion
pushd "%~dp0"

if not exist out mkdir out

set "DEVSESS_LIB=..\device_session\out\device_session.lib"
if not exist "%DEVSESS_LIB%" (
    echo.
    echo ERROR: %DEVSESS_LIB% not found.
    echo        Build device_session first ^(..\device_session\build.bat^).
    goto :fail
)

REM ------------------------------------------------------------------
REM Locate cl.exe.  Try PATH first; if that misses, source vcvars64.
REM ------------------------------------------------------------------
where cl.exe >nul 2>&1
if errorlevel 1 (
    echo cl.exe not on PATH - sourcing vcvars64 ...
    call :find_vcvars
    if not defined VCVARS (
        echo.
        echo ERROR: could not find vcvars64.bat.  Run this script from a
        echo        "x64 Native Tools Command Prompt for VS" instead.
        goto :fail
    )
    echo using "!VCVARS!"
    call "!VCVARS!" >nul
    if errorlevel 1 (
        echo.
        echo ERROR: vcvars64 init failed.
        goto :fail
    )
)

echo [1/1] building kernel_module_inspect.exe ...
cl /nologo /W4 /O2 /MT kernel_module_inspect.c ofb_decrypt.c "%DEVSESS_LIB%" ^
    /Feout\kernel_module_inspect.exe /Foout\
if errorlevel 1 goto :fail

echo.
echo OK - out\kernel_module_inspect.exe
popd
endlocal
exit /b 0

:fail
echo.
echo BUILD FAILED
popd
endlocal
exit /b 1

REM ------------------------------------------------------------------
REM :find_vcvars - walk the well-known install layouts and set VCVARS
REM                to the first vcvars64.bat that actually exists.
REM ------------------------------------------------------------------
:find_vcvars
set "VCVARS="
call :try "%ProgramFiles%\Microsoft Visual Studio\2022\Enterprise\VC\Auxiliary\Build\vcvars64.bat"
call :try "%ProgramFiles%\Microsoft Visual Studio\2022\Professional\VC\Auxiliary\Build\vcvars64.bat"
call :try "%ProgramFiles%\Microsoft Visual Studio\2022\Community\VC\Auxiliary\Build\vcvars64.bat"
call :try "%ProgramFiles%\Microsoft Visual Studio\2022\BuildTools\VC\Auxiliary\Build\vcvars64.bat"
call :try "%ProgramFiles(x86)%\Microsoft Visual Studio\2022\Enterprise\VC\Auxiliary\Build\vcvars64.bat"
call :try "%ProgramFiles(x86)%\Microsoft Visual Studio\2022\Professional\VC\Auxiliary\Build\vcvars64.bat"
call :try "%ProgramFiles(x86)%\Microsoft Visual Studio\2022\Community\VC\Auxiliary\Build\vcvars64.bat"
call :try "%ProgramFiles(x86)%\Microsoft Visual Studio\2022\BuildTools\VC\Auxiliary\Build\vcvars64.bat"
call :try "%ProgramFiles(x86)%\Microsoft Visual Studio\2019\BuildTools\VC\Auxiliary\Build\vcvars64.bat"
exit /b 0

:try
if defined VCVARS exit /b 0
if exist "%~1" set "VCVARS=%~1"
exit /b 0
