@echo off
setlocal EnableExtensions EnableDelayedExpansion
REM Builds every PoC component in dependency order.
REM Requires Visual Studio 2022 Build Tools (x64).

set "VCVARS=C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools\VC\Auxiliary\Build\vcvars64.bat"
if not exist "%VCVARS%" (
    echo [build_all] ERROR: vcvars64.bat not found at "%VCVARS%"
    echo [build_all] Install VS 2022 Build Tools or edit VCVARS in this script.
    exit /b 2
)

where cl >nul 2>&1
if errorlevel 1 (
    echo [build_all] Sourcing vcvars64 ...
    call "%VCVARS%" >nul
    if errorlevel 1 (
        echo [build_all] ERROR: vcvars64.bat failed.
        exit /b 2
    )
)

set "ROOT=%~dp0"
if "%ROOT:~-1%"=="\" set "ROOT=%ROOT:~0,-1%"

set "FAILED="

call :build_one shim_dll      "%ROOT%\shim_dll"
call :build_one host_loader   "%ROOT%\host_loader"
call :build_one device_session "%ROOT%\device_session"
call :build_one pool_mapper   "%ROOT%\pool_mapper"

REM Optional index_accessor stage if present in a future drop.
if exist "%ROOT%\index_accessor\build.bat" (
    call :build_one index_accessor "%ROOT%\index_accessor"
) else (
    echo [build_all] index_accessor: SKIPPED ^(no build.bat present^)
)

echo.
if defined FAILED (
    echo [build_all] DONE with failures:%FAILED%
    exit /b 1
)
echo [build_all] DONE - all components built.
exit /b 0

:build_one
set "NAME=%~1"
set "DIR=%~2"
if not exist "%DIR%\build.bat" (
    echo [build_all] %NAME%: MISSING ^(no %DIR%\build.bat^)
    set "FAILED=!FAILED! %NAME%"
    exit /b 0
)
echo.
echo === [build_all] building %NAME% ===
pushd "%DIR%"
call build.bat
set "RC=!ERRORLEVEL!"
popd
if not "!RC!"=="0" (
    echo [build_all] %NAME%: FAILED ^(rc=!RC!^)
    set "FAILED=!FAILED! %NAME%"
) else (
    echo [build_all] %NAME%: OK
)
exit /b 0
