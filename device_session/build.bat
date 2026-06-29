@echo off
REM Build the device_session static lib and CLI.
REM Run from a "x64 Native Tools Command Prompt for VS" so cl/lib are on PATH.

setlocal
pushd "%~dp0"

if not exist out mkdir out

echo [1/3] compiling device_session.c ...
cl /nologo /W4 /O2 /MT /c device_session.c /Foout\device_session.obj
if errorlevel 1 goto :fail

echo [2/3] archiving device_session.lib ...
lib /nologo /OUT:out\device_session.lib out\device_session.obj
if errorlevel 1 goto :fail

echo [3/3] building device_session_cli.exe ...
cl /nologo /W4 /O2 /MT device_session_cli.c out\device_session.lib ^
    /Feout\device_session_cli.exe /Foout\device_session_cli.obj
if errorlevel 1 goto :fail

echo.
echo OK - out\device_session.lib
echo OK - out\device_session_cli.exe
popd
endlocal
exit /b 0

:fail
echo.
echo BUILD FAILED
popd
endlocal
exit /b 1
