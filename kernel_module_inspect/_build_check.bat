@echo off
setlocal
call "C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools\VC\Auxiliary\Build\vcvars64.bat" >nul
pushd "%~dp0"

echo === [1] /c compile smoke ===
cl /nologo /W4 /O2 /MT /c ofb_decrypt.c -Foofb_decrypt.obj
if errorlevel 1 (echo SMOKE FAIL & popd & endlocal & exit /b 1)

echo === [2] selftest exe build ===
cl /nologo /W4 /O2 /MT /DDECRYPT_SELFTEST ofb_decrypt.c -Foofb_selftest.obj /Fe:ofb_selftest.exe
if errorlevel 1 (echo SELFTEST BUILD FAIL & popd & endlocal & exit /b 1)

echo === [3] selftest run ===
ofb_selftest.exe
echo rc=%ERRORLEVEL%

popd
endlocal
