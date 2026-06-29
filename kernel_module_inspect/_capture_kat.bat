@echo off
setlocal
call "C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools\VC\Auxiliary\Build\vcvars64.bat" >nul
pushd "%~dp0"
cl /nologo /W4 /O2 /MT /DDECRYPT_SELFTEST /DCAPTURE_KAT ofb_decrypt.c -Foofb_capture.obj /Fe:ofb_capture.exe
if errorlevel 1 (echo BUILD FAIL & popd & endlocal & exit /b 1)
ofb_capture.exe
popd
endlocal
