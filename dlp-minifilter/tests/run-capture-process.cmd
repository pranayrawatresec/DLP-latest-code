@echo off
setlocal
call "C:\Program Files\Microsoft Visual Studio\18\Community\VC\Auxiliary\Build\vcvars64.bat" >nul
if errorlevel 1 exit /b 1
cd /d "%~dp0.."
if not exist build\out mkdir build\out
cl /nologo /W4 /WX /O2 /Febuild\out\capture-process-tests.exe /Fobuild\out\capture-process-tests.obj tests\capture_process.c
if errorlevel 1 exit /b 1
build\out\capture-process-tests.exe
exit /b %errorlevel%
