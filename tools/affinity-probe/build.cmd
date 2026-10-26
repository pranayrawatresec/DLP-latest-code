@echo off
setlocal
if "%~1"=="" (set ARCH=x64) else (set ARCH=%~1)
if not "%ARCH%"=="x64" if not "%ARCH%"=="x86" exit /b 2
call "C:\Program Files\Microsoft Visual Studio\18\Community\VC\Auxiliary\Build\vcvarsall.bat" %ARCH% >nul
if errorlevel 1 exit /b 1
cd /d "%~dp0"
if not exist out\%ARCH% mkdir out\%ARCH%
set OUT=out\%ARCH%
set FLAGS=/nologo /W4 /WX /O2 /MT /EHsc /std:c++17 /D_WIN32_WINNT=0x0A00
cl %FLAGS% /Fo%OUT%\ /Fe%OUT%\affinity-probe.exe affinity_probe.cpp user32.lib gdi32.lib
if errorlevel 1 exit /b 1
cl %FLAGS% /Fo%OUT%\ /Fe%OUT%\capture-probe.exe capture_probe.cpp user32.lib gdi32.lib dxgi.lib d3d11.lib runtimeobject.lib
if errorlevel 1 exit /b 1
echo Affinity probes built for %ARCH%.
