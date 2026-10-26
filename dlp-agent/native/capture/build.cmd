@echo off
setlocal
if "%~1"=="" (set ARCH=x64) else (set ARCH=%~1)
if not "%ARCH%"=="x64" if not "%ARCH%"=="x86" exit /b 2
call "C:\Program Files\Microsoft Visual Studio\18\Community\VC\Auxiliary\Build\vcvarsall.bat" %ARCH% >nul
if errorlevel 1 exit /b 1
cd /d "%~dp0"
if not exist ..\out\%ARCH% mkdir ..\out\%ARCH%
set OUT=..\out\%ARCH%
cl /nologo /c /W3 /O2 /MT /EHsc /wd4996 /DWIN32_LEAN_AND_MEAN /Fo%OUT%\ ..\vendor\detours\detours.cpp ..\vendor\detours\modules.cpp ..\vendor\detours\disasm.cpp ..\vendor\detours\image.cpp ..\vendor\detours\creatwth.cpp ..\vendor\detours\disolx86.cpp ..\vendor\detours\disolx64.cpp ..\vendor\detours\disolia64.cpp ..\vendor\detours\disolarm.cpp ..\vendor\detours\disolarm64.cpp
if errorlevel 1 exit /b 1
lib /nologo /out:%OUT%\detours.lib %OUT%\detours.obj %OUT%\modules.obj %OUT%\disasm.obj %OUT%\image.obj %OUT%\creatwth.obj %OUT%\disolx86.obj %OUT%\disolx64.obj %OUT%\disolia64.obj %OUT%\disolarm.obj %OUT%\disolarm64.obj
if errorlevel 1 exit /b 1
set FLAGS=/nologo /W4 /WX /O2 /MT /EHsc /std:c++17 /D_WIN32_WINNT=0x0A00
cl %FLAGS% /LD /DDLP_CAPTURE_STARTUP /Fo%OUT%\ /Fe%OUT%\dlp-capture.dll capture_hook.cpp capture_bootstrap.cpp %OUT%\detours.lib user32.lib gdi32.lib advapi32.lib dxgi.lib runtimeobject.lib /link /DYNAMICBASE /NXCOMPAT
if errorlevel 1 exit /b 1
cl %FLAGS% /LD /DDLP_CAPTURE_TEST /Fo%OUT%\capture_hook_test.obj /Fe%OUT%\dlp-capture-test.dll capture_hook.cpp %OUT%\detours.lib user32.lib gdi32.lib advapi32.lib dxgi.lib runtimeobject.lib /link /DYNAMICBASE /NXCOMPAT
if errorlevel 1 exit /b 1
cl %FLAGS% /LD /DDLP_CAPTURE_TEST /DDLP_CAPTURE_STARTUP /Fo%OUT%\ /Fe%OUT%\dlp-capture-startup-test.dll capture_hook.cpp capture_bootstrap.cpp %OUT%\detours.lib user32.lib gdi32.lib advapi32.lib dxgi.lib runtimeobject.lib /link /DYNAMICBASE /NXCOMPAT
if errorlevel 1 exit /b 1
cl %FLAGS% /Fo%OUT%\capture_launch.obj /Fe%OUT%\capture-launch.exe capture_launch.cpp %OUT%\detours.lib advapi32.lib bcrypt.lib wtsapi32.lib userenv.lib
if errorlevel 1 exit /b 1
cl %FLAGS% /LD /DDLP_CAPTURE_STARTUP /DDLP_CAPTURE_SHARED_FIXTURE /Fo%OUT%\ /Fe%OUT%\dlp-capture-shared-fixture.dll capture_hook.cpp capture_bootstrap.cpp %OUT%\detours.lib user32.lib gdi32.lib advapi32.lib dxgi.lib runtimeobject.lib /link /DYNAMICBASE /NXCOMPAT
if errorlevel 1 exit /b 1
cl %FLAGS% /DDLP_CAPTURE_SHARED_FIXTURE /Fo%OUT%\capture_shared_launch.obj /Fe%OUT%\capture-shared-launch-test.exe capture_launch.cpp %OUT%\detours.lib advapi32.lib bcrypt.lib wtsapi32.lib userenv.lib
if errorlevel 1 exit /b 1
cl %FLAGS% /DDLP_CAPTURE_SHARED_FIXTURE /Fo%OUT%\capture_shared_publisher_tests.obj /Fe%OUT%\capture-shared-publisher-test.exe capture_shared_publisher_tests.cpp advapi32.lib
if errorlevel 1 exit /b 1
cl %FLAGS% /DDLP_CAPTURE_SHARED_FIXTURE /Fo%OUT%\capture_shared_orchestrator_tests.obj /Fe%OUT%\capture-shared-orchestrator-test.exe capture_shared_orchestrator_tests.cpp advapi32.lib wtsapi32.lib userenv.lib
if errorlevel 1 exit /b 1
cl %FLAGS% /LD /Fo%OUT%\capture_startup_import.obj /Fe%OUT%\capture-startup-import.dll capture_startup_import.cpp user32.lib gdi32.lib dxgi.lib runtimeobject.lib
if errorlevel 1 exit /b 1
cl %FLAGS% /Fo%OUT%\capture_startup_tests.obj /Fe%OUT%\capture-startup-tests.exe capture_startup_tests.cpp %OUT%\capture-startup-import.lib user32.lib gdi32.lib dxgi.lib d3d11.lib runtimeobject.lib
if errorlevel 1 exit /b 1
cl %FLAGS% /DDLP_CAPTURE_SHARED_FIXTURE /Fo%OUT%\capture_shared_tests.obj /Fe%OUT%\capture-shared-tests.exe capture_startup_tests.cpp %OUT%\capture-startup-import.lib user32.lib gdi32.lib dxgi.lib d3d11.lib runtimeobject.lib
if errorlevel 1 exit /b 1
cl %FLAGS% /Fo%OUT%\capture_tests.obj /Fe%OUT%\capture-tests.exe capture_tests.cpp user32.lib gdi32.lib dxgi.lib d3d11.lib runtimeobject.lib
if errorlevel 1 exit /b 1
cl %FLAGS% /Fo%OUT%\capture_admission_tests.obj /Fe%OUT%\capture-admission-tests.exe capture_admission_tests.cpp user32.lib gdi32.lib
if errorlevel 1 exit /b 1
cl %FLAGS% /Fo%OUT%\capture_hold_tests.obj /Fe%OUT%\capture-hold-tests.exe capture_hold_tests.cpp user32.lib
if errorlevel 1 exit /b 1
cl %FLAGS% /Fo%OUT%\capture_cached_wgc_tests.obj /Fe%OUT%\capture-cached-wgc-tests.exe capture_cached_wgc_tests.cpp dxgi.lib d3d11.lib runtimeobject.lib
if errorlevel 1 exit /b 1
cl %FLAGS% /Fo%OUT%\capture_inject.obj /Fe%OUT%\dlp-capture-inject.exe capture_inject.cpp
if errorlevel 1 exit /b 1
cl %FLAGS% /Fo%OUT%\capture_host.obj /Fe%OUT%\dlp-capture-host.exe capture_host.cpp advapi32.lib
if errorlevel 1 exit /b 1
cl %FLAGS% /Fo%OUT%\capture_permission_tests.obj /Fe%OUT%\capture-permission-tests.exe capture_permission_tests.cpp advapi32.lib userenv.lib delayimp.lib /link /DELAYLOAD:userenv.dll
if errorlevel 1 exit /b 1
echo Capture binaries built for %ARCH%.
