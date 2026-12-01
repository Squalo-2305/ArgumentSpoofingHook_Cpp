@echo off
setlocal

call "%ProgramFiles%\Microsoft Visual Studio\2022\Community\VC\Auxiliary\Build\vcvars64.bat" >nul 2>&1
if errorlevel 1 (
    echo error: vcvars64.bat not found
    exit /b 1
)

cd /d "%~dp0"

rem main() variant (narrow CRT path: _acmdln -> __argv)
cl /nologo /EHsc /W4 /MD /O2 /Fo:sample_main.obj sample_process.cpp /Fe:SampleProcessMain.exe
if errorlevel 1 exit /b 1

rem wmain() variant (wide CRT path: _wcmdln -> __wargv)
cl /nologo /EHsc /W4 /MD /O2 /DUSE_WMAIN /Fo:sample_wmain.obj sample_process.cpp /Fe:SampleProcessWMain.exe
if errorlevel 1 exit /b 1

echo.
echo built: SampleProcessMain.exe  and  SampleProcessWMain.exe
