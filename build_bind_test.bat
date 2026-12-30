@echo off
setlocal
rem end-to-end binder test: host entry must still run AND the payload must
rem actually spawn out of the dropped file
set MARK1=%TEMP%\host_ran.txt
set MARK2=%TEMP%\stub_spawned.txt
del "%MARK1%" 2>nul
del "%MARK2%" 2>nul

gcc -O2 tools\host_test.c -o build\host.exe
if errorlevel 1 exit /b 1
gcc -O2 -mwindows tools\marker.c -o build\marker.exe
if errorlevel 1 exit /b 1

call build.bat
if errorlevel 1 exit /b 1

builder.exe --bind build\host.exe build\marker.exe build\bound.exe
if errorlevel 1 (
  echo BIND FAILED
  exit /b 1
)

build\bound.exe
if errorlevel 1 (
  echo bound.exe returned nonzero
  exit /b 1
)

if not exist "%MARK1%" (
  echo FAIL host entry never ran
  exit /b 1
)

rem the child starts concurrently with the host's exit — poll for it
set /a _n=0
:waitmark
if exist "%MARK2%" goto gotmark
set /a _n+=1
if %_n% lss 30 (ping -n 2 127.0.0.1 >nul & goto waitmark)
echo FAIL payload never spawned
exit /b 1
:gotmark

echo BIND TEST: PASS
del "%MARK1%" 2>nul
del "%MARK2%" 2>nul
exit /b 0
