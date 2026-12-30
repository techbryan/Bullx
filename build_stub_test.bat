@echo off
setlocal
rem builds the stub blob, the marker payload, and the stub test, then runs it
call build_stub.bat
if errorlevel 1 exit /b 1
gcc -O2 -mwindows tools\marker.c -o build\marker.exe
if errorlevel 1 exit /b 1
python tools\bin_header.py build\marker.exe src\blob_marker.h kMarker
if errorlevel 1 exit /b 1
g++ -O2 -Wall -Wextra tools\stub_test.cpp -o stub_test.exe
if errorlevel 1 exit /b 1
stub_test.exe
exit /b %errorlevel%
