@echo off
setlocal
set SQLITE_DIR=third_party\sqlite
if not exist "%SQLITE_DIR%\sqlite3.c" (
  echo Missing %SQLITE_DIR%\sqlite3.c and sqlite3.h
  exit /b 1
)
gcc -O2 -w -c "%SQLITE_DIR%\sqlite3.c" -o sqlite3.o -I"%SQLITE_DIR%"
if errorlevel 1 exit /b 1
g++ -std=c++17 -O2 -Wall -Wextra -municode -mwindows -static -I"%SQLITE_DIR%" src\main.cpp sqlite3.o -lbcrypt -lncrypt -lcrypt32 -lwinhttp -lgdiplus -lgdi32 -lole32 -lshell32 -o staler.exe
set RC=%ERRORLEVEL%
del sqlite3.o
if not "%RC%"=="0" exit /b %RC%
g++ -std=c++17 -O2 -Wall -Wextra -municode -mwindows -static src\builder.cpp src\binder.cpp -lgdi32 -lgdiplus -luser32 -lshell32 -lwinhttp -lcomdlg32 -o builder.exe
if errorlevel 1 exit /b 1
echo built staler.exe builder.exe
