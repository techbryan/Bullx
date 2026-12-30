@echo off
setlocal
if not exist build mkdir build
gcc -O2 -ffreestanding -fPIC -fno-stack-protector -fno-asynchronous-unwind-tables -fno-builtin -c src\stub.c -o build\stub.o
if errorlevel 1 exit /b 1
rem image base 0 so nm addresses are flat-blob offsets, not PE VMAs
ld -T binder.ld --image-base=0 build\stub.o -o build\stub.elf
if errorlevel 1 exit /b 1
objcopy -O binary build\stub.elf build\stub.bin
if errorlevel 1 exit /b 1
python tools\gen_stub_header.py build\stub.elf build\stub.bin src\stub_blob.h
if errorlevel 1 exit /b 1
echo stub blob regenerated: src\stub_blob.h
