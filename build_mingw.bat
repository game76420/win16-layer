@echo off
rem 使用 MinGW-w64 建置 Win16 轉換層
x86_64-w64-mingw32-g++ -std=c++17 -O2 -DUNICODE -D_UNICODE src\main.cpp -o dist\Win16Layer.exe -static -static-libgcc -static-libstdc++ -lgdi32 -luser32 -lcomdlg32 -lwinmm -lshell32 -ladvapi32 -lversion -lws2_32
echo Done: dist\Win16Layer.exe
