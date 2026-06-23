#!/bin/bash
x86_64-w64-mingw32-g++ -std=c++17 -Wall -Wextra -Wpedantic -O2 -I. -mavx2 core/*.cpp main.cpp -o argus.exe -static-libgcc -static-libstdc++ -lpsapi -lntdll -lws2_32 -lwinhttp -liphlpapi -lole32 -lcrypt32 -lwintrust -ladvapi32 -ltdh
