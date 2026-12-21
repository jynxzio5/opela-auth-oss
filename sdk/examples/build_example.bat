@echo off
echo Building OpelaAuth C++ Example...
cl /nologo /O2 /MD /std:c++17 /EHsc /I"..\include" example_windows.cpp /link /LIBPATH:"..\lib" opela_auth.lib advapi32.lib winhttp.lib ole32.lib /OUT:example.exe
if %ERRORLEVEL% equ 0 (
    echo [SUCCESS] Built example.exe successfully!
) else (
    echo [ERROR] Build failed!
)
pause
