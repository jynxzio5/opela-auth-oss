@echo off
setlocal enabledelayedexpansion

echo ===================================================
echo   Building OpelaAuth Native ONP SDK (x64)
echo ===================================================

where cl >nul 2>nul
if errorlevel 1 (
    echo [ERROR] Run this from an "x64 Native Tools Command Prompt for VS".
    exit /b 1
)

set SDK_ROOT=%~dp0
set SRC_DIR=%SDK_ROOT%src
set INC_DIR=%SDK_ROOT%include
set LIB_DIR=%SDK_ROOT%lib
set BIN_DIR=%SDK_ROOT%bin
set BUILD_TEMP=%SDK_ROOT%build_temp

if not exist "%LIB_DIR%" mkdir "%LIB_DIR%"
if not exist "%BIN_DIR%" mkdir "%BIN_DIR%"
if not exist "%BUILD_TEMP%" mkdir "%BUILD_TEMP%"

cd /d "%BUILD_TEMP%"

echo [1/5] Compiling Crypto Primitives (Monocypher and SHA-256)...
cl /nologo /O2 /MD /c "%SRC_DIR%\monocypher.c" "%SRC_DIR%\monocypher-ed25519.c" "%SRC_DIR%\sha256.c"
if errorlevel 1 goto error

echo [2/5] Compiling Opela Session, Device, and Client...
cl /nologo /O2 /MD /std:c++17 /EHsc /c /I"%INC_DIR%" /I"%SRC_DIR%" "%SRC_DIR%\opela_device.cpp" "%SRC_DIR%\opela_session.cpp" "%SRC_DIR%\opela_client.cpp" "%SRC_DIR%\onp_core.cpp"
if errorlevel 1 goto error

echo [3/5] Creating Static Library (opela_auth.lib)...
lib /nologo /out:"%LIB_DIR%\opela_auth.lib" monocypher.obj monocypher-ed25519.obj sha256.obj opela_device.obj opela_session.obj opela_client.obj onp_core.obj advapi32.lib winhttp.lib ole32.lib user32.lib
if errorlevel 1 goto error

echo [4/5] Copying legacy onp_sdk.lib alias...
copy /Y "%LIB_DIR%\opela_auth.lib" "%LIB_DIR%\onp_sdk.lib" > nul

echo [5/5] Building Example Client (example_windows.exe)...
cl /nologo /O2 /MD /std:c++17 /EHsc /I"%INC_DIR%" "%SDK_ROOT%examples\example_windows.cpp" /link /LIBPATH:"%LIB_DIR%" opela_auth.lib advapi32.lib winhttp.lib ole32.lib user32.lib /OUT:"%BIN_DIR%\example_windows.exe"
if errorlevel 1 goto error

echo [SUCCESS] OpelaAuth Windows x64 SDK built successfully!
echo   Static Library:  %LIB_DIR%\opela_auth.lib
echo   Example Exec:    %BIN_DIR%\example_windows.exe

exit /b 0

:error
echo [FAIL] Build failed with error code %errorlevel%
exit /b %errorlevel%
