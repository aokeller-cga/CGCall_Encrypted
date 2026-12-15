# Build-CGCall.ps1
# Builds the Mk. III (encrypted) version of CGCall on Windows and packages it
# into C:\development\CGCall-0.1.zip using the group's package.ps1.
#
# Run from PowerShell:
#   powershell -ExecutionPolicy Bypass -File "$HOME\Downloads\Build-CGCall.ps1"
#
# Safe to run again: steps that are already done are skipped.
# Uses the same compiler, Qt and libraries as the repo's Windows CI build.

$ErrorActionPreference = "Stop"
$Dev = "C:\development"

function Step($text) { Write-Host "`n=== $text ===" -ForegroundColor Cyan }

New-Item -ItemType Directory -Force $Dev | Out-Null

# Ninja: use winget's copy if PowerShell can see it, otherwise fetch it here.
if (-not (Get-Command ninja -ErrorAction SilentlyContinue)) {
    if (-not (Test-Path "$Dev\ninja\ninja.exe")) {
        Write-Host "Ninja not on PATH, downloading it to $Dev\ninja"
        curl.exe -L -o "$Dev\ninja-win.zip" "https://github.com/ninja-build/ninja/releases/download/v1.12.1/ninja-win.zip"
        Expand-Archive "$Dev\ninja-win.zip" -DestinationPath "$Dev\ninja" -Force
        Remove-Item "$Dev\ninja-win.zip"
    }
    $env:Path = "$Dev\ninja;$env:Path"
}

foreach ($tool in "git", "cmake", "ninja") {
    if (-not (Get-Command $tool -ErrorAction SilentlyContinue)) {
        throw "$tool not found. Run Part 1 (the winget command), then close and reopen PowerShell."
    }
}
if (-not (Test-Path "C:\msys64\usr\bin\bash.exe")) {
    throw "MSYS2 not found at C:\msys64. Run Part 1 (the winget command) first."
}

New-Item -ItemType Directory -Force $Dev | Out-Null
Set-Location $Dev

Step "1/6 Getting the Mk. III source code into $Dev\CGCall"
if (-not (Test-Path "$Dev\CGCall\.git")) {
    git clone -b Mk.-III https://github.com/aokeller-cga/CGCall_Encrypted.git CGCall
} else {
    git -C "$Dev\CGCall" checkout Mk.-III
    git -C "$Dev\CGCall" pull
}

Step "2/6 Getting the llvm-mingw compiler"
if (-not (Test-Path "$Dev\llvm-mingw\bin")) {
    curl.exe -L -o llvm-mingw.zip "https://github.com/mstorsjo/llvm-mingw/releases/download/20231128/llvm-mingw-20231128-ucrt-x86_64.zip"
    Expand-Archive llvm-mingw.zip -DestinationPath $Dev -Force
    Rename-Item "$Dev\llvm-mingw-20231128-ucrt-x86_64" "llvm-mingw"
    Remove-Item llvm-mingw.zip
}

Step "3/6 Getting Qt 6.12 (large download, be patient)"
if (-not (Test-Path "$Dev\qt612\bin")) {
    curl.exe -L -o qt612.zip "https://github.com/JS8Call-improved/js8lib/releases/download/lib%2F4.0/qt-6.12.0-windows-x64.zip"
    Expand-Archive qt612.zip -DestinationPath "$Dev\qt612" -Force
    Remove-Item qt612.zip
}

Step "4/6 Getting js8lib (Boost, Hamlib, FFTW, libusb)"
if (-not (Test-Path "$Dev\js8lib\dll")) {
    curl.exe -L -o js8lib.zip "https://github.com/JS8Call-improved/js8lib/releases/download/lib%2F4.0/js8lib4.0_Win64.zip"
    Expand-Archive js8lib.zip -DestinationPath $Dev -Force
    Remove-Item js8lib.zip
}

Step "5/6 Getting OpenSSL (needed for encryption) through MSYS2"
& C:\msys64\usr\bin\bash.exe -lc "pacman -S --needed --noconfirm mingw-w64-clang-x86_64-openssl"
if ($LASTEXITCODE -ne 0) { throw "Installing OpenSSL with pacman failed" }
# Ship the OpenSSL DLL next to CGCall.exe: the build copies everything in js8lib\dll.
Copy-Item "C:\msys64\clang64\bin\libcrypto-3-x64.dll" "$Dev\js8lib\dll\" -Force

Step "6/6 Configuring the build in $Dev\CGCall\build\release"
$env:Path = "$Dev\llvm-mingw\bin;$Dev\qt612\bin;$Dev\js8lib\bin;$env:Path"
cmake -S "$Dev\CGCall" -B "$Dev\CGCall\build\release" -G Ninja `
    -DCMAKE_BUILD_TYPE=Release `
    -DCMAKE_C_COMPILER=x86_64-w64-mingw32-clang `
    -DCMAKE_CXX_COMPILER=x86_64-w64-mingw32-clang++ `
    -DCMAKE_RC_COMPILER=x86_64-w64-mingw32-windres `
    -DQt6_DIR="C:/development/qt612/lib/cmake/Qt6" `
    -DCMAKE_PREFIX_PATH="C:/development/qt612;C:/development/js8lib/boost-1.88;C:/development/js8lib/hamlib-4.7.2;C:/development/js8lib/fftw3;C:/development/js8lib/libusb-1.0.29" `
    -DOPENSSL_ROOT_DIR="C:/msys64/clang64" `
    -DJS8_DLL_DIR="C:/development/js8lib/dll"
if ($LASTEXITCODE -ne 0) { throw "CMake configure failed" }

Step "Building and packaging with package.ps1 (first build takes a while)"
& "$Dev\CGCall\package.ps1"

if (-not (Test-Path "$Dev\CGCall-0.1\libcrypto-3-x64.dll")) {
    Write-Warning "libcrypto-3-x64.dll is missing from the package; CGCall.exe will not start on other PCs."
}
Write-Host "`nDone. Run $Dev\CGCall-0.1\CGCall.exe, or share $Dev\CGCall-0.1.zip" -ForegroundColor Green
