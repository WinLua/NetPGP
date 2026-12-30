param([switch] $PrepareOnly)

$ErrorActionPreference = 'Stop'
$env:Path = [Environment]::GetEnvironmentVariable('Path','Machine') + ';' +
            [Environment]::GetEnvironmentVariable('Path','User') + ';' + $env:Path
if (!$env:WINLUA_LLVM_MINGW) {
    $env:WINLUA_LLVM_MINGW = [Environment]::GetEnvironmentVariable('WINLUA_LLVM_MINGW', 'User')
}
$root = Split-Path -Parent $PSScriptRoot
$work = Join-Path $root 'build/winlua'
$deps = Join-Path $work 'deps'
$compiler = Join-Path $env:WINLUA_LLVM_MINGW 'bin/x86_64-w64-mingw32-clang.exe'
if (!(Test-Path -LiteralPath $compiler -PathType Leaf)) {
    throw 'Set WINLUA_LLVM_MINGW to the WinLua LLVM-MinGW installation.'
}
New-Item -ItemType Directory -Path $deps -Force | Out-Null

function Invoke-Checked([string] $Program, [string[]] $Arguments) {
    & $Program @Arguments
    if ($LASTEXITCODE -ne 0) { throw "$Program failed with exit code $LASTEXITCODE." }
}

function Get-PinnedSource([string] $Directory, [string] $Archive, [string] $Url, [string] $Sha256) {
    $file = Join-Path $deps $Archive
    if (!(Test-Path -LiteralPath $file)) {
        Invoke-WebRequest -Uri $Url -OutFile $file
    }
    if ((Get-FileHash -LiteralPath $file -Algorithm SHA256).Hash -ne $Sha256) {
        throw "SHA-256 did not match for $file. Supply the pinned archive before rebuilding."
    }
    if (!(Test-Path -LiteralPath (Join-Path $deps $Directory) -PathType Container)) {
        if ($Archive.EndsWith('.zip')) {
            Expand-Archive -LiteralPath $file -DestinationPath $deps
        } else {
            Invoke-Checked 'tar' @('-xf', $file, '-C', $deps)
        }
    }
}

Get-PinnedSource 'pcre2-pcre2-10.44' 'pcre2-10.44.zip' 'https://codeload.github.com/PCRE2Project/pcre2/zip/refs/tags/pcre2-10.44' '2D87BD1700BD1993DDEA7C56AAD2B0373AC2B3D52D9CC78842A6D061FFAF0925'
Get-PinnedSource 'zlib-1.3.1' 'zlib-1.3.1.zip' 'https://codeload.github.com/madler/zlib/zip/refs/tags/v1.3.1' '50B24B47BF19E1F35D2A21FF36D2A366638CDF958219A66F30CE0861201760E6'
Get-PinnedSource 'bzip2-1.0.8' 'bzip2-1.0.8.tar.gz' 'https://sourceware.org/pub/bzip2/bzip2-1.0.8.tar.gz' 'AB5A03176EE106D3F0FA90E381DA478DDAE405918153CCA248E682CD0C4A2269'

$cmakeFlags = @('-G', 'Ninja', '-DCMAKE_SYSTEM_NAME=Windows', "-DCMAKE_C_COMPILER=$compiler",
                '-DCMAKE_BUILD_TYPE=Release', '-DBUILD_SHARED_LIBS=OFF')
Invoke-Checked 'cmake' (@('-S', "$deps/pcre2-pcre2-10.44", '-B', "$deps/pcre-build",
    '-DPCRE2_BUILD_TESTS=OFF', '-DPCRE2_BUILD_PCRE2GREP=OFF') + $cmakeFlags)
Invoke-Checked 'cmake' @('--build', "$deps/pcre-build")
Invoke-Checked 'cmake' (@('-S', "$deps/zlib-1.3.1", '-B', "$deps/zlib-build",
    '-DZLIB_BUILD_EXAMPLES=OFF') + $cmakeFlags)
Invoke-Checked 'cmake' @('--build', "$deps/zlib-build", '--target', 'zlibstatic')

Invoke-Checked 'python' @("$PSScriptRoot/prepare.py", "$work/generated")
if (!$PrepareOnly) {
    Push-Location -LiteralPath $root
    try {
        Invoke-Checked 'xmake' @('f', '-y', '-p', 'mingw', '-a', 'x86_64', '-m', 'release')
        Invoke-Checked 'xmake' @('-y')
        $libressl = if ($env:WINLUA_LIBRESSL_ROOT) { $env:WINLUA_LIBRESSL_ROOT } else { 'C:/Program Files/WinLua/LibreSSL' }
        Copy-Item -LiteralPath (Join-Path $libressl 'bin/libcrypto-50.dll') -Destination "$work/bin/libcrypto-50.dll"
    } finally {
        Pop-Location
    }
}
