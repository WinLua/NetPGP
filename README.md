# NetPGP for WinLua

This is a standalone source fork of the [NetPGP component in NetBSD src](https://github.com/NetBSD/src/tree/fd44197b78be102281c027e8808aa9539bb33174/crypto/external/bsd/netpgp). The tag `upstream-netbsd-fd44197` records the unmodified import. Upstream source, build files, and manuals retain their original layout. The distribution's license is in [dist/Licence](dist/Licence).

## Windows build

Install WinLua LLVM-MinGW and WinLua LibreSSL. The build also needs Xmake, Python 3, CMake, Ninja, and PowerShell 7. Set `WINLUA_LLVM_MINGW` to the compiler directory if it is missing from your WinLua environment. The default LibreSSL installation is `C:/Program Files/WinLua/LibreSSL`. Set `WINLUA_LIBRESSL_ROOT` to use another installation with the tested `libcrypto-50.dll` ABI.

```powershell
pwsh -File ./windows/build.ps1
```

The script verifies source archive hashes and builds PCRE2 10.44 and zlib 1.3.1 with WinLua LLVM-MinGW. Xmake builds BZIP2 1.0.8, `libnetpgp.a`, and the five native executables in `build/winlua/bin`. The supported build configuration is x86-64 Windows. The original NetBSD makefiles and Unix manuals are included.

## Windows changes

- Clear-sign canonicalization and SHA-384/SHA-512 verification worked in both directions with GnuPG.
- OpenSSH RSA public keys worked with LibreSSL-generated PKCS#1 and PKCS#8 private keys for encrypting, decrypting, signing, and verifying.
- Keyring signature verification and byte-exact signed-file extraction passed. HKP and `pgp2ssh` worked over loopback, including conversion by user ID and hex key ID.
- `hkpd --service --keyring <absolute-public-keyring.gpg> [--port <port>]` runs under Service Control Manager. It binds to `127.0.0.1` and serves the supplied public keyring. The default port is 11371. The service entry point is compiled only for Windows.

## Tests

The [107-check functional report](docs/windows-functional-results.csv) includes the CLI matrix, C API, clear-sign interoperability, SSH RSA, HKP, exact extraction, keyrings, and GnuPG compression. It includes negative tests for altered text, corrupted keyring signatures, unrelated keys, and mismatched SSH key pairs. [The Windows service report](docs/windows-service-results.json) records startup, lookup, and clean shutdown through Windows Service Control Manager.

Run the CLI matrix with WinLua LibreSSL and Windows OpenSSH available. From the repository root in PowerShell:

```powershell
$ssl = if ($env:WINLUA_LIBRESSL_ROOT) { $env:WINLUA_LIBRESSL_ROOT } else { 'C:/Program Files/WinLua/LibreSSL' }
python windows/tests/functional.py --bin-dir build/winlua/bin --openssl "$ssl/bin/openssl.exe" --ssh-keygen (Get-Command ssh-keygen.exe).Source
```

The [service test script](windows/tests/Test-HkpdWindowsService.ps1) runs from elevated PowerShell 7. Pass the built `hkpd.exe`, the LibreSSL bin directory, a public binary OpenPGP keyring, and a user ID in that keyring. It creates and removes a temporary LocalService registration.

## Upstream review

The [comparison against the NetBSD import](https://github.com/WinLua/NetPGP/compare/upstream-netbsd-fd44197...main) separates the functional fixes, Windows service mode, and WinLua build integration into reviewable commits.

The [standalone pkgsrc verifier patch](docs/pkgsrc-netpgpverify/) is provided separately because it applies to the pkgsrc `security/netpgpverify/files` source layout.
