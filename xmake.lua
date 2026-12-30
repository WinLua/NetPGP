set_project("WinLua NetPGP")
add_rules("mode.debug", "mode.release")
set_allowedplats("mingw")
set_allowedarchs("x86_64")

toolchain("winlua-netpgp")
    set_kind("standalone")
    on_load(function (toolchain)
        local root = assert(os.getenv("WINLUA_LLVM_MINGW"), "Set WINLUA_LLVM_MINGW to the WinLua LLVM-MinGW directory")
        local bin = path.join(root, "bin")
        local clang = path.join(bin, "x86_64-w64-mingw32-clang.exe")
        toolchain:set("toolset", "cc", "clang@" .. clang)
        toolchain:set("toolset", "ld", "clang@" .. clang)
        toolchain:set("toolset", "ar", "llvm-ar@" .. path.join(bin, "llvm-ar.exe"))
    end)
toolchain_end()
set_toolchains("winlua-netpgp")

local deps = "build/winlua/deps"
local generated = "build/winlua/generated"
local libressl = os.getenv("WINLUA_LIBRESSL_ROOT") or "C:/Program Files/WinLua/LibreSSL"

add_defines("WIN32", "_DEFAULT_SOURCE", "HAVE_BZLIB_H=1")
add_cflags("-std=gnu11", "-Wno-deprecated-declarations", {force = true})
add_forceincludes("windows/config.h")
add_includedirs("windows", "dist/include", "dist/src/lib", "dist/src/libmj",
    "dist/src/hkpclient", "dist/src/hkpd", "dist/src/pgp2ssh",
    path.join(deps, "pcre2-pcre2-10.44/src"), path.join(deps, "zlib-1.3.1"),
    path.join(deps, "zlib-build"), path.join(deps, "bzip2-1.0.8"),
    path.join(libressl, "include"))
set_targetdir("build/winlua/bin")

target("netpgp_bzip2")
    set_kind("static")
    for _, file in ipairs({"blocksort", "huffman", "crctable", "randtable",
                           "compress", "decompress", "bzlib"}) do
        add_files(path.join(deps, "bzip2-1.0.8", file .. ".c"))
    end
target_end()

target("netpgp_core")
    set_kind("static")
    set_basename("netpgp")
    add_deps("netpgp_bzip2")
    for _, file in ipairs({"bufgap", "compress", "create", "crypto", "keyring", "misc",
                           "openssl_crypto", "packet-parse", "packet-print", "packet-show",
                           "reader", "signature", "ssh2pgp", "symmetric", "validate", "writer"}) do
        add_files(path.join("dist/src/lib", file .. ".c"))
    end
    add_files("dist/src/libmj/mj.c", path.join(generated, "netpgp-lib.c"))
    add_linkdirs(path.join(deps, "pcre-build"), path.join(deps, "zlib-build"),
                 path.join(libressl, "lib"), {public = true})
    add_links("pcre2-posix", "pcre2-8", "zlibstatic", "crypto-50", {public = true})
    add_syslinks("ws2_32", "crypt32", "advapi32", {public = true})
target_end()

local function program(name, files, stack)
    target(name)
        set_kind("binary")
        add_deps("netpgp_core")
        add_files(table.unpack(files))
        if stack then
            add_ldflags("-Wl,--stack,8388608", {force = true})
        end
    target_end()
end

program("netpgp", {"dist/src/netpgp/netpgp.c"})
program("netpgpkeys", {"dist/src/netpgpkeys/netpgpkeys.c"})
program("hkpd", {"dist/src/hkpd/main.c", "dist/src/hkpd/hkpd.c", "dist/src/hkpd/service-win32.c"}, true)
program("hkpclient", {path.join(generated, "hkpclient-main.c"), path.join(generated, "hkpclient-hkpc.c")}, true)
program("pgp2ssh", {"dist/src/pgp2ssh/b64.c", path.join(generated, "pgp2ssh-main.c"),
                    path.join(generated, "hkpclient-hkpc.c")}, true)
