"""Disposable NetPGP CLI functional checks. Run with Python 3.

Example: python functional.py --bin-dir C:/path/to/bin
The executable directory must contain netpgp and netpgpkeys. pgp2ssh is optional.
All generated key material is confined to a temporary directory beside this file.
"""
import argparse
import csv
from contextlib import nullcontext
import http.server
import json
import os
from pathlib import Path
import secrets
import shutil
import subprocess
import sys
import tempfile
import threading

UID = "NetPGP Test <netpgp-test@example.invalid>"
PASSWORD = secrets.token_hex(16).encode("ascii") + b"\n"
DATA = b"NetPGP functional test\nLine two.\n"


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--bin-dir", type=Path, required=True)
    parser.add_argument("--report", type=Path)
    parser.add_argument("--path-prepend", type=Path, help="Directory containing runtime DLLs")
    parser.add_argument("--posix-paths", action="store_true", help="Pass MSYS /c/... paths to tools")
    parser.add_argument("--keep-work", action="store_true", help="Retain disposable keys for API tests")
    parser.add_argument("--ssh-keygen", type=Path, help="Optional ssh-keygen executable for RSA interoperability")
    parser.add_argument("--openssl", type=Path, help="LibreSSL openssl executable for RSA PEM generation")
    args = parser.parse_args()
    suffix = ".exe" if os.name == "nt" else ""
    bins = {name: args.bin_dir.resolve() / (name + suffix)
            for name in ("netpgp", "netpgpkeys", "pgp2ssh")}
    for name in ("netpgp", "netpgpkeys"):
        if not bins[name].is_file():
            parser.error(f"Missing executable {bins[name]}")
    results = []

    def case(name, fn):
        try:
            fn()
        except Exception as exc:
            results.append({"test": name, "status": "FAIL", "detail": str(exc)})
        else:
            results.append({"test": name, "status": "PASS"})
        print(json.dumps(results[-1]), flush=True)

    workdir = (nullcontext(tempfile.mkdtemp(prefix="run-", dir=Path(__file__).resolve().parent))
               if args.keep_work else tempfile.TemporaryDirectory(
                   prefix="run-", dir=Path(__file__).resolve().parent))
    with workdir as td:
        root = Path(td)
        print(f"Test directory: {root}", flush=True)
        home = root / "home"
        home.mkdir()
        env = os.environ.copy()
        env.update(HOME=str(root), USERPROFILE=str(root), LOGNAME="netpgp-test")
        if args.path_prepend:
            env["PATH"] = str(args.path_prepend.resolve()) + os.pathsep + env.get("PATH", "")

        def toolpath(path):
            path = Path(path).resolve()
            if args.posix_paths and os.name == "nt" and path.drive:
                return "/" + path.drive[0].lower() + "/" + path.as_posix()[3:]
            return path.as_posix()

        def run(tool, *argv, password=False, data=None, success=True):
            if password and data is not None:
                raise ValueError("cannot combine password and data on stdin")
            p = subprocess.run([str(bins[tool]), *map(str, argv)],
                input=(PASSWORD.rstrip(b"\n") if "--generate-key" in argv else PASSWORD) if password else data or b"",
                               stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                               cwd=root, env=env, timeout=45)
            if success and p.returncode:
                raise AssertionError(f"{tool} exit {p.returncode}: {p.stderr[-1500:]!r}")
            if not success and p.returncode == 0:
                raise AssertionError(f"{tool} unexpectedly succeeded")
            return p

        def keys(*argv, directory=home, **kw):
            return run("netpgpkeys", "--homedir=" + toolpath(directory), *argv, **kw)

        def pgp(*argv, **kw):
            return run("netpgp", "--homedir=" + toolpath(home), *argv, **kw)

        def check(condition, message):
            if not condition:
                raise AssertionError(message)

        def generate():
            keys("--generate-key", "--numbits=2048", "--pass-fd=0", UID, password=True)
            dirs = [p for p in home.iterdir() if p.is_dir()
                    and (p / "pubring.gpg").is_file() and (p / "secring.gpg").is_file()]
            check(len(dirs) == 1, "expected one generated key directory")
            for ring in ("pubring.gpg", "secring.gpg"):
                shutil.copyfile(dirs[0] / ring, home / ring)

        case("key generation and ring creation", generate)
        case("netpgp version", lambda: check(bool(pgp("--version").stdout), "empty version"))
        case("netpgpkeys version", lambda: check(bool(keys("--version").stdout), "empty version"))
        case("list keys", lambda: check(b"netpgp-test" in keys("--list-keys").stdout, "UID missing"))
        case("list signatures", lambda: check(b"netpgp-test" in keys("--list-sigs").stdout, "UID missing"))
        case("find key", lambda: keys("--find-key", UID))
        case("get key", lambda: check(bool(keys("--get-key", UID).stdout), "empty key"))
        exported = root / "public.asc"

        def export():
            out = keys("--export-key", UID).stdout
            check(b"-----BEGIN PGP PUBLIC KEY BLOCK-----" in out, "missing public armor")
            exported.write_bytes(out[out.index(b"-----BEGIN PGP PUBLIC KEY BLOCK-----"):])

        case("export armored public key", export)

        def do_import():
            dest = root / "imported"
            dest.mkdir()
            # This release requires an existing, nonempty public ring at init.
            keys("--generate-key", "--numbits=2048", "--pass-fd=0",
                 "Other Test <other@example.invalid>", directory=dest, password=True)
            generated = next(p for p in dest.iterdir() if p.is_dir())
            shutil.copyfile(generated / "pubring.gpg", dest / "pubring.gpg")
            keys("--import-key", toolpath(home / "pubring.gpg"), directory=dest)
            check(b"netpgp-test" in keys("--list-keys", directory=dest).stdout,
                  "imported UID not persisted")

        case("import public key into separate ring", do_import)
        plain = root / "message.txt"
        plain.write_bytes(DATA)

        def encryption(armor):
            encrypted = root / ("encrypted.asc" if armor else "encrypted.gpg")
            decrypted = root / ("decrypted-armor.txt" if armor else "decrypted.txt")
            options = ["--armor"] if armor else []
            pgp("--encrypt", "--userid=" + UID, *options, "--output=" + toolpath(encrypted), toolpath(plain))
            check(encrypted.is_file(), "ciphertext missing")
            if armor:
                check(b"-----BEGIN PGP MESSAGE-----" in encrypted.read_bytes(), "armor missing")
            pgp("--decrypt", "--pass-fd=0", "--output=" + toolpath(decrypted), toolpath(encrypted), password=True)
            check(decrypted.read_bytes() == DATA, "decrypted bytes differ")

        case("binary encrypt/decrypt", lambda: encryption(False))
        case("armored encrypt/decrypt", lambda: encryption(True))

        def sign(mode):
            signed = root / ("signed-" + mode + (".asc" if mode == "clear" else ".gpg"))
            flags = ["--clearsign"] if mode == "clear" else ["--sign"]
            if mode == "detached":
                flags.append("--detach")
                signed = Path(str(plain) + ".sig")
            if mode == "clear":
                flags.append("--armor")
            pgp(*flags, "--userid=" + UID, "--pass-fd=0", "--output=" + toolpath(signed), toolpath(plain), password=True)
            check(signed.is_file(), "signed output missing")
            pgp("--verify", toolpath(signed))
            return signed

        case("embedded sign and verify", lambda: sign("embedded"))
        case("clear sign and verify", lambda: sign("clear"))
        case("detached sign and verify", lambda: sign("detached"))

        def cat():
            signed = root / "signed-embedded.gpg"
            out = root / "verified.txt"
            pgp("--cat", "--output=" + toolpath(out), toolpath(signed))
            check(out.read_bytes() == DATA, "verified content differs")

        case("verify and extract", cat)

        def normalized_cat():
            out = root / "verified-normalized.txt"
            pgp("--cat", "--output=" + toolpath(out), toolpath(root / "signed-embedded.gpg"))
            check(out.read_bytes().replace(b"\r\n", b"\n") == DATA,
                  "normalized verified content differs")

        case("verify and extract, normalized newlines", normalized_cat)
        case("list packets", lambda: check(bool(pgp("--list-packets", toolpath(root / "encrypted.gpg")).stdout), "empty packet listing"))
        case("show keys", lambda: pgp("--show-keys"))
        case("trusted keys export", lambda: check(bool(keys("--trusted-keys", UID).stdout), "empty trusted key output"))

        def tamper():
            source = root / "signed-clear.asc"
            altered = root / "altered.asc"
            contents = source.read_bytes()
            check(b"Line two." in contents, "cleartext missing")
            altered.write_bytes(contents.replace(b"Line two.", b"Line bad.", 1))
            pgp("--verify", toolpath(altered), success=False)

        case("modified cleartext rejected", tamper)
        if bins["pgp2ssh"].is_file():
            # Serve only the test public key over loopback using an HKP-compatible response.
            def ssh_conversion():
                public = exported.read_bytes()

                class Handler(http.server.BaseHTTPRequestHandler):
                    def do_GET(self):
                        if not self.path.startswith("/pks/lookup?"):
                            self.send_error(404)
                            return
                        self.send_response(200)
                        self.send_header("Content-Type", "application/pgp-keys")
                        self.send_header("Content-Length", str(len(public)))
                        self.end_headers()
                        self.wfile.write(public)

                    def log_message(self, *unused):
                        pass

                with http.server.HTTPServer(("127.0.0.1", 0), Handler) as server:
                    worker = threading.Thread(target=server.serve_forever, daemon=True)
                    worker.start()
                    try:
                        out = run("pgp2ssh", "-h", "127.0.0.1", "-p", server.server_port, UID).stdout
                        check(b"ssh-rsa " in out, "SSH RSA key missing")
                    finally:
                        server.shutdown()

            case("pgp2ssh local HKP conversion", ssh_conversion)
        else:
            results.append({"test": "pgp2ssh local HKP conversion", "status": "SKIP", "detail": "executable not supplied"})
        if args.ssh_keygen:
            def ssh_use():
                key = root / "id_rsa"
                public = Path(str(key) + ".pub")
                sshgen = str(args.ssh_keygen.resolve())
                if args.openssl:
                    subprocess.run([str(args.openssl.resolve()), "genrsa", "-out", str(key), "2048"],
                                   check=True, timeout=45, capture_output=True)
                    if os.name == "nt":
                        identity = subprocess.run(["whoami", "/user", "/fo", "csv", "/nh"],
                                                  check=True, capture_output=True, text=True)
                        sid = next(csv.reader(identity.stdout.splitlines()))[1]
                        subprocess.run(["icacls", str(key), "/inheritance:r",
                                        "/grant:r", "*" + sid + ":(F)"],
                                       check=True, capture_output=True)
                    derived = subprocess.run([sshgen, "-y", "-f", str(key)], check=True,
                                             timeout=45, capture_output=True).stdout.strip()
                    public.write_bytes(derived + b" netpgp-ssh-test\n")
                else:
                    subprocess.run([sshgen, "-q", "-t", "rsa", "-b", "2048", "-m", "PEM",
                                    "-N", "", "-C", "netpgp-ssh-test", "-f", str(key)],
                                   check=True, timeout=45, capture_output=True)
                    public.write_bytes(public.read_bytes().replace(b"\r\n", b"\n"))
                fingerprint = subprocess.run([sshgen, "-l", "-f", str(public)], check=True,
                                             timeout=45, capture_output=True).stdout
                check(b"RSA" in fingerprint, "ssh-keygen did not identify RSA public key")
                ssh = "--sshkeyfile=" + toolpath(key)
                enc, dec = root / "ssh-encrypted.gpg", root / "ssh-decrypted.txt"
                pgp("--encrypt", ssh, "--userid=netpgp-ssh-test",
                    "--output=" + toolpath(enc), toolpath(plain))
                pgp("--decrypt", ssh, "--output=" + toolpath(dec), toolpath(enc))
                check(dec.read_bytes() == DATA, "SSH decrypted bytes differ")

            case("OpenSSH RSA key encrypt/decrypt", ssh_use)
        else:
            results.append({"test": "OpenSSH RSA key encrypt/decrypt", "status": "SKIP",
                            "detail": "ssh-keygen not supplied"})
    if args.report:
        args.report.write_text(json.dumps(results, indent=2) + "\n", encoding="utf-8")
    return int(any(r["status"] == "FAIL" for r in results))


if __name__ == "__main__":
    sys.exit(main())
