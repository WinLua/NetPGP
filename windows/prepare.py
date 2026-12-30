"""Generate the Windows-only source adapters used by the Xmake targets."""
from pathlib import Path
import re
import sys

project = Path(__file__).resolve().parent.parent
source = project / "dist/src"
out = Path(sys.argv[1]).resolve()
out.mkdir(parents=True, exist_ok=True)
library = (source / "lib/netpgp.c").read_text(encoding="utf-8")
library = library.replace(
    'snprintf(f, size, "/tmp/pgp2ssh.XXXXXXX")',
    'snprintf(f, size, "%s/pgp2ssh.XXXXXX", getenv("TEMP") ? getenv("TEMP") : ".")',
)
(out / "netpgp-lib.c").write_text(library, encoding="utf-8")
for program in ("hkpclient", "pgp2ssh"):
    for name in ("hkpc.c", "main.c"):
        filename = source / program / name
        if not filename.is_file():
            continue
        code = filename.read_text(encoding="utf-8")
        code = re.sub(r"\bread\((sock|newsock),\s*([^,]+),\s*([^\)]+)\)", r"recv(\1, \2, \3, 0)", code)
        code = re.sub(r"\bwrite\((sock|newsock),\s*([^,]+),\s*([^\)]+)\)", r"send(\1, \2, \3, 0)", code)
        code = re.sub(r"\bclose\((sock|newsock)\)", r"closesocket(\1)", code)
        if name == "main.c":
            code = code.replace(
                "int\nmain(int argc, char **argv)\n{",
                "static void\ncleanup_winsock(void)\n{\n    WSACleanup();\n}\n\n"
                "int\nmain(int argc, char **argv)\n{\n"
                "    WSADATA wsa;\n"
                "    if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0) return EXIT_FAILURE;\n"
                "    atexit(cleanup_winsock);",
            )
        (out / (program + "-" + name)).write_text(code, encoding="utf-8")
