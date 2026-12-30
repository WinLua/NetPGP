# Standalone pkgsrc verifier

Apply [windows-cli-xmake.patch](windows-cli-xmake.patch) from the root of a pkgsrc checkout with the tested `security/netpgpverify` 20201101 sources. It adds the Windows build of the standalone library and executable. This patch is separate from the full NetPGP suite.

[Standalone verifier test results](windows-test-results.csv) record the passes and failures observed in that separate port.
