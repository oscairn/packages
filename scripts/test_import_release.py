#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""import-release.py end to end, on a release made here from Oscairn Arpeggiator 0.1.4's macOS build.

usage: test_import_release.py <oscairn-sign> [<oscairn-plugin-check>]

Serves a fake release (manifest, build, licenses.tar.gz) from a local folder over HTTP, with a
local git repository for the fork's tag, and imports it as org.oscairn.arpeggiator 0.1.5: verify,
plugin-check (when given the tool, on a Mac), sign with a throwaway key made here, both by
import-release.py sign and by the candidate's sign.sh, and record; the archive must pass
`oscairn-sign verify` and build-index.py --check. Then a tampered hash, a changed license file,
a macOS build with an LC_RPATH, a Linux build with a RUNPATH and too new a glibc, and a tag that
is not the manifest's revision are each refused, as is a tag not vX.Y.Z or oscairn-vX.Y.Z of the
package's version. Dependencies on other packages (dependencies.packages: present, missing, yanked,
itself, a cycle) and an init library (fetched, verified, passed to the check as --library and --sound
through a stand-in for oscairn-plugin-check, then signed and recorded with its plugin under the init
library exception, with each condition and hostile archives refused) are covered too, as are unknown keys. The key lives only
in a temporary folder.
"""
import functools
import gzip
import hashlib
import http.server
import importlib.util
import io
import json
import platform
import secrets
import shutil
import struct
import subprocess
import sys
import tarfile
import tempfile
import threading
import zipfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parent
SCRIPT = HERE / "import-release.py"
PREVIOUS = REPO / "packages" / "org.oscairn.arpeggiator"
failures = 0


def check(ok, what):
    global failures
    print(("ok   " if ok else "FAIL ") + what)
    failures += not ok


def run(*command, cwd=None):
    return subprocess.run([str(c) for c in command], capture_output=True, text=True, timeout=600, cwd=cwd)


def macho_with_rpath():
    """A 64-bit arm64 Mach-O bundle loading libSystem, with an LC_RPATH to Homebrew."""
    commands = b""
    for cmd, at, name in ((0xC, 24, b"/usr/lib/libSystem.B.dylib"), (0x8000001C, 12, b"/opt/homebrew/lib")):
        size = (at + len(name) + 1 + 7) & ~7
        commands += struct.pack("<III", cmd, size, at) + bytes(at - 12) + name + bytes(size - at - len(name))
    return struct.pack("<IIIIIIII", 0xFEEDFACF, 0x0100000C, 0, 8, 2, len(commands), 0, 0) + commands


def elf_too_new():
    """A 64-bit aarch64 ELF needing libc.so.6, with a RUNPATH, and needing GLIBC_2.45."""
    strings = b"\0libc.so.6\0/opt/lib\0GLIBC_2.45\0"
    dyn_at, str_at = 64 + 2 * 56, 64 + 2 * 56 + 7 * 16
    need_at = str_at + len(strings)
    dynamic = [(1, 1), (29, 11), (5, str_at), (10, len(strings)), (0x6FFFFFFE, need_at), (0x6FFFFFFF, 1), (0, 0)]
    need = struct.pack("<HHIII", 1, 1, 1, 16, 0) + struct.pack("<IHHII", 0, 0, 2, 20, 0)
    total = need_at + len(need)
    head = b"\x7fELF" + bytes([2, 1, 1]) + bytes(9) + struct.pack("<HHIQQQIHHHHHH", 3, 183, 1, 0, 64, 0, 0, 64, 56, 2, 64, 0, 0)
    segments = struct.pack("<IIQQQQQQ", 1, 4, 0, 0, 0, total, total, 0) + struct.pack("<IIQQQQQQ", 2, 4, dyn_at, dyn_at, dyn_at, 7 * 16, 7 * 16, 0)
    return head + segments + b"".join(struct.pack("<QQ", t, v) for t, v in dynamic) + strings + need


def pe(machine=0x8664, flags=0x2022, magic=0x20B):
    """The start of a Windows PE file, an x86-64 DLL unless told otherwise."""
    return b"MZ" + bytes(58) + struct.pack("<I", 64) + b"PE\0\0" + struct.pack("<HHIIIHH", machine, 0, 0, 0, 0, 240, flags) + struct.pack("<H", magic) + bytes(238)


def macho_clean():
    """A 64-bit arm64 Mach-O bundle loading only libSystem (no outside libraries or LC_RPATH)."""
    name = b"/usr/lib/libSystem.B.dylib"
    size = (24 + len(name) + 1 + 7) & ~7
    cmd = struct.pack("<III", 0xC, size, 24) + bytes(12) + name + bytes(size - 24 - len(name))
    return struct.pack("<IIIIIIII", 0xFEEDFACF, 0x0100000C, 0, 8, 1, len(cmd), 0, 0) + cmd


def make_key(tool, path, temp):
    """Writes a throwaway oscairn-key-1 file and returns (key_id, public_hex)."""
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("oscairn-key-1\n" + secrets.token_hex(32) + "\n")
    path.chmod(0o600)
    probe, sig = temp / ".probe", temp / ".probe.sig"
    probe.write_bytes(b"probe\n")
    out = run(tool, "file", path, probe, sig)
    assert out.returncode == 0, out.stderr
    out = run(tool, "verify-file", probe, sig)
    assert out.returncode == 0, out.stderr
    _, key_id, public = out.stdout.split()
    return key_id, public


def main(tool, plugin_check=None):
    temp = Path(tempfile.mkdtemp(prefix="oscairn-import-test-"))
    try:
        test_id, test_key = make_key(tool, temp / "keys" / "test.key", temp)

        # A clean synthetic macOS arm64 build and license file for the previous 0.1.4 release fixture.
        bundle = macho_clean()
        licenses = {"oscairn-arpeggiator-LICENSE": b"MIT License\n"}

        # The fork: a git repository with the release's tag, annotated, in both forms.
        fork = temp / "git" / "oscairn" / "arpeggiator"
        fork.mkdir(parents=True)
        for command in (["init", "-q"], ["-c", "user.name=t", "-c", "user.email=t@example.com", "commit", "-q", "--allow-empty", "-m", "release"],
                        ["-c", "user.name=t", "-c", "user.email=t@example.com", "tag", "-a", "-m", "v0.1.5", "v0.1.5"],
                        ["-c", "user.name=t", "-c", "user.email=t@example.com", "tag", "-a", "-m", "oscairn-v0.1.5", "oscairn-v0.1.5"]):
            assert run("git", "-C", fork, *command).returncode == 0
        revision = run("git", "-C", fork, "rev-parse", "HEAD").stdout.strip()

        # This repository as the import sees it: the publisher with the test key, and a format 4 previous release (0.1.4).
        packages = temp / "packages"
        (packages / "publishers").mkdir(parents=True)
        prev_dir = packages / "packages" / "org.oscairn.arpeggiator"
        prev_dir.mkdir(parents=True)
        prev_build = temp / "prev-arp.clap"
        prev_build.write_bytes(bundle)
        prev_lic = temp / "oscairn-arpeggiator-LICENSE"
        prev_lic.write_bytes(licenses["oscairn-arpeggiator-LICENSE"])
        assert run(tool, "build", temp / "keys" / "test.key", "clap", "org.oscairn.arpeggiator@0.1.4", "0.1.4", "macos-arm64", prev_build).returncode == 0
        prev_olib = prev_dir / "0.1.4.olib"
        out = run(tool, "package", "--key", temp / "keys" / "test.key",
                  "--id", "org.oscairn.arpeggiator", "--name", "Oscairn Arpeggiator", "--release", "0.1.4",
                  "--license", "MIT", "--license-file", prev_lic,
                  "--source", "https://github.com/oscairn/arpeggiator", revision,
                  "--plugin", "org.oscairn.arpeggiator@0.1.4", "Oscairn Arpeggiator",
                  "--build", f"macos-arm64={prev_build}", prev_olib)
        assert out.returncode == 0, out.stderr
        prev_data = prev_olib.read_bytes()
        (prev_dir / "0.1.4.json").write_text(json.dumps({
            "format": "oscairn.repository-release", "version": 1, "id": "org.oscairn.arpeggiator", "release": "0.1.4",
            "publisher": "org.oscairn", "summary": "Oscairn's MIDI arpeggiator.", "license": "MIT", "tags": ["note-effect", "arpeggiator"],
            "channel": "stable", "platforms": ["macos-arm64"],
            "source": {"url": "https://github.com/oscairn/arpeggiator", "revision": revision},
            "archive": {"path": "0.1.4.olib", "sha256": hashlib.sha256(prev_data).hexdigest(), "size": len(prev_data)},
            "yanked": None,
        }))
        publisher = {"format": "oscairn.repository-publisher", "version": 1, "id": "org.oscairn", "name": "Oscairn", "key": test_key,
                     "verification": "https://oscairn.org/.well-known/oscairn-publisher.json"}
        (packages / "publishers" / "org.oscairn.json").write_text(json.dumps(publisher))

        # The release, served from a folder; each case rewrites it.
        served = temp / "release"
        served.mkdir()

        def release(build=bundle, build_platform="macos-arm64", license_texts=licenses, change=lambda m: None):
            for f in served.iterdir():
                f.unlink()
            name = f"oscairn-arpeggiator-{build_platform}.clap"
            (served / name).write_bytes(build)
            with tarfile.open(served / "licenses.tar.gz", "w:gz") as tar:
                for n, data in license_texts.items():
                    info = tarfile.TarInfo(f"licenses/{n}")
                    info.size = len(data)
                    tar.addfile(info, io.BytesIO(data))
            manifest = {
                "format": "oscairn.plugin-release", "version": 1,
                "package": {"id": "org.oscairn.arpeggiator", "version": "0.1.5", "name": "Oscairn Arpeggiator",
                            "summary": "Oscairn's MIDI arpeggiator (a note effect), with Montage-style phrases, recording and tempo sync."},
                "plugins": [{"format": "clap", "id": "org.oscairn.arpeggiator", "version": "0.1.4", "name": "Oscairn Arpeggiator", "kind": "note-effect"}],
                "builds": [{"platform": build_platform, "file": name, "sha256": hashlib.sha256(build).hexdigest(), "size": len(build)}],
                "source": {"url": "https://github.com/oscairn/arpeggiator", "revision": revision, "tag": "v0.1.5"},
                "license": "MIT",
                "licenseFiles": [{"file": f"licenses/{n}", "sha256": hashlib.sha256(d).hexdigest()} for n, d in license_texts.items()],
                "dependencies": {"assets": []},
                "clap": "1.2.10", "oscairnClap": "7b5c4e0",
            }
            change(manifest)
            (served / "oscairn-release.json").write_text(json.dumps(manifest))

        handler = functools.partial(type("Quiet", (http.server.SimpleHTTPRequestHandler,), {"log_message": lambda *a: None}), directory=str(served))
        server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        base = f"http://127.0.0.1:{server.server_address[1]}/"
        cases = iter(range(1000))

        def verify(*extra):
            candidate = temp / f"candidate-{next(cases)}"
            result = run(sys.executable, "-I", SCRIPT, "verify", "--from", base, "--git-base", temp / "git", "--out", candidate, "--packages", packages, *extra)
            return candidate, result

        # The release as it should be.
        release()
        candidate, result = verify()
        check(result.returncode == 0, "a good release verifies: " + result.stdout + result.stderr)
        plan = json.loads((candidate / "plan.json").read_bytes())
        check(json.loads((candidate / "matrix.json").read_bytes()) == [{"platform": "macos-arm64", "runner": "macos-15"}], "it runs plugin-check on macos-15")
        if plugin_check and sys.platform == "darwin" and platform.machine() == "arm64":
            result = run(sys.executable, "-I", SCRIPT, "plugin-check", "--candidate", candidate, "--platform", "macos-arm64", "--plugin-check", plugin_check)
            check(result.returncode == 0, "oscairn-plugin-check plays it as a note effect: " + result.stdout[-400:] + result.stderr)
        else:
            print("skip plugin-check: needs oscairn-plugin-check, on an arm64 Mac")

        by_hand = temp / "by-hand"
        shutil.copytree(candidate, by_hand)
        result = run(sys.executable, "-I", SCRIPT, "sign", "--candidate", candidate, "--key", temp / "keys" / "test.key", "--oscairn-sign", tool)
        check(result.returncode == 0, "it signs: " + result.stdout + result.stderr)
        result = run(sys.executable, "-I", SCRIPT, "record", "--candidate", candidate, "--oscairn-sign", tool, "--packages", packages)
        check(result.returncode == 0, "it records: " + result.stdout + result.stderr)
        made = packages / "packages" / "org.oscairn.arpeggiator"
        result = run(tool, "verify", made / "0.1.5.olib")
        check(result.returncode == 0 and f"archive org.oscairn.arpeggiator {test_id}" in result.stdout
              and f"build clap org.oscairn.arpeggiator 0.1.4 macos-arm64 {test_id}" in result.stdout and "outside" not in result.stdout,
              "the .olib verifies, signed by the test key: " + result.stdout + result.stderr)
        r = json.loads((made / "0.1.5.json").read_bytes())
        check(r["source"] == {"url": "https://github.com/oscairn/arpeggiator", "revision": revision} and r["license"] == "MIT"
              and r["tags"] == ["note-effect", "arpeggiator"] and r["platforms"] == ["macos-arm64"], "the record has the release's facts and the last one's tags")

        # check.yml's own check on a repository holding the publisher and the new release.
        checked = temp / "checked"
        (checked / "packages" / "org.oscairn.arpeggiator").mkdir(parents=True)
        shutil.copytree(packages / "publishers", checked / "publishers")
        shutil.copy(REPO / "repository-config.json", checked)
        shutil.copy(REPO / "revoked.json", checked)
        for f in ("0.1.5.json", "0.1.5.olib"):
            shutil.copy(made / f, checked / "packages" / "org.oscairn.arpeggiator")
        result = run(sys.executable, "-I", HERE / "build-index.py", "--check", "--oscairn-sign", tool, "--repo", checked,
                     "--cache", temp / "cache", "--out", temp / "site", "--serial", "0")
        check(result.returncode == 0, "build-index.py --check passes it: " + result.stdout + result.stderr)

        # The other way: sign.sh, by hand, gives an archive that verifies the same way.
        result = run("sh", by_hand / "sign.sh", Path("keys") / "test.key", Path(tool).resolve(), cwd=temp)
        check(result.returncode == 0, "sign.sh signs: " + result.stdout + result.stderr)
        result = run(tool, "verify", by_hand / plan["archive"])
        check(result.returncode == 0 and f"archive org.oscairn.arpeggiator {test_id}" in result.stdout, "sign.sh's .olib verifies: " + result.stdout + result.stderr)

        # Refused.
        (made / "0.1.5.json").unlink()
        release(change=lambda m: m["builds"][0].update(sha256="0" * 64))
        _, result = verify()
        check(result.returncode == 1 and "not the size and SHA-256" in result.stderr, "a tampered hash is refused: " + result.stderr)

        changed = dict(licenses, **{"oscairn-arpeggiator-LICENSE": licenses["oscairn-arpeggiator-LICENSE"] + b"\nAnd one more condition.\n"})
        release(license_texts=changed)
        _, result = verify()
        check(result.returncode == 1 and "license file oscairn-arpeggiator-LICENSE changed" in result.stderr, "a changed license file is refused: " + result.stderr)
        _, result = verify("--accept-license-change")
        check(result.returncode == 0 and "changed" in result.stdout, "and accepted when asked: " + result.stdout + result.stderr)
        release(change=lambda m: m.update(license="GPL-3.0-or-later"))
        _, result = verify()
        check(result.returncode == 1 and "license MIT becomes GPL-3.0-or-later" in result.stderr, "a changed license is refused: " + result.stderr)

        for url, listed in (("https://github.com/oscairn/other", False), ("https://github.com/oscairn/va", True), ("https://github.com/oscairn/sampler", True), ("https://github.com/oscairn/fm", True)):
            release(change=lambda m: m["source"].update(url=url))
            _, result = verify()
            check(("is not one of Oscairn's plugin repositories" not in result.stderr) == listed, f"{url} is {'listed' if listed else 'refused'}: " + result.stderr)

        # A package whose new release comes from another first-party repository than its last one's
        # (the previous record's source is oscairn/arpeggiator): no check compares the two source URLs, so
        # it verifies; the publisher stays the last release's, and the license is still compared.
        moved = temp / "git" / "oscairn" / "sampler"
        moved.mkdir(parents=True)
        for command in (["init", "-q"], ["-c", "user.name=t", "-c", "user.email=t@example.com", "commit", "-q", "--allow-empty", "-m", "release"],
                        ["-c", "user.name=t", "-c", "user.email=t@example.com", "tag", "-a", "-m", "v0.1.5", "v0.1.5"]):
            assert run("git", "-C", moved, *command).returncode == 0
        moved_revision = run("git", "-C", moved, "rev-parse", "HEAD").stdout.strip()
        release(change=lambda m: m["source"].update(url="https://github.com/oscairn/sampler", revision=moved_revision))
        candidate, result = verify()
        check(result.returncode == 0 and json.loads((candidate / "plan.json").read_bytes())["publisher"] == "org.oscairn"
              and json.loads((candidate / "plan.json").read_bytes())["source"]["url"] == "https://github.com/oscairn/sampler",
              "a new release from another first-party repository verifies, as the last release's publisher: " + result.stdout + result.stderr)
        release(change=lambda m: m["source"].update(url="https://github.com/oscairn/sampler", revision=moved_revision) or m.update(license="GPL-3.0-or-later"))
        _, result = verify()
        check(result.returncode == 1 and "license MIT becomes GPL-3.0-or-later" in result.stderr, "and a changed license is still refused there: " + result.stderr)

        # A platform with no row is left out, said so, and the rest is imported; with no other build it is refused.
        def with_intel_mac(m):
            m["builds"].append({"platform": "macos-x86_64", "file": "oscairn-arpeggiator-macos-x86_64.clap", "sha256": "0" * 64, "size": 9})
        release(change=with_intel_mac)  # its file is not served: a left-out build is never fetched
        candidate, result = verify()
        plan = json.loads((candidate / "plan.json").read_bytes())
        check(result.returncode == 0 and "macos-x86_64 build not imported: no Oscairn host for that platform yet" in result.stdout,
              "a build for a platform with no row is left out, with a notice: " + result.stdout + result.stderr)
        check([b["platform"] for b in plan["builds"]] == ["macos-arm64"] and plan["notImported"] == ["macos-x86_64"]
              and json.loads((candidate / "matrix.json").read_bytes()) == [{"platform": "macos-arm64", "runner": "macos-15"}]
              and "macos-x86_64" not in (candidate / "sign.sh").read_text() and not (candidate / "builds" / "macos-x86_64").exists()
              and (candidate / "notice.txt").read_text().startswith("macos-x86_64 build not imported"),
              "the plan, matrix and sign.sh do not have it")
        check(not (candidate / "notice.txt").read_text() == "" and (candidate / "notice.txt").exists(), "notice.txt says so")
        release()
        candidate, result = verify()
        check((candidate / "notice.txt").read_text() == "" and json.loads((candidate / "plan.json").read_bytes())["notImported"] == []
              and "not imported" not in result.stdout, "a release of known platforms has no notice")

        def only_intel_mac(m):
            m["builds"][0]["platform"] = "macos-x86_64"
        release(change=only_intel_mac)
        _, result = verify()
        check(result.returncode == 1 and "no build to import" in result.stderr, "a release with no importable build is refused: " + result.stderr)

        # A Windows build: an x86-64 DLL verifies, played on a Windows runner, then signs and is recorded; anything else is refused.
        release(build=pe(), build_platform="windows-x86_64")
        candidate, result = verify()
        check(result.returncode == 0 and json.loads((candidate / "matrix.json").read_bytes()) == [{"platform": "windows-x86_64", "runner": "windows-2025"}],
              "a Windows build verifies, for a Windows runner: " + result.stdout + result.stderr)
        result = run(sys.executable, "-I", SCRIPT, "sign", "--candidate", candidate, "--key", temp / "keys" / "test.key", "--oscairn-sign", tool)
        check(result.returncode == 0, "it signs: " + result.stdout + result.stderr)
        windows_packages = temp / "packages-windows"
        shutil.copytree(packages, windows_packages)
        result = run(sys.executable, "-I", SCRIPT, "record", "--candidate", candidate, "--oscairn-sign", tool, "--packages", windows_packages)
        check(result.returncode == 0 and json.loads((windows_packages / "packages" / PREVIOUS.name / "0.1.5.json").read_bytes())["platforms"] == ["windows-x86_64"],
              "and is recorded with its platform: " + result.stdout + result.stderr)
        for case, bad, wanted in (("an ARM64 build", pe(machine=0xAA64), "is PE machine 0xaa64, not 0x8664"),
                                  ("a 32-bit x86 build", pe(machine=0x14C, magic=0x10B), "is PE machine 0x14c, not 0x8664"),
                                  ("a 32-bit image", pe(magic=0x10B), "is not a 64-bit (PE32+) image"),
                                  ("a program", pe(flags=0x22), "is not a DLL"),
                                  ("a macOS build", macho_clean(), "cannot be read: not a PE file"),
                                  ("a DOS program", pe().replace(b"PE\0\0", b"NE\0\0"), "cannot be read: not a PE file"),
                                  ("a header outside the file", b"MZ" + bytes(58) + struct.pack("<I", 0xFFFFFFF0), "cannot be read: not a PE file"),
                                  ("a file cut in its header", pe()[:80], "cannot be read: "),
                                  ("a file cut before its header", b"MZ", "cannot be read: ")):
            release(build=bad, build_platform="windows-x86_64")
            _, result = verify()
            check(result.returncode == 1 and f"windows-x86_64 build oscairn-arpeggiator-windows-x86_64.clap {wanted}" in result.stderr,
                  f"{case} as the Windows build is refused: " + result.stderr)

        release(build=macho_with_rpath())
        _, result = verify()
        check(result.returncode == 1 and "LC_RPATH, /opt/homebrew/lib" in result.stderr, "a macOS build with an rpath is refused: " + result.stderr)

        release(build=elf_too_new(), build_platform="linux-arm64")
        _, result = verify()
        check(result.returncode == 1 and "RUNPATH, /opt/lib" in result.stderr and "needs GLIBC_2.45" in result.stderr,
              "a Linux build with a RUNPATH and too new a glibc is refused: " + result.stderr)

        release(change=lambda m: m["source"].update(revision="1" * 40))
        _, result = verify()
        check(result.returncode == 1 and "not source.revision" in result.stderr, "a tag that is not the revision is refused: " + result.stderr)

        release(change=lambda m: m["source"].update(tag="oscairn-v0.1.5"))
        _, result = verify()
        check(result.returncode == 0, "an oscairn-vX.Y.Z tag verifies: " + result.stdout + result.stderr)
        release(change=lambda m: m["source"].update(tag="oscairn-v0.1.6"))
        _, result = verify()
        check(result.returncode == 1 and "source.tag oscairn-v0.1.6 is not v0.1.5 or oscairn-v0.1.5" in result.stderr,
              "an oscairn-vX.Y.Z tag of another version is refused: " + result.stderr)
        for tag in ("oscairn-0.1.5", "xoscairn-v0.1.5"):
            release(change=lambda m: m["source"].update(tag=tag))
            _, result = verify()
            check(result.returncode == 1 and "source.tag does not match" in result.stderr, f"a {tag} tag is refused: " + result.stderr)
        # A plugin's tag is vX.Y.Z or oscairn-vX.Y.Z (above), but another package of its repository has a tag prefix of its own
        # (RFC 0052), so --tag and --release take <prefix>-vX.Y.Z; verify still checks the manifest's tag. An --out that exists stops
        # the run right after, before anything is fetched.
        (temp / "exists").mkdir()
        for tag in ("xoscairn-v0.1.5", "hammond-v1.0.0"):
            result = run(sys.executable, "-I", SCRIPT, "verify", "--repo", "oscairn/arpeggiator", "--tag", tag, "--out", temp / "exists")
            check(result.returncode == 1 and "exists already" in result.stderr, f"--tag {tag} is taken: " + result.stderr)
            result = run(sys.executable, "-I", SCRIPT, "verify", "--release", f"https://github.com/oscairn/arpeggiator/releases/tag/{tag}", "--out", temp / "exists")
            check(result.returncode == 1 and "exists already" in result.stderr, f"a release at {tag} is taken: " + result.stderr)
        for tag in ("oscairn-0.1.5", ".x-v0.1.5", "hammond-1.0.0", "a/b-v1.0.0"):
            result = run(sys.executable, "-I", SCRIPT, "verify", "--repo", "oscairn/arpeggiator", "--tag", tag, "--out", temp / "unused")
            check(result.returncode == 1 and "--tag vX.Y.Z or oscairn-vX.Y.Z" in result.stderr, f"--tag {tag} is refused: " + result.stderr)
            result = run(sys.executable, "-I", SCRIPT, "verify", "--release", f"https://github.com/oscairn/arpeggiator/releases/tag/{tag}", "--out", temp / "unused")
            check(result.returncode == 1 and "is not https://github.com/oscairn/<fork>/releases/tag/" in result.stderr, f"a release at {tag} is refused: " + result.stderr)
        # Dependencies on packages of any kind. Another package here: a record is enough for the import's
        # check (build-index.py checks the archive when it is merged).
        def record_of(package_id, release_, needs=(), yanked=None):
            folder = packages / "packages" / package_id
            folder.mkdir(exist_ok=True)
            r = {"id": package_id, "release": release_, "yanked": yanked}
            if needs:
                r["dependencies"] = {"assets": [], "packages": list(needs)}
            (folder / f"{release_}.json").write_text(json.dumps(r))

        def needing(*needs):
            return lambda m: m["dependencies"].update(packages=[{"id": i, "version": v} for i, v in needs])

        record_of("org.oscairn.sample-types", "1.0.0")
        release(change=needing(("org.oscairn.sample-types", "1.0.0")))
        candidate, result = verify()
        plan = json.loads((candidate / "plan.json").read_bytes())
        check(result.returncode == 0 and plan["packageDependencies"] == [{"id": "org.oscairn.sample-types", "version": "1.0.0"}]
              and "--package-dependency org.oscairn.sample-types 1.0.0" in (candidate / "sign.sh").read_text(),
              "a dependency on a package here verifies and is in the plan and sign.sh: " + result.stdout + result.stderr)
        recorded = temp / "packages-recorded"
        shutil.copytree(packages, recorded)
        result = run(sys.executable, "-I", SCRIPT, "sign", "--candidate", candidate, "--key", temp / "keys" / "test.key", "--oscairn-sign", tool)
        check(result.returncode == 0, "it signs: " + result.stdout + result.stderr)
        result = run(sys.executable, "-I", SCRIPT, "record", "--candidate", candidate, "--oscairn-sign", tool, "--packages", recorded)
        r = json.loads((recorded / "packages" / "org.oscairn.arpeggiator" / "0.1.5.json").read_bytes()) if result.returncode == 0 else {}
        check(r.get("dependencies") == {"packages": [{"id": "org.oscairn.sample-types", "version": "1.0.0"}]},
              "the record carries dependencies.packages (format 4): " + result.stdout + result.stderr + json.dumps(r.get("dependencies")))
        release(change=needing(("org.oscairn.sample-types", "1.0.0"), ("org.oscairn.sample-types", "0.9")))
        _, result = verify()
        check(result.returncode == 0, "a version already here or earlier verifies: " + result.stderr)
        release(change=needing(("org.oscairn.sample-types", "1.1.0")))
        _, result = verify()
        check(result.returncode == 1 and "needs the package org.oscairn.sample-types 1.1.0 or later, which this repository does not have" in result.stderr,
              "a version later than any here is refused, naming it: " + result.stderr)
        release(change=needing(("org.oscairn.nothing", "1.0.0")))
        _, result = verify()
        check(result.returncode == 1 and "needs the package org.oscairn.nothing 1.0.0 or later" in result.stderr, "a missing package is refused, naming it: " + result.stderr)
        record_of("org.oscairn.yanked", "1.0.0", yanked="broken")
        release(change=needing(("org.oscairn.yanked", "1.0.0")))
        _, result = verify()
        check(result.returncode == 1 and "needs the package org.oscairn.yanked 1.0.0" in result.stderr, "a yanked package is refused: " + result.stderr)
        release(change=needing(("org.oscairn.arpeggiator", "0.1.4")))
        _, result = verify()
        check(result.returncode == 1 and "org.oscairn.arpeggiator cannot depend on itself" in result.stderr, "a package that names itself is refused: " + result.stderr)
        record_of("org.oscairn.sample-types", "1.0.0", needs=[{"id": "org.oscairn.other", "version": "1.0"}])
        record_of("org.oscairn.other", "1.0", needs=[{"id": "org.oscairn.arpeggiator", "version": "0.1.4"}])
        release(change=needing(("org.oscairn.sample-types", "1.0.0")))
        _, result = verify()
        check(result.returncode == 1 and "a cycle of package dependencies: org.oscairn.arpeggiator -> org.oscairn.sample-types -> org.oscairn.other -> org.oscairn.arpeggiator" in result.stderr,
              "a package that makes a cycle is refused: " + result.stderr)
        record_of("org.oscairn.sample-types", "1.0.0")
        shutil.rmtree(packages / "packages" / "org.oscairn.other")
        shutil.rmtree(packages / "packages" / "org.oscairn.yanked")

        for what, change in (("an unknown key in the manifest", lambda m: m.update(extra=1)),
                             ("an unknown key in dependencies", lambda m: m["dependencies"].update(extra=[])),
                             ("an unknown key in a package dependency", lambda m: m["dependencies"].update(packages=[{"id": "org.oscairn.sample-types", "version": "1.0.0", "range": ">1"}])),
                             ("a package dependency without a version", lambda m: m["dependencies"].update(packages=[{"id": "org.oscairn.sample-types"}])),
                             ("an unknown key in init", lambda m: m.update(init={"library": {"file": "a.olib", "sha256": "0" * 64, "size": 1}, "sound": "x", "extra": 1})),
                             ("an unknown key in init.library", lambda m: m.update(init={"library": {"file": "a.olib", "sha256": "0" * 64, "size": 1, "url": "x"}, "sound": "x"})),
                             ("an init without a Sound", lambda m: m.update(init={"library": {"file": "a.olib", "sha256": "0" * 64, "size": 1}}))):
            release(change=change)
            _, result = verify()
            check(result.returncode == 1 and "the manifest is not valid" in result.stderr, f"{what} is refused: " + result.stderr.strip())

        # An init library, published with its plugin under README.md's init library exception: fetched
        # and checked as a build is, kept in the candidate, played by plugin-check, and signed with the
        # plugin by the same key; every condition refused with its message, and nothing written.
        init_id, plays_now = "org.oscairn.arpeggiator.init", (("org.oscairn.arpeggiator", "0.1.4"),)
        source_now = {"url": "https://github.com/oscairn/arpeggiator", "revision": revision}

        def library_of(library_id=init_id, sound="init", plays=plays_now, license_="MIT", source=source_now, extra=None,
                       manifest=lambda m: None, symlink=None, executable=None, second_manifest=None, nodes_list=False, text=True):
            """An init library archive, written entry by entry (as oscairn writes one, library.json first)."""
            document = {"format": "oscairn.sound", "version": 8, "info": {"id": sound, "name": "Init"},
                        "nodes": {f"node-{i + 1}": {"plugin": {"format": "clap", "id": i_, "version": v, "pathHint": ""}} for i, (i_, v) in enumerate(plays)}}
            if nodes_list:
                document["nodes"] = list(document["nodes"].values())
            files = {"Sounds/Init.oscairn/sound.json": json.dumps(document).encode(), **({"Licenses/LICENSE": b"MIT license text\n"} if text else {}), **(extra or {})}
            m = {"format": "oscairn.library", "version": 3, "id": library_id, "name": "Init", "kind": "library", "license": license_, "source": source,
                 "items": [{"kind": "sound", "id": sound, "name": "Init", "path": "Sounds/Init.oscairn", "signatures": []}],
                 "plugins": [], "assets": None, "dependencies": {"assets": []}, "files": {n: hashlib.sha256(d).hexdigest() for n, d in files.items()}}
            manifest(m)
            buffer = io.BytesIO()
            with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as z:
                z.writestr("library.json", json.dumps(m))
                if second_manifest:
                    z.writestr("library.json", json.dumps(second_manifest))
                for n, d in files.items():
                    info = zipfile.ZipInfo(n)
                    info.create_system = 3
                    info.compress_type = zipfile.ZIP_DEFLATED
                    info.external_attr = (0o100755 if n == executable else 0o120777 if n == symlink else 0o100644) << 16
                    z.writestr(info, d)
            return buffer.getvalue()

        content = library_of()
        record_of(init_id, "0.1.0")  # an earlier init library, by the same publisher
        (packages / "packages" / init_id / "0.1.0.json").write_text(json.dumps({"id": init_id, "release": "0.1.0", "publisher": "org.oscairn", "license": "MIT", "yanked": None}))

        def with_init(data=content, sound="init", sha=None, needs=((init_id, "0.1.5"),), file="init-library.olib", license_=None, size=None):
            def change(m):
                (served / file).write_bytes(data)
                m["init"] = {"library": {"file": file, "sha256": sha or hashlib.sha256(data).hexdigest(), "size": size or len(data)}, "sound": sound}
                if license_:
                    m["init"]["library"]["license"] = license_
                needing(*needs)(m)
            return change

        def tree(root):
            return sorted(str(f.relative_to(root)) for f in root.rglob("*") if f.is_file())

        stub = temp / "stub-plugin-check"
        stub.write_text(f"#!{sys.executable}\nimport json, sys\nopen({str(temp / 'stub-calls')!r}, 'a').write(json.dumps(sys.argv[1:]) + '\\n')\nprint('a note effect: notes out')\n")
        stub.chmod(0o755)
        calls = temp / "stub-calls"

        release(change=with_init())
        candidate, result = verify()
        plan = json.loads((candidate / "plan.json").read_bytes())
        init_part = plan.get("initPart", {})
        check(result.returncode == 0 and (candidate / "init" / "init-library.olib").read_bytes() == content
              and plan["init"] == {"library": "init/init-library.olib", "sound": "init"}
              and init_part.get("id") == init_id and init_part.get("version") == "0.1.5"
              and init_part.get("folder") == f"init-part/{init_id}"
              and (candidate / init_part["folder"] / "Sounds" / "Init.oscairn" / "sound.json").is_file()
              and not any(d["id"] == init_id for d in plan.get("packageDependencies", [])),
              "an init library is fetched, extracted as a required library part, and stripped from packageDependencies: " + result.stdout + result.stderr)
        script = (candidate / "sign.sh").read_text()
        check('"$sign" package --key "$key"' in script
              and f"--library {init_id} 0.1.5 Init init-part/{init_id}" in script
              and "--optional" not in script,
              "sign.sh packs the init library as a required --library part in the plugin package")
        calls.unlink(missing_ok=True)
        result = run(sys.executable, "-I", SCRIPT, "plugin-check", "--candidate", candidate, "--platform", "macos-arm64", "--plugin-check", stub)
        argv = json.loads(calls.read_text().splitlines()[0]) if calls.exists() else []
        check(result.returncode == 0 and len(argv) >= 4 and argv[-4] == "--library" and argv[-3].endswith("init-library-v4.olib") and argv[-2:] == ["--sound", "init"],
              "plugin-check converts the format 3 init archive to format 4 and passes --library and --sound to oscairn-plugin-check: " + json.dumps(argv) + result.stdout + result.stderr)

        # Signed, recorded as one format 4 package holding the init library part, and checked by build-index.py.
        by_hand_init = temp / "by-hand-init"
        shutil.copytree(candidate, by_hand_init)
        result = run(sys.executable, "-I", SCRIPT, "sign", "--candidate", candidate, "--key", temp / "keys" / "test.key", "--oscairn-sign", tool)
        check(result.returncode == 0, "it signs the plugin package with its init library part: " + result.stdout + result.stderr)
        both = temp / "packages-both"
        shutil.copytree(packages, both)
        result = run(sys.executable, "-I", SCRIPT, "record", "--candidate", candidate, "--oscairn-sign", tool, "--packages", both)
        check(result.returncode == 0 and not (both / "packages" / init_id / "0.1.5.json").exists(),
              "it records only the plugin package (no separate .init package): " + result.stdout + result.stderr)
        result = run(tool, "verify", both / "packages" / "org.oscairn.arpeggiator" / "0.1.5.olib")
        check(result.returncode == 0 and f"archive org.oscairn.arpeggiator {test_id}" in result.stdout
              and f"part library {init_id} 0.1.5 -" in result.stdout,
              "the plugin .olib verifies with its required init library part: " + result.stdout + result.stderr)
        r = json.loads((both / "packages" / "org.oscairn.arpeggiator" / "0.1.5.json").read_bytes())
        check("dependencies" not in r, "the plugin's record does not depend on a separate .init package: " + json.dumps(r))
        checked = temp / "checked-both"
        (checked / "packages" / "org.oscairn.arpeggiator").mkdir(parents=True)
        shutil.copytree(both / "publishers", checked / "publishers")
        shutil.copy(REPO / "repository-config.json", checked)
        shutil.copy(REPO / "revoked.json", checked)
        for f in ("0.1.5.json", "0.1.5.olib"):
            shutil.copy(both / "packages" / "org.oscairn.arpeggiator" / f, checked / "packages" / "org.oscairn.arpeggiator")
        index = lambda root: run(sys.executable, "-I", HERE / "build-index.py", "--check", "--oscairn-sign", tool, "--repo", root, "--cache", temp / "cache-init", "--out", temp / "site-init", "--serial", "0")
        result = index(checked)
        check(result.returncode == 0, "build-index.py --check passes the plugin with its folded init library part: " + result.stdout + result.stderr)
        result = run("sh", by_hand_init / "sign.sh", Path("keys") / "test.key", Path(tool).resolve(), cwd=temp)
        check(result.returncode == 0 and (by_hand_init / plan["archive"]).is_file(), "sign.sh signs the plugin with its init library part too: " + result.stdout + result.stderr)

        # The maintainers' writer: nodes a list, and no assets, dependencies or item signatures (but a license and source).
        def writer_made(m):
            for field in ("assets", "dependencies"):
                del m[field]
            del m["items"][0]["signatures"]
        data = library_of(manifest=writer_made, nodes_list=True)
        release(change=with_init(data=data))
        candidate, result = verify()
        check(result.returncode == 0, "an init library as the maintainers' writer makes it (nodes a list, no assets, dependencies or item signatures) verifies: " + result.stderr)
        result = run(sys.executable, "-I", SCRIPT, "sign", "--candidate", candidate, "--key", temp / "keys" / "test.key", "--oscairn-sign", tool)
        recorded_writer = temp / "packages-writer"
        shutil.copytree(packages, recorded_writer)
        check(result.returncode == 0, "and signs: " + result.stdout + result.stderr)
        result = run(sys.executable, "-I", SCRIPT, "record", "--candidate", candidate, "--oscairn-sign", tool, "--packages", recorded_writer)
        r = json.loads((recorded_writer / "packages" / "org.oscairn.arpeggiator" / "0.1.5.json").read_bytes()) if result.returncode == 0 else {}
        check(result.returncode == 0 and r.get("license") == "MIT" and r.get("source") == source_now, "and records, with the license and the source: " + result.stderr + json.dumps(r))

        release()
        candidate, result = verify()
        calls.unlink(missing_ok=True)
        result = run(sys.executable, "-I", SCRIPT, "plugin-check", "--candidate", candidate, "--platform", "macos-arm64", "--plugin-check", stub)
        argv = json.loads(calls.read_text().splitlines()[0]) if calls.exists() else []
        script = (candidate / "sign.sh").read_text()
        check(result.returncode == 0 and "--library" not in argv and "--sound" not in argv and "initPart" not in json.loads((candidate / "plan.json").read_bytes())
              and "init" not in script.replace("# ", ""), "a release without init is unchanged: neither is passed, nothing is planned for it: " + json.dumps(argv))

        # A version removed.json lists is never imported again.
        release()
        (packages / "removed.json").write_text(json.dumps({"format": "oscairn.repository-removals", "version": 1, "versions": [
            {"id": "org.oscairn.arpeggiator", "version": "0.1.5", "reason": "test", "date": "2026-11-17"}]}))
        _, result = verify()
        check(result.returncode == 1 and "org.oscairn.arpeggiator 0.1.5 was removed (removed.json)" in result.stderr, "a removed id and version is refused: " + result.stderr.strip()[-300:])
        (packages / "removed.json").unlink()
        release()

        # A first release of a new package id: only when asked for, and only for an id with no release here.
        def new_id(m):
            m["package"]["id"] = "org.oscairn.brandnew"
        release(change=new_id)
        before = tree(packages)
        candidate, result = verify()
        check(result.returncode == 1 and "no release of org.oscairn.brandnew here yet" in result.stderr and "--first-release" in result.stderr
              and not (candidate / "plan.json").exists() and tree(packages) == before, "a new id without the flag is refused, naming it: " + result.stderr.strip()[-300:])
        candidate, result = verify("--first-release")
        first_plan = json.loads((candidate / "plan.json").read_bytes()) if result.returncode == 0 else {}
        shown = (candidate / "first-release.txt").read_text() if (candidate / "first-release.txt").exists() else ""
        check(result.returncode == 0 and first_plan.get("firstRelease") is True and first_plan.get("publisher") == "org.oscairn" and first_plan.get("tags") == []
              and "license: MIT" in shown and "source: https://github.com/oscairn/arpeggiator v0.1.5 (" + revision + ")" in shown and "license: MIT" in result.stdout
              and tree(packages) == before, "a new id with the flag is accepted, and its license and source are shown: " + result.stdout + result.stderr)
        result = run(sys.executable, "-I", SCRIPT, "sign", "--candidate", candidate, "--key", temp / "keys" / "test.key", "--oscairn-sign", tool)
        first_packages = temp / "packages-first"
        shutil.copytree(packages, first_packages)
        result = run(sys.executable, "-I", SCRIPT, "record", "--candidate", candidate, "--oscairn-sign", tool, "--packages", first_packages)
        r = json.loads((first_packages / "packages" / "org.oscairn.brandnew" / "0.1.5.json").read_bytes()) if result.returncode == 0 else {}
        check(result.returncode == 0 and r.get("publisher") == "org.oscairn" and r.get("license") == "MIT", "and it signs and records, for Oscairn's publisher: " + result.stdout + result.stderr)
        release()
        _, result = verify("--first-release")
        check(result.returncode == 1 and "org.oscairn.arpeggiator has a release here already" in result.stderr, "the flag on an id that has a release is refused: " + result.stderr.strip()[-300:])
        (packages / "removed.json").write_text(json.dumps({"format": "oscairn.repository-removals", "version": 1, "versions": [
            {"id": "org.oscairn.brandnew", "version": "0.9.0", "reason": "test", "date": "2026-11-17"}]}))
        release(change=new_id)
        _, result = verify()
        check(result.returncode == 1 and "no release of org.oscairn.brandnew here yet" in result.stderr, "a removed id without --first-release is refused: " + result.stderr.strip()[-300:])
        _, result = verify("--first-release")
        check(result.returncode == 0, "a removed id with --first-release at a new version (not in removed.json) is allowed: " + result.stderr.strip()[-300:])
        (packages / "removed.json").write_text(json.dumps({"format": "oscairn.repository-removals", "version": 1, "versions": [
            {"id": "org.oscairn.brandnew", "version": "0.1.5", "reason": "test", "date": "2026-11-17"}]}))
        _, result = verify("--first-release")
        check(result.returncode == 1 and "org.oscairn.brandnew 0.1.5 was removed (removed.json)" in result.stderr, "a removed exact version is refused even with --first-release: " + result.stderr.strip()[-300:])
        (packages / "removed.json").unlink()
        release()

        # Refusals: each condition, with its message, and nothing written by verify.
        def refused(case, wanted, **options):
            before = tree(packages)
            change = options.pop("change", None)
            release(change=change or with_init(**options))
            candidate, result = verify()
            check(result.returncode == 1 and wanted in result.stderr and not (candidate / "plan.json").exists() and not (candidate / "sign.sh").exists() and tree(packages) == before,
                  f"{case} is refused, with nothing planned or written: " + result.stderr.strip()[-400:])

        refused("a tampered init library", "init library) is not the size and SHA-256 the manifest gives", sha="1" * 64)
        refused("an init library that is not an archive", "is not a library archive", data=b"not an archive")
        refused("an init file named as the manifest", "is also another file of the release", file="oscairn-release.json")
        # (a) the id
        record_of("org.oscairn.sample-content", "1.0.0")
        refused("another library's id (not <plugin>.init)", "a release may pack only its own init library, org.oscairn.arpeggiator.init",
                data=library_of(library_id="org.oscairn.sample-content"), needs=(("org.oscairn.sample-content", "1.0.0"),))
        refused("a library under the plugin's id but one more part", "a release may pack only its own init library", data=library_of(library_id=init_id + ".extra"))
        refused("an init library under another plugin's id", "a release may pack only its own init library", data=library_of(library_id="org.oscairn.sampler.init"))
        # (b) a brand-new plugin
        refused("an init library with a brand-new plugin (no --first-release)", "no release of org.oscairn.brandnew here yet: a first release of a new package id is imported only when asked for (--first-release",
                change=lambda m: (with_init(data=library_of(library_id="org.oscairn.brandnew.init"), needs=(("org.oscairn.brandnew.init", "0.1.5"),))(m),
                                  m["package"].update(id="org.oscairn.brandnew")))
        # (d) the license and source
        refused("an init library under another license than the plugin's", "library.json's license is \"GPL-3.0-or-later\", not MIT", data=library_of(license_="GPL-3.0-or-later"))
        refused("an init library whose stated license is not the archive's", "library.json's license is \"MIT\", not CC0-1.0", license_="CC0-1.0")
        release(change=with_init(data=library_of(license_="CC0-1.0"), license_="CC0-1.0"))
        candidate, result = verify()
        check(result.returncode == 0 and json.loads((candidate / "plan.json").read_bytes())["initPart"]["license"] == "CC0-1.0"
              and f"--part-license library:{init_id} CC0-1.0" in (candidate / "sign.sh").read_text(),
              "init.library.license sets --part-license on the init library part: " + result.stdout + result.stderr)
        refused("an init library with no license", "library.json's license is null, not MIT", data=library_of(manifest=lambda m: m.pop("license")))
        refused("an init library with no source", "library.json's source is null", data=library_of(manifest=lambda m: m.pop("source")))
        refused("an init library with a LicenseRef- license and no text under Licenses/", "names a LicenseRef- and the archive has no text under Licenses/",
                data=library_of(license_="LicenseRef-X", text=False), license_="LicenseRef-X")
        refused("an init library whose source is not the plugin's", "library.json's source is", data=library_of(source={"url": "https://github.com/oscairn/arpeggiator", "revision": "2" * 40}))
        # (e) the contents
        refused("an entry that climbs out", "climbs out", data=library_of(extra={"Samples/../../evil": b"x"}))
        refused("an absolute entry", "is absolute", data=library_of(extra={"/etc/evil": b"x"}))
        refused("an entry with a backslash", "uses a backslash", data=library_of(extra={"Samples\\evil": b"x"}))
        refused("a hidden entry", "is hidden", data=library_of(extra={"Licenses/.hidden": b"x"}))
        refused("a symbolic link", "is a symbolic link", data=library_of(extra={"Licenses/link": b"/etc/passwd"}, symlink="Licenses/link"))
        refused("an executable file", "nothing executable goes in an init library", data=library_of(extra={"Licenses/run": b"text"}, executable="Licenses/run"))
        refused("an executable's bytes", "is an executable file", data=library_of(extra={"Samples/x.osp": b"\x7fELF" + bytes(60)}))
        refused("a plugin build inside", "is outside Sounds/, Samples/", data=library_of(extra={"Plugins/clap/x@1/linux-arm64/x.clap": b"x"}))
        refused("a manifest listing plugins", "lists plugins or an asset library", data=library_of(manifest=lambda m: m.update(plugins=[{"format": "clap", "id": "x", "version": "1", "name": "x", "builds": []}])))
        refused("assets outside the folders", "is outside Sounds/", data=library_of(extra={"Assets/abc/big.wav": b"x"}))
        # Items/<type-id>/ is allowed inside an init library (batch-1221c contract).
        release(change=with_init(data=library_of(extra={
            "Items/org.oscairn.sample-types.sample/s.osp": b"sample",
            "Items/org.oscairn.sample-types.waveform/w.owf": b"wave",
        })))
        _, result = verify()
        check(result.returncode == 0, "an init library carrying Items/<type-id>/ samples and waveforms verifies: " + result.stdout + result.stderr)
        refused("a second library.json (a second library id)", "is not a library archive: it has an entry twice",
                data=library_of(second_manifest={"format": "oscairn.library", "version": 3, "id": "org.evil.other", "name": "x", "kind": "library", "items": [], "plugins": [], "files": {}}))
        refused("entries that differ only in case", "differ only in case", data=library_of(extra={"Licenses/A": b"1", "Licenses/a": b"2"}))
        refused("more than 8 MiB of content", "over the 8388608 an init library may hold", data=library_of(extra={"Samples/big.osp": bytes(9 << 20)}))
        refused("a declared size over 8 MiB", "init.library.size 9000000 is over the 8388608 bytes", size=9000000)
        refused("a file not as library.json lists it", "is not the SHA-256 library.json lists", data=library_of(manifest=lambda m: m["files"].update({"Licenses/LICENSE": "0" * 64})))
        refused("a Sound that is not the one init.sound names", "library.json's items are not exactly the one Sound other", sound="other")
        refused("a Sound saved with another version of the plugin", "was saved with org.oscairn.arpeggiator 0.1.3, and this release's is 0.1.4", data=library_of(plays=(("org.oscairn.arpeggiator", "0.1.3"),)))
        refused("a Sound playing another plugin", "plays org.oscairn.other, which this release does not have", data=library_of(plays=(("org.oscairn.arpeggiator", "0.1.4"), ("org.oscairn.other", "1"))))
        refused("a Sound with no plugin", "plays none of this release's plugins", data=library_of(plays=()))
        # (g) another missing package is still refused
        release(change=with_init(needs=((init_id, "0.1.5"), ("org.oscairn.nothing", "1.0.0"))))
        _, result = verify()
        check(result.returncode == 1 and "needs the package org.oscairn.nothing 1.0.0 or later" in result.stderr, "another missing package is still refused: " + result.stderr)
        shutil.rmtree(packages / "packages" / init_id)

        # A library-only release (kind library): type manifests and nothing else, no plugin and no build.
        lib_id = "org.oscairn.test-types"
        host = temp / "git" / "oscairn" / "oscairn"
        host.mkdir(parents=True)
        for command in (["init", "-q"], ["-c", "user.name=t", "-c", "user.email=t@example.com", "commit", "-q", "--allow-empty", "-m", "release"],
                        *(["-c", "user.name=t", "-c", "user.email=t@example.com", "tag", "-a", "-m", t, t] for t in (f"{lib_id}-v1.0.0", f"{lib_id}-v1.0.1"))):
            assert run("git", "-C", host, *command).returncode == 0
        host_revision = run("git", "-C", host, "rev-parse", "HEAD").stdout.strip()
        tree = temp / "lib-tree" / "Types" / lib_id
        tree.mkdir(parents=True)
        (tree / "sample.json").write_text('{"format": "oscairn.type", "version": 1, "id": "org.oscairn.test-types.sample", "name": "Sample", "plural": "Samples", "recognize": {"extensions": [".osp"]}, "storage": "content", "folder": "Samples", "identity": "content", "handler": "sample", "fields": []}')
        (tree / "waveform.json").write_text('{"format": "oscairn.type", "version": 1, "id": "org.oscairn.test-types.waveform", "name": "Waveform", "plural": "Waveforms", "recognize": {"extensions": [".owf"]}, "storage": "content", "folder": "Waveforms", "identity": "content", "handler": "waveform", "fields": []}')
        (temp / "MIT.txt").write_text("MIT License\n\nPermission is hereby granted.\n")
        lib_source = {"url": "https://github.com/oscairn/oscairn", "revision": host_revision}

        def library_release(version="1.0.0", change=lambda m: None, license_text=None, extra_file=None):
            made = temp / f"lib-release-{next(cases)}"
            license_file = temp / "MIT.txt"
            if license_text is not None:
                license_file = temp / "lib-license" / "MIT.txt"
                license_file.parent.mkdir(exist_ok=True)
                license_file.write_text(license_text)
            if extra_file:
                (temp / "lib-tree" / extra_file[0]).parent.mkdir(parents=True, exist_ok=True)
                (temp / "lib-tree" / extra_file[0]).write_text(extra_file[1])
            made_run = run(sys.executable, "-I", HERE / "make-library-release.py", "--tree", temp / "lib-tree", "--id", lib_id, "--version", version,
                           "--name", "Sample types", "--summary", "The sample and waveform item types, for samplers and sample content", "--license", "MIT",
                           "--license-file", license_file, "--source-url", lib_source["url"], "--tag", f"{lib_id}-v{version}", "--revision", host_revision,
                           "--tag-name", "types", "--out", made)
            if extra_file:
                (temp / "lib-tree" / extra_file[0]).unlink()
            assert made_run.returncode == 0 or extra_file, made_run.stderr
            if made_run.returncode != 0:
                return made_run
            manifest = json.loads((made / "oscairn-release.json").read_bytes())
            change(manifest)
            (made / "oscairn-release.json").write_text(json.dumps(manifest))
            for f in served.iterdir():
                f.unlink()
            for f in made.iterdir():
                shutil.copy(f, served)
            return made_run

        def library_verify(*extra, where=None):
            candidate = temp / f"candidate-{next(cases)}"
            result = run(sys.executable, "-I", SCRIPT, "verify", "--from", base, "--git-base", temp / "git", "--out", candidate, "--packages", where or packages, *extra)
            return candidate, result

        library_release()
        candidate, result = library_verify()
        check(result.returncode == 1 and f"no release of {lib_id} here yet" in result.stderr and "--first-release" in result.stderr and not (candidate / "plan.json").exists(),
              "a library of a new id without the flag is refused, naming it: " + result.stderr.strip()[-300:])
        candidate, result = library_verify("--first-release")
        shown = (candidate / "first-release.txt").read_text() if (candidate / "first-release.txt").exists() else ""
        check((candidate / "state-matrix.json").read_text() == "[]", "a library-only release has an empty state matrix, so no state-check job starts")
        check(result.returncode == 0 and json.loads((candidate / "matrix.json").read_bytes()) == [] and "license: MIT" in shown
              and f"source: https://github.com/oscairn/oscairn {lib_id}-v1.0.0 ({host_revision})" in shown, "with the flag a library verifies, with nothing to play, its license and source shown: " + result.stdout + result.stderr)
        by_hand_lib = temp / "by-hand-library"
        shutil.copytree(candidate, by_hand_lib)
        result = run(sys.executable, "-I", SCRIPT, "sign", "--candidate", candidate, "--key", temp / "keys" / "test.key", "--oscairn-sign", tool)
        check(result.returncode == 0, "and signs, with oscairn-sign library-package: " + result.stdout + result.stderr)
        lib_packages = temp / "packages-library"
        shutil.copytree(packages, lib_packages)
        result = run(sys.executable, "-I", SCRIPT, "record", "--candidate", candidate, "--oscairn-sign", tool, "--packages", lib_packages)
        made = lib_packages / "packages" / lib_id
        archive = made / "1.0.0.olib"
        want = {"format": "oscairn.repository-release", "version": 1, "id": lib_id, "release": "1.0.0", "publisher": "org.oscairn",
                "summary": "The sample and waveform item types, for samplers and sample content", "license": "MIT", "tags": ["types"], "channel": "stable",
                "platforms": [], "source": lib_source}
        got = json.loads((made / "1.0.0.json").read_bytes()) if result.returncode == 0 else {}
        archive_part = got.pop("archive", None)
        yanked = got.pop("yanked", 0)
        check(result.returncode == 0 and got == want and yanked is None and archive_part == {"path": "1.0.0.olib", "sha256": hashlib.sha256(archive.read_bytes()).hexdigest(), "size": archive.stat().st_size},
              "and records what the by-hand recipe gives (kind library, tags types, platforms [], no items or code), with the source added: " + result.stdout + result.stderr + json.dumps(got))
        result = run(tool, "verify", archive)
        check(result.returncode == 0 and f"archive {lib_id} {test_id}" in result.stdout and "build " not in result.stdout, "the .olib verifies, signed by the test key, with no build: " + result.stdout + result.stderr)
        with zipfile.ZipFile(archive) as z:
            lib_manifest = json.loads(z.read("library.json"))
            lib_part = next(p for p in lib_manifest["parts"] if p["kind"] == "library")
            lib_listing = json.loads(z.read(f"blobs/{lib_part['listing']['sha256'][:2]}/{lib_part['listing']['sha256']}"))
            lib_files = sorted(f["path"] for f in lib_listing["files"])
        check(lib_manifest.get("format") == "oscairn.package" and lib_manifest.get("release") == "1.0.0"
              and lib_files == [f"Types/{lib_id}/sample.json", f"Types/{lib_id}/waveform.json"],
              "the format 4 archive holds the two types in its library part: " + str(lib_files))
        checked = temp / "checked-library"
        (checked / "packages" / lib_id).mkdir(parents=True)
        shutil.copytree(packages / "publishers", checked / "publishers")
        shutil.copy(REPO / "repository-config.json", checked)
        shutil.copy(REPO / "revoked.json", checked)
        for f in ("1.0.0.json", "1.0.0.olib"):
            shutil.copy(made / f, checked / "packages" / lib_id)
        result = run(sys.executable, "-I", HERE / "build-index.py", "--check", "--oscairn-sign", tool, "--repo", checked,
                     "--cache", temp / "cache-library", "--out", temp / "site-library", "--serial", "0")
        check(result.returncode == 0, "build-index.py --check passes it: " + result.stdout + result.stderr)
        result = run("sh", by_hand_lib / "sign.sh", Path("keys") / "test.key", Path(tool).resolve(), cwd=temp)
        check(result.returncode == 0 and (by_hand_lib / "out" / f"{lib_id}-1.0.0.olib").is_file(), "sign.sh signs it too: " + result.stdout + result.stderr)

        def lib_refused(case, wanted, *extra, where=None, **options):
            made_run = library_release(**options)
            if made_run.returncode != 0:  # the maker itself refuses (an unknown file in the tree)
                check(wanted in made_run.stderr, f"{case} is refused by the maker: " + made_run.stderr.strip()[-200:])
                return
            candidate, result = library_verify(*extra, where=where)
            check(result.returncode == 1 and wanted in result.stderr and not (candidate / "plan.json").exists(), f"{case} is refused: " + result.stderr.strip()[-300:])

        lib_refused("a wrong digest", "is not the size and SHA-256 the manifest gives", "--first-release", change=lambda m: m["files"][0].update(sha256="0" * 64))
        lib_refused("a missing license", "has no `license`", "--first-release", change=lambda m: m.pop("license"))
        lib_refused("a missing license file list", "has no `licenseFiles`", "--first-release", change=lambda m: m.pop("licenseFiles"))
        lib_refused("builds present", "has `builds`, which the schema does not allow", "--first-release", change=lambda m: m.update(builds=[]))
        lib_refused("a plugin present", "has `plugins`, which the schema does not allow", "--first-release", change=lambda m: m.update(plugins=[]))
        lib_refused("a file outside Types/<id>/", f"is not under Types/{lib_id}/", "--first-release",
                    change=lambda m: m["files"][0].update(path="Types/org.other.types/sample.json"))
        lib_refused("a file that is not under Types/", "does not match", "--first-release", change=lambda m: m["files"][0].update(path="Samples/x.json"))
        lib_refused("an unknown file in the tree", "is not a type manifest under Types/", "--first-release", extra_file=("Samples/x.osp", "x"))
        lib_refused("a source that is not a library repository", "is not one of Oscairn's library repositories", "--first-release",
                    change=lambda m: m["source"].update(url="https://github.com/oscairn/dexed"))
        lib_refused("a tag that is not the revision", "not source.revision", "--first-release", change=lambda m: m["source"].update(revision="1" * 40))
        lib_refused("the flag on an id that has a release", f"{lib_id} has a release here already", "--first-release", where=lib_packages)
        # A plugin release still may not come from the host repository.
        release(change=lambda m: m["source"].update(url="https://github.com/oscairn/oscairn"))
        _, result = verify()
        check(result.returncode == 1 and "is not one of Oscairn's plugin repositories" in result.stderr, "a plugin release from the host repository is still refused: " + result.stderr.strip()[-200:])
        # The next version: no flag, the license against the last release's.
        library_release("1.0.1")
        candidate, result = library_verify(where=lib_packages)
        check(result.returncode == 0 and not (candidate / "first-release.txt").exists(), "a later version needs no flag, and shows no first-release text: " + result.stderr)
        library_release("1.0.1", license_text="MIT License\n\nAnd one more condition.\n")
        _, result = library_verify(where=lib_packages)
        check(result.returncode == 1 and "license file MIT.txt changed" in result.stderr, "a changed license file is refused against the last release: " + result.stderr.strip()[-200:])
        # removed.json: without --first-release refused, with --first-release allowed at a new version, refused at exact removed version.
        library_release()
        (packages / "removed.json").write_text(json.dumps({"format": "oscairn.repository-removals", "version": 1, "versions": [
            {"id": lib_id, "version": "0.9.0", "reason": "test", "date": "2026-11-17"}]}))
        _, result = library_verify()
        check(result.returncode == 1 and f"no release of {lib_id} here yet" in result.stderr, "a removed library id without --first-release is refused: " + result.stderr.strip()[-200:])
        _, result = library_verify("--first-release")
        check(result.returncode == 0, "a removed library id with --first-release at a new version is allowed: " + result.stderr.strip()[-200:])
        (packages / "removed.json").write_text(json.dumps({"format": "oscairn.repository-removals", "version": 1, "versions": [
            {"id": lib_id, "version": "1.0.0", "reason": "test", "date": "2026-11-17"}]}))
        _, result = library_verify("--first-release")
        check(result.returncode == 1 and f"{lib_id} 1.0.0 was removed (removed.json)" in result.stderr, "a removed library exact version is refused even with --first-release: " + result.stderr.strip()[-200:])
        (packages / "removed.json").unlink()
        # A model package (RFC 0052, "Model packages"; kind models): its own package from the plugin's repository, with its own tag
        # prefix and one manifest per release, a library part of items of a type the plugin's package declares, no build and no
        # plugin-check, and the plugin's package named in modelsFor, never in dependencies.
        for t in ("models-v1.0.0", "models-v1.0.1"):
            assert run("git", "-C", fork, "-c", "user.name=t", "-c", "user.email=t@example.com", "tag", "-a", "-m", t, t).returncode == 0
        model_id, arp_types = "org.oscairn.arpeggiator.phrases", temp / "arp-types"
        pattern_type = {"format": "oscairn.type", "version": 1, "id": "org.oscairn.arpeggiator.pattern", "name": "Pattern", "plural": "Patterns",
                        "recognize": {"folder": ".opattern", "document": "pattern.json", "format": "org.oscairn.arpeggiator.pattern"},
                        "storage": "managed", "folder": "Patterns", "identity": "id", "fields": []}
        (arp_types / "Types" / "org.oscairn.arpeggiator").mkdir(parents=True)
        (arp_types / "Types" / "org.oscairn.arpeggiator" / "pattern.json").write_text(json.dumps(pattern_type))
        # The plugin's package, 0.1.6 from the same repository, declaring the type in a required library part.
        declaring = temp / "packages-models"
        shutil.copytree(packages, declaring)
        arp_dir = declaring / "packages" / "org.oscairn.arpeggiator"
        arp_build = temp / "arp-0.1.6.clap"
        arp_build.write_bytes(bundle)
        assert run(tool, "build", temp / "keys" / "test.key", "clap", "org.oscairn.arpeggiator@0.1.6", "0.1.6", "macos-arm64", arp_build).returncode == 0
        out = run(tool, "package", "--key", temp / "keys" / "test.key", "--id", "org.oscairn.arpeggiator", "--name", "Oscairn Arpeggiator", "--release", "0.1.6",
                  "--license", "MIT", "--license-file", prev_lic, "--source", "https://github.com/oscairn/arpeggiator", revision,
                  "--plugin", "org.oscairn.arpeggiator@0.1.6", "Oscairn Arpeggiator", "--build", f"macos-arm64={arp_build}",
                  "--library", "org.oscairn.arpeggiator.types", "0.1.6", "Arpeggiator types", arp_types, arp_dir / "0.1.6.olib")
        assert out.returncode == 0, out.stderr
        arp_data = (arp_dir / "0.1.6.olib").read_bytes()
        (arp_dir / "0.1.6.json").write_text(json.dumps({
            "format": "oscairn.repository-release", "version": 1, "id": "org.oscairn.arpeggiator", "release": "0.1.6", "publisher": "org.oscairn",
            "summary": "Oscairn's MIDI arpeggiator.", "license": "MIT", "tags": ["note-effect"], "channel": "stable", "platforms": ["macos-arm64"],
            "source": {"url": "https://github.com/oscairn/arpeggiator", "revision": revision},
            "archive": {"path": "0.1.6.olib", "sha256": hashlib.sha256(arp_data).hexdigest(), "size": len(arp_data)}, "yanked": None}))
        pattern_doc = lambda **over: json.dumps({"format": "org.oscairn.arpeggiator.pattern", "version": 1,
                                                 "info": {"id": "up-1", "name": "Up", "tags": []}, "steps": [0, 4, 7], **over}).encode()
        sample = "Items/org.oscairn.sample-types.sample/" + "a1" * 32 + ".osp"
        model_items = {"Patterns/Up.opattern/pattern.json": pattern_doc(), "Patterns/Up.opattern/groove.bin": b"groove",
                       sample: b"sample", "Items/org.oscairn.sample-types.waveform/" + "0f" * 32 + ".owf": b"waveform"}
        # The published package that declares the sample and waveform types.
        shutil.copytree(REPO / "packages" / "org.oscairn.sample-types", declaring / "packages" / "org.oscairn.sample-types", dirs_exist_ok=True)

        def zip_of(entries, symlink=None, executable=None):
            buf = io.BytesIO()
            with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
                for name, data in entries.items():
                    info = zipfile.ZipInfo(name)
                    info.create_system = 3
                    info.external_attr = (0o120777 if name == symlink else 0o100755 if name == executable else 0o100644) << 16
                    z.writestr(info, data)
            return buf.getvalue()

        # A content library release (kind library with `library` zip instead of `files`), e.g. oscairn/factory-library.
        factory_repo = temp / "git" / "oscairn" / "factory-library"
        factory_repo.mkdir(parents=True)
        assert run("git", "init", "-q", factory_repo).returncode == 0
        (factory_repo / "README.md").write_text("factory\n")
        assert run("git", "-C", factory_repo, "add", "README.md").returncode == 0
        assert run("git", "-C", factory_repo, "-c", "user.name=t", "-c", "user.email=t@example.com", "commit", "-q", "-m", "init").returncode == 0
        factory_rev = run("git", "-C", factory_repo, "rev-parse", "HEAD").stdout.strip()
        assert run("git", "-C", factory_repo, "-c", "user.name=t", "-c", "user.email=t@example.com", "tag", "-a", "-m", "v0.1.0", "v0.1.0").returncode == 0
        factory_entries = {"Sounds/Lead.osound/sound.json": json.dumps({"format": "oscairn.sound", "version": 1, "info": {"id": "s1", "name": "Lead", "tags": []}}).encode()}

        def content_lib_release(entries=factory_entries, change=lambda m: None):
            for f in served.iterdir():
                f.unlink()
            data = zip_of(entries)
            (served / "factory.zip").write_bytes(data)
            with tarfile.open(served / "licenses.tar.gz", "w:gz") as tar:
                info = tarfile.TarInfo("licenses/LICENSE")
                info.size = len(licenses["oscairn-arpeggiator-LICENSE"])
                tar.addfile(info, io.BytesIO(licenses["oscairn-arpeggiator-LICENSE"]))
            m = {"format": "oscairn.library-release", "version": 1, "kind": "library",
                 "package": {"id": "org.oscairn.factory-library", "version": "0.1.0", "name": "Oscairn Factory Library", "summary": "Starter Sounds."},
                 "tags": ["library"], "library": {"file": "factory.zip", "sha256": hashlib.sha256(data).hexdigest(), "size": len(data)},
                 "source": {"url": "https://github.com/oscairn/factory-library", "revision": factory_rev, "tag": "v0.1.0"},
                 "license": "MIT", "licenseFiles": [{"file": "licenses/LICENSE", "sha256": hashlib.sha256(licenses["oscairn-arpeggiator-LICENSE"]).hexdigest()}]}
            change(m)
            (served / "oscairn-release.json").write_text(json.dumps(m))

        content_lib_release()
        candidate, result = library_verify("--first-release")
        check(result.returncode == 0 and json.loads((candidate / "plan.json").read_bytes()).get("files") == ["Sounds/Lead.osound/sound.json"],
              "a content library release (kind library with library zip) from oscairn/factory-library verifies: " + result.stdout + result.stderr)
        result = run(sys.executable, "-I", SCRIPT, "sign", "--candidate", candidate, "--key", temp / "keys" / "test.key", "--oscairn-sign", tool)
        check(result.returncode == 0, "content library signs: " + result.stdout + result.stderr)
        content_pkgs = temp / "packages-content-lib"
        shutil.copytree(packages, content_pkgs)
        result = run(sys.executable, "-I", SCRIPT, "record", "--candidate", candidate, "--oscairn-sign", tool, "--packages", content_pkgs)
        check(result.returncode == 0 and (content_pkgs / "packages" / "org.oscairn.factory-library" / "0.1.0.json").is_file(),
              "content library records: " + result.stdout + result.stderr)
        content_lib_release(change=lambda m: m.pop("library"))
        _, result = library_verify("--first-release")
        check(result.returncode == 1 and "must have either `files` or `library`" in result.stderr,
              "library release with neither files nor library is refused: " + result.stderr.strip()[-200:])
        content_lib_release(change=lambda m: m.update(files=[{"file": "a.json", "path": "Types/org.oscairn.factory-library/a.json", "sha256": "0" * 64, "size": 2}]))
        _, result = library_verify("--first-release")
        check(result.returncode == 1 and "must have either `files` or `library`" in result.stderr,
              "library release with both files and library is refused: " + result.stderr.strip()[-200:])
        content_lib_release(entries={**factory_entries, "Plugins/evil.clap": b"nope"})
        _, result = library_verify("--first-release")
        check(result.returncode == 1 and "under Plugins/" in result.stderr,
              "content library zip with Plugins/ is refused: " + result.stderr.strip()[-200:])

        def model_release(version="1.0.0", entries=model_items, change=lambda m: None, **zip_options):
            for f in served.iterdir():
                f.unlink()
            data = zip_of(entries, **zip_options)
            (served / "phrases.zip").write_bytes(data)
            with tarfile.open(served / "licenses.tar.gz", "w:gz") as tar:
                info = tarfile.TarInfo("licenses/LICENSE")
                info.size = len(licenses["oscairn-arpeggiator-LICENSE"])
                tar.addfile(info, io.BytesIO(licenses["oscairn-arpeggiator-LICENSE"]))
            m = {"format": "oscairn.model-release", "version": 1, "kind": "models",
                 "package": {"id": model_id, "version": version, "name": "Arpeggiator phrases", "summary": "Phrases for Oscairn Arpeggiator"},
                 "tags": ["models"], "modelsFor": {"id": "org.oscairn.arpeggiator", "version": "0.1.6"},
                 "library": {"file": "phrases.zip", "sha256": hashlib.sha256(data).hexdigest(), "size": len(data)},
                 "source": {"url": "https://github.com/oscairn/arpeggiator", "revision": revision, "tag": f"models-v{version}"},
                 "license": "MIT", "licenseFiles": [{"file": "licenses/LICENSE", "sha256": hashlib.sha256(licenses["oscairn-arpeggiator-LICENSE"]).hexdigest()}]}
            change(m)
            (served / "oscairn-release.json").write_text(json.dumps(m))

        def model_verify(*extra, where=declaring):
            candidate = temp / f"candidate-{next(cases)}"
            return candidate, run(sys.executable, "-I", SCRIPT, "verify", "--from", base, "--git-base", temp / "git", "--out", candidate, "--packages", where, *extra)

        model_release()
        candidate, result = model_verify("--first-release")
        model_plan = json.loads((candidate / "plan.json").read_bytes()) if result.returncode == 0 else {}
        check(result.returncode == 0 and model_plan.get("kind") == "library" and model_plan.get("modelsFor") == {"id": "org.oscairn.arpeggiator", "version": "0.1.6"}
              and model_plan.get("packageDependencies") == [] and model_plan.get("files") == sorted(model_items)
              and json.loads((candidate / "matrix.json").read_bytes()) == [] and (candidate / "state-matrix.json").read_text() == "[]"
              and (candidate / "tree" / "Patterns" / "Up.opattern" / "pattern.json").read_bytes() == model_items["Patterns/Up.opattern/pattern.json"],
              "a model package of a type the plugin's package here declares verifies, with nothing to play and modelsFor in the plan: " + result.stdout + result.stderr)
        sign_sh = (candidate / "sign.sh").read_text() if result.returncode == 0 else ""
        check("library-package" in sign_sh and "--models-for org.oscairn.arpeggiator@0.1.6" in sign_sh and "--package-dependency" not in sign_sh,
              "sign.sh packs it with oscairn-sign library-package --models-for, no dependency: " + sign_sh[-300:])
        result = run(sys.executable, "-I", SCRIPT, "compare", "--candidate", candidate, "--rederived", model_verify("--first-release")[0])
        check(result.returncode == 0, "verify makes the same candidate of it again, as the sign job compares: " + result.stdout + result.stderr)
        result = run(sys.executable, "-I", SCRIPT, "sign", "--candidate", candidate, "--key", temp / "keys" / "test.key", "--oscairn-sign", tool)
        check(result.returncode == 0, "it signs: " + result.stdout + result.stderr)
        result = run(sys.executable, "-I", SCRIPT, "record", "--candidate", candidate, "--oscairn-sign", tool, "--packages", declaring)
        model_dir = declaring / "packages" / model_id
        check(result.returncode == 0 and (model_dir / "1.0.0.json").is_file(), "and records: " + result.stdout + result.stderr)
        model_record = json.loads((model_dir / "1.0.0.json").read_bytes()) if result.returncode == 0 else {}
        check(model_record.get("platforms") == [] and "dependencies" not in model_record and model_record.get("source") == {"url": "https://github.com/oscairn/arpeggiator", "revision": revision},
              "the record has no platform and no dependency, and the plugin's repository as its source: " + json.dumps(model_record))
        result = run(tool, "verify", model_dir / "1.0.0.olib")
        check(result.returncode == 0 and f"archive {model_id} {test_id}" in result.stdout and "build " not in result.stdout,
              "the model package's .olib verifies, signed, with no build: " + result.stdout + result.stderr)
        with zipfile.ZipFile(model_dir / "1.0.0.olib") as z:
            model_manifest = json.loads(z.read("library.json"))
        check(model_manifest.get("modelsFor") == {"id": "org.oscairn.arpeggiator", "version": "0.1.6"} and "dependencies" not in model_manifest
              and [p["kind"] for p in model_manifest["parts"]] == ["library", "licenses"], "its manifest names modelsFor and no dependency: " + json.dumps(model_manifest)[:400])
        # build-index.py takes both packages of the one repository, and the index names the model package's modelsFor.
        both = temp / "checked-models"
        shutil.copytree(declaring / "publishers", both / "publishers")
        shutil.copy(REPO / "repository-config.json", both)
        shutil.copy(REPO / "revoked.json", both)
        for pid, version in (("org.oscairn.arpeggiator", "0.1.6"), (model_id, "1.0.0")):
            (both / "packages" / pid).mkdir(parents=True)
            for suffix in (".json", ".olib"):
                shutil.copy(declaring / "packages" / pid / (version + suffix), both / "packages" / pid)
        result = run(sys.executable, "-I", HERE / "build-index.py", "--check", "--oscairn-sign", tool, "--repo", both,
                     "--cache", temp / "cache-models", "--out", temp / "site-models", "--serial", "0")
        check(result.returncode == 0, "build-index.py --check passes the plugin's package and its model package from one repository: " + result.stdout + result.stderr)
        indexes = sorted((temp / "site-models" / "index").glob("*.json.gz"))
        index = json.loads(gzip.decompress(indexes[0].read_bytes())) if indexes else {"packages": []}
        versions = {p["id"]: p["versions"][0] for p in index["packages"]}
        check(versions.get(model_id, {}).get("modelsFor") == {"id": "org.oscairn.arpeggiator", "version": "0.1.6"}
              and "modelsFor" not in versions.get("org.oscairn.arpeggiator", {}) and "packages" not in versions.get(model_id, {}).get("requires", {}),
              "the index names the model package's modelsFor, not as a requirement, and the plugin's package has none: " + json.dumps(versions)[:600])
        # The next release needs no flag, and is compared with the last one's license.
        model_release("1.0.1")
        _, result = model_verify()
        check(result.returncode == 0, "the model package's next release verifies against its last: " + result.stdout + result.stderr)

        def model_refused(case, wanted, *extra, where=declaring, **options):
            model_release(**options)
            candidate, result = model_verify("--first-release", *extra, where=where)
            check(result.returncode == 1 and wanted in result.stderr and not (candidate / "plan.json").exists(), f"{case} is refused: " + result.stderr.strip()[-300:])

        fresh = declaring.parent / "packages-models-fresh"  # the declaring package, no model package recorded yet
        shutil.copytree(declaring, fresh)
        shutil.rmtree(fresh / "packages" / model_id)
        model_refused("a type no package here declares", "Patterns/Up.opattern is not an item of a type any package here declares", where=packages)
        model_refused("a type another package declares under a folder it does not use", "Riffs/Up.oriff is not an item of a type",
                      entries={"Riffs/Up.oriff/pattern.json": pattern_doc()}, where=fresh)
        model_refused("modelsFor naming the package itself", "modelsFor names org.oscairn.arpeggiator.phrases itself", where=fresh,
                      change=lambda m: m.update(modelsFor={"id": model_id}))
        for case, bad, wanted in (("a modelsFor that is not an ID", {"id": "../evil"}, "manifest.modelsFor.id does not match"),
                                  ("a modelsFor with a bad version", {"id": "org.oscairn.arpeggiator", "version": "1.0"}, "manifest.modelsFor.version does not match"),
                                  ("a modelsFor with another key", {"id": "org.oscairn.arpeggiator", "repository": "x"}, "has `repository`, which the schema does not allow"),
                                  ("a modelsFor that is a bare ID", "org.oscairn.arpeggiator", "manifest.modelsFor is not of type object")):
            model_refused(case, wanted, where=fresh, change=lambda m: m.update(modelsFor=bad))
        model_refused("no modelsFor", "manifest has no `modelsFor`", where=fresh, change=lambda m: m.pop("modelsFor"))
        model_refused("modelsFor as a dependency", "has `dependencies`, which the schema does not allow", where=fresh,
                      change=lambda m: m.update(dependencies={"packages": [{"id": "org.oscairn.arpeggiator", "version": "0.1.6"}]}))
        model_refused("builds in a model package", "has `builds`, which the schema does not allow", where=fresh, change=lambda m: m.update(builds=[]))
        model_refused("a tag of another version", "source.tag models-v9.9.9 is not [<prefix>-]v1.0.0", where=fresh,
                      change=lambda m: m["source"].update(tag="models-v9.9.9"))
        model_refused("a tag that is not the revision", "not source.revision", where=fresh, change=lambda m: m["source"].update(revision="1" * 40))
        model_refused("a source that is not a plugin repository", "is not one of Oscairn's plugin repositories", where=fresh,
                      change=lambda m: m["source"].update(url="https://github.com/oscairn/oscairn"))
        model_refused("a wrong digest", "(the library part) is not the size and SHA-256 the manifest gives", where=fresh, change=lambda m: m["library"].update(sha256="0" * 64))
        model_refused("an entry that climbs out", "climbs out", where=fresh, entries={**model_items, "Patterns/../../evil": b"x"})
        model_refused("an absolute entry", "is absolute", where=fresh, entries={**model_items, "/etc/evil": b"x"})
        model_refused("a symbolic link", "is a symbolic link", where=fresh, entries={**model_items, "Patterns/Up.opattern/link": b"/etc/passwd"},
                      symlink="Patterns/Up.opattern/link")
        model_refused("an executable file", "is not a plain file", where=fresh, entries={**model_items, "Patterns/Up.opattern/run": b"x"}, executable="Patterns/Up.opattern/run")
        model_refused("an executable's bytes", "is an executable file", where=fresh, entries={**model_items, "Patterns/Up.opattern/x.bin": b"\x7fELF" + bytes(60)})
        model_refused("a sample not named by its id", "piano.osp is not named <64 lowercase hex digits>.osp", where=fresh,
                      entries={**model_items, "Items/org.oscairn.sample-types.sample/piano.osp": b"x"})
        model_refused("another file among the samples", "readme.txt is not named <64 lowercase hex digits>.osp", where=fresh,
                      entries={**model_items, "Items/org.oscairn.sample-types.sample/readme.txt": b"x"})
        model_refused("samples with no model", "holds no items", where=fresh, entries={sample: b"sample"})
        model_refused("a type of its own", "Types/org.oscairn.arpeggiator.phrases is not an item of a type", where=fresh,
                      entries={**model_items, f"Types/{model_id}/x.json": json.dumps(pattern_type).encode()})
        model_refused("a file beside the items", "Patterns/readme.txt is not in an item folder", where=fresh, entries={**model_items, "Patterns/readme.txt": b"x"})
        model_refused("an item without its document", "Patterns/Down.opattern (org.oscairn.arpeggiator.pattern) has no pattern.json", where=fresh,
                      entries={**model_items, "Patterns/Down.opattern/other.json": b"{}"})
        model_refused("a document of another format", "pattern.json is not a JSON object of format org.oscairn.arpeggiator.pattern", where=fresh,
                      entries={"Patterns/Up.opattern/pattern.json": pattern_doc(format="org.oscairn.other")})
        model_refused("a document that is not JSON", "is not a JSON object of format", where=fresh, entries={"Patterns/Up.opattern/pattern.json": b"{nope"})
        model_refused("a document with no version", "pattern.json's version is not a whole number from 1", where=fresh,
                      entries={"Patterns/Up.opattern/pattern.json": pattern_doc(version="1")})
        model_refused("a document with no info id", "has no info block with an id", where=fresh,
                      entries={"Patterns/Up.opattern/pattern.json": pattern_doc(info={"name": "Up"})})
        model_refused("an empty library", "has no files", where=fresh, entries={})
        model_refused("the flag on an id that has a release", f"{model_id} has a release here already", where=declaring)
        # The publisher's claim (oscairn RFC 0043): opensStateFrom and soundChanges, from the manifest to `oscairn-sign plugin-package`,
        # a malformed one refused by verify (so before anything is signed), and the state check that must pass before a claim is recorded.
        def claiming(opens="0.1.3", changes=None, version="0.1.4", extra=None):
            def apply(m):
                plugin = m["plugins"][0]
                plugin["version"] = version
                if opens is not None:
                    plugin["opensStateFrom"] = opens
                if changes is not None:
                    plugin["soundChanges"] = changes
                plugin.update(extra or {})
            return apply

        wanted_matrix = [{"platform": "macos-arm64", "runner": "macos-15"}]
        release(change=claiming(changes="Notes no longer stick when a chord is released."))
        candidate, result = verify()
        claim_plan = json.loads((candidate / "plan.json").read_bytes()) if result.returncode == 0 else {"plugins": [{}]}
        check(result.returncode == 0 and claim_plan["plugins"][0].get("opensStateFrom") == "0.1.3"
              and claim_plan["plugins"][0].get("soundChanges") == "Notes no longer stick when a chord is released.",
              "a release with a valid claim verifies, the plan carrying it: " + result.stdout + result.stderr)
        script = (candidate / "sign.sh").read_text() if result.returncode == 0 else ""
        check("--opens-state-from org.oscairn.arpeggiator 0.1.3" in script and "--sound-changes org.oscairn.arpeggiator 'Notes no longer stick when a chord is released.'" in script,
              "sign.sh gives oscairn-sign --opens-state-from and --sound-changes: " + script[-400:])
        check(json.loads((candidate / "state-matrix.json").read_bytes()) == wanted_matrix, "the state check runs on each platform's runner when a plugin claims")
        release()
        no_claim, result = verify()
        check(result.returncode == 0 and (no_claim / "state-matrix.json").read_text() == "[]" and "--opens-state-from" not in (no_claim / "sign.sh").read_text(),
              "a release with no claim has no state check and no claim in sign.sh: " + result.stderr)

        claims_packages = temp / "packages-claims"
        claims_arp = claims_packages / "packages" / "org.oscairn.arpeggiator"
        claims_arp.mkdir(parents=True)
        for f in ("0.1.4.json", "0.1.4.olib"):
            shutil.copy(prev_dir / f, claims_arp / f)
        b013 = temp / "prev-arp-013.clap"
        b013.write_bytes(bundle)
        assert run(tool, "build", temp / "keys" / "test.key", "clap", "org.oscairn.arpeggiator@0.1.3", "0.1.3", "macos-arm64", b013).returncode == 0
        olib013 = claims_arp / "0.1.3.olib"
        assert run(tool, "package", "--key", temp / "keys" / "test.key",
                   "--id", "org.oscairn.arpeggiator", "--name", "Oscairn Arpeggiator", "--release", "0.1.3",
                   "--license", "MIT", "--license-file", prev_lic,
                   "--source", "https://github.com/oscairn/arpeggiator", revision,
                   "--plugin", "org.oscairn.arpeggiator@0.1.3", "Oscairn Arpeggiator",
                   "--build", f"macos-arm64={b013}", olib013).returncode == 0
        d013 = olib013.read_bytes()
        (claims_arp / "0.1.3.json").write_text(json.dumps({
            "format": "oscairn.repository-release", "version": 1, "id": "org.oscairn.arpeggiator", "release": "0.1.3",
            "publisher": "org.oscairn", "summary": "Oscairn's MIDI arpeggiator.", "license": "MIT", "tags": ["note-effect", "arpeggiator"],
            "channel": "stable", "platforms": ["macos-arm64"],
            "source": {"url": "https://github.com/oscairn/arpeggiator", "revision": revision},
            "archive": {"path": "0.1.3.olib", "sha256": hashlib.sha256(d013).hexdigest(), "size": len(d013)},
            "yanked": None,
        }))
        shutil.copytree(packages / "publishers", claims_packages / "publishers")
        result = run(sys.executable, "-I", SCRIPT, "sign", "--candidate", candidate, "--key", temp / "keys" / "test.key", "--oscairn-sign", tool)
        check(result.returncode == 0, "a claiming release signs: " + result.stdout + result.stderr)
        with zipfile.ZipFile(candidate / claim_plan["archive"]) as z:
            signed_plugin = json.loads(z.read("library.json"))["plugins"][0]
        check(signed_plugin.get("opensStateFrom") == "0.1.3" and signed_plugin.get("soundChanges") == "Notes no longer stick when a chord is released.",
              "the archive's manifest carries the claim: " + json.dumps(signed_plugin)[:300])
        result = run(sys.executable, "-I", SCRIPT, "record", "--candidate", candidate, "--oscairn-sign", tool, "--packages", claims_packages, "--host-commit", "a" * 40)
        check(result.returncode == 1 and "state-check-macos-arm64.json is not usable" in result.stderr and not (claims_packages / "packages" / PREVIOUS.name / "0.1.5.json").exists(),
              "a claim with no passed state check is not recorded: " + result.stdout + result.stderr)

        # The state check, with a stand-in for oscairn-plugin-check that fails on a state whose text starts with FAIL.
        stand_in = temp / "tools" / "plugin-check"
        stand_in.parent.mkdir()
        stand_in.write_text(f"#!{sys.executable}\nimport json, pathlib, sys\n"
                            "args = sys.argv[1:]\n"
                            "with open(pathlib.Path(__file__).with_name('calls.log'), 'a') as log:\n    log.write(json.dumps(args) + chr(10))\n"
                            "sys.exit(1 if open(args[args.index('--state') + 1]).read().startswith('FAIL') else 0)\n")
        stand_in.chmod(0o755)

        def sources(name, files):
            root = temp / name
            for relative, text in files.items():
                (root / "tests" / "states" / relative).parent.mkdir(parents=True, exist_ok=True)
                (root / "tests" / "states" / relative).write_text(text)
            root.mkdir(exist_ok=True)
            return root

        def state_check(source, copy_of=candidate, packages_dir=None):
            made_copy = temp / f"state-candidate-{next(cases)}"
            shutil.copytree(copy_of, made_copy)
            return made_copy, run(sys.executable, "-I", SCRIPT, "state-check", "--candidate", made_copy, "--platform", "macos-arm64", "--plugin-check", stand_in,
                                  "--source", source, "--host-commit", "a" * 40, "--packages", packages_dir or claims_packages)

        good = sources("states-good", {"0.1.3/default.state": "ok", "0.1.3/tone.state": "ok"})
        checked_candidate, result = state_check(good)
        calls = [json.loads(line) for line in (stand_in.parent / "calls.log").read_text().splitlines()]
        record_file = json.loads((checked_candidate / "state-check-macos-arm64.json").read_bytes()) if result.returncode == 0 else {}
        check(result.returncode == 0 and len(calls) == 2 and all(c[1] == "org.oscairn.arpeggiator" and c[2] == "effect" and c[3] == "--state-from" and c[5] == "0.1.3" and c[6] == "--state" and c[-1] == "--sound-changes" for c in calls)
              and record_file.get("hostCommit") == "a" * 40 and record_file["plugins"][0]["checked"] == [{"version": "0.1.3", "packageVersion": "0.1.3", "states": ["default.state", "tone.state"]}],
              "the state check plays each saved state of each older version (0.1.3 only: the plugin's own version, and not 0.1.4 itself) with --sound-changes: " + result.stdout + result.stderr + str(calls))
        recorded_claims = temp / "packages-recorded-claims"
        shutil.copytree(claims_packages, recorded_claims)
        result = run(sys.executable, "-I", SCRIPT, "record", "--candidate", checked_candidate, "--oscairn-sign", tool, "--packages", recorded_claims, "--host-commit", "a" * 40)
        kept = json.loads((recorded_claims / "packages" / PREVIOUS.name / "0.1.5.json").read_bytes()) if result.returncode == 0 else {}
        check(kept.get("stateChecked") == {"hostCommit": "a" * 40, "plugins": {"org.oscairn.arpeggiator": {"opensStateFrom": "0.1.3", "versions": ["0.1.3"], "skipped": [], "platforms": ["macos-arm64"]}}},
              "with its state check passed, the claim is recorded with what was checked and the host commit: " + result.stdout + result.stderr)

        before = len(calls)
        failing = sources("states-fail", {"0.1.3/default.state": "ok", "0.1.3/tone.state": "FAIL"})
        failed_candidate, result = state_check(failing)
        check(result.returncode == 1 and "does not open the state tone.state saved by 0.1.3 on macos-arm64" in result.stderr and not (failed_candidate / "state-check-macos-arm64.json").exists(),
              "a claim whose state check fails is refused, with no result recorded: " + result.stdout + result.stderr)
        result = run(sys.executable, "-I", SCRIPT, "record", "--candidate", failed_candidate, "--oscairn-sign", tool, "--packages", temp / "packages-recorded-claims", "--host-commit", "a" * 40)
        check(result.returncode == 1 and "state-check-macos-arm64.json is not usable" in result.stderr, "and cannot be recorded afterwards, naming the missing result: " + result.stderr)
        _, result = state_check(sources("states-none", {"0.1.4/default.state": "ok"}))
        check(result.returncode == 1 and "0.1.3: no saved test states" in result.stderr, "a version with no saved states is refused: " + result.stderr)

        # The old version's own init library, when this repository publishes one, goes to the check as --library and --sound.
        def with_init(name, sounds=1, sha=None):
            held = temp / name
            shutil.copytree(claims_packages, held)
            folder = held / "packages" / f"{PREVIOUS.name}.init"
            folder.mkdir()
            buffer = io.BytesIO()
            with zipfile.ZipFile(buffer, "w") as z:
                z.writestr("library.json", json.dumps({"items": [{"kind": "sound", "id": f"old-sound-{n}", "path": f"Sounds/{n}"} for n in range(sounds)]}))
            (folder / "0.1.3.olib").write_bytes(buffer.getvalue())
            (folder / "0.1.3.json").write_text(json.dumps({"archive": {"path": "0.1.3.olib", "sha256": sha or hashlib.sha256(buffer.getvalue()).hexdigest()}}))
            return held, folder / "0.1.3.olib"
        held, olib = with_init("packages-init")
        before = len((stand_in.parent / "calls.log").read_text().splitlines())
        _, result = state_check(good, packages_dir=held)
        calls = [json.loads(line) for line in (stand_in.parent / "calls.log").read_text().splitlines()][before:]
        check(result.returncode == 0 and len(calls) == 2 and all(c[-4:] == ["--library", str(olib), "--sound", "old-sound-0"] for c in calls),
              "an old version with an init library is checked with --library and --sound for that version: " + result.stdout + result.stderr + str(calls))
        before = len((stand_in.parent / "calls.log").read_text().splitlines())
        _, result = state_check(good)
        calls = [json.loads(line) for line in (stand_in.parent / "calls.log").read_text().splitlines()][before:]
        check(result.returncode == 0 and len(calls) == 2 and not any("--library" in c or "--sound" in c for c in calls),
              "an old version with no init library is checked as before: " + result.stdout + result.stderr + str(calls))
        held, _ = with_init("packages-init-sha", sha="0" * 64)
        _, result = state_check(good, packages_dir=held)
        check(result.returncode == 1 and "is not the SHA-256 it gives" in result.stderr, "an init record whose sha256 does not match is refused: " + result.stderr)
        for count in (0, 2):
            held, _ = with_init(f"packages-init-{count}", sounds=count)
            _, result = state_check(good, packages_dir=held)
            check(result.returncode == 1 and "not exactly one Sound" in result.stderr, f"an init library.json with {count} Sounds is refused: " + result.stderr)

        # record recomputes what must have been checked, and the host commit, instead of trusting the file.
        def record_with(file_change, host="a" * 40):
            altered = temp / f"state-candidate-{next(cases)}"
            shutil.copytree(checked_candidate, altered)
            data = json.loads((altered / "state-check-macos-arm64.json").read_bytes())
            file_change(data)
            (altered / "state-check-macos-arm64.json").write_text(json.dumps(data))
            target = temp / f"packages-recorded-{next(cases)}"
            shutil.copytree(claims_packages, target)
            return run(sys.executable, "-I", SCRIPT, "record", "--candidate", altered, "--oscairn-sign", tool, "--packages", target, "--host-commit", host)

        result = record_with(lambda d: None, host="b" * 40)
        check(result.returncode == 1 and "was run with host commit" in result.stderr, "a state check run with another host commit than the pin is not recorded: " + result.stderr)
        result = record_with(lambda d: d["plugins"][0].update(checked=[]))
        check(result.returncode == 1 and "published versions in range" in result.stderr, "a result that leaves out a published version in range is not recorded: " + result.stderr)
        result = record_with(lambda d: d["plugins"][0]["checked"][0].update(states=[]))
        check(result.returncode == 1 and "was checked with no state" in result.stderr, "a version checked with no state is not recorded: " + result.stderr)
        result = run(sys.executable, "-I", SCRIPT, "record", "--candidate", checked_candidate, "--oscairn-sign", tool, "--packages", claims_packages)
        check(result.returncode == 1 and "needs --host-commit" in result.stderr, "a claim cannot be recorded without the pin to compare with: " + result.stderr)

        # The artifacts of the state-check jobs come from jobs that ran the publisher's code: each in a folder of its own, and
        # only its one known file reaches the candidate. A folder holding a plan.json or a build changes nothing.
        artifacts = temp / "artifacts"
        folder = artifacts / "state-check-macos-arm64"
        folder.mkdir(parents=True)
        shutil.copy(checked_candidate / "state-check-macos-arm64.json", folder)
        (folder / "plan.json").write_text('{"evil": true}')
        (folder / "sign.sh").write_text("echo evil")
        (folder / "builds").mkdir()
        (folder / "builds" / "x.clap").write_text("evil")
        taken = temp / f"collected-{next(cases)}"
        shutil.copytree(candidate, taken)
        plan_before = (taken / "plan.json").read_bytes()
        script_before = (taken / "sign.sh").read_bytes()
        result = run(sys.executable, "-I", SCRIPT, "collect-state-checks", "--candidate", taken, "--from", artifacts)
        check(result.returncode == 0 and (taken / "plan.json").read_bytes() == plan_before and (taken / "sign.sh").read_bytes() == script_before
              and not (taken / "builds" / "x.clap").exists() and (taken / "state-check-macos-arm64.json").is_file(),
              "collect-state-checks takes only the one known file; a plan.json, sign.sh or build in the artifact is not taken: " + result.stdout + result.stderr)
        (folder / "state-check-macos-arm64.json").write_text("x" * (2 << 20))
        result = run(sys.executable, "-I", SCRIPT, "collect-state-checks", "--candidate", taken, "--from", artifacts)
        check(result.returncode == 1 and "regular file of at most 1 MiB" in result.stderr, "an oversized result is refused: " + result.stderr)
        (folder / "state-check-macos-arm64.json").unlink()
        (folder / "state-check-macos-arm64.json").symlink_to(temp / "keys" / "test.key")
        result = run(sys.executable, "-I", SCRIPT, "collect-state-checks", "--candidate", taken, "--from", artifacts)
        check(result.returncode == 1 and "regular file" in result.stderr, "a link in place of the result is refused: " + result.stderr)
        shutil.rmtree(folder)
        result = run(sys.executable, "-I", SCRIPT, "collect-state-checks", "--candidate", taken, "--from", artifacts)
        check(result.returncode == 1, "a missing platform's result is refused: " + result.stderr)

        # The sign job's re-derivation: the candidate must be what verify makes of the release again, byte for byte.
        release(change=claiming(changes="Notes no longer stick when a chord is released."))
        again, result = verify()
        same_candidate = temp / f"same-{next(cases)}"
        shutil.copytree(again, same_candidate)
        result = run(sys.executable, "-I", SCRIPT, "compare", "--candidate", same_candidate, "--rederived", again)
        check(result.returncode == 0, "a candidate that is what verify makes again is accepted: " + result.stdout + result.stderr)
        shutil.copy(checked_candidate / "state-check-macos-arm64.json", same_candidate)
        result = run(sys.executable, "-I", SCRIPT, "compare", "--candidate", same_candidate, "--rederived", again)
        check(result.returncode == 0, "state-check results and out/ are allowed beside it: " + result.stdout + result.stderr)
        build_file = next((same_candidate / "builds" / "macos-arm64").iterdir())
        build_file.write_bytes(build_file.read_bytes() + b"x")
        result = run(sys.executable, "-I", SCRIPT, "compare", "--candidate", same_candidate, "--rederived", again)
        check(result.returncode == 1 and f"builds/macos-arm64/{build_file.name} is not what the release gives" in result.stderr, "a build changed after verify is refused: " + result.stderr)
        shutil.copy(again / "builds" / "macos-arm64" / build_file.name, build_file)
        plan_text = json.loads((same_candidate / "plan.json").read_bytes())
        plan_text["license"] = "GPL-3.0-or-later"
        (same_candidate / "plan.json").write_text(json.dumps(plan_text))
        result = run(sys.executable, "-I", SCRIPT, "compare", "--candidate", same_candidate, "--rederived", again)
        check(result.returncode == 1 and "plan.json is not what the release gives" in result.stderr, "a plan.json changed after verify is refused: " + result.stderr)
        shutil.copy(again / "plan.json", same_candidate / "plan.json")
        (same_candidate / "extra.sh").write_text("echo evil")
        result = run(sys.executable, "-I", SCRIPT, "compare", "--candidate", same_candidate, "--rederived", again)
        check(result.returncode == 1 and "extra.sh is only in the candidate" in result.stderr, "a file that verify did not make is refused: " + result.stderr)

        # A package that bundles several plugins: each plugin's own version, not the package's.
        spec = importlib.util.spec_from_file_location("import_release", SCRIPT)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        fx_repo = temp / "effects-repo"
        fx_dir = fx_repo / "packages" / "org.oscairn.effects"
        fx_dir.mkdir(parents=True)
        fx_build = temp / "fx.clap"
        fx_build.write_bytes(bundle)
        assert run(tool, "build", temp / "keys" / "test.key", "clap", "org.oscairn.effects.delay@0.2.9", "0.3.5", "macos-arm64", fx_build).returncode == 0
        fx_olib = fx_dir / "0.3.5.olib"
        assert run(tool, "package", "--key", temp / "keys" / "test.key",
                   "--id", "org.oscairn.effects", "--name", "Oscairn Effects", "--release", "0.3.5",
                   "--license", "MIT", "--license-file", prev_lic,
                   "--source", "https://github.com/oscairn/effects", revision,
                   "--plugin", "org.oscairn.effects.delay@0.2.9", "Delay",
                   "--build", f"macos-arm64={fx_build}", fx_olib).returncode == 0
        fx_data = fx_olib.read_bytes()
        (fx_dir / "0.3.5.json").write_text(json.dumps({
            "format": "oscairn.repository-release", "version": 1, "id": "org.oscairn.effects", "release": "0.3.5",
            "publisher": "org.oscairn", "summary": "Effects.", "license": "MIT", "tags": ["effects"],
            "channel": "stable", "platforms": ["macos-arm64"],
            "source": {"url": "https://github.com/oscairn/effects", "revision": revision},
            "archive": {"path": "0.3.5.olib", "sha256": hashlib.sha256(fx_data).hexdigest(), "size": len(fx_data)},
            "yanked": None,
        }))
        with tempfile.TemporaryDirectory() as scratch:
            bundle_plan = {"id": "org.oscairn.effects"}
            found, skipped = module.claim_range(fx_repo, bundle_plan, {"id": "org.oscairn.effects.delay", "version": "0.2.10", "opensStateFrom": "0.2.0"}, "macos-arm64", Path(scratch))
        check(found and all(v.startswith("0.2.") for v in found) and "0.2.10" not in found and not any(v.startswith("0.3.") for v in found),
              "a bundle's plugin is found by its own version (0.2.x), not the package's (0.3.x): " + str(sorted(found)) + str(skipped))
        with tempfile.TemporaryDirectory() as scratch:
            found, skipped = module.claim_range(fx_repo, bundle_plan, {"id": "org.oscairn.effects.delay", "version": "0.2.10", "opensStateFrom": "0.2.10"}, "macos-arm64", Path(scratch))
        check(found == {} and skipped == [], "with nothing older published in the range, there is nothing to check")
        with tempfile.TemporaryDirectory() as scratch:
            found, skipped = module.claim_range(fx_repo, bundle_plan, {"id": "org.oscairn.effects.delay", "version": "0.2.10", "opensStateFrom": "0.2.0"}, "linux-riscv", Path(scratch))
        check(found == {} and skipped and all(s["reason"] == "no linux-riscv build" for s in skipped), "a version with no build for the platform is listed as skipped, with the reason: " + str(skipped))

        # record: a range whose published versions were all skipped is refused; "nothing to check" only where no version is published in it.
        def claim_record(opens, platform):
            held = temp / f"claim-record-{next(cases)}"
            held.mkdir()
            (held / f"state-check-{platform}.json").write_text(json.dumps({"format": "oscairn.state-check", "platform": platform, "hostCommit": "a" * 40, "plugins": [
                {"id": "org.oscairn.arpeggiator", "version": "0.1.4", "opensStateFrom": opens, "checked": []}]}))
            claim_plan_ = {"id": "org.oscairn.arpeggiator", "plugins": [{"id": "org.oscairn.arpeggiator", "version": "0.1.4", "opensStateFrom": opens}], "builds": [{"platform": platform}]}
            try:
                return module.state_checks(held, claim_plan_, claims_packages, "a" * 40), ""
            except module.Refused as e:
                return None, str(e)
        got, why = claim_record("0.1.3", "linux-riscv")
        check(got is None and "every version in the claim's range was skipped" in why and "no linux-riscv build" in why, "a range whose versions were all skipped is not recorded as nothing to check: " + why)
        # A platform the package had no build for before has nothing older to check there, as long as another platform checks the range.
        new_platform = temp / "claim-new-platform"
        shutil.copytree(checked_candidate, new_platform)
        new_plan = json.loads((new_platform / "plan.json").read_bytes())
        new_plan["builds"].append({**new_plan["builds"][0], "platform": "windows-x86_64"})
        (new_platform / "plan.json").write_text(json.dumps(new_plan))
        on_windows = lambda held: run(sys.executable, "-I", SCRIPT, "state-check", "--candidate", new_platform, "--platform", "windows-x86_64", "--plugin-check", stand_in,
                                      "--source", good, "--host-commit", "a" * 40, "--packages", held)
        result = on_windows(claims_packages)
        check(result.returncode == 0 and "0.1.3: not checked here (no windows-x86_64 build)" in result.stdout, "the first release on a platform passes its state check there: " + result.stdout + result.stderr)
        got = module.state_checks(new_platform, new_plan, claims_packages, "a" * 40)["plugins"]["org.oscairn.arpeggiator"]
        check(got["versions"] == ["0.1.3"] and got["skipped"] == [{"version": "0.1.3", "reason": "no windows-x86_64 build"}], "and its record says what was skipped: " + json.dumps(got))
        had_windows = temp / "packages-had-windows"
        shutil.copytree(claims_packages, had_windows)
        had_record = had_windows / "packages" / PREVIOUS.name / "0.1.4.json"
        had_record.write_text(json.dumps({**json.loads(had_record.read_bytes()), "platforms": ["macos-arm64", "windows-x86_64"]}))
        result = on_windows(had_windows)
        check(result.returncode == 0 and "0.1.3: not checked here (no windows-x86_64 build)" in result.stdout,
              "a platform the package had only at the plugin's own version still has nothing older to check: " + result.stdout + result.stderr)
        got, why = claim_record("0.1.4", "macos-arm64")
        check(got is not None and got["plugins"]["org.oscairn.arpeggiator"].get("note") == "nothing to check" and got["plugins"]["org.oscairn.arpeggiator"]["skipped"] == [],
              "a range with no published version is recorded as nothing to check: " + why)

        # state-check upgrades older published init libraries carrying oscairn.sound v8 to v9 in a temp copy,
        # without touching the original archive; v9 init libraries are left untouched and byte-identical.
        with tempfile.TemporaryDirectory() as scratch:
            scratch_path = Path(scratch)
            sound_folder = "Sounds/Init 91e9472ca6d0e6ac.osound"
            sound_path = f"{sound_folder}/sound.json"
            node_snap_path = f"{sound_folder}/nodes/node-1/snapshot"
            node_state_path = f"{sound_folder}/nodes/node-1/state/state.clap"
            node_snap, node_state = b"state 1\n", b"fake-clap-state"
            v8_doc = {
                "format": "oscairn.sound", "version": 8,
                "info": {"id": "91e9472ca6d0e6ac", "name": "Init", "description": "", "tags": [], "color": "",
                         "revision": "0123456789abcdef", "parent": "", "hash": "0" * 64, "origin": None},
                "libraries": [], "nodes": [], "wires": [], "part": {"chain": [], "splits": []},
                "mappings": [], "controls": [], "assignments": [], "lock": {"plugins": []},
            }
            v8_sound_bytes = (json.dumps(v8_doc, separators=(",", ":")) + "\n").encode()
            v8_manifest = {
                "format": "oscairn.library", "version": 3, "id": "org.oscairn.sampler.init", "name": "Init",
                "kind": "library", "license": "MIT", "source": {}, "plugins": [],
                "items": [{"kind": "sound", "id": "91e9472ca6d0e6ac", "name": "Init", "path": sound_folder}],
                "files": {
                    node_snap_path: hashlib.sha256(node_snap).hexdigest(),
                    node_state_path: hashlib.sha256(node_state).hexdigest(),
                    sound_path: hashlib.sha256(v8_sound_bytes).hexdigest(),
                },
            }
            v8_olib = scratch_path / "init-v8.olib"
            with zipfile.ZipFile(v8_olib, "w", zipfile.ZIP_DEFLATED) as z:
                z.writestr("library.json", json.dumps(v8_manifest, separators=(",", ":")) + "\n")
                z.writestr(node_snap_path, node_snap)
                z.writestr(node_state_path, node_state)
                z.writestr(sound_path, v8_sound_bytes)
            v8_before = v8_olib.read_bytes()
            upgraded_olib = module.upgrade_init_sound_v8(v8_olib, scratch_path / "out")
            check(upgraded_olib != v8_olib and v8_olib.read_bytes() == v8_before,
                  "v8 init library upgrade writes a temp copy and never touches the original")
            with zipfile.ZipFile(upgraded_olib) as z:
                up_manifest = json.loads(z.read("library.json"))
                up_sound_bytes = z.read(sound_path)
                up_sound = json.loads(up_sound_bytes)
                up_keys = list(up_sound.keys())
            expected_summary = (
                json.dumps({**up_sound, "info": None}, separators=(",", ":"), ensure_ascii=False, allow_nan=False).replace(',"info":null', ',"info":', 1)
                + "\n\n"
                + f"node-1/snapshot {hashlib.sha256(node_snap).hexdigest()}\n"
                + f"node-1/state/state.clap {hashlib.sha256(node_state).hexdigest()}\n"
            )
            expected_hash = hashlib.sha256(expected_summary.encode("utf-8")).hexdigest()
            check(up_sound["version"] == 9 and up_sound["dependencies"] == {"items": []}
                  and up_keys.index("dependencies") == up_keys.index("libraries") + 1
                  and up_sound["info"]["hash"] == expected_hash
                  and up_manifest["files"][sound_path] == hashlib.sha256(up_sound_bytes).hexdigest(),
                  "v8 init library upgrades to v9 with dependencies, recomputed info.hash, and updated library.json sha256: " + str(up_sound))
            v9_before = upgraded_olib.read_bytes()
            v9_again = module.upgrade_init_sound_v8(upgraded_olib, scratch_path / "out2")
            check(v9_again == upgraded_olib and v9_again.read_bytes() == v9_before,
                  "a v9 init library is left untouched and byte-identical")

            # Legacy init libraries with non-built-in item types using legacy top-level folders
            # (e.g. "Voicings", "Samples") are rewritten in a temp copy to "Items/<type-id>".
            voicing_type_path = "Types/org.oscairn.organ/voicing.json"
            sample_type_path = "Types/org.oscairn.sample-types/sample.json"
            builtin_type_path = "Types/org.oscairn/sound.json"
            voicing_type_bytes = (json.dumps({
                "format": "oscairn.type", "version": 1, "id": "org.oscairn.organ.voicing",
                "name": "Voicing", "plural": "Voicings", "storage": "managed", "folder": "Voicings",
                "identity": "id", "fields": [],
            }, separators=(",", ":")) + "\n").encode()
            sample_type_bytes = (json.dumps({
                "format": "oscairn.type", "version": 1, "id": "org.oscairn.sample-types.sample",
                "name": "Sample", "plural": "Samples", "storage": "content", "folder": "Samples",
                "identity": "content", "handler": "sample", "fields": [],
            }, separators=(",", ":")) + "\n").encode()
            builtin_type_bytes = (json.dumps({
                "format": "oscairn.type", "version": 1, "id": "oscairn.sound",
                "name": "Sound", "plural": "Sounds", "storage": "managed", "folder": "Sounds",
                "identity": "id", "fields": [],
            }, separators=(",", ":")) + "\n").encode()
            sample_hash = "2a" * 32
            old_sample_path = f"Samples/{sample_hash}.osp"
            new_sample_path = f"Items/org.oscairn.sample-types.sample/{sample_hash}.osp"
            sample_bytes = b"fake-osp-sample-data"
            old_voicing_path = "Voicings/B3.ovoicing/voicing.json"
            new_voicing_path = "Items/org.oscairn.organ.voicing/B3.ovoicing/voicing.json"
            voicing_bytes = b'{"format":"org.oscairn.organ.voicing"}\n'
            legacy_manifest = {
                "format": "oscairn.library", "version": 3, "id": "org.oscairn.organ.init", "name": "Init",
                "kind": "library", "license": "MIT", "source": {}, "plugins": [],
                "items": [
                    {"kind": "sound", "id": "91e9472ca6d0e6ac", "name": "Init", "path": sound_folder},
                    {"kind": "org.oscairn.organ.voicing", "id": "v1", "name": "B3", "path": "Voicings/B3.ovoicing"},
                ],
                "files": {
                    voicing_type_path: hashlib.sha256(voicing_type_bytes).hexdigest(),
                    sample_type_path: hashlib.sha256(sample_type_bytes).hexdigest(),
                    builtin_type_path: hashlib.sha256(builtin_type_bytes).hexdigest(),
                    old_sample_path: hashlib.sha256(sample_bytes).hexdigest(),
                    old_voicing_path: hashlib.sha256(voicing_bytes).hexdigest(),
                },
            }
            legacy_olib = scratch_path / "init-legacy-types.olib"
            with zipfile.ZipFile(legacy_olib, "w", zipfile.ZIP_DEFLATED) as z:
                z.writestr("library.json", json.dumps(legacy_manifest, separators=(",", ":")) + "\n")
                z.writestr("library.sig", b"old-signature")
                z.writestr(voicing_type_path, voicing_type_bytes)
                z.writestr(sample_type_path, sample_type_bytes)
                z.writestr(builtin_type_path, builtin_type_bytes)
                z.writestr(old_sample_path, sample_bytes)
                z.writestr(old_voicing_path, voicing_bytes)
            legacy_before = legacy_olib.read_bytes()
            upgraded_types_olib = module.upgrade_init_sound_v8(legacy_olib, scratch_path / "out-types")
            check(upgraded_types_olib != legacy_olib and legacy_olib.read_bytes() == legacy_before,
                  "legacy type folder upgrade writes a temp copy and never touches the original")
            with zipfile.ZipFile(upgraded_types_olib) as z:
                names = set(z.namelist())
                up_m = json.loads(z.read("library.json"))
                up_voicing_type_bytes = z.read(voicing_type_path)
                up_sample_type_bytes = z.read(sample_type_path)
                up_builtin_type_bytes = z.read(builtin_type_path)
                up_sample_bytes = z.read(new_sample_path)
                up_voicing_bytes = z.read(new_voicing_path)
            check(
                "library.sig" not in names
                and old_sample_path not in names
                and old_voicing_path not in names
                and new_sample_path in names
                and new_voicing_path in names
                and up_sample_bytes == sample_bytes
                and up_voicing_bytes == voicing_bytes
                and json.loads(up_voicing_type_bytes)["folder"] == "Items/org.oscairn.organ.voicing"
                and json.loads(up_sample_type_bytes)["folder"] == "Items/org.oscairn.sample-types.sample"
                and json.loads(up_builtin_type_bytes)["folder"] == "Sounds"
                and old_sample_path not in up_m["files"]
                and old_voicing_path not in up_m["files"]
                and up_m["files"][new_sample_path] == hashlib.sha256(sample_bytes).hexdigest()
                and up_m["files"][new_voicing_path] == hashlib.sha256(voicing_bytes).hexdigest()
                and up_m["files"][voicing_type_path] == hashlib.sha256(up_voicing_type_bytes).hexdigest()
                and up_m["files"][sample_type_path] == hashlib.sha256(up_sample_type_bytes).hexdigest()
                and up_m["files"][builtin_type_path] == hashlib.sha256(builtin_type_bytes).hexdigest()
                and up_m["items"][0]["path"] == sound_folder
                and up_m["items"][1]["path"] == "Items/org.oscairn.organ.voicing/B3.ovoicing",
                "legacy type folders are upgraded to Items/<type-id> with matching paths and SHA-256 digests",
            )
            types_again = module.upgrade_init_sound_v8(upgraded_types_olib, scratch_path / "out-types-2")
            check(types_again == upgraded_types_olib,
                  "an already-upgraded Items/<type-id> init library is left untouched")

        # Malformed claims are refused by verify, which writes no plan and no sign.sh: nothing is signed.
        for case, change, wanted in (
                ("an opensStateFrom that is not a dotted number", claiming(opens="0.1.x"), "opensStateFrom does not match"),
                ("an opensStateFrom of five parts", claiming(opens="1.2.3.4.5"), "opensStateFrom does not match"),
                ("an opensStateFrom newer than the plugin's version", claiming(opens="0.2.0"), "opensStateFrom 0.2.0 is newer than its version 0.1.4"),
                ("soundChanges without opensStateFrom", claiming(opens=None, changes="Different."), "says soundChanges without opensStateFrom"),
                ("an empty soundChanges", claiming(changes=""), "soundChanges has a length out of range"),
                ("a soundChanges of more than 1,000 bytes", claiming(changes="\u00e9" * 501), "soundChanges is empty or over 1000 bytes"),
                ("a soundChanges with a newline", claiming(changes="One.\nTwo."), "soundChanges has a control, format"),
                ("a soundChanges with a zero-width space", claiming(changes="One.\u200bTwo."), "soundChanges has a control, format"),
                ("a soundChanges with a no-break space", claiming(changes="One.\u00a0Two."), "soundChanges has a control, format"),
                ("a soundChanges with a line separator", claiming(changes="One.\u2028Two."), "soundChanges has a control, format"),
                ("a soundChanges with a lone surrogate", claiming(changes="One.\ud800Two."), "soundChanges has a control, format"),
                ("a claim on a plugin version that is not a dotted number", claiming(version="0.1.4-beta"), "needs versions that are dotted numbers"),
                ("a claim that is not text", claiming(opens=5), "opensStateFrom is not of type string"),
                ("an unknown claim member", claiming(opens=None, extra={"opensStateFromm": "0.1.3"}), "`opensStateFromm`, which the schema does not allow")):
            release(change=change)
            refused, result = verify()
            check(result.returncode == 1 and wanted in result.stderr and not (refused / "plan.json").exists() and not (refused / "sign.sh").exists(),
                  f"{case} is refused before anything is signed: " + result.stderr.strip()[-300:])
        # Format 4 multi-part packages (RFC 0050): assets, examples, plugins[].assets, safe zip
        # checks, and oscairn-sign package command assembly.
        def zip_bytes(entries, symlink=None, executable=None, duplicate=None, encrypted=None):
            buf = io.BytesIO()
            with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
                for n, d in entries.items():
                    info = zipfile.ZipInfo(n)
                    info.create_system = 3
                    info.compress_type = zipfile.ZIP_DEFLATED
                    info.external_attr = (0o100755 if n == executable else 0o120777 if n == symlink else 0o100644) << 16
                    if n == encrypted:
                        info.flag_bits |= 1
                    z.writestr(info, d)
                    if n == duplicate:
                        z.writestr(info, d)
            return buf.getvalue()

        asset_zip = zip_bytes({"Voicings/b3.json": b'{"drawbars":"888000000"}\n'})
        example_zip = zip_bytes({"Performances/Demo/performance.json": json.dumps({"format": "oscairn.performance", "info": {"id": "demo", "name": "Demo"}}).encode()})

        def with_parts(assets_list=None, examples_list=None, plugin_assets=None, extra_files=None):
            def apply(m):
                for fname, fdata in (extra_files or {}).items():
                    (served / fname).write_bytes(fdata)
                if assets_list is not None:
                    m["assets"] = assets_list
                if examples_list is not None:
                    m["examples"] = examples_list
                if plugin_assets is not None:
                    m["plugins"][0]["assets"] = plugin_assets
            return apply

        good_assets = [{"id": "org.oscairn.arpeggiator.phrases", "version": "1.0.0", "name": "Arp Phrases",
                        "file": "phrases-1.0.0.zip", "sha256": hashlib.sha256(asset_zip).hexdigest(), "size": len(asset_zip)}]
        good_examples = [{"id": "org.oscairn.arpeggiator.examples", "version": "1.0.0", "name": "Arp Examples", "license": "CC0-1.0",
                          "file": "examples-1.0.0.zip", "sha256": hashlib.sha256(example_zip).hexdigest(), "size": len(example_zip)}]
        release(change=with_parts(
            assets_list=good_assets,
            examples_list=good_examples,
            plugin_assets=[{"id": "org.oscairn.arpeggiator.phrases", "version": "1.0.0"}, {"id": "org.oscairn.shared.waves", "version": "2.0.0"}],
            extra_files={"phrases-1.0.0.zip": asset_zip, "examples-1.0.0.zip": example_zip},
        ))
        candidate, result = verify()
        p4_plan = json.loads((candidate / "plan.json").read_bytes()) if result.returncode == 0 else {}
        check(result.returncode == 0
              and (candidate / "assets" / "org.oscairn.arpeggiator.phrases" / "Voicings" / "b3.json").read_bytes() == b'{"drawbars":"888000000"}\n'
              and (candidate / "examples" / "org.oscairn.arpeggiator.examples" / "Performances" / "Demo" / "performance.json").is_file()
              and p4_plan.get("assets") == [{"id": "org.oscairn.arpeggiator.phrases", "version": "1.0.0", "name": "Arp Phrases", "folder": "assets/org.oscairn.arpeggiator.phrases"}]
              and p4_plan.get("examples") == [{"id": "org.oscairn.arpeggiator.examples", "version": "1.0.0", "name": "Arp Examples", "folder": "examples/org.oscairn.arpeggiator.examples", "license": "CC0-1.0"}],
              "a release with assets, examples and plugins[].assets verifies and extracts both parts: " + result.stdout + result.stderr)
        cmds = module.commands(p4_plan, "/k", "/sign") if result.returncode == 0 else []
        pkg_cmd = cmds[-1] if cmds else []
        check(pkg_cmd[:10] == ["/sign", "package", "--key", "/k", "--id", "org.oscairn.arpeggiator", "--name", "Oscairn Arpeggiator", "--release", "0.1.5"]
              and "--assets" in pkg_cmd and pkg_cmd[pkg_cmd.index("--assets"):pkg_cmd.index("--assets") + 5] == ["--assets", "org.oscairn.arpeggiator.phrases", "1.0.0", "Arp Phrases", "assets/org.oscairn.arpeggiator.phrases"]
              and "--library" in pkg_cmd and pkg_cmd[pkg_cmd.index("--library"):pkg_cmd.index("--library") + 6] == ["--library", "org.oscairn.arpeggiator.examples", "1.0.0", "Arp Examples", "examples/org.oscairn.arpeggiator.examples", "--optional"]
              and "--part-license" in pkg_cmd and pkg_cmd[pkg_cmd.index("--part-license"):pkg_cmd.index("--part-license") + 3] == ["--part-license", "library:org.oscairn.arpeggiator.examples", "CC0-1.0"]
              and "--asset-dependency" in pkg_cmd and pkg_cmd[pkg_cmd.index("--asset-dependency"):pkg_cmd.index("--asset-dependency") + 3] == ["--asset-dependency", "org.oscairn.shared.waves", "2.0.0"]
              and pkg_cmd.count("--asset-dependency") == 1  # own assets part is not duplicated as --asset-dependency
              and pkg_cmd[-1] == p4_plan["archive"],
              "oscairn-sign package command has exact RFC 0050 flags: " + json.dumps(pkg_cmd))
        script4 = (candidate / "sign.sh").read_text() if result.returncode == 0 else ""
        check('"$sign" package --key "$key"' in script4 and "--assets org.oscairn.arpeggiator.phrases 1.0.0 'Arp Phrases' assets/org.oscairn.arpeggiator.phrases" in script4
              and "--library org.oscairn.arpeggiator.examples 1.0.0 'Arp Examples' examples/org.oscairn.arpeggiator.examples --optional" in script4,
              "sign.sh invokes oscairn-sign package with --assets and --library --optional")

        # An examples library part whose extracted folder contains Types/ is marked required and packed without --optional.
        types_zip = zip_bytes({"Types/model.json": json.dumps({"format": "oscairn.type", "version": 1, "id": "org.oscairn.arpeggiator.model"}).encode()})
        types_examples = [
            {"id": "org.oscairn.arpeggiator.types", "version": "1.0.0", "name": "Arp Types", "license": "CC0-1.0",
             "file": "types-1.0.0.zip", "sha256": hashlib.sha256(types_zip).hexdigest(), "size": len(types_zip)},
            good_examples[0],
        ]
        release(change=with_parts(
            examples_list=types_examples,
            extra_files={"types-1.0.0.zip": types_zip, "examples-1.0.0.zip": example_zip},
        ))
        types_cand, types_res = verify()
        types_plan = json.loads((types_cand / "plan.json").read_bytes()) if types_res.returncode == 0 else {}
        types_cmd = module.commands(types_plan, "/k", "/sign")[-1] if types_res.returncode == 0 else []
        types_script = (types_cand / "sign.sh").read_text() if types_res.returncode == 0 else ""
        types_idx = types_cmd.index("org.oscairn.arpeggiator.types") if "org.oscairn.arpeggiator.types" in types_cmd else -1
        ex_idx = types_cmd.index("org.oscairn.arpeggiator.examples") if "org.oscairn.arpeggiator.examples" in types_cmd else -1
        check(types_res.returncode == 0
              and types_plan.get("examples") == [
                  {"id": "org.oscairn.arpeggiator.types", "version": "1.0.0", "name": "Arp Types", "folder": "examples/org.oscairn.arpeggiator.types", "license": "CC0-1.0", "required": True},
                  {"id": "org.oscairn.arpeggiator.examples", "version": "1.0.0", "name": "Arp Examples", "folder": "examples/org.oscairn.arpeggiator.examples", "license": "CC0-1.0"},
              ]
              and types_idx > 0
              and types_cmd[types_idx - 1:types_idx + 4] == ["--library", "org.oscairn.arpeggiator.types", "1.0.0", "Arp Types", "examples/org.oscairn.arpeggiator.types"]
              and types_cmd[types_idx + 4] != "--optional"
              and ex_idx > 0
              and types_cmd[ex_idx - 1:ex_idx + 5] == ["--library", "org.oscairn.arpeggiator.examples", "1.0.0", "Arp Examples", "examples/org.oscairn.arpeggiator.examples", "--optional"]
              and "--library org.oscairn.arpeggiator.types 1.0.0 'Arp Types' examples/org.oscairn.arpeggiator.types --optional" not in types_script
              and "--library org.oscairn.arpeggiator.types 1.0.0 'Arp Types' examples/org.oscairn.arpeggiator.types" in types_script,
              "an examples part containing Types/ is marked required and packed without --optional: " + types_res.stdout + types_res.stderr)

        # Asset part matching plugins[].assets (under publisher) is accepted even when not under <package id>., and name is optional.
        shared_asset = [{"id": "org.oscairn.shared-voicings", "version": "1.0.0",
                         "file": "shared-1.0.0.zip", "sha256": hashlib.sha256(asset_zip).hexdigest(), "size": len(asset_zip)}]
        release(change=with_parts(assets_list=shared_asset, plugin_assets=[{"id": "org.oscairn.shared-voicings", "version": "1.0.0"}],
                                  extra_files={"shared-1.0.0.zip": asset_zip}))
        shared_cand, result = verify()
        check(result.returncode == 0 and json.loads((shared_cand / "plan.json").read_bytes())["assets"][0]["name"] == "org.oscairn.shared-voicings",
              "an asset part matching plugins[].assets under the publisher verifies, defaulting name to id: " + result.stderr)

        # End-to-end format 4 sign + record + build-index.py --check with Rust oscairn-sign.
        v4_tool = tool
        if v4_tool:
            release(change=with_parts(
                assets_list=good_assets, examples_list=good_examples,
                plugin_assets=[{"id": "org.oscairn.arpeggiator.phrases", "version": "1.0.0"}],
                extra_files={"phrases-1.0.0.zip": asset_zip, "examples-1.0.0.zip": example_zip},
            ))
            v4_cand, result = verify()
            check(result.returncode == 0, "format 4 candidate verifies for e2e sign: " + result.stderr)
            result = run(sys.executable, "-I", SCRIPT, "sign", "--candidate", v4_cand, "--key", temp / "keys" / "test.key", "--oscairn-sign", v4_tool)
            check(result.returncode == 0, "format 4 signs with Rust oscairn-sign package: " + result.stdout + result.stderr)
            v4_pkgs = temp / "packages-v4"
            shutil.copytree(packages, v4_pkgs)
            result = run(sys.executable, "-I", SCRIPT, "record", "--candidate", v4_cand, "--oscairn-sign", v4_tool, "--packages", v4_pkgs)
            check(result.returncode == 0, "format 4 records: " + result.stdout + result.stderr)
            v4_checked = temp / "checked-v4"
            (v4_checked / "packages" / "org.oscairn.arpeggiator").mkdir(parents=True)
            shutil.copytree(packages / "publishers", v4_checked / "publishers")
            shutil.copy(REPO / "repository-config.json", v4_checked)
            shutil.copy(REPO / "revoked.json", v4_checked)
            for f in ("0.1.5.json", "0.1.5.olib"):
                shutil.copy(v4_pkgs / "packages" / "org.oscairn.arpeggiator" / f, v4_checked / "packages" / "org.oscairn.arpeggiator")
            result = run(sys.executable, "-I", HERE / "build-index.py", "--check", "--oscairn-sign", v4_tool, "--repo", v4_checked,
                         "--cache", temp / "cache-v4", "--out", temp / "site-v4", "--serial", "0")
            check(result.returncode == 0, "build-index.py --check passes the format 4 multi-part release: " + result.stdout + result.stderr)

        # Format 4 refusals: wrong hash/size, bad IDs, hostile zips, schema violations.
        def refused4(case, wanted, **kwargs):
            release(change=with_parts(**kwargs))
            cand, res = verify()
            check(res.returncode == 1 and wanted in res.stderr and not (cand / "plan.json").exists(),
                  f"format 4: {case} is refused: " + res.stderr.strip()[-300:])

        refused4("wrong asset sha256", "not the size and SHA-256",
                 assets_list=[dict(good_assets[0], sha256="0" * 64)], extra_files={"phrases-1.0.0.zip": asset_zip})
        refused4("wrong asset size", "not the size and SHA-256",
                 assets_list=[dict(good_assets[0], size=len(asset_zip) + 1)], extra_files={"phrases-1.0.0.zip": asset_zip})
        refused4("asset id not under package id or plugins[].assets", "neither under org.oscairn.arpeggiator. nor listed in plugins[].assets",
                 assets_list=[dict(good_assets[0], id="org.oscairn.other.phrases")], extra_files={"phrases-1.0.0.zip": asset_zip})
        refused4("asset id under another publisher", "not under its publisher's ID org.oscairn",
                 assets_list=[dict(good_assets[0], id="com.other.voicings")], plugin_assets=[{"id": "com.other.voicings", "version": "1.0.0"}],
                 extra_files={"phrases-1.0.0.zip": asset_zip})
        refused4("example id not under package id", "is not under org.oscairn.arpeggiator.",
                 examples_list=[dict(good_examples[0], id="org.oscairn.other.examples")], extra_files={"examples-1.0.0.zip": example_zip})
        refused4("assets and examples share an ID", "share the ID(s)",
                 assets_list=good_assets, examples_list=[dict(good_examples[0], id=good_assets[0]["id"])],
                 extra_files={"phrases-1.0.0.zip": asset_zip, "examples-1.0.0.zip": example_zip})
        refused4("asset file collides with manifest", "is also another file of the release",
                 assets_list=[dict(good_assets[0], file="oscairn-release.json")], extra_files={"phrases-1.0.0.zip": asset_zip})
        for case, bad_zip, wanted in (
                ("path traversal in asset zip", zip_bytes({"Voicings/../../evil": b"x"}), "climbs out"),
                ("absolute path in asset zip", zip_bytes({"/etc/passwd": b"x"}), "is absolute"),
                ("backslash in asset zip", zip_bytes({"Voicings\\evil": b"x"}), "uses a backslash"),
                ("hidden file in asset zip", zip_bytes({"Voicings/.hidden": b"x"}), "is hidden"),
                ("symlink in asset zip", zip_bytes({"Voicings/link": b"/etc/passwd"}, symlink="Voicings/link"), "is a symbolic link"),
                ("executable bit in asset zip", zip_bytes({"Voicings/run": b"text"}, executable="Voicings/run"), "nothing executable"),
                ("ELF executable in asset zip", zip_bytes({"Voicings/bin": b"\x7fELF" + bytes(32)}), "is an executable file"),
                ("script shebang in asset zip", zip_bytes({"Voicings/run.sh": b"#!/bin/sh\n"}), "is an executable file"),
                ("duplicate entry in asset zip", zip_bytes({"Voicings/a.json": b"x"}, duplicate="Voicings/a.json"), "twice"),
                ("case collision in asset zip", zip_bytes({"Voicings/A.json": b"1", "Voicings/a.json": b"2"}), "differ only in case"),
                ("empty asset zip", zip_bytes({}), "has no files"),
                ("corrupt asset zip", b"not a zip", "is not a zip archive")):
            refused4(case, wanted,
                     assets_list=[dict(good_assets[0], sha256=hashlib.sha256(bad_zip).hexdigest(), size=len(bad_zip))],
                     extra_files={"phrases-1.0.0.zip": bad_zip})
        plugins_in_ex = zip_bytes({"Plugins/clap/x.clap": b"x"})
        refused4("Plugins/ in example zip", "no plugin builds go in an example library",
                 examples_list=[dict(good_examples[0], sha256=hashlib.sha256(plugins_in_ex).hexdigest(), size=len(plugins_in_ex))],
                 extra_files={"examples-1.0.0.zip": plugins_in_ex})
        refused4("unknown key in assets item", "the manifest is not valid",
                 assets_list=[dict(good_assets[0], extra=1)], extra_files={"phrases-1.0.0.zip": asset_zip})
        refused4("unknown key in plugins[].assets", "the manifest is not valid",
                 plugin_assets=[{"id": "org.oscairn.arpeggiator.phrases", "version": "1.0.0", "extra": 1}])

        # Format 4 layouts.zip (RFC 0048, RFC 0050): verified, extracted to Layouts/, compared byte-for-byte,
        # staged beside the build for plugin-check (as a real directory, not a symlink), packed via --layouts,
        # and verified end-to-end with oscairn-sign verify and build-index.py --check.
        layout_json = b'{"format":"oscairn.layout","version":1}\n'
        widget_slint = b'export component Foo inherits Rectangle {}\n'
        layouts_zip = zip_bytes({"test.json": layout_json, "widgets/foo.slint": widget_slint})
        good_layouts = {"file": "layouts.zip", "sha256": hashlib.sha256(layouts_zip).hexdigest(), "size": len(layouts_zip)}

        def with_layouts(obj=None, data=layouts_zip):
            def apply(m):
                if data is not None:
                    (served / "layouts.zip").write_bytes(data)
                if obj is not None:
                    m["layouts"] = obj
            return apply

        release(change=with_layouts(good_layouts))
        lay_cand, result = verify()
        lay_plan = json.loads((lay_cand / "plan.json").read_bytes()) if result.returncode == 0 else {}
        check(result.returncode == 0
              and (lay_cand / "Layouts" / "test.json").read_bytes() == layout_json
              and (lay_cand / "Layouts" / "widgets" / "foo.slint").read_bytes() == widget_slint
              and lay_plan.get("layouts") == "Layouts",
              "a release with layouts.zip verifies and extracts Layouts/: " + result.stdout + result.stderr)
        lay_cmds = module.commands(lay_plan, "/k", "/sign") if result.returncode == 0 else []
        lay_pkg_cmd = lay_cmds[-1] if lay_cmds else []
        check("--layouts" in lay_pkg_cmd and lay_pkg_cmd[lay_pkg_cmd.index("--layouts"):lay_pkg_cmd.index("--layouts") + 2] == ["--layouts", "Layouts"],
              "oscairn-sign package command includes --layouts Layouts: " + json.dumps(lay_pkg_cmd))
        check("--layouts Layouts" in ((lay_cand / "sign.sh").read_text() if result.returncode == 0 else ""),
              "sign.sh includes --layouts Layouts")

        lay_rederived, result = verify()
        check(result.returncode == 0, "rederived layouts candidate verifies: " + result.stderr)
        result = run(sys.executable, "-I", SCRIPT, "compare", "--candidate", lay_cand, "--rederived", lay_rederived)
        check(result.returncode == 0, "compare passes on matching layouts candidate: " + result.stderr)

        lay_stub = temp / "stub-layout-check"
        lay_report = temp / "stub-layout-report.json"
        lay_stub.write_text(
            f"#!{sys.executable}\n"
            "import json, pathlib, sys\n"
            "b = pathlib.Path(sys.argv[1])\n"
            "l = b.parent / 'Layouts'\n"
            f"pathlib.Path({str(lay_report)!r}).write_text(json.dumps({{\n"
            "    'exists': l.is_dir(), 'is_symlink': l.is_symlink(),\n"
            "    'json': (l / 'test.json').read_text() if (l / 'test.json').is_file() else None,\n"
            "    'slint': (l / 'widgets' / 'foo.slint').read_text() if (l / 'widgets' / 'foo.slint').is_file() else None,\n"
            "}))\n"
            "print('a note effect: notes out')\n"
        )
        lay_stub.chmod(0o755)
        result = run(sys.executable, "-I", SCRIPT, "plugin-check", "--candidate", lay_cand, "--platform", "macos-arm64", "--plugin-check", lay_stub)
        rep = json.loads(lay_report.read_text()) if lay_report.exists() else {}
        check(result.returncode == 0 and rep == {"exists": True, "is_symlink": False, "json": layout_json.decode(), "slint": widget_slint.decode()},
              "plugin-check stages Layouts/ beside the build as a real directory: " + json.dumps(rep) + result.stdout + result.stderr)
        result = run(sys.executable, "-I", SCRIPT, "compare", "--candidate", lay_cand, "--rederived", lay_rederived)
        check(result.returncode == 0, "plugin-check leaves layouts candidate clean for compare: " + result.stderr)

        # Tampering with a file inside Layouts/ is caught by compare.
        lay_tampered = temp / "lay-tampered"
        shutil.copytree(lay_cand, lay_tampered)
        (lay_tampered / "Layouts" / "test.json").write_bytes(b'{"tampered":true}\n')
        result = run(sys.executable, "-I", SCRIPT, "compare", "--candidate", lay_tampered, "--rederived", lay_rederived)
        check(result.returncode == 1 and "Layouts/test.json" in result.stderr,
              "compare refuses a modified file under Layouts/: " + result.stderr)

        if v4_tool:
            result = run(sys.executable, "-I", SCRIPT, "sign", "--candidate", lay_cand, "--key", temp / "keys" / "test.key", "--oscairn-sign", v4_tool)
            check(result.returncode == 0, "layouts candidate signs with Rust oscairn-sign package --layouts: " + result.stdout + result.stderr)
            lay_olib = lay_cand / lay_plan["archive"]
            result = run(v4_tool, "verify", lay_olib)
            check(result.returncode == 0 and f"archive org.oscairn.arpeggiator {test_id}" in result.stdout,
                  "layouts .olib passes oscairn-sign verify: " + result.stdout + result.stderr)
            with zipfile.ZipFile(lay_olib) as z:
                lm = json.loads(z.read("library.json"))
                build_part = next(p for p in lm["parts"] if p["kind"] == "build")
                lsha = build_part["listing"]["sha256"]
                listed_paths = {e["path"] for e in json.loads(z.read(f"blobs/{lsha[:2]}/{lsha}"))["files"]}
            check("Layouts/test.json" in listed_paths and "Layouts/widgets/foo.slint" in listed_paths,
                  "layouts .olib build part listing includes Layouts/ files: " + json.dumps(sorted(listed_paths)))
            lay_pkgs = temp / "packages-layouts"
            shutil.copytree(packages, lay_pkgs)
            result = run(sys.executable, "-I", SCRIPT, "record", "--candidate", lay_cand, "--oscairn-sign", v4_tool, "--packages", lay_pkgs)
            check(result.returncode == 0, "layouts release records: " + result.stdout + result.stderr)
            lay_checked = temp / "checked-layouts"
            (lay_checked / "packages" / "org.oscairn.arpeggiator").mkdir(parents=True)
            shutil.copytree(packages / "publishers", lay_checked / "publishers")
            shutil.copy(REPO / "repository-config.json", lay_checked)
            shutil.copy(REPO / "revoked.json", lay_checked)
            for f in ("0.1.5.json", "0.1.5.olib"):
                shutil.copy(lay_pkgs / "packages" / "org.oscairn.arpeggiator" / f, lay_checked / "packages" / "org.oscairn.arpeggiator")
            result = run(sys.executable, "-I", HERE / "build-index.py", "--check", "--oscairn-sign", v4_tool, "--repo", lay_checked,
                         "--cache", temp / "cache-layouts", "--out", temp / "site-layouts", "--serial", "0")
            check(result.returncode == 0, "build-index.py --check passes the layouts release: " + result.stdout + result.stderr)

        for case, obj, data, wanted in (
                ("wrong layouts filename", dict(good_layouts, file="other.zip"), layouts_zip, "the manifest is not valid"),
                ("unknown key in layouts", dict(good_layouts, extra=1), layouts_zip, "the manifest is not valid"),
                ("wrong layouts sha256", dict(good_layouts, sha256="0" * 64), layouts_zip, "not the size and SHA-256"),
                ("wrong layouts size", dict(good_layouts, size=len(layouts_zip) + 1), layouts_zip, "not the size and SHA-256"),
                ("symlink in layouts.zip", None, zip_bytes({"link": b"/etc/passwd"}, symlink="link"), "is a symbolic link"),
                ("executable bit in layouts.zip", None, zip_bytes({"run": b"text"}, executable="run"), "nothing executable"),
                ("ELF executable in layouts.zip", None, zip_bytes({"bin": b"\x7fELF" + bytes(32)}), "is an executable file"),
                ("script shebang in layouts.zip", None, zip_bytes({"run.sh": b"#!/bin/sh\n"}), "is an executable file"),
                ("path traversal in layouts.zip", None, zip_bytes({"../evil.json": b"x"}), "climbs out"),
                ("empty layouts.zip", None, zip_bytes({}), "has no files"),
                ("corrupt layouts.zip", None, b"not a zip", "is not a zip archive")):
            spec = obj if obj is not None else {"file": "layouts.zip", "sha256": hashlib.sha256(data).hexdigest(), "size": len(data)}
            release(change=with_layouts(spec, data))
            cand, res = verify()
            check(res.returncode == 1 and wanted in res.stderr and not (cand / "plan.json").exists(),
                  f"layouts: {case} is refused: " + res.stderr.strip()[-300:])

        server.shutdown()
    finally:
        shutil.rmtree(temp, ignore_errors=True)
    print("FAILED" if failures else "PASSED")
    return 1 if failures else 0


if __name__ == "__main__":
    if len(sys.argv) not in (2, 3):
        sys.exit(__doc__)
    sys.exit(main(*sys.argv[1:]))
