#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Imports a plugin release from one of Oscairn's forks (README.md, "Importing a release").

A fork's tag vX.Y.Z or oscairn-vX.Y.Z publishes a GitHub release holding oscairn-release.json
(the manifest, schemas/plugin-release.schema.json), one build file per platform and
licenses.tar.gz. Steps, each a command, as .github/workflows/import.yml runs them:

    import-release.py verify (--release <url> | --repo oscairn/<fork> --tag [oscairn-]vX.Y.Z | --from <url>)
                             --out <candidate> [--packages .] [--accept-license-change] [--first-release]
        Fetches the manifest and its files into <candidate>, and checks: the manifest against the
        schema; every file's SHA-256 and size; the source is an allowed Oscairn plugin repository and the tag is
        source.revision there; each build's libraries (Mach-O and ELF read here, so on any
        machine; of a Windows build only that it is an x86-64 DLL); the license and license files are the package's last release's. Writes
        plan.json, matrix.json (a runner for each platform) and sign.sh (the commands that sign
        it, for signing by hand). A build for a platform PLATFORMS has no row for (no Oscairn host
        to play it on) is left out of the candidate and said so, in the output, notice.txt and
        plan.json's notImported; a release with no other build is refused. The packages the
        manifest's dependencies.packages names must be here (not yanked, at that version or later),
        none the package itself, and none that needs the package back, directly or through others.
        An `init` (an init library archive and the Sound in it) is fetched and verified like a build;
        it stays in the candidate for plugin-check and is never put in the plugin's package. It is
        published beside the plugin, under README.md's init library exception: its package id must be
        <plugin id>.init, it is read without unpacking (INIT_FOLDERS only, no builds, no links, at
        most INIT_MAX_BYTES) and plan.json's initPackage says how it is signed and recorded.
        A package id with no release here is refused unless --first-release says this is its first
        release; the flag on an id that has a release is refused, and an id removed.json lists
        is refused either way. A first release is Oscairn's own publisher's (OWN_PUBLISHER), has
        no earlier license to compare with, and every other check is as strict; the output,
        first-release.txt and plan.json (firstRelease) show its license and source.
        A library-only release (kind library) and a model package's release (kind models,
        schemas/model-release.schema.json, oscairn RFC 0052) have no build and nothing to play. A model
        package's one library part is a zip of item folders, each refused unless a package here declares
        its type (Types/<that package's id>/ in its archive) and the item's document keeps that type's
        rules, and of the samples and waveforms they play (KEPT_TYPES), each file named by its id; it names its plugin's package in modelsFor, a soft relation and not a dependency. Each
        package of a source repository has its own tag prefix (<prefix>-vX.Y.Z) and one manifest per release.
    import-release.py plugin-check --candidate <candidate> --platform <p> --plugin-check <tool>
        Plays each plugin of that platform's build through oscairn-plugin-check, on that platform
        (with --library <init library> --sound <Sound> when the manifest has an `init`).
    import-release.py state-check --candidate <candidate> --platform <p> --plugin-check <tool> --source <checkout> --host-commit <sha> [--packages .]
        For each plugin whose manifest has `opensStateFrom` (RFC 0043's claim), every version of it this
        repository publishes from that version up to this one, each played with oscairn-plugin-check
        --state-from against the plugin's own saved test states for that version (the plugin
        repository's tests/states/<version>/*.state, at the release's source revision), on that platform's
        build of each. Writes state-check-<platform>.json (which versions, with what host commit),
        which `record` requires and keeps in the record. Any failure refuses the import before signing.
    import-release.py collect-state-checks --candidate <candidate> --from <artifacts>
        Takes each platform's state-check-<platform>.json from its own artifact folder into the candidate, after validating
        it (a regular file, at most 1 MiB, the expected shape); nothing else from those artifacts reaches the candidate.
    import-release.py compare --candidate <candidate> --rederived <candidate made again by verify>
        The sign job's check before signing: the candidate's files are byte for byte what verify makes of the release again.
    import-release.py sign --candidate <candidate> --key <key> --oscairn-sign <tool>
        What sign.sh does: signs each build and packs and signs the archive, and signs a copy of the init
        library with `oscairn-sign archive`. Nothing else sees the key.
    import-release.py record --candidate <candidate> --oscairn-sign <tool> [--packages .]
        Checks the archive with `oscairn-sign verify` against the publisher's key and writes
        packages/<id>/<version>.json and .olib, and the init library's the same way, after checking that
        what was signed holds the entries and bytes of the file plugin-check played.

The claim (`opensStateFrom`, `soundChanges`, per plugin) is passed to `oscairn-sign plugin-package`
as --opens-state-from and --sound-changes; `verify` refuses a malformed one before anything is signed.

Standard library only. Exits 1 and says every problem when anything is wrong.
"""
import argparse
import hashlib
import io
import json
import re
import shlex
import shutil
import struct
import subprocess
import sys
import tarfile
import tempfile
import unicodedata
import urllib.request
import zipfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
SCHEMA = HERE.parent / "schemas" / "plugin-release.schema.json"
LIBRARY_SCHEMA = HERE.parent / "schemas" / "library-release.schema.json"
MODEL_SCHEMA = HERE.parent / "schemas" / "model-release.schema.json"
MANIFEST = "oscairn-release.json"
LICENSES = "licenses.tar.gz"
FORKS = {f"https://github.com/oscairn/{name}" for name in ("dexed", "surge", "sfizz", "sst-effects", "setBfree", "arpeggiator")}
# First-party plugins, not forks.
FIRST_PARTY = {f"https://github.com/oscairn/{name}" for name in ("va", "sampler", "fm", "organ", "effects", "piano", "ep", "classical-organ", "matriarch", "la", "factory-library", "chillbeast-modular")}
# One row per platform: the runner plugin-check runs on, and the binary a build must be
# (Mach-O CPU type, ELF machine or PE machine). Another platform is another row.
PLATFORMS = {
    "macos-arm64": {"runner": "macos-15", "macho": 0x0100000C},
    "linux-arm64": {"runner": "ubuntu-24.04-arm", "elf": 183},
    "linux-x86_64": {"runner": "ubuntu-24.04", "elf": 62},
    "windows-x86_64": {"runner": "windows-2025", "pe": 0x8664},
}
# Oscairn's Linux allowlist (oscairn docs/plugin-porting.md, "The Linux allowlist"): what every
# image carries, and the newest glibc and libstdc++ symbol versions every image has.
LINUX_LIBRARIES = {
    "libc.so.6", "libm.so.6", "libmvec.so.1", "libdl.so.2", "libpthread.so.0", "librt.so.1", "ld-linux-aarch64.so.1",
    "ld-linux-x86-64.so.2",
    "libgcc_s.so.1", "libstdc++.so.6", "libasound.so.2", "libX11.so.6", "libXext.so.6", "libXrandr.so.2", "libXinerama.so.1",
    "libXcursor.so.1", "libXrender.so.1", "libfreetype.so.6", "libfontconfig.so.1",
}
NEWEST = {"GLIBC_": (2, 44), "GLIBCXX_": (3, 4, 34)}
MAX_FILE = 1900 * 2**20  # as the schema's build size
MAX_MANIFEST = 1 << 20
MAX_LICENSE = 16 << 20
# The init library exception (README.md): what a library published with its plugin may hold.
INIT_MAX_BYTES = 8 << 20  # the archive, and its entries' sizes added up
INIT_MAX_ENTRIES = 256
PART_MAX_ENTRIES = 65536  # an assets or examples part zip (RFC 0050)
INIT_FOLDERS = ("Sounds", "Samples", "Waveforms", "Items", "Types", "Licenses")  # no Plugins/, no Assets/
MAX_SOUND = 4 << 20
MAX_BESIDE = 95 * 2**20  # an archive beside its record: GitHub refuses files over 100 MiB
PLUGIN_CHECK_SECONDS = 600
# A library-only release (README.md, "A library release") may come from a first-party repository or
# the host repository, where the item types' source of truth is; a plugin release may not come from the latter.
LIBRARY_SOURCES = FIRST_PARTY | {"https://github.com/oscairn/oscairn"}
MAX_TYPE_FILE = 64 << 10  # a type manifest, as the archive reader's
OWN_PUBLISHER = "org.oscairn"  # the only publisher a first release may be for
DOTTED = re.compile(r"[0-9]{1,9}(\.[0-9]{1,9}){0,3}")  # a claim's versions, as oscairn's dottedVersion reads them
MAX_SOUND_CHANGES = 1000  # bytes
STATE_CHECK = "state-check-{}.json"
STATE_CHECK_FORMAT = "oscairn.state-check"


class Refused(Exception):
    pass


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def key_id(key):
    return hashlib.sha256(bytes.fromhex(key)).hexdigest()[:16]


def version_key(version):  # as build-index.py orders versions
    return [(0, int(part), "") if part.isdigit() else (1, 0, part) for part in re.split(r"[.+-]", version)]


def download(url, path, limit):
    """Streams url to path, refusing more than limit bytes."""
    received = 0
    with urllib.request.urlopen(url, timeout=120) as response, open(path, "wb") as out:
        for chunk in iter(lambda: response.read(1 << 20), b""):
            received += len(chunk)
            if received > limit:
                raise Refused(f"{url} is over {limit} bytes")
            out.write(chunk)


# The schema ----------------------------------------------------------------------------------

KEYWORDS = {"$schema", "$id", "title", "description", "type", "const", "enum", "pattern", "minLength", "maxLength",
            "minimum", "maximum", "properties", "required", "additionalProperties", "items", "minItems", "maxItems"}
TYPES = {"object": dict, "array": list, "string": str, "integer": int}


def validate(value, schema, where="manifest"):
    """The problems with value under schema: the JSON Schema keywords in KEYWORDS, and no others."""
    unknown = set(schema) - KEYWORDS
    if unknown:
        raise ValueError(f"the schema uses {sorted(unknown)}, which import-release.py does not check")
    kind = schema.get("type")
    if kind and (not isinstance(value, TYPES[kind]) or isinstance(value, bool)):
        return [f"{where} is not of type {kind}"]
    problems = []
    if "const" in schema and (value != schema["const"] or isinstance(value, bool)):
        problems.append(f"{where} is not {json.dumps(schema['const'])}")
    if "enum" in schema and value not in schema["enum"]:
        problems.append(f"{where} is not one of {schema['enum']}")
    if isinstance(value, str):
        if "pattern" in schema:
            if not (schema["pattern"].startswith("^") and schema["pattern"].endswith("$")):
                raise ValueError(f"the schema's pattern {schema['pattern']} is not anchored")
            if not re.fullmatch(schema["pattern"], value):
                problems.append(f"{where} does not match {schema['pattern']}")
        if len(value) < schema.get("minLength", 0) or len(value) > schema.get("maxLength", len(value)):
            problems.append(f"{where} has a length out of range")
    if isinstance(value, int) and not isinstance(value, bool):
        if value < schema.get("minimum", value) or value > schema.get("maximum", value):
            problems.append(f"{where} is out of range")
    if isinstance(value, dict):
        for name in schema.get("required", []):
            if name not in value:
                problems.append(f"{where} has no `{name}`")
        properties = schema.get("properties", {})
        for name, item in value.items():
            if name in properties:
                problems += validate(item, properties[name], f"{where}.{name}")
            elif schema.get("additionalProperties", True) is False:
                problems.append(f"{where} has `{name}`, which the schema does not allow")
    if isinstance(value, list):
        if len(value) < schema.get("minItems", 0) or len(value) > schema.get("maxItems", len(value)):
            problems.append(f"{where} has a count of items out of range")
        if "items" in schema:
            for i, item in enumerate(value):
                problems += validate(item, schema["items"], f"{where}[{i}]")
    return problems


# Libraries -----------------------------------------------------------------------------------

def cstring(data, at, end):
    stop = data.find(b"\0", at, end)
    if at >= end or stop < 0:
        raise ValueError("a name without its end")
    return data[at:stop].decode("utf-8", "replace")


def macho_problems(data, cpu):
    """A macOS build may load only /usr/lib/ and /System/ libraries, with no LC_RPATH."""
    magic = struct.unpack_from(">I", data)[0]
    if magic in (0xCAFEBABE, 0xCAFEBABF):
        wide, count = magic == 0xCAFEBABF, struct.unpack_from(">I", data, 4)[0]
        if count > 16:
            raise ValueError("too many slices")
        problems, cpus = [], []
        for i in range(count):
            at = 8 + i * (32 if wide else 20)
            slice_cpu, = struct.unpack_from(">I", data, at)
            offset, size = struct.unpack_from(">QQ" if wide else ">II", data, at + 8)
            if offset + size > len(data):
                raise ValueError("a slice outside the file")
            cpus.append(slice_cpu)
            problems += thin_problems(data[offset:offset + size], None)
        return problems + ([] if cpu in cpus else [f"has no slice for CPU type {cpu:#x}"])
    return thin_problems(data, cpu)


def thin_problems(data, cpu):
    magic = struct.unpack_from("<I", data)[0]
    if magic not in (0xFEEDFACE, 0xFEEDFACF):
        raise ValueError("not a little-endian Mach-O file")
    file_cpu, ncmds, sizeofcmds = struct.unpack_from("<I", data, 4)[0], *struct.unpack_from("<II", data, 16)
    first = 32 if magic == 0xFEEDFACF else 28
    end = first + sizeofcmds
    if ncmds > 65536 or end > len(data):
        raise ValueError("load commands outside the file")
    problems = [] if cpu is None or file_cpu == cpu else [f"is CPU type {file_cpu:#x}, not {cpu:#x}"]
    at = first
    for _ in range(ncmds):
        cmd, size = struct.unpack_from("<II", data, at)
        if size < 8 or at + size > end:
            raise ValueError("a load command outside its table")
        if cmd in (0xC, 0x80000018, 0x8000001F, 0x20, 0x80000023):  # load, weak, reexport, lazy, upward
            name = cstring(data, at + struct.unpack_from("<I", data, at + 8)[0], at + size)
            if not name.startswith(("/usr/lib/", "/System/")):
                problems.append(f"loads {name}, which is not under /usr/lib/ or /System/")
        elif cmd == 0x8000001C:
            problems.append(f"has an LC_RPATH, {cstring(data, at + struct.unpack_from('<I', data, at + 8)[0], at + size)}")
        at += size
    return problems


def elf_problems(data, machine):
    """A Linux build may need only the allowlist's libraries and symbol versions, with no RPATH or RUNPATH."""
    if data[:4] != b"\x7fELF" or data[4] != 2 or data[5] != 1:
        raise ValueError("not a 64-bit little-endian ELF file")
    problems = []
    if struct.unpack_from("<H", data, 18)[0] != machine:
        problems.append(f"is ELF machine {struct.unpack_from('<H', data, 18)[0]}, not {machine}")
    phoff, = struct.unpack_from("<Q", data, 32)
    phsize, phnum = struct.unpack_from("<HH", data, 54)
    segments = [struct.unpack_from("<IIQQQQ", data, phoff + i * phsize) for i in range(phnum)]  # type, flags, offset, vaddr, paddr, filesz
    dynamic = next((s for s in segments if s[0] == 2), None)
    if dynamic is None:
        return problems  # static: it loads nothing

    def placed(address):
        for kind, _, offset, vaddr, _, size in segments:
            if kind == 1 and vaddr <= address < vaddr + size:
                return offset + address - vaddr
        raise ValueError("an address outside the file")

    entries = {}
    for at in range(dynamic[2], min(dynamic[2] + dynamic[5], len(data)) - 15, 16):
        tag, value = struct.unpack_from("<QQ", data, at)
        if tag == 0:
            break
        entries.setdefault(tag, []).append(value)
    if 5 not in entries:
        raise ValueError("no string table")
    strings = placed(entries[5][0])
    name = lambda offset: cstring(data, strings + offset, len(data))
    for offset in entries.get(1, []):
        if name(offset) not in LINUX_LIBRARIES:
            problems.append(f"needs {name(offset)}, which is not in every Oscairn image")
    for tag, what in ((15, "RPATH"), (29, "RUNPATH")):
        for offset in entries.get(tag, []):
            problems.append(f"has a {what}, {name(offset)}")
    if 0x6FFFFFFE in entries:  # VERNEED: each Verneed and its Vernaux list
        entry = placed(entries[0x6FFFFFFE][0])
        for _ in range(min(entries.get(0x6FFFFFFF, [0])[0], 4096)):
            count, _, aux, following = struct.unpack_from("<HHIII", data, entry)[1:]
            aux += entry
            for _ in range(count):
                version = name(struct.unpack_from("<I", data, aux + 8)[0])
                for prefix, newest in NEWEST.items():
                    if version.startswith(prefix):
                        parts = version[len(prefix):].split(".")
                        if not all(p.isdigit() and len(p) <= 6 for p in parts):
                            problems.append(f"needs {version}, not a released version")
                        elif tuple(map(int, parts)) > newest:
                            problems.append(f"needs {version}, newer than the image's {prefix}{'.'.join(map(str, newest))}")
                step = struct.unpack_from("<I", data, aux + 12)[0]
                if not step:
                    break
                aux += step
            if not following:
                break
            entry += following
    return list(dict.fromkeys(problems))  # a version libc.so.6 and libm.so.6 both give is said once


def pe_problems(data, machine):
    """A Windows build must be a 64-bit DLL for `machine`. The libraries it imports are not checked: Oscairn has no allowlist for Windows."""
    if data[:2] != b"MZ":
        raise ValueError("not a PE file")
    at, = struct.unpack_from("<I", data, 0x3C)
    if data[at:at + 4] != b"PE\0\0":
        raise ValueError("not a PE file")
    file_machine, flags, magic = *struct.unpack_from("<H", data, at + 4), *struct.unpack_from("<HH", data, at + 22)
    problems = [] if file_machine == machine else [f"is PE machine {file_machine:#x}, not {machine:#x}"]
    if magic != 0x20B:
        problems.append("is not a 64-bit (PE32+) image")
    if not flags & 0x2000:
        problems.append("is not a DLL")
    return problems


def library_problems(path, platform):
    row = PLATFORMS[platform]
    data = path.read_bytes()  # shortcut: whole build in memory, fine below MAX_FILE on a runner; stream it if builds grow
    try:
        if "macho" in row:
            return macho_problems(data, row["macho"])
        return pe_problems(data, row["pe"]) if "pe" in row else elf_problems(data, row["elf"])
    except (ValueError, struct.error) as e:
        return [f"cannot be read: {e}"]


def removed_versions(packages):
    """removed.json's entries (README.md): versions maintainers deleted, which stay refused."""
    path = packages / "removed.json"
    return json.loads(path.read_bytes()).get("versions", []) if path.exists() else []


# The publisher's claim (oscairn RFC 0043) -----------------------------------------------------

def dotted_key(version):
    """A dotted number as oscairn's assets::older compares it: numerically, missing parts 0."""
    parts = [int(p) for p in version.split(".")]
    return parts + [0] * (4 - len(parts))


def claim_problems(manifest):
    """What is wrong with the plugins' claims, as oscairn's reader refuses a package for it (core/control/src/package.cpp):
    both versions dotted numbers, the oldest not newer than the plugin's, soundChanges only with opensStateFrom,
    not empty and at most 1,000 bytes. Unicode categories C (control, format, surrogate, private use, unassigned) and Z (separators) other than U+0020 are refused too (a note goes on to the command line and the pull request)."""
    problems = []
    for p in manifest["plugins"]:
        opens, changes = p.get("opensStateFrom"), p.get("soundChanges")
        if opens is None and changes is None:
            continue
        if opens is None:
            problems.append(f"{p['id']} says soundChanges without opensStateFrom")
            continue
        if not DOTTED.fullmatch(p["version"]) or not DOTTED.fullmatch(opens):
            problems.append(f"{p['id']}: opensStateFrom needs versions that are dotted numbers (at most four parts): {p['version']} and {opens}")
        elif dotted_key(opens) > dotted_key(p["version"]):
            problems.append(f"{p['id']}: opensStateFrom {opens} is newer than its version {p['version']}")
        if changes is not None:
            if not changes.strip() or len(changes.encode("utf-8", "replace")) > MAX_SOUND_CHANGES:
                problems.append(f"{p['id']}: soundChanges is empty or over {MAX_SOUND_CHANGES} bytes")
            if any(c != " " and unicodedata.category(c)[0] in "CZ" for c in changes):
                problems.append(f"{p['id']}: soundChanges has a control, format, surrogate, private-use, unassigned or separator character other than a plain space")
    return problems


# The previous release ------------------------------------------------------------------------

def previous_release(packages, package_id):
    records = sorted((packages / "packages" / package_id).glob("*.json"), key=lambda p: version_key(p.stem))
    if not records:
        raise Refused(f"no release of {package_id} here yet: a first release of a new package id is imported only when asked for"
                      " (--first-release; the workflow's first-release input), or is submitted by hand (README.md)")
    path = records[-1]
    return path, json.loads(path.read_bytes())


def previous_license_files(path, record, temp):
    """Each license file in the previous release's archive, by name: its SHA-256."""
    archive = record["archive"]
    if "path" in archive:
        if "/" in archive["path"] or archive["path"].startswith("."):
            raise Refused(f"{path}: `archive.path` must name a file beside it")
        olib = path.parent / archive["path"]
    else:
        olib = temp / "previous.olib"
        download(archive["url"], olib, archive["size"])
    if sha256_file(olib) != archive["sha256"]:
        raise Refused(f"{path}: its archive is not the SHA-256 it gives")
    with zipfile.ZipFile(olib) as z:
        if z.getinfo("library.json").file_size > MAX_MANIFEST:
            raise Refused(f"{path}: its archive's manifest is over 1 MiB")
        manifest = json.loads(z.read("library.json"))
        if manifest.get("format") == "oscairn.package":
            out = {}
            for part in manifest.get("parts", []):
                if part.get("kind") == "licenses":
                    digest = part["listing"]["sha256"]
                    listing = json.loads(z.read(f"blobs/{digest[:2]}/{digest}"))
                    for entry in listing.get("files", []):
                        out[Path(entry["path"]).name] = entry["sha256"]
            return out
        files = manifest.get("files", {})
    return {name[len("Licenses/"):]: digest for name, digest in files.items() if name.startswith("Licenses/")}


# Package dependencies -----------------------------------------------------------------------

def live_releases(packages, package_id):
    """The package's records here that are not yanked, newest first: (version, record)."""
    records = []
    for path in (packages / "packages" / package_id).glob("*.json"):
        r = json.loads(path.read_bytes())
        if r.get("yanked") is None:
            records.append((r["release"], r))
    return sorted(records, key=lambda x: version_key(x[0]), reverse=True)


def package_dependency_problems(packages, package_id, needs, arriving=()):
    """As build-index.py checks `dependencies.packages` (each package here, of any kind, not yanked, at
    that version or later), and that none is the package itself or needs it back: the device
    refuses a cycle when it installs, and a release that makes one should not be published."""
    problems = []
    for need in needs:
        if need["id"] == package_id:
            problems.append(f"{package_id} cannot depend on itself (dependencies.packages names it)")
            continue
        if need["id"] in arriving:  # the init library, published in this very run (init_problems checks it)
            continue
        have = live_releases(packages, need["id"])
        if not any(version_key(v) >= version_key(need["version"]) for v, _ in have):
            problems.append(f"needs the package {need['id']} {need['version']} or later, which this repository does not have")
            continue
        # The newest release of it, and of what it needs in turn: does the chain come back to this package?
        seen, stack = set(), [(need["id"], [package_id, need["id"]])]
        while stack:
            current, chain = stack.pop()
            if current in seen:
                continue
            seen.add(current)
            releases = live_releases(packages, current)
            for further in (releases[0][1].get("dependencies", {}).get("packages", []) if releases else []):
                if further.get("id") == package_id:
                    problems.append(f"a cycle of package dependencies: {' -> '.join(chain + [package_id])}")
                else:
                    stack.append((further.get("id"), chain + [further.get("id")]))
    return problems


# The init library (README.md, "The init library exception") ----------------------------------

EXECUTABLE_MAGIC = (b"\x7fELF", b"MZ", b"#!", b"\xfe\xed\xfa\xce", b"\xfe\xed\xfa\xcf", b"\xce\xfa\xed\xfe", b"\xcf\xfa\xed\xfe",
                    b"\xca\xfe\xba\xbe", b"\xca\xfe\xba\xbf", b"\xbe\xba\xfe\xca")


def init_entry_name_problem(name):
    """Why an archive entry's name is refused (as oscairn's reader refuses it), or None."""
    path = name[:-1] if name.endswith("/") else name
    if not path or len(name.encode("utf-8", "replace")) > 1024:
        return "has an empty or over-long name"
    if name.startswith("/") or "\\" in name or ":" in name or any(ord(c) < 32 or ord(c) == 127 for c in name):
        return "is absolute or names a drive, uses a backslash or has a control character"
    parts = path.split("/")
    if any(part in ("", ".", "..") for part in parts):
        return "climbs out or has an empty component"
    if any(part.startswith(".") for part in parts):
        return "is hidden"
    return None


def init_archive_problems(path, library_id, plugins, sound, license_, source):
    """What the init library exception refuses in the archive at `path`, read in place (nothing is
    unpacked here): every entry a safe path in INIT_FOLDERS, no link or executable, no plugin build,
    at most INIT_MAX_ENTRIES entries and INIT_MAX_BYTES, its manifest this library's (one id, one
    Sound, the license and source stated), every entry listed in `files` with its SHA-256, and the
    Sound's nodes the release's own plugins at the versions the release has. Returns (problems, manifest)."""
    problems = []
    try:
        z = zipfile.ZipFile(path)
    except (zipfile.BadZipFile, OSError) as e:
        return [f"is not a library archive: {e}"], None
    with z:
        infos = z.infolist()
        if len(infos) > INIT_MAX_ENTRIES:
            return [f"has {len(infos)} entries, over the {INIT_MAX_ENTRIES} an init library may have"], None
        names = [i.filename for i in infos]
        for name in sorted({n for n in names if names.count(n) > 1}):
            problems.append(f"has the entry {name} twice (a second library.json would be a second library id)")
        lowered = {}
        for n in names:
            lowered.setdefault(n.lower(), set()).add(n)
        problems += [f"has entries that differ only in case: {sorted(group)}" for group in lowered.values() if len(group) > 1]
        total, files = 0, {}
        for info in infos:
            name = info.filename
            why = init_entry_name_problem(name)
            if why:
                problems.append(f"entry {name!r} {why}")
                continue
            mode = info.external_attr >> 16 if info.create_system == 3 else 0
            if mode & 0o170000 == 0o120000:
                problems.append(f"entry {name} is a symbolic link")
                continue
            if mode & 0o170000 not in (0, 0o100000, 0o040000) or (mode & 0o111 and not name.endswith("/")):
                problems.append(f"entry {name} is not a plain file (mode {mode:o}): nothing executable goes in an init library")
                continue
            if info.flag_bits & 1:
                problems.append(f"entry {name} is encrypted")
                continue
            if name.endswith("/"):
                continue
            total += info.file_size
            if name in ("library.json", "library.sig"):
                if name == "library.json" and info.file_size > MAX_MANIFEST:
                    problems.append("library.json is over 1 MiB")
                continue
            if "/" not in name or name.split("/")[0] not in INIT_FOLDERS:
                problems.append(f"entry {name} is outside {', '.join(f + '/' for f in INIT_FOLDERS)} (an init library holds a Sound, its samples and waveforms, type manifests and license texts: no Plugins/, no Assets/)")
                continue
            files[name] = info
        if total > INIT_MAX_BYTES:
            problems.append(f"holds {total} bytes uncompressed, over the {INIT_MAX_BYTES} an init library may hold")
        if "library.json" not in names:
            problems.append("has no library.json")
        if problems:
            return problems, None
        # Entry by entry, each read no further than it declares; the bytes read are what is hashed and checked.
        data = {}
        try:
            for name, info in files.items():
                with z.open(info) as f:
                    body = f.read(info.file_size + 1)
                if len(body) != info.file_size:
                    problems.append(f"entry {name} is not the size it declares")
                    continue
                if body.startswith(EXECUTABLE_MAGIC):
                    problems.append(f"entry {name} is an executable file: nothing executable goes in an init library")
                data[name] = body
            manifest_bytes = z.read("library.json")
        except (zipfile.BadZipFile, NotImplementedError, RuntimeError, OSError, EOFError) as e:
            return problems + [f"cannot be read: {e}"], None
    if problems:
        return problems, None
    try:
        manifest = json.loads(manifest_bytes)
        if not isinstance(manifest, dict):
            raise ValueError
    except ValueError:
        return ["library.json is not a JSON object"], None
    for field, want in (("format", "oscairn.library"), ("version", 3), ("kind", "library"), ("id", library_id)):
        if manifest.get(field) != want or isinstance(manifest.get(field), bool):
            problems.append(f"library.json's {field} is {json.dumps(manifest.get(field))}, not {json.dumps(want)}")
    if manifest.get("plugins") != [] or manifest.get("assets") is not None:
        problems.append("library.json lists plugins or an asset library: an init library holds a Sound and its content, no plugin builds")
    if manifest.get("license") != license_:
        problems.append(f"library.json's license is {json.dumps(manifest.get('license'))}, not {license_} (init.library.license, else the plugin's)")
    if manifest.get("source") != source:
        problems.append(f"library.json's source is {json.dumps(manifest.get('source'))}, not the plugin's {json.dumps(source)}")
    listed = manifest.get("files")
    if not isinstance(listed, dict) or listed.keys() != data.keys():
        problems.append("library.json's `files` does not list exactly the archive's entries besides library.json and library.sig")
    else:
        problems += [f"entry {n} is not the SHA-256 library.json lists" for n, body in data.items() if hashlib.sha256(body).hexdigest() != listed[n]]
    if "LicenseRef-" in license_ and not any(n.startswith("Licenses/") for n in data):
        problems.append(f"library.json's license {license_} names a LicenseRef- and the archive has no text under Licenses/ (the rule for every package)")
    items = manifest.get("items")
    if not (isinstance(items, list) and len(items) == 1 and isinstance(items[0], dict) and items[0].get("kind") == "sound" and items[0].get("id") == sound):
        return problems + [f"library.json's items are not exactly the one Sound {sound} (init.sound)"], manifest
    folder = items[0].get("path")
    document = f"{folder}/sound.json" if isinstance(folder, str) else None
    if document not in data or len(data[document]) > MAX_SOUND:
        return problems + [f"the Sound {sound} has no sound.json at its path {folder}"], manifest
    try:
        nodes = json.loads(data[document]).get("nodes")
        nodes = list(nodes.values()) if isinstance(nodes, dict) else nodes
        plays = [(n["plugin"]["id"], n["plugin"]["version"]) for n in nodes]
    except (ValueError, AttributeError, KeyError, TypeError):
        return problems + [f"{document} is not a Sound whose nodes name their plugins"], manifest
    have = {p["id"]: p["version"] for p in plugins}
    for plugin_id, version in plays:
        if plugin_id not in have:
            problems.append(f"the Sound {sound} plays {plugin_id}, which this release does not have")
        elif version != have[plugin_id]:
            problems.append(f"the Sound {sound} was saved with {plugin_id} {version}, and this release's is {have[plugin_id]}: a host opens a Sound only with the version it was saved with")
    if not any(plugin_id in have for plugin_id, _ in plays):
        problems.append(f"the Sound {sound} plays none of this release's plugins")
    return problems, manifest


def extract_init_part(init_path, dest):
    """Extracts the verified init library archive's content files (excluding library.json and library.sig)
    into `dest` for packing as a required library part (RFC 0050)."""
    dest.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(init_path) as z:
        for info in z.infolist():
            name = info.filename
            if name.endswith("/") or name in ("library.json", "library.sig"):
                continue
            target = dest / name
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(z.read(info))
            target.chmod(0o644)


def init_exception(packages, package, manifest, init_path, held, publisher, accept, problems, out=None):
    """The init library (RFC 0050): validates the archive `init` names and returns a plan entry for
    packing it as a required library part inside the plugin package; None, with problems added, when
    any check fails. `held` is the id its archive declares, None when it could not be read."""
    library_id, version = f"{package['id']}.init", package["version"]
    before = len(problems)
    init = manifest["init"]
    if held != library_id:
        problems.append(f"the init library is {held}: a release may pack only its own init library, {library_id} (its package id and .init)")
        return None
    license_ = init["library"].get("license", manifest["license"])
    source = {"url": manifest["source"]["url"], "revision": manifest["source"]["revision"]}
    found, contents = init_archive_problems(init_path, library_id, manifest["plugins"], init["sound"], license_, source)
    problems += [f"{init['library']['file']} (init library) {p}" for p in found]
    needs = []
    if contents is not None and not found:
        needs = contents.get("dependencies", {}).get("packages", [])
        problems += [f"the init library {p}" for p in package_dependency_problems(packages, package["id"], needs)]
    if len(problems) > before:
        return None
    folder = f"init-part/{library_id}"
    if out is not None:
        extract_init_part(init_path, out / folder)
    return {
        "id": library_id, "version": version, "name": contents["name"], "folder": folder,
        **({"license": license_} if license_ != manifest["license"] else {}),
        "packageDependencies": needs,
    }


def normalized(manifest):
    """A manifest with the defaults oscairn-sign's writer fills in for what a reader treats as absent
    (no assets or dependencies, an item without signatures), so a file that left them out compares
    equal to its re-signed archive."""
    m = dict(manifest)
    for field, default in (("assets", None), ("dependencies", {"assets": []})):
        if m.get(field) is None:
            m[field] = default
    m["items"] = [{"signatures": [], **i} if isinstance(i, dict) else i for i in m.get("items", [])]
    return m


def derived_problems(original, signed):
    """The archive signed and published must be the file plugin-check played, re-signed: the same
    entries with the same bytes (library.sig aside), and a manifest with the same content."""
    problems = []
    with zipfile.ZipFile(original) as a, zipfile.ZipFile(signed) as b:
        before = {i.filename: i for i in a.infolist() if i.filename not in ("library.json", "library.sig")}
        after = {i.filename: i for i in b.infolist() if i.filename not in ("library.json", "library.sig")}
        for name in sorted(set(before) ^ set(after)):
            problems.append(f"{name} is {'only in the file that was checked' if name in before else 'only in the archive signed'}")
        for name in sorted(set(before) & set(after)):
            if before[name].is_dir() or after[name].is_dir():
                continue
            if before[name].file_size != after[name].file_size or a.read(before[name]) != b.read(after[name]):
                problems.append(f"{name} differs between the file that was checked and the archive signed")
        if normalized(json.loads(a.read("library.json"))) != normalized(json.loads(b.read("library.json"))):
            problems.append("library.json differs between the file that was checked and the archive signed")
    return problems


# verify --------------------------------------------------------------------------------------

TAG = r"(?:[A-Za-z0-9][A-Za-z0-9._-]{0,63}-)?v[0-9]+\.[0-9]+\.[0-9]+"  # vX.Y.Z or oscairn-vX.Y.Z; a library release's <id>-vX.Y.Z and a model package's <prefix>-vX.Y.Z too (verify checks which)


def where_from(args):
    """The release's download address, and the fork it is on (None for --from)."""
    if args.release:
        m = re.fullmatch(r"https://github\.com/(oscairn/[A-Za-z0-9._-]+)/releases/tag/(" + TAG + ")", args.release)
        if not m:
            raise Refused(f"{args.release} is not https://github.com/oscairn/<fork>/releases/tag/[oscairn-]vX.Y.Z (or a package's <prefix>-vX.Y.Z)")
        args.repo, args.tag = m.groups()
    if args.repo:
        if not re.fullmatch(r"oscairn/[A-Za-z0-9._-]+", args.repo) or not re.fullmatch(TAG, args.tag or ""):
            raise Refused("--repo is oscairn/<fork> and --tag vX.Y.Z or oscairn-vX.Y.Z (or a package's <prefix>-vX.Y.Z)")
        return f"https://github.com/{args.repo}/releases/download/{args.tag}/", f"https://github.com/{args.repo}"
    if not args.from_:
        raise Refused("give --release, --repo and --tag, or --from")
    return args.from_.rstrip("/") + "/", None


def resolve_tag(url, tag, git_base):
    """The commit the tag names in the fork, peeled when annotated."""
    remote = git_base.rstrip("/") + "/" + url[len("https://github.com/"):]
    run = subprocess.run(["git", "ls-remote", "--tags", remote, f"refs/tags/{tag}", f"refs/tags/{tag}^{{}}"],
                         capture_output=True, text=True, timeout=120)
    if run.returncode != 0:
        raise Refused(f"cannot read {url}'s tags: {run.stderr.strip()}")
    refs = dict(reversed(line.split("\t")) for line in run.stdout.splitlines() if "\t" in line)
    return refs.get(f"refs/tags/{tag}^{{}}") or refs.get(f"refs/tags/{tag}")


def part_zip_problems(path, kind, dest=None):
    """What is refused in an `assets` or `examples` part zip (RFC 0050): safe paths only (no
    traversal, absolute paths, backslashes, drives, control chars or hidden components), no
    symlinks, no executable bits or executable magic bytes, no encrypted entries, no duplicate or
    case-colliding entries, within PART_MAX_ENTRIES and MAX_FILE bytes uncompressed, and non-empty.
    For `examples`, no files under Plugins/. When dest is given and the archive is clean, extracts
    each checked file's bytes into dest."""
    problems = []
    try:
        z = zipfile.ZipFile(path)
    except (zipfile.BadZipFile, OSError) as e:
        return [f"is not a zip archive: {e}"]
    with z:
        infos = z.infolist()
        if len(infos) > PART_MAX_ENTRIES:
            return [f"has {len(infos)} entries, over the {PART_MAX_ENTRIES} a {kind} part may have"]
        names = [i.filename for i in infos]
        for name in sorted({n for n in names if names.count(n) > 1}):
            problems.append(f"has the entry {name} twice")
        lowered = {}
        for n in names:
            lowered.setdefault(n.lower(), set()).add(n)
        problems += [f"has entries that differ only in case: {sorted(group)}" for group in lowered.values() if len(group) > 1]
        total, files = 0, []
        for info in infos:
            name = info.filename
            why = init_entry_name_problem(name)
            if why:
                problems.append(f"entry {name!r} {why}")
                continue
            mode = info.external_attr >> 16 if info.create_system == 3 else 0
            if mode & 0o170000 == 0o120000:
                problems.append(f"entry {name} is a symbolic link")
                continue
            if mode & 0o170000 not in (0, 0o100000, 0o040000) or (mode & 0o111 and not name.endswith("/")):
                problems.append(f"entry {name} is not a plain file (mode {mode:o}): nothing executable goes in a {kind} part")
                continue
            if info.flag_bits & 1:
                problems.append(f"entry {name} is encrypted")
                continue
            if name.endswith("/"):
                continue
            if kind in ("examples", "library") and name.split("/")[0] == "Plugins":
                what = "an example library" if kind == "examples" else "a library"
                problems.append(f"entry {name} is under Plugins/: no plugin builds go in {what}")
                continue
            total += info.file_size
            files.append(info)
        if total > MAX_FILE:
            problems.append(f"holds {total} bytes uncompressed, over the {MAX_FILE} a {kind} part may hold")
        if not files and not problems:
            problems.append("has no files")
        if problems:
            return problems
        if dest is not None:
            dest.mkdir(parents=True, exist_ok=True)
        try:
            for info in files:
                name = info.filename
                target = dest / name if dest is not None else None
                if target is not None:
                    target.parent.mkdir(parents=True, exist_ok=True)
                received = 0
                head = b""
                with z.open(info) as src:
                    out_file = open(target, "wb") if target is not None else None
                    try:
                        while True:
                            chunk = src.read(1 << 20)
                            if not chunk:
                                break
                            if len(head) < 4:
                                head += chunk[:4 - len(head)]
                            received += len(chunk)
                            if received > info.file_size:
                                problems.append(f"entry {name} is larger than the size it declares")
                                break
                            if out_file is not None:
                                out_file.write(chunk)
                    finally:
                        if out_file is not None:
                            out_file.close()
                if received < info.file_size:
                    problems.append(f"entry {name} is not the size it declares")
                elif head.startswith(EXECUTABLE_MAGIC):
                    problems.append(f"entry {name} is an executable file: nothing executable goes in a {kind} part")
                elif target is not None:
                    target.chmod(0o644)
        except (zipfile.BadZipFile, NotImplementedError, RuntimeError, OSError, EOFError) as e:
            problems.append(f"cannot be read: {e}")
    if problems and dest is not None:
        shutil.rmtree(dest, ignore_errors=True)
    return problems


def commands(plan, key, tool):
    """The oscairn-sign commands that sign the candidate, run in it: each build, then the format 4 archive."""
    out = []
    if plan.get("kind") == "library":
        package = [tool, "library-package", "--key", key, "--release", plan["version"], "--license", plan["license"]]
        for f in plan["licenseFiles"]:
            package += ["--license-file", f]
        package += ["--source", plan["source"]["url"], plan["source"]["revision"]]
        for d in plan["packageDependencies"]:
            package += ["--package-dependency", d["id"], d["version"]]
        if plan.get("modelsFor"):  # a model package (RFC 0052): the soft relation, never a dependency
            mf = plan["modelsFor"]
            package += ["--models-for", mf["id"] + (f"@{mf['version']}" if mf.get("version") else "")]
        return [package + [plan["archive"], plan["id"], plan["name"], "tree"]]
    plugins = ",".join(f"{p['id']}@{p['version']}" for p in plan["plugins"])
    for b in plan["builds"]:
        out.append([tool, "build", key, "clap", plugins, plan["version"], b["platform"], b["path"]])
    package = [tool, "package", "--key", key, "--id", plan["id"], "--name", plan["name"], "--release", plan["version"],
               "--license", plan["license"]]
    for f in plan["licenseFiles"]:
        package += ["--license-file", f]
    package += ["--source", plan["source"]["url"], plan["source"]["revision"]]
    for d in plan.get("packageDependencies", []):
        package += ["--package-dependency", d["id"], d["version"]]
    own_assets = {a["id"] for a in plan.get("assets", [])}
    seen_asset_deps = set()
    for d in plan.get("dependencies", []):
        if d["id"] not in own_assets and (d["id"], d["version"]) not in seen_asset_deps:
            seen_asset_deps.add((d["id"], d["version"]))
            package += ["--asset-dependency", d["id"], d["version"]]
    for p in plan["plugins"]:
        for d in p.get("assets", []):
            if d["id"] not in own_assets and (d["id"], d["version"]) not in seen_asset_deps:
                seen_asset_deps.add((d["id"], d["version"]))
                package += ["--asset-dependency", d["id"], d["version"]]
    for p in plan["plugins"]:
        package += ["--plugin", f"{p['id']}@{p['version']}", p["name"]]
    for b in plan["builds"]:
        package += ["--build", f"{b['platform']}={b['path']}"]
    if plan.get("layouts"):
        package += ["--layouts", plan["layouts"]]
    for p in plan["plugins"]:  # the publisher's claim, checked by claim_problems in verify
        if "opensStateFrom" in p:
            package += ["--opens-state-from", p["id"], p["opensStateFrom"]]
        if "soundChanges" in p:
            package += ["--sound-changes", p["id"], p["soundChanges"]]
    for a in plan.get("assets", []):
        package += ["--assets", a["id"], a["version"], a["name"], a["folder"]]
        if a.get("license") and a["license"] != plan["license"]:
            package += ["--part-license", f"assets:{a['id']}", a["license"]]
    if plan.get("initPart"):
        init_part = plan["initPart"]
        package += ["--library", init_part["id"], init_part["version"], init_part["name"], init_part["folder"]]
        if init_part.get("license") and init_part["license"] != plan["license"]:
            package += ["--part-license", f"library:{init_part['id']}", init_part["license"]]
    for e in plan.get("examples", []):
        package += ["--library", e["id"], e["version"], e["name"], e["folder"]]
        if not e.get("required"):
            package.append("--optional")
        if e.get("license") and e["license"] != plan["license"]:
            package += ["--part-license", f"library:{e['id']}", e["license"]]
    package.append(plan["archive"])
    out.append(package)
    return out


def fetch_licenses(base, out, manifest, problems):
    """licenses.tar.gz, and each license file the manifest lists out of it, checked against its SHA-256."""
    download(base + LICENSES, out / LICENSES, 64 << 20)
    with tarfile.open(out / LICENSES, "r:gz") as tar:
        names = {m.name.removeprefix("./"): m for m in tar.getmembers()}
        (out / "licenses").mkdir()
        for f in manifest["licenseFiles"]:
            member = names.get(f["file"])
            if member is None or not member.isfile() or member.size > MAX_LICENSE:
                problems.append(f"{LICENSES} has no file {f['file']}")
                continue
            data = tar.extractfile(member).read()
            if hashlib.sha256(data).hexdigest() != f["sha256"]:
                problems.append(f"{f['file']} is not the SHA-256 the manifest gives")
            (out / f["file"]).write_bytes(data)


def license_gate(args, first, path, previous, manifest, package, source, problems):
    """The license and license files against the package's last release (a difference is a problem
    unless the run accepts it); for a first release, nothing to compare with, and the text that shows
    its license and source. Returns that text, or None."""
    shown = None
    now = {Path(f["file"]).name: f["sha256"] for f in manifest["licenseFiles"]}
    if first:
        # Nothing to compare with: whoever approves the signing accepts this license and source for the first time.
        before, changes = now, []
        shown = (f"first release of a new package id: {package['id']} {package['version']} ({package['name']})\n"
                 f"publisher: {OWN_PUBLISHER}\nlicense: {manifest['license']}\n"
                 f"license files: {', '.join(sorted(now)) or 'none'}\n"
                 f"source: {source['url']} {source['tag']} ({source['revision']})\n")
    else:
        with tempfile.TemporaryDirectory() as temp:
            before = previous_license_files(path, previous, Path(temp))
        changes = [f"license {previous.get('license')} becomes {manifest['license']}"] if manifest["license"] != previous.get("license") else []
    changes += [f"license file {n} is new" for n in sorted(set(now) - set(before))]
    changes += [f"license file {n} is gone" for n in sorted(set(before) - set(now))]
    changes += [f"license file {n} changed" for n in sorted(set(now) & set(before)) if now[n] != before[n]]
    if changes and args.accept_license_change:
        print(f"accepted, against {path}:\n  " + "\n  ".join(changes))
    elif changes:
        problems.append(f"the license is not {path}'s (if that is meant, run again accepting a license change):\n  " + "\n  ".join(changes))
    if problems:
        raise Refused("\n".join(problems))
    return shown


def new_id_problems(args, packages, package, problems):
    """Whether the id has a release here, with the first-release rules (README.md, "A first release")
    added to problems: the flag only for an id with none (versions in removed.json stay refused)."""
    has_records = any((packages / "packages" / package["id"]).glob("*.json"))
    if args.first_release and has_records:
        problems.append(f"--first-release: {package['id']} has a release here already, so this is not its first; run again without it")
    elif not has_records and not args.first_release:
        problems.append(f"no release of {package['id']} here yet: a first release of a new package id is imported only when asked for"
                        " (--first-release; the workflow's first-release input), or is submitted by hand (README.md)")
    if args.first_release and not has_records and not (packages / "publishers" / f"{OWN_PUBLISHER}.json").exists():
        problems.append(f"publishers/{OWN_PUBLISHER}.json is not here: a first release is {OWN_PUBLISHER}'s")
    return has_records


def write_sign_sh(out, plan):
    """sign.sh: the commands that sign the candidate, for signing by hand."""
    quoted = lambda argv: " ".join(a if a in ('"$key"', '"$sign"') else shlex.quote(a) for a in argv)
    (out / "sign.sh").write_text(
        "#!/bin/sh\n"
        f"# Signs {plan['id']} {plan['version']}, checked by import-release.py verify, with the publisher's key.\n"
        "#   sh sign.sh <publisher key file> <oscairn-sign>\n"
        "# then, in a checkout of oscairn/packages:\n"
        "#   python3 scripts/import-release.py record --candidate <this folder> --oscairn-sign <oscairn-sign>\n"
        "set -eu\nkey=$(realpath \"$1\")\ncase $2 in */*) sign=$(realpath \"$2\") ;; *) sign=$(command -v \"$2\") ;; esac\n"
        "cd \"$(dirname \"$0\")\"\nmkdir -p out\n"
        + "".join(quoted(c) + "\n" for c in commands(plan, '"$key"', '"$sign"')))


# Model packages (oscairn RFC 0052, "Model packages") -----------------------------------------

def valid_type_folder(folder):
    """A type manifest's folder: either a legacy 1-segment name or Items/<reverse-dns type-id>."""
    if not isinstance(folder, str):
        return False
    if re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_-]{0,63}", folder):
        return True
    if folder.startswith("Items/"):
        rest = folder[len("Items/"):]
        return len(rest) <= 128 and bool(re.fullmatch(r"[a-z0-9-]+(\.[a-z0-9-]+)+", rest))
    return False


# The types a handler of Oscairn's keeps, whose files a model package may carry beside its items: {type ID: (handler, extension)}.
KEPT_TYPES = {"org.oscairn.sample-types.sample": ("sample", ".osp"), "org.oscairn.sample-types.waveform": ("waveform", ".owf")}


def kept_type(body, owner):
    """A type manifest's rules when it is `owner`'s and one of KEPT_TYPES, declared as oscairn declares it; None for anything else."""
    try:
        t = json.loads(body)
    except ValueError:
        return None
    if not isinstance(t, dict) or not isinstance(t.get("id"), str) or t["id"] not in KEPT_TYPES or not t["id"].startswith(owner + "."):
        return None
    handler, extension = KEPT_TYPES[t["id"]]
    if (t.get("format"), t.get("version"), t.get("storage"), t.get("identity"), t.get("handler"), t.get("folder"), t.get("recognize")) \
            != ("oscairn.type", 1, "content", "content", handler, "Items/" + t["id"], {"extensions": [extension]}):
        return None
    return {"id": t["id"], "folder": t["folder"], "extension": extension}


def managed_type(body, owner):
    """A type manifest's rules for a managed item, as oscairn's read_item_type checks them, when it is one
    of `owner`'s (its ID under the package's); None for anything else, which holds no model items."""
    try:
        t = json.loads(body)
    except ValueError:
        return None
    r = t.get("recognize") if isinstance(t, dict) else None
    if not (isinstance(r, dict) and t.get("format") == "oscairn.type" and t.get("version") == 1 and t.get("storage") == "managed"
            and t.get("identity") == "id" and isinstance(t.get("id"), str) and re.fullmatch(r"[a-z0-9-]+(\.[a-z0-9-]+)+", t["id"])
            and len(t["id"]) <= 128 and t["id"].startswith(owner + ".") and valid_type_folder(t.get("folder"))
            and isinstance(r.get("folder"), str) and re.fullmatch(r"\.[a-z0-9-]{1,15}", r["folder"])
            and isinstance(r.get("document"), str) and re.fullmatch(r"[^./][^/]{0,58}\.json", r["document"])
            and isinstance(r.get("format"), str) and 0 < len(r["format"]) <= 128):
        return None
    version = r.get("version", 0)
    if type(version) is not int or not (version == 0 and "version" not in r or 1 <= version <= 1_000_000):
        return None
    return {"id": t["id"], "folder": t["folder"], "suffix": r["folder"], "document": r["document"], "format": r["format"], "version": version}


def indexed_types(packages, temp):
    """Each managed item type, and each of KEPT_TYPES, a package here declares (Types/<package id>/<name>.json in a library part of its
    format 4 archive), from the newest release that declares it: {type ID: (package ID, release, rules)}."""
    found = {}
    for path in sorted((packages / "packages").glob("*/*.json"), key=lambda p: (p.parent.name, version_key(p.stem))):
        owner = path.parent.name
        try:
            olib = archive_file(path, json.loads(path.read_bytes()), temp)
            with zipfile.ZipFile(olib) as z:
                if z.getinfo("library.json").file_size > MAX_MANIFEST:
                    raise Refused(f"{path}: its archive's manifest is over 1 MiB")
                manifest = json.loads(z.read("library.json"))
                if manifest.get("format") != "oscairn.package":
                    continue
                for part in manifest.get("parts", []):
                    if part.get("kind") != "library":
                        continue
                    digest = part["listing"]["sha256"]
                    listing = json.loads(z.read(f"blobs/{digest[:2]}/{digest}"))
                    packs = listing.get("packs", [])
                    for f in listing.get("files", []):
                        name = f["path"]
                        if not re.fullmatch(re.escape(f"Types/{owner}/") + r"[^/]+\.json", name) or f["size"] > MAX_TYPE_FILE or "chunks" in f:
                            continue
                        if "pack" in f:
                            pack = packs[f["pack"]]["sha256"]
                            with zipfile.ZipFile(io.BytesIO(z.read(f"blobs/{pack[:2]}/{pack}"))) as pz:
                                body = pz.read(name)
                        else:
                            body = z.read(f"blobs/{f['sha256'][:2]}/{f['sha256']}")
                        t = (managed_type(body, owner) or kept_type(body, owner)) if hashlib.sha256(body).hexdigest() == f["sha256"] else None
                        if t:
                            found[t["id"]] = (owner, path.stem, t)  # sorted by version, so the newest declaration wins
        except (Refused, OSError, zipfile.BadZipFile, KeyError, ValueError, TypeError, IndexError, AttributeError, EOFError, NotImplementedError, RuntimeError):
            continue  # a release whose archive cannot be read declares nothing here: it can only take a type away, never add one
    return found


def model_item_problems(tree, types):
    """What is refused in a model package's library tree: anything but item folders <type folder>/<name><suffix>/
    of a type a package here declares, each holding that type's document (a JSON object of the type's format,
    an integer version, at that version when the type names one, and an info block with an id and a name), and
    beside them the files of KEPT_TYPES, <type folder>/<64 hex digits><extension>. That name is the id of the
    audio inside, not the file's SHA-256, so only its form is checked here; the device checks the id as it installs."""
    problems, items = [], {}
    type_rules = [(t["folder"].split("/"), t) for _, _, t in types.values() if "extension" not in t]
    kept = [t for _, _, t in types.values() if "extension" in t]
    for path in sorted(p for p in tree.rglob("*") if p.is_file()):
        rel = path.relative_to(tree).as_posix()
        parts = rel.split("/")
        keeper = next((t for t in kept if rel.startswith(t["folder"] + "/")), None)
        if keeper:
            if not re.fullmatch("[0-9a-f]{64}" + re.escape(keeper["extension"]), rel[len(keeper["folder"]) + 1:]):
                problems.append(f"{rel} is not named <64 lowercase hex digits>{keeper['extension']}: {keeper['folder']}/ holds only such files")
            continue
        if len(parts) < 3:
            problems.append(f"{rel} is not in an item folder (<type folder>/<name><suffix>/): a model package holds items and nothing else")
            continue
        matched = None
        for fparts, t in type_rules:
            n = len(fparts)
            if len(parts) >= n + 2 and parts[:n] == fparts and parts[n].endswith(t["suffix"]) and len(parts[n]) > len(t["suffix"]):
                matched = ("/".join(parts[:n + 1]), t)
                break
        if matched is not None:
            place, t = matched
            items[place] = t
            continue
        if any(len(parts) < len(fparts) + 2 and parts[:len(fparts)] == fparts for fparts, _ in type_rules) or (parts[0] == "Items" and len(parts) < 4):
            problems.append(f"{rel} is not in an item folder (<type folder>/<name><suffix>/): a model package holds items and nothing else")
            continue
        place = "/".join(parts[:3]) if parts[0] == "Items" and len(parts) >= 4 else "/".join(parts[:2])
        if place not in items:
            problems.append(f"{place} is not an item of a type any package here declares: a model package's type must be declared by a package already in this repository")
        items[place] = None
    for place, t in sorted(items.items()):
        if t is None:
            continue
        doc = tree / place / t["document"]
        what = f"{place} ({t['id']})"
        if not doc.is_file() or doc.stat().st_size > MAX_SOUND:
            problems.append(f"{what} has no {t['document']} of at most {MAX_SOUND} bytes")
            continue
        try:
            d = json.loads(doc.read_bytes())
        except ValueError:
            d = None
        info = d.get("info") if isinstance(d, dict) else None
        if not isinstance(d, dict) or d.get("format") != t["format"]:
            problems.append(f"{what}: {t['document']} is not a JSON object of format {t['format']}")
        elif type(d.get("version")) is not int or d["version"] < 1 or (t["version"] and d["version"] != t["version"]):
            problems.append(f"{what}: {t['document']}'s version is not " + (str(t["version"]) if t["version"] else "a whole number from 1"))
        elif not (isinstance(info, dict) and isinstance(info.get("id"), str) and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}", info["id"])
                  and isinstance(info.get("name"), str) and 0 < len(info["name"]) <= 256):
            problems.append(f"{what}: {t['document']} has no info block with an id (letters, digits, ., _, -) and a name")
    if not items:
        problems.append("holds no items")
    return problems


def verify_library(args, base, fork, out, manifest):
    """verify for a library-only release (manifest kind "library", schemas/library-release.schema.json):
    a tree of type manifests, no builds and no plugin, so nothing to play: matrix.json is empty. A model
    package (kind "models", schemas/model-release.schema.json) goes the same way: its one library part, a
    zip of item folders of types packages here declare (and their samples and waveforms), and a soft modelsFor in place of dependencies."""
    models = manifest.get("kind") == "models"
    problems = validate(manifest, json.loads((MODEL_SCHEMA if models else LIBRARY_SCHEMA).read_bytes()))
    if problems:
        raise Refused("the manifest is not valid:\n  " + "\n  ".join(problems))
    package, source, files = manifest["package"], manifest["source"], manifest.get("files", [])
    has_files, has_library = "files" in manifest, "library" in manifest
    if not models and has_files == has_library:
        problems.append("a library release must have either `files` or `library`, not both and not neither")
    for field, values in (("files' paths", [f["path"] for f in files]), ("files' names", [f["file"] for f in files]),
                          ("license files' names", [f["file"] for f in manifest["licenseFiles"]])):
        if len(set(values)) != len(values):
            problems.append(f"the {field} are not each different")
    for f in files:
        if not f["path"].startswith(f"Types/{package['id']}/"):
            problems.append(f"{f['path']} is not under Types/{package['id']}/: a library release holds the item types its package declares and nothing else")
    if models and manifest["modelsFor"]["id"] == package["id"]:
        problems.append(f"modelsFor names {package['id']} itself: it names the plugin's package these are models for")
    if has_library and manifest["library"]["file"] in (MANIFEST, LICENSES):
        problems.append(f"library.file {manifest['library']['file']} is also another file of the release")
    if models and source["url"] not in FORKS | FIRST_PARTY:  # a model package comes from its plugin's repository, beside it
        problems.append(f"source.url {source['url']} is not one of Oscairn's plugin repositories: {sorted(FORKS | FIRST_PARTY)}")
    elif not models and source["url"] not in LIBRARY_SOURCES:
        problems.append(f"source.url {source['url']} is not one of Oscairn's library repositories: {sorted(LIBRARY_SOURCES)}")
    if fork and source["url"] != fork:
        problems.append(f"source.url {source['url']} is not {fork}, which holds the release")
    if models:  # each package of a repository has its own TAG_PREFIX (RFC 0052): <prefix>-vX.Y.Z, or vX.Y.Z
        if not re.fullmatch(r"(?:[A-Za-z0-9][A-Za-z0-9._-]{0,63}-)?v" + re.escape(package["version"]), source["tag"]) or (args.tag and source["tag"] != args.tag):
            problems.append(f"source.tag {source['tag']} is not [<prefix>-]v{package['version']}" + (f" and {args.tag}" if args.tag else ""))
    else:
        tags = ("v" + package["version"], "oscairn-v" + package["version"], f"{package['id']}-v{package['version']}")
        if source["tag"] not in tags or (args.tag and source["tag"] != args.tag):
            problems.append(f"source.tag {source['tag']} is not one of {', '.join(tags)}" + (f" and {args.tag}" if args.tag else ""))
    packages = Path(args.packages)
    if any(e.get("id") == package["id"] and e.get("version") == package["version"] for e in removed_versions(packages)):
        problems.append(f"{package['id']} {package['version']} was removed (removed.json): a removed version is never published again; publish a new version")
    if (packages / "packages" / package["id"] / f"{package['version']}.json").exists():
        problems.append(f"{package['id']} {package['version']} is here already: a version never changes once merged")
    has_records = new_id_problems(args, packages, package, problems)
    needs = manifest.get("dependencies", {}).get("packages", [])
    problems += package_dependency_problems(packages, package["id"], needs)
    if problems:
        raise Refused("\n".join(problems))
    commit = resolve_tag(source["url"], source["tag"], args.git_base)
    if commit != source["revision"]:
        problems.append(f"the tag {source['tag']} in {source['url']} is {commit or 'not there'}, not source.revision {source['revision']}")
    for f in files:
        path = out / "tree" / f["path"]
        path.parent.mkdir(parents=True, exist_ok=True)
        download(base + f["file"], path, f["size"])
        data = path.read_bytes()
        if len(data) != f["size"] or hashlib.sha256(data).hexdigest() != f["sha256"]:
            problems.append(f"{f['file']} is not the size and SHA-256 the manifest gives")
            continue
        try:
            item = json.loads(data) if len(data) <= MAX_TYPE_FILE else None
        except ValueError:
            item = None
        if not isinstance(item, dict) or item.get("format") != "oscairn.type":
            problems.append(f"{f['file']} is not an item type manifest (a JSON object of at most {MAX_TYPE_FILE} bytes whose format is oscairn.type)")
    if has_library:
        library = manifest["library"]
        with tempfile.TemporaryDirectory() as ztemp:
            zip_path = Path(ztemp) / library["file"]
            download(base + library["file"], zip_path, library["size"])
            if zip_path.stat().st_size != library["size"] or sha256_file(zip_path) != library["sha256"]:
                problems.append(f"{library['file']} (the library part) is not the size and SHA-256 the manifest gives")
            else:
                found = part_zip_problems(zip_path, "library", dest=out / "tree")
                if not found and models:
                    found = model_item_problems(out / "tree", indexed_types(packages, Path(ztemp)))
                problems += [f"{library['file']} (the library part) {p}" for p in found]
        if problems:
            raise Refused("\n".join(problems))
        files = [{"path": p.relative_to(out / "tree").as_posix()} for p in sorted((out / "tree").rglob("*")) if p.is_file()]
    fetch_licenses(base, out, manifest, problems)
    first = args.first_release
    if first:
        path, previous = None, {"publisher": OWN_PUBLISHER}
    else:
        path, previous = previous_release(packages, package["id"])
    shown = license_gate(args, first, path, previous, manifest, package, source, problems)
    if first:
        (out / "first-release.txt").write_text(shown)
        print(shown, end="")
    plan = {
        "kind": "library", "id": package["id"], "version": package["version"], "name": package["name"], "summary": package["summary"],
        "publisher": previous["publisher"], "tags": manifest["tags"], "channel": previous.get("channel", "stable"),
        "license": manifest["license"], "licenseFiles": [f["file"] for f in manifest["licenseFiles"]],
        "source": {"url": source["url"], "revision": source["revision"]}, "tag": source["tag"],
        "dependencies": [], "packageDependencies": needs,
        "files": [f["path"] for f in files], "builds": [], "notImported": [],
        **({"modelsFor": manifest["modelsFor"]} if models else {}),
        **({"firstRelease": True} if first else {}),
        "archive": f"out/{package['id']}-{package['version']}.olib",
    }
    (out / "plan.json").write_text(json.dumps(plan, indent=2) + "\n")
    (out / "matrix.json").write_text("[]")
    (out / "state-matrix.json").write_text("[]")  # a library has no plugin to claim anything
    (out / "notice.txt").write_text("")
    write_sign_sh(out, plan)
    print(f"verified {'model package' if models else 'library'} {package['id']} {package['version']} from {source['url']} {source['tag']} ({source['revision']}): {len(files)} files, nothing to play")


def verify(args):
    base, fork = where_from(args)
    out = Path(args.out)
    if out.exists():
        raise Refused(f"{out} exists already")
    out.mkdir(parents=True)
    problems = []
    download(base + MANIFEST, out / MANIFEST, MAX_MANIFEST)
    manifest = json.loads((out / MANIFEST).read_bytes())
    if manifest.get("kind") in ("library", "models"):
        return verify_library(args, base, fork, out, manifest)
    problems += validate(manifest, json.loads(SCHEMA.read_bytes()))
    if problems:
        raise Refused("the manifest is not valid:\n  " + "\n  ".join(problems))
    package, source = manifest["package"], manifest["source"]
    assets = manifest.get("assets", [])
    examples = manifest.get("examples", [])
    for field, values in (("builds' platforms", [b["platform"] for b in manifest["builds"]]), ("builds' files", [b["file"] for b in manifest["builds"]]),
                          ("plugins' IDs", [p["id"] for p in manifest["plugins"]]), ("license files' names", [f["file"] for f in manifest["licenseFiles"]]),
                          ("assets' IDs", [a["id"] for a in assets]), ("examples' IDs", [e["id"] for e in examples])):
        if len(set(values)) != len(values):
            problems.append(f"the {field} are not each different")
    overlap = {a["id"] for a in assets} & {e["id"] for e in examples}
    if overlap:
        problems.append(f"assets and examples share the ID(s) {', '.join(sorted(overlap))}")
    plugin_asset_ids = {a["id"] for p in manifest["plugins"] for a in p.get("assets", [])}
    for a in assets:
        if not a["id"].startswith(package["id"] + ".") and a["id"] not in plugin_asset_ids:
            problems.append(f"asset part {a['id']} is neither under {package['id']}. nor listed in plugins[].assets")
    for e in examples:
        if not e["id"].startswith(package["id"] + "."):
            problems.append(f"example library {e['id']} is not under {package['id']}.")
    problems += claim_problems(manifest)
    # A build for a platform with no row in PLATFORMS cannot be played and checked here, so it is
    # left out: not fetched, not in the archive, not in the record. The manifest is not signed (each
    # build has its own SHA-256, and the archive is made and signed from the builds kept), so the
    # builds kept check the same either way. A release with no build to keep is refused.
    builds = [b for b in manifest["builds"] if b["platform"] in PLATFORMS]
    left_out = [b["platform"] for b in manifest["builds"] if b["platform"] not in PLATFORMS]
    if not builds:
        problems.append(f"no build to import: the release has builds for {', '.join(left_out)} only, and PLATFORMS has no row for them (no Oscairn host to check them on)")
    if source["url"] not in FORKS | FIRST_PARTY:
        problems.append(f"source.url {source['url']} is not one of Oscairn's plugin repositories: {sorted(FORKS | FIRST_PARTY)}")
    if fork and source["url"] != fork:
        problems.append(f"source.url {source['url']} is not {fork}, which holds the release")
    if source["tag"] not in ("v" + package["version"], "oscairn-v" + package["version"]) or (args.tag and source["tag"] != args.tag):
        problems.append(f"source.tag {source['tag']} is not v{package['version']} or oscairn-v{package['version']}" + (f" and {args.tag}" if args.tag else ""))
    packages = Path(args.packages)
    if any(e.get("id") == package["id"] and e.get("version") == package["version"] for e in removed_versions(packages)):
        problems.append(f"{package['id']} {package['version']} was removed (removed.json): a removed version is never published again; publish a new version")
    if (packages / "packages" / package["id"] / f"{package['version']}.json").exists():
        problems.append(f"{package['id']} {package['version']} is here already: a version never changes once merged")
    has_records = new_id_problems(args, packages, package, problems)
    package_needs = manifest.get("dependencies", {}).get("packages", [])
    init = manifest.get("init")
    # In format 4 (RFC 0050), the init library folds into the plugin package as a required library part,
    # so any legacy <id>.init entry in dependencies.packages is stripped rather than required as a package.
    if init:
        package_needs = [n for n in package_needs if n.get("id") != f"{package['id']}.init"]
    problems += package_dependency_problems(packages, package["id"], package_needs)
    if init and init["library"]["size"] > INIT_MAX_BYTES:
        problems.append(f"init.library.size {init['library']['size']} is over the {INIT_MAX_BYTES} bytes an init library published with its plugin may be")
    seen_files = {MANIFEST, LICENSES, *(b["file"] for b in manifest["builds"])}
    if init:
        if init["library"]["file"] in seen_files:
            problems.append(f"init.library.file {init['library']['file']} is also another file of the release")
        seen_files.add(init["library"]["file"])
    layouts = manifest.get("layouts")
    if layouts:
        if layouts["file"] != "layouts.zip":
            problems.append(f"layouts.file {layouts['file']} must be layouts.zip")
        if layouts["file"] in seen_files:
            problems.append(f"layouts file {layouts['file']} is also another file of the release")
        seen_files.add(layouts["file"])
    for kind, parts in (("assets", assets), ("examples", examples)):
        for part in parts:
            if part["file"] in seen_files:
                problems.append(f"{kind} file {part['file']} is also another file of the release")
            seen_files.add(part["file"])
    if problems:
        raise Refused("\n".join(problems))
    commit = resolve_tag(source["url"], source["tag"], args.git_base)
    if commit != source["revision"]:
        problems.append(f"the tag {source['tag']} in {source['url']} is {commit or 'not there'}, not source.revision {source['revision']}")

    # Every file, by its SHA-256 and size; each build's libraries.
    for b in builds:
        path = out / "builds" / b["platform"] / b["file"]
        path.parent.mkdir(parents=True)
        download(base + b["file"], path, b["size"])
        if path.stat().st_size != b["size"] or sha256_file(path) != b["sha256"]:
            problems.append(f"{b['file']} is not the size and SHA-256 the manifest gives")
            continue
        problems += [f"{b['platform']} build {b['file']} {p}" for p in library_problems(path, b["platform"])]
    init_path, held = None, None
    if init and init["library"]["size"] <= INIT_MAX_BYTES:
        # The init library, fetched and checked as a build is; it is only played at plugin-check and
        # is not part of the package (a library package of its own, which dependencies.packages names).
        library = init["library"]
        init_path = out / "init" / library["file"]
        init_path.parent.mkdir()
        download(base + library["file"], init_path, library["size"])
        if init_path.stat().st_size != library["size"] or sha256_file(init_path) != library["sha256"]:
            problems.append(f"{library['file']} (init library) is not the size and SHA-256 the manifest gives")
        else:
            try:
                with zipfile.ZipFile(init_path) as z:
                    if len(z.namelist()) != len(set(z.namelist())):
                        raise ValueError("it has an entry twice (a second library.json would be a second library id)")
                    if z.getinfo("library.json").file_size > MAX_MANIFEST:
                        raise ValueError("its library.json is over 1 MiB")
                    held = json.loads(z.read("library.json")).get("id")
            except (zipfile.BadZipFile, KeyError, ValueError, AttributeError) as e:
                problems.append(f"{library['file']} (init library) is not a library archive: {e}")
    for kind, parts in (("assets", assets), ("examples", examples)):
        if not parts:
            continue
        with tempfile.TemporaryDirectory() as ztemp:
            for part in parts:
                zip_path = Path(ztemp) / part["file"]
                download(base + part["file"], zip_path, part["size"])
                if zip_path.stat().st_size != part["size"] or sha256_file(zip_path) != part["sha256"]:
                    problems.append(f"{part['file']} ({kind[:-1]} part {part['id']}) is not the size and SHA-256 the manifest gives")
                    continue
                found = part_zip_problems(zip_path, kind, dest=out / kind / part["id"])
                problems += [f"{part['file']} ({kind[:-1]} part {part['id']}) {p}" for p in found]
    if layouts:
        with tempfile.TemporaryDirectory() as ztemp:
            zip_path = Path(ztemp) / layouts["file"]
            download(base + layouts["file"], zip_path, layouts["size"])
            if zip_path.stat().st_size != layouts["size"] or sha256_file(zip_path) != layouts["sha256"]:
                problems.append(f"{layouts['file']} (layouts) is not the size and SHA-256 the manifest gives")
            else:
                found = part_zip_problems(zip_path, "layouts", dest=out / "Layouts")
                problems += [f"{layouts['file']} (layouts) {p}" for p in found]
    fetch_licenses(base, out, manifest, problems)

    # The license, against the package's last release.
    first = args.first_release
    if first:
        path, previous = None, {"publisher": OWN_PUBLISHER, "tags": [], "channel": "stable"}
    else:
        path, previous = previous_release(packages, package["id"])
    for a in assets:
        if not a["id"].startswith(previous["publisher"] + "."):
            problems.append(f"asset part {a['id']} is not under its publisher's ID {previous['publisher']}")
    init_part = None
    if init and init_path is not None and init_path.exists() and init_path.stat().st_size == init["library"]["size"] \
            and sha256_file(init_path) == init["library"]["sha256"]:
        init_part = init_exception(packages, package, manifest, init_path, held, previous["publisher"], args.accept_license_change, problems, out=out)
        if init_part:
            for dep in init_part.pop("packageDependencies", []):
                if dep not in package_needs:
                    package_needs.append(dep)
    shown = license_gate(args, first, path, previous, manifest, package, source, problems)
    if first:
        (out / "first-release.txt").write_text(shown)
        print(shown, end="")

    publisher = previous["publisher"]
    plan = {
        "id": package["id"], "version": package["version"], "name": package["name"], "summary": package["summary"],
        "publisher": publisher, "tags": previous.get("tags", []), "channel": previous.get("channel", "stable"),
        "license": manifest["license"], "licenseFiles": [f["file"] for f in manifest["licenseFiles"]],
        "source": {"url": source["url"], "revision": source["revision"]}, "tag": source["tag"],
        "dependencies": manifest.get("dependencies", {}).get("assets", []),
        "packageDependencies": package_needs,
        **({"assets": [{"id": a["id"], "version": a["version"], "name": a.get("name") or a["id"], "folder": f"assets/{a['id']}",
                        **({"license": a["license"]} if "license" in a else {})} for a in assets]} if assets else {}),
        **({"examples": [{"id": e["id"], "version": e["version"], "name": e.get("name") or e["id"], "folder": f"examples/{e['id']}",
                          **({"license": e["license"]} if "license" in e else {}),
                          **({"required": True} if (out / "examples" / e["id"] / "Types").is_dir() else {})} for e in examples]} if examples else {}),
        **({"init": {"library": f"init/{init['library']['file']}", "sound": init["sound"]}} if init else {}),
        **({"initPart": init_part} if init_part else {}),
        **({"layouts": "Layouts"} if layouts else {}),
        "plugins": manifest["plugins"],
        "builds": [{"platform": b["platform"], "path": f"builds/{b['platform']}/{b['file']}"} for b in builds],
        "notImported": left_out,
        **({"firstRelease": True} if first else {}),
        "archive": f"out/{package['id']}-{package['version']}.olib",
    }
    (out / "plan.json").write_text(json.dumps(plan, indent=2) + "\n")
    (out / "matrix.json").write_text(json.dumps([{"platform": b["platform"], "runner": PLATFORMS[b["platform"]]["runner"]} for b in builds]))
    # The same rows, for the state-check job, only when a plugin makes the claim.
    (out / "state-matrix.json").write_text(json.dumps([{"platform": b["platform"], "runner": PLATFORMS[b["platform"]]["runner"]} for b in builds])
                                           if any("opensStateFrom" in p for p in manifest["plugins"]) else "[]")
    notice = "".join(f"{platform} build not imported: no Oscairn host for that platform yet\n" for platform in left_out)
    (out / "notice.txt").write_text(notice)
    write_sign_sh(out, plan)
    print(f"verified {package['id']} {package['version']} from {source['url']} {source['tag']} ({source['revision']}): "
          + ", ".join(b["platform"] for b in builds))
    print(notice, end="")


# plugin-check, sign, record ------------------------------------------------------------------

def plugin_check(args):
    candidate = Path(args.candidate).resolve()
    plan = json.loads((candidate / "plan.json").read_bytes())
    build = next((b for b in plan["builds"] if b["platform"] == args.platform), None)
    if build is None:
        raise Refused(f"no {args.platform} build")
    build_path = candidate / build["path"]
    layouts_dir = candidate / plan["layouts"] if plan.get("layouts") else None
    problems = []
    with tempfile.TemporaryDirectory() as stage_dir:
        stage = Path(stage_dir)
        if layouts_dir is not None and layouts_dir.is_dir():
            staged_build = stage / build_path.name
            if build_path.is_dir():
                shutil.copytree(build_path, staged_build)
            else:
                shutil.copy2(build_path, staged_build)
            shutil.copytree(layouts_dir, stage / "Layouts")
            build_path = staged_build
        init_library = to_format4_init_archive(candidate / plan["init"]["library"], stage) if plan.get("init") else None
        for p in plan["plugins"]:
            # A fresh process for each, with a time limit; the runner (or your machine) bounds its memory.
            command = [args.plugin_check, str(build_path), p["id"], "synth" if p["kind"] == "synth" else "effect"]
            if init_library is not None:  # an instrument that needs content: the init library's Sound makes its part
                command += ["--library", str(init_library), "--sound", plan["init"]["sound"]]
            run = subprocess.run(command, capture_output=True, text=True, timeout=PLUGIN_CHECK_SECONDS)
            print(run.stdout + run.stderr)
            noted = "a note effect:" in run.stdout
            if run.returncode != 0:
                problems.append(f"oscairn-plugin-check refuses {p['id']} on {args.platform}")
            elif noted != (p["kind"] == "note-effect"):
                problems.append(f"{p['id']} is {'a' if noted else 'not a'} note effect to oscairn-plugin-check, and its kind is {p['kind']}")
    if problems:
        raise Refused("\n".join(problems))


def archive_file(path, record, temp):
    """The archive a published record names, fetched when it is a url, checked against its SHA-256."""
    archive = record["archive"]
    if "path" in archive:
        if "/" in archive["path"] or archive["path"].startswith("."):
            raise Refused(f"{path}: `archive.path` must name a file beside it")
        olib = path.parent / archive["path"]
    else:
        if not str(archive["url"]).startswith("https://"):
            raise Refused(f"{path}: `archive.url` is not https://, so it is not read for the version mapping")
        olib = temp / f"{path.parent.name}-{path.stem}.olib"
        download(archive["url"], olib, archive["size"])
    if sha256_file(olib) != archive["sha256"]:
        raise Refused(f"{path}: its archive is not the SHA-256 it gives")
    return olib


def extract_build(olib, inside, dest):
    """The build at `inside` in the archive (a file, or a bundle folder) written under dest, each entry
    a safe path inside the build, no link, at most MAX_FILE bytes. Supports both format 4 (where
    `inside` is (listing_sha256, build_path)) and format 3 (where `inside` is a path in the zip).
    Returns the path to give the check."""
    if isinstance(inside, tuple):
        listing_sha, build_path = inside
        dest.mkdir(parents=True, exist_ok=True)
        total = 0
        with zipfile.ZipFile(olib) as z:
            listing = json.loads(z.read(f"blobs/{listing_sha[:2]}/{listing_sha}"))
            packs = [z.read(f"blobs/{p['sha256'][:2]}/{p['sha256']}") for p in listing.get("packs", [])]
            for f in listing.get("files", []):
                name = f["path"]
                why = init_entry_name_problem(name)
                if why:
                    raise Refused(f"{olib.name}: entry {name!r} {why}")
                total += f["size"]
                if total > MAX_FILE:
                    raise Refused(f"{olib.name}: {build_path} is over {MAX_FILE} bytes")
                target = dest / name
                target.parent.mkdir(parents=True, exist_ok=True)
                if "pack" in f:
                    with zipfile.ZipFile(io.BytesIO(packs[f["pack"]])) as pz:
                        body = pz.read(name)
                elif "chunks" in f:
                    body = b"".join(z.read(f"blobs/{c[:2]}/{c}") for c in f["chunks"])
                else:
                    sha = f["sha256"]
                    body = z.read(f"blobs/{sha[:2]}/{sha}")
                if len(body) != f["size"] or hashlib.sha256(body).hexdigest() != f["sha256"]:
                    raise Refused(f"{olib.name}: entry {name} does not match its listing")
                target.write_bytes(body)
                target.chmod(0o755)
        return dest / build_path
    parent = inside.rpartition("/")[0]
    total = 0
    with zipfile.ZipFile(olib) as z:
        members = [i for i in z.infolist() if i.filename == inside or i.filename.startswith(inside + "/")]
        if not members:
            raise Refused(f"{olib.name} has no {inside}")
        for info in members:
            why = init_entry_name_problem(info.filename)
            mode = info.external_attr >> 16 if info.create_system == 3 else 0
            if why or mode & 0o170000 == 0o120000 or info.flag_bits & 1:
                raise Refused(f"{olib.name}: entry {info.filename!r} {why or 'is a link or encrypted'}")
            total += info.file_size
            if total > MAX_FILE:
                raise Refused(f"{olib.name}: {inside} is over {MAX_FILE} bytes")
            target = dest / info.filename[len(parent) + 1:] if parent else dest / info.filename
            if info.is_dir():
                target.mkdir(parents=True, exist_ok=True)
                continue
            target.parent.mkdir(parents=True, exist_ok=True)
            with z.open(info) as source, open(target, "wb") as out:
                body = source.read(info.file_size + 1)
                if len(body) != info.file_size:
                    raise Refused(f"{olib.name}: entry {info.filename} is not the size it declares")
                out.write(body)
            target.chmod(0o755)
    return dest / inside.rpartition("/")[2]


def saved_states(source, plugin_id, version, single):
    """The plugin repository's saved test states for a version: tests/states/<plugin id>/<version>/*.state, or, for a
    package holding one plugin, tests/states/<version>/*.state (how oscairn/va, fm and sampler keep them)."""
    root = source / "tests" / "states"
    for folder in ((root / plugin_id / version, root / version) if single else (root / plugin_id / version,)):
        if folder.is_dir() and folder.resolve().is_relative_to(source.resolve()):
            found = sorted(f for f in folder.glob("*.state") if f.is_file() and not f.is_symlink())
            if found:
                return found
    return []


def claim_range(packages, plan, p, platform, temp):
    """Each version of plugin `p` this repository publishes from its opensStateFrom up to (not including) the release's own,
    by the plugin's own version read from each archive's manifest (a package that bundles several plugins has a version
    of its own, which is not each plugin's): ({version: (package version, archive, build path in it)}, skipped), where skipped
    lists, with the reason, each version that cannot be checked here (not a plain dotted number, or no build for the platform)."""
    floor, newest = dotted_key(p["opensStateFrom"]), dotted_key(p["version"])
    found, skipped = {}, {}
    for path in sorted((packages / "packages" / plan["id"]).glob("*.json"), key=lambda x: version_key(x.stem)):
        olib = archive_file(path, json.loads(path.read_bytes()), temp)
        with zipfile.ZipFile(olib) as z:
            if z.getinfo("library.json").file_size > MAX_MANIFEST:
                raise Refused(f"{path}: its archive's manifest is over 1 MiB")
            manifest = json.loads(z.read("library.json"))
        held = manifest.get("plugins", [])
        is_v4 = manifest.get("format") == "oscairn.package"
        for h in held:
            version = h.get("version", "")
            if h.get("id") != p["id"] or version in found:
                continue
            if not isinstance(version, str) or not DOTTED.fullmatch(version):
                skipped[str(version)] = "not a plain dotted number"
            elif floor <= dotted_key(version) < newest:
                if is_v4:
                    inside = next(
                        ((part["listing"]["sha256"], b["path"])
                         for part in manifest.get("parts", [])
                         if part.get("kind") == "build" and part.get("platform") == platform
                         for b in part.get("builds", [])
                         if b.get("id") == p["id"] and b.get("version") == version),
                        None,
                    )
                else:
                    inside = next((b["path"] for b in h.get("builds", []) if b.get("platform") == platform), None)
                if inside is None:
                    skipped[version] = f"no {platform} build"
                else:
                    skipped.pop(version, None)
                    found[version] = (path.stem, olib, inside)
    return found, [{"version": v, "reason": r} for v, r in sorted(skipped.items())]


def _extract_format4_init(olib, package_id, dest):
    """Extract the embedded `<package_id>.init` library part from a format 4 plugin archive into a
    format 3 `.olib` under `dest` so `oscairn-plugin-check --library` can install it."""
    init_id = f"{package_id}.init"
    try:
        with zipfile.ZipFile(olib) as z:
            if z.getinfo("library.json").file_size > MAX_MANIFEST:
                raise Refused(f"{olib}: library.json is over 1 MiB")
            manifest = json.loads(z.read("library.json"))
            if manifest.get("version") != 4 or not isinstance(manifest.get("parts"), list):
                return None
            part = next((pt for pt in manifest["parts"] if isinstance(pt, dict) and pt.get("kind") == "library" and pt.get("id") == init_id), None)
            if part is None:
                return None
            items = part.get("items")
            if not (isinstance(items, list) and len(items) == 1 and isinstance(items[0], dict) and items[0].get("kind") == "sound" and isinstance(items[0].get("id"), str)):
                raise Refused(f"{olib}: embedded init library {init_id} items are not exactly one Sound")
            listing_sha = part["listing"]["sha256"]
            if z.getinfo(f"blobs/{listing_sha[:2]}/{listing_sha}").file_size > MAX_MANIFEST:
                raise Refused(f"{olib}: init listing is over 1 MiB")
            listing = json.loads(z.read(f"blobs/{listing_sha[:2]}/{listing_sha}"))
            entries = listing.get("files", [])
            if len(entries) > INIT_MAX_ENTRIES:
                raise Refused(f"{olib}: embedded init library has over {INIT_MAX_ENTRIES} entries")
            packs = [z.read(f"blobs/{pk['sha256'][:2]}/{pk['sha256']}") for pk in listing.get("packs", [])]
            files = {}
            total = 0
            for f in entries:
                name = f["path"]
                why = init_entry_name_problem(name)
                if why:
                    raise Refused(f"{olib}: init entry {name!r} {why}")
                total += f["size"]
                if total > INIT_MAX_BYTES:
                    raise Refused(f"{olib}: embedded init library is over {INIT_MAX_BYTES} bytes")
                if "pack" in f:
                    with zipfile.ZipFile(io.BytesIO(packs[f["pack"]])) as pz:
                        body = pz.read(name)
                elif "chunks" in f:
                    body = b"".join(z.read(f"blobs/{c[:2]}/{c}") for c in f["chunks"])
                else:
                    body = z.read(f"blobs/{f['sha256'][:2]}/{f['sha256']}")
                if len(body) != f["size"] or hashlib.sha256(body).hexdigest() != f["sha256"]:
                    raise Refused(f"{olib}: init entry {name} does not match its listing")
                files[name] = body
    except Refused:
        raise
    except (zipfile.BadZipFile, KeyError, ValueError, TypeError, IndexError, AttributeError, OSError, EOFError, NotImplementedError, RuntimeError) as e:
        raise Refused(f"{olib}: embedded init library cannot be read: {e}")
    lib_json = {
        "format": "oscairn.library",
        "version": 3,
        "id": init_id,
        "name": part.get("name") or init_id,
        "kind": "library",
        "license": part.get("license") or manifest.get("license") or "",
        "source": manifest.get("source") or {},
        "items": items,
        "plugins": [],
        "files": {name: hashlib.sha256(body).hexdigest() for name, body in sorted(files.items())},
    }
    dest.mkdir(parents=True, exist_ok=True)
    out = dest / f"{init_id}-{manifest.get('release', 'old')}.olib"
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as oz:
        oz.writestr("library.json", json.dumps(lib_json, separators=(",", ":")) + "\n")
        for name, body in sorted(files.items()):
            oz.writestr(name, body)
    return out, items[0]["id"]


def _upgrade_sound_v8_to_v9(doc, node_files):
    """Upgrades an oscairn.sound v8 document (without `dependencies`) to v9 with `dependencies: {"items": []}`
    and recomputes `info.hash` over the document and its `nodes/` files."""
    new_doc = {}
    inserted = False
    for k, v in doc.items():
        new_doc[k] = 9 if k == "version" else v
        if k == "libraries":
            new_doc["dependencies"] = {"items": []}
            inserted = True
    if not inserted:
        new_doc["dependencies"] = {"items": []}
    compact = lambda d: json.dumps(d, separators=(",", ":"), ensure_ascii=False, allow_nan=False)
    if isinstance(new_doc.get("info"), dict):
        summary = compact({**new_doc, "info": None}).replace(',"info":null', ',"info":', 1) + "\n\n"
        summary += "".join(f"{rel} {hashlib.sha256(body).hexdigest()}\n" for rel, body in sorted(node_files))
        new_doc["info"] = {**new_doc["info"], "hash": hashlib.sha256(summary.encode("utf-8")).hexdigest()}
    return (compact(new_doc) + "\n").encode("utf-8")


def upgrade_init_sound_v8(olib, dest):
    """If `olib` holds any `Sounds/*.osound/sound.json` with format `oscairn.sound`, version 8, and no
    `dependencies` key, or any non-built-in `Types/<owner>/<file>.json` whose `folder` is not
    `Items/<type-id>`, writes a temporary copy under `dest` with each such Sound upgraded to v9
    (`dependencies: {"items": []}` and updated `info.hash`), each legacy item type's `folder` and
    corresponding archive entries rewritten to `Items/<type-id>`, and `library.json` updated to match
    (dropping `library.sig` if present), and returns its path. Otherwise returns `olib` unchanged."""
    with zipfile.ZipFile(olib) as z:
        entries = [(info, z.read(info)) for info in z.infolist() if not info.is_dir()]
    by_name = {info.filename: body for info, body in entries}
    upgraded = {}
    folder_renames = {}
    for info, body in entries:
        parts = info.filename.split("/")
        if len(parts) == 3 and parts[0] == "Sounds" and parts[1].endswith(".osound") and parts[2] == "sound.json":
            try:
                doc = json.loads(body)
            except ValueError:
                continue
            if isinstance(doc, dict) and doc.get("format") == "oscairn.sound" and doc.get("version") == 8 and "dependencies" not in doc:
                prefix = f"{parts[0]}/{parts[1]}/nodes/"
                node_files = [(name[len(prefix):], data) for name, data in by_name.items() if name.startswith(prefix)]
                upgraded[info.filename] = _upgrade_sound_v8_to_v9(doc, node_files)
        elif len(parts) == 3 and parts[0] == "Types" and parts[1] and parts[2].endswith(".json"):
            try:
                doc = json.loads(body)
            except ValueError:
                continue
            if isinstance(doc, dict):
                type_id = doc.get("id")
                folder = doc.get("folder")
                if (
                    isinstance(type_id, str)
                    and type_id
                    and not type_id.startswith("oscairn.")
                    and isinstance(folder, str)
                    and folder
                    and folder != f"Items/{type_id}"
                ):
                    new_folder = f"Items/{type_id}"
                    folder_renames[folder] = new_folder
                    new_doc = {**doc, "folder": new_folder}
                    upgraded[info.filename] = (
                        json.dumps(new_doc, separators=(",", ":"), ensure_ascii=False, allow_nan=False) + "\n"
                    ).encode("utf-8")
    if not upgraded and not folder_renames:
        return olib
    sorted_renames = sorted(folder_renames.items(), key=lambda kv: len(kv[0]), reverse=True)

    def _rewrite_path(path):
        for old_folder, new_folder in sorted_renames:
            prefix = f"{old_folder}/"
            if path.startswith(prefix):
                return f"{new_folder}/{path[len(prefix):]}"
        return path

    manifest_bytes = None
    if "library.json" in by_name:
        manifest = json.loads(by_name["library.json"])
        if isinstance(manifest.get("files"), dict):
            new_files = {}
            for name, digest in manifest["files"].items():
                new_name = _rewrite_path(name)
                new_files[new_name] = hashlib.sha256(upgraded[name]).hexdigest() if name in upgraded else digest
            for name, body in upgraded.items():
                new_name = _rewrite_path(name)
                if new_name not in new_files:
                    new_files[new_name] = hashlib.sha256(body).hexdigest()
            manifest["files"] = new_files
        if isinstance(manifest.get("items"), list):
            for item in manifest["items"]:
                if isinstance(item, dict) and isinstance(item.get("path"), str):
                    item["path"] = _rewrite_path(item["path"])
        manifest_bytes = (json.dumps(manifest, separators=(",", ":"), ensure_ascii=False, allow_nan=False) + "\n").encode("utf-8")
    dest.mkdir(parents=True, exist_ok=True)
    out = dest / f"{olib.stem}-upgraded.olib"
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as oz:
        for info, body in entries:
            if info.filename == "library.sig":
                continue
            if info.filename == "library.json" and manifest_bytes is not None:
                oz.writestr("library.json", manifest_bytes)
            else:
                oz.writestr(_rewrite_path(info.filename), upgraded.get(info.filename, body))
    return out


def to_format4_init_archive(olib, dest):
    """Repacks a format 3 init library archive (`oscairn.library` v3) into a temporary unsigned
    format 4 archive (`oscairn.package` v4, RFC 0050) under `dest` so the Rust `oscairn-plugin-check`
    can install it via `--library`. Returns `olib` unchanged if it is not a format 3 archive."""
    olib = Path(olib)
    try:
        with zipfile.ZipFile(olib) as z:
            if "library.json" not in z.namelist():
                return olib
            manifest = json.loads(z.read("library.json"))
            if not isinstance(manifest, dict) or manifest.get("format") != "oscairn.library" or manifest.get("version") != 3:
                return olib
            files = sorted(
                (info.filename, z.read(info))
                for info in z.infolist()
                if not info.is_dir() and info.filename not in ("library.json", "library.sig")
            )
    except (zipfile.BadZipFile, KeyError, ValueError, OSError):
        return olib
    if not files:
        return olib
    compact = lambda d: (json.dumps(d, separators=(",", ":"), ensure_ascii=False, allow_nan=False) + "\n").encode("utf-8")
    blobs = {}
    part_files = []
    installed = 0
    for path, body in files:
        digest = hashlib.sha256(body).hexdigest()
        blobs[digest] = body
        size = len(body)
        installed += size
        part_files.append({"path": path, "sha256": digest, "size": size})
    listing_bytes = compact({"format": "oscairn.part", "version": 1, "files": part_files})
    listing_sha = hashlib.sha256(listing_bytes).hexdigest()
    blobs[listing_sha] = listing_bytes
    lib_id = manifest.get("id") or "org.oscairn.init"
    lib_name = (manifest.get("name") or lib_id)[:128]
    lib_version = "0.0.0"
    items = []
    for item in manifest.get("items", []):
        if isinstance(item, dict) and isinstance(item.get("kind"), str) and isinstance(item.get("id"), str) and isinstance(item.get("path"), str):
            entry = {"kind": item["kind"], "id": item["id"], "name": item.get("name") or item["id"], "path": item["path"].rstrip("/")}
            if isinstance(item.get("signatures"), list):
                entry["signatures"] = item["signatures"]
            items.append(entry)
    v4_manifest = {
        "format": "oscairn.package",
        "version": 4,
        "id": lib_id,
        "name": lib_name,
        "release": lib_version,
        "plugins": [],
        "parts": [{
            "kind": "library",
            "role": "required",
            "id": lib_id,
            "version": lib_version,
            "name": lib_name,
            "listing": {"sha256": listing_sha, "size": len(listing_bytes)},
            "installed": installed,
            "items": items,
        }],
    }
    dest = Path(dest)
    dest.mkdir(parents=True, exist_ok=True)
    out = dest / f"{olib.stem}-v4.olib"
    with zipfile.ZipFile(out, "w", zipfile.ZIP_STORED) as oz:
        for name, data in [("library.json", compact(v4_manifest))] + [(f"blobs/{sha[:2]}/{sha}", body) for sha, body in sorted(blobs.items())]:
            zi = zipfile.ZipInfo(name, date_time=(1980, 1, 1, 0, 0, 0))
            zi.compress_type = zipfile.ZIP_STORED
            zi.external_attr = 0o644 << 16
            oz.writestr(zi, data)
    return out


def old_init_library(packages, package_id, version, olib=None, dest=None):
    """The init library this repository publishes for `version` of the package (packages/<id>.init/<version>.json and its
    archive beside it, or the embedded `<id>.init` library part in a format 4 `olib` extracted under `dest`), or None
    when it publishes none: (archive, the id of its one Sound). The record and the archive are untrusted: the archive is
    the record's own file beside it, within its size and checksum, and library.json is read in place, no larger than
    MAX_MANIFEST, its items exactly one Sound."""
    folder = packages / "packages" / f"{package_id}.init"
    record = folder / f"{version}.json"
    if not record.is_file() or record.is_symlink():
        if olib is not None and dest is not None:
            extracted = _extract_format4_init(olib, package_id, dest)
            if extracted is None:
                return None
            return upgrade_init_sound_v8(extracted[0], dest), extracted[1]
        return None
    try:
        archive = json.loads(record.read_bytes())["archive"]
        name, digest = archive["path"], archive["sha256"]
        if not (isinstance(name, str) and isinstance(digest, str)) or "/" in name or name.startswith("."):
            raise ValueError
    except (ValueError, KeyError, TypeError):
        raise Refused(f"{record}: not a repository release record with an archive `path` and `sha256` beside it")
    olib = folder / name
    if not olib.is_file() or olib.is_symlink() or olib.stat().st_size > INIT_MAX_BYTES:
        raise Refused(f"{record}: its archive is missing, a link, or over the {INIT_MAX_BYTES} bytes an init library may be")
    if sha256_file(olib) != digest:
        raise Refused(f"{record}: its archive is not the SHA-256 it gives")
    try:
        with zipfile.ZipFile(olib) as z:
            if z.getinfo("library.json").file_size > MAX_MANIFEST:
                raise Refused(f"{olib}: library.json is over 1 MiB")
            items = json.loads(z.read("library.json")).get("items")
    except (zipfile.BadZipFile, KeyError, ValueError, AttributeError, OSError, EOFError, NotImplementedError, RuntimeError) as e:
        raise Refused(f"{olib}: library.json cannot be read: {e}")
    if not (isinstance(items, list) and len(items) == 1 and isinstance(items[0], dict) and items[0].get("kind") == "sound" and isinstance(items[0].get("id"), str)):
        raise Refused(f"{olib}: library.json's items are not exactly one Sound")
    return (upgrade_init_sound_v8(olib, dest) if dest is not None else olib), items[0]["id"]


def new_platform(skipped, platform):
    """Every version in the claim's range was published before the plugin had a build for the platform, so none can be
    checked on it (another platform must check the range). The package may have the platform already, from a release
    holding the plugin at the version being released."""
    return all(s["reason"] == f"no {platform} build" for s in skipped)


def state_check(args):
    candidate, source, packages = Path(args.candidate).resolve(), Path(args.source), Path(args.packages)
    plan = json.loads((candidate / "plan.json").read_bytes())
    build = next((b for b in plan["builds"] if b["platform"] == args.platform), None)
    if build is None:
        raise Refused(f"no {args.platform} build")
    if not re.fullmatch(r"[0-9a-f]{40}", args.host_commit):
        raise Refused("--host-commit is a full commit of the Oscairn repository")
    problems, results = [], []
    with tempfile.TemporaryDirectory() as temp:
        temp = Path(temp)
        for p in plan["plugins"]:
            if "opensStateFrom" not in p:
                continue
            found, skipped = claim_range(packages, plan, p, args.platform, temp)
            for s in skipped:
                print(f"{p['id']} {s['version']}: not checked here ({s['reason']})")
            if skipped and not found and not new_platform(skipped, args.platform):
                problems.append(f"{p['id']} on {args.platform}: every version in the claim's range was skipped, so nothing was checked")
            checked = []
            for version, (package_version, olib, inside) in sorted(found.items(), key=lambda x: dotted_key(x[0])):
                states = saved_states(source, p["id"], version, len(plan["plugins"]) == 1)
                if not states:
                    where = ("" if len(plan["plugins"]) == 1 else p["id"] + "/") + version
                    problems.append(f"{p['id']} {version}: no saved test states (tests/states/{where}/*.state in the source at {plan['source']['revision']})")
                    continue
                old = extract_build(olib, inside, temp / f"{p['id']}-{version}")
                init = old_init_library(packages, plan["id"], package_version, olib=olib, dest=temp / f"init-{package_version}")
                if init:
                    init = (to_format4_init_archive(init[0], temp / f"init-{package_version}"), init[1])
                for state in states:
                    command = [args.plugin_check, str(candidate / build["path"]), p["id"], "synth" if p["kind"] == "synth" else "effect",
                               "--state-from", str(old), version, "--state", str(state)]
                    if "soundChanges" in p:
                        command.append("--sound-changes")
                    if init:  # the old version's own init Sound gives its saved state the samples it needs
                        command += ["--library", str(init[0]), "--sound", init[1]]
                    run = subprocess.run(command, capture_output=True, text=True, timeout=PLUGIN_CHECK_SECONDS)
                    print(f"== {p['id']} {version} from {state.name} on {args.platform}\n" + run.stdout + run.stderr)
                    if run.returncode != 0:
                        problems.append(f"{p['id']} {p['version']} does not open the state {state.name} saved by {version} on {args.platform}")
                checked.append({"version": version, "packageVersion": package_version, "states": [s.name for s in states]})
            results.append({"id": p["id"], "version": p["version"], "opensStateFrom": p["opensStateFrom"], "checked": checked, "skipped": skipped})
    if problems:
        raise Refused("\n".join(problems))
    (candidate / STATE_CHECK.format(args.platform)).write_text(json.dumps(
        {"format": STATE_CHECK_FORMAT, "platform": args.platform, "hostCommit": args.host_commit, "plugins": results}, indent=2) + "\n")
    print(f"state-check passed on {args.platform}: " + "; ".join(f"{r['id']} {r['version']} against {', '.join(c['version'] for c in r['checked']) or 'nothing older'}" for r in results))


MAX_STATE_CHECK = 1 << 20


def read_state_check(path, platform):
    """One platform's state-check result, from a job that ran the publisher's code, so nothing in it is trusted: a regular file
    (not a link) of at most 1 MiB, JSON of the expected shape. Raises Refused otherwise."""
    if path.is_symlink() or not path.is_file() or path.stat().st_size > MAX_STATE_CHECK:
        raise Refused(f"{path} is not a regular file of at most 1 MiB")
    try:
        data = json.loads(path.read_bytes())
    except ValueError:
        raise Refused(f"{path} is not JSON")
    if not isinstance(data, dict) or data.get("format") != STATE_CHECK_FORMAT or data.get("platform") != platform \
            or not isinstance(data.get("hostCommit"), str) or not re.fullmatch(r"[0-9a-f]{40}", data["hostCommit"]) or not isinstance(data.get("plugins"), list):
        raise Refused(f"{path} is not a state check of {platform}")
    return data


def collect_state_checks(args):
    """Takes from the state-check jobs' artifacts, each in a folder of its own (<from>/state-check-<platform>/), only the one known
    file per platform the verified plan has a build for, after validating it, into the candidate. Nothing else of them is read."""
    candidate, folder = Path(args.candidate).resolve(), Path(args.from_)
    plan = json.loads((candidate / "plan.json").read_bytes())
    if not any("opensStateFrom" in p for p in plan["plugins"]):
        return
    for b in plan["builds"]:
        name = STATE_CHECK.format(b["platform"])
        data = read_state_check(folder / f"state-check-{b['platform']}" / name, b["platform"])
        (candidate / name).write_text(json.dumps(data, indent=2) + "\n")


def state_checks(candidate, plan, packages, host_commit):
    """What `record` keeps for a release that makes the claim, recomputed here and not taken on trust: for each platform and plugin
    with a claim, the published versions in its range (claim_range) must each have been checked, with states, and the result must
    carry the host commit given (the pin). Versions that cannot be checked are listed with the reason. None without a claim.
    This is a check against careless releases: the states and the plugin are the publisher's."""
    claims = {p["id"]: p for p in plan["plugins"] if "opensStateFrom" in p}
    if not claims:
        return None
    if not host_commit or not re.fullmatch(r"[0-9a-f]{40}", host_commit):
        raise Refused("this release claims opensStateFrom: record needs --host-commit, the Oscairn commit the state check was built from")
    problems, kept = [], {}
    with tempfile.TemporaryDirectory() as temp:
        for b in plan["builds"]:
            name = STATE_CHECK.format(b["platform"])
            try:
                data = read_state_check(candidate / name, b["platform"])
            except (Refused, OSError) as e:
                problems.append(f"{name} is not usable: this release claims opensStateFrom, and its state check must pass on every platform before it is recorded ({e})")
                continue
            if data["hostCommit"] != host_commit:
                problems.append(f"{name} was run with host commit {data['hostCommit']}, not {host_commit}")
            seen = {r.get("id"): r for r in data["plugins"] if isinstance(r, dict)}
            for pid, p in claims.items():
                r = seen.get(pid)
                if r is None or r.get("version") != p["version"] or r.get("opensStateFrom") != p["opensStateFrom"] or not isinstance(r.get("checked"), list):
                    problems.append(f"{name} does not check {pid} {p['version']} from {p['opensStateFrom']}")
                    continue
                found, skipped = claim_range(packages, plan, p, b["platform"], Path(temp))
                if skipped and not found and not new_platform(skipped, b["platform"]):
                    problems.append(f"{pid} on {b['platform']}: every version in the claim's range was skipped ({', '.join(s['version'] + ': ' + s['reason'] for s in skipped)}), so nothing was checked")
                got = {c.get("version"): c for c in r["checked"] if isinstance(c, dict)}
                if set(got) != set(found):
                    problems.append(f"{name} checked {sorted(got)} of {pid}, and the published versions in range on {b['platform']} are {sorted(found)}")
                for v, c in got.items():
                    if not isinstance(c.get("states"), list) or not c["states"]:
                        problems.append(f"{name}: {pid} {v} was checked with no state")
                entry = kept.setdefault(pid, {"opensStateFrom": p["opensStateFrom"], "versions": set(), "skipped": {}, "platforms": []})
                entry["platforms"].append(b["platform"])
                entry["versions"].update(found)
                for s in skipped:
                    entry["skipped"].setdefault((s["version"], s["reason"]), None)
    for pid, v in kept.items():  # a new platform has nothing older to check, but some platform must have
        if v["skipped"] and not v["versions"]:
            problems.append(f"{pid}: every version in the claim's range was skipped on every platform ({', '.join(f'{a}: {r}' for a, r in v['skipped'])}), so nothing was checked")
    if problems:
        raise Refused("\n".join(problems))
    plugins = {}
    for pid, v in kept.items():
        plugins[pid] = {"opensStateFrom": v["opensStateFrom"], "versions": sorted(v["versions"], key=dotted_key),
                        "skipped": [{"version": a, "reason": r} for a, r in sorted(v["skipped"])], "platforms": sorted(v["platforms"])}
        if not plugins[pid]["versions"]:
            plugins[pid]["note"] = "nothing to check"
    return {"hostCommit": host_commit, "plugins": plugins}


def compare(args):
    """The candidate against one made again from the same release, as the sign job runs it before signing: the same files, byte for
    byte (builds, license files, manifest, plan, sign.sh), and nothing else in it but state-check results and out/. Fails closed."""
    a, b = Path(args.candidate).resolve(), Path(args.rederived).resolve()

    def files(root, other):
        found = {}
        for path in sorted(root.rglob("*")):
            relative = path.relative_to(root).as_posix()
            if path.is_symlink():
                raise Refused(f"{relative} is a link")
            if path.is_file():
                found[relative] = sha256_file(path)
        return found

    mine, fresh = files(a, b), files(b, a)
    allowed = lambda name: name.startswith("out/") or re.fullmatch(r"state-check-[a-z0-9_-]+\.json", name)
    problems = [f"{n} is only in the candidate" for n in sorted(set(mine) - set(fresh)) if not allowed(n)]
    problems += [f"{n} is missing from the candidate" for n in sorted(set(fresh) - set(mine))]
    problems += [f"{n} is not what the release gives" for n in sorted(set(mine) & set(fresh)) if mine[n] != fresh[n]]
    if problems:
        raise Refused("the candidate is not what verify makes of this release:\n" + "\n".join(problems))
    print(f"the candidate is what verify makes of this release again: {len(fresh)} files the same")


def sign(args):
    candidate = Path(args.candidate).resolve()
    plan = json.loads((candidate / "plan.json").read_bytes())
    (candidate / "out").mkdir(exist_ok=True)
    (candidate / plan["archive"]).unlink(missing_ok=True)
    for argv in commands(plan, str(Path(args.key).resolve()), args.oscairn_sign):
        run = subprocess.run(argv, cwd=candidate, capture_output=True, text=True, timeout=900)
        if run.returncode != 0:
            raise Refused(f"{Path(argv[0]).name} {argv[1]} failed: {run.stderr.strip()}")
        print(run.stdout.strip())


def record_library(candidate, packages, plan, olib, key, tool):
    """record for a library-only release: the archive signed by the publisher's key, with no build, holding
    exactly the files verify checked (and the license files), and the record README.md's by-hand recipe gives."""
    run = subprocess.run([tool, "verify", str(olib)], capture_output=True, text=True, timeout=900)
    if run.returncode != 0:
        raise Refused(f"the archive is refused: {run.stderr.strip()}")
    lines = [line.split() for line in run.stdout.splitlines()]
    problems = [" ".join(w) for w in lines if w[:1] in (["outside"], ["build"])]
    if ["archive", plan["id"], key_id(key)] not in lines:
        problems.append(f"the archive is not {plan['id']} signed by {plan['publisher']}'s key {key_id(key)}")
    with zipfile.ZipFile(olib) as z:
        contents = json.loads(z.read("library.json"))
        format4 = contents.get("format") == "oscairn.package"
        if format4:
            lib_parts = [p for p in contents.get("parts", []) if p.get("kind") == "library"]
            if len(lib_parts) != 1:
                problems.append(f"the archive holds {len(lib_parts)} library parts, not 1")
                listed = {}
            else:
                digest = lib_parts[0]["listing"]["sha256"]
                listing = json.loads(z.read(f"blobs/{digest[:2]}/{digest}"))
                listed = {e["path"]: e["sha256"] for e in listing.get("files", [])}
            for path in plan["files"]:
                if listed.get(path) != hashlib.sha256((candidate / "tree" / path).read_bytes()).hexdigest():
                    problems.append(f"the archive's {path} is not the file verify checked")
            for name in sorted(set(listed) - set(plan["files"])):
                problems.append(f"the archive holds {name}, which the release does not list")
            if contents.get("release") != plan["version"]:
                problems.append(f"the archive's release is {contents.get('release')}, not {plan['version']}")
        else:
            names = z.namelist()
            for path in plan["files"]:
                if path not in names or hashlib.sha256((candidate / "tree" / path).read_bytes()).hexdigest() != hashlib.sha256(z.read(path)).hexdigest():
                    problems.append(f"the archive's {path} is not the file verify checked")
            for name in names:
                if not name.endswith("/") and name not in plan["files"] and not name.startswith("Licenses/") and name not in ("library.json", "library.sig"):
                    problems.append(f"the archive holds {name}, which the release does not list")
    if contents.get("id") != plan["id"] or contents.get("license") != plan["license"] or contents.get("source") != plan["source"]:
        problems.append("the archive's id, license or source is not the plan's")
    if contents.get("modelsFor") != plan.get("modelsFor"):
        problems.append(f"the archive's modelsFor is {json.dumps(contents.get('modelsFor'))}, not the plan's {json.dumps(plan.get('modelsFor'))}")
    size = olib.stat().st_size
    if size > MAX_BESIDE:
        problems.append(f"the archive is {size} bytes, too large to go beside its record: give it an https:// `url` by hand")
    if problems:
        raise Refused("\n".join(problems))
    folder = packages / "packages" / plan["id"]
    folder.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(olib, folder / f"{plan['version']}.olib")
    r = {"format": "oscairn.repository-release", "version": 1, "id": plan["id"], "release": plan["version"], "publisher": plan["publisher"],
         "summary": plan["summary"], "license": plan["license"], "tags": plan["tags"], "channel": plan["channel"], "platforms": [], "source": plan["source"]}
    if plan["packageDependencies"]:
        r["dependencies"] = {"packages": plan["packageDependencies"]} if format4 else {"assets": [], "packages": plan["packageDependencies"]}
    r["archive"] = {"path": f"{plan['version']}.olib", "sha256": sha256_file(olib), "size": size}
    r["yanked"] = None
    (folder / f"{plan['version']}.json").write_text(json.dumps(r, indent=2, ensure_ascii=False) + "\n")
    print(f"recorded packages/{plan['id']}/{plan['version']}.json")


def record(args):
    candidate, packages = Path(args.candidate).resolve(), Path(args.packages)
    plan = json.loads((candidate / "plan.json").read_bytes())
    olib = candidate / plan["archive"]
    key = json.loads((packages / "publishers" / f"{plan['publisher']}.json").read_bytes())["key"]
    if plan.get("kind") == "library":
        return record_library(candidate, packages, plan, olib, key, args.oscairn_sign)
    run = subprocess.run([args.oscairn_sign, "verify", str(olib)], capture_output=True, text=True, timeout=900)
    if run.returncode != 0:
        raise Refused(f"the archive is refused: {run.stderr.strip()}")
    lines = [line.split() for line in run.stdout.splitlines()]
    problems = [" ".join(w) for w in lines if w[:1] == ["outside"]]
    if ["archive", plan["id"], key_id(key)] not in lines:
        problems.append(f"the archive is not {plan['id']} signed by {plan['publisher']}'s key {key_id(key)}")
    builds = [w for w in lines if w[:1] == ["build"]]
    problems += [f"the {w[4]} build of {w[2]} is not signed by {plan['publisher']}'s key" for w in builds if key_id(key) not in w[5].split(",")]
    if len(builds) != len(plan["plugins"]) * len(plan["builds"]):
        problems.append(f"the archive holds {len(builds)} builds, not {len(plan['plugins']) * len(plan['builds'])}")
    size = olib.stat().st_size
    if size > MAX_BESIDE:
        # shortcut: archives go beside their records; one over 95 MiB needs an https:// url, by hand, until a fork's release can hold it
        problems.append(f"the archive is {size} bytes, too large to go beside its record: give it an https:// `url` by hand")
    if problems:
        raise Refused("\n".join(problems))
    checks = state_checks(candidate, plan, packages, args.host_commit)  # a claim without its passed state check is not recorded
    with zipfile.ZipFile(olib) as z:
        format4 = json.loads(z.read("library.json")).get("format") == "oscairn.package"
    folder = packages / "packages" / plan["id"]
    folder.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(olib, folder / f"{plan['version']}.olib")
    r = {"format": "oscairn.repository-release", "version": 1, "id": plan["id"], "release": plan["version"], "publisher": plan["publisher"],
         "summary": plan["summary"], "license": plan["license"], "tags": plan["tags"], "channel": plan["channel"],
         "platforms": sorted(b["platform"] for b in plan["builds"]), "source": plan["source"]}
    if format4:
        if plan["packageDependencies"]:
            r["dependencies"] = {"packages": plan["packageDependencies"]}
    elif plan["dependencies"] or plan["packageDependencies"]:
        r["dependencies"] = {"assets": plan["dependencies"], **({"packages": plan["packageDependencies"]} if plan["packageDependencies"] else {})}
    r["archive"] = {"path": f"{plan['version']}.olib", "sha256": sha256_file(olib), "size": size}
    if checks:
        r["stateChecked"] = checks
    r["yanked"] = None
    (folder / f"{plan['version']}.json").write_text(json.dumps(r, indent=2, ensure_ascii=False) + "\n")
    print(f"recorded packages/{plan['id']}/{plan['version']}.json")


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    steps = ap.add_subparsers(dest="step", required=True)
    v = steps.add_parser("verify")
    v.add_argument("--release", help="https://github.com/oscairn/<fork>/releases/tag/[oscairn-]vX.Y.Z")
    v.add_argument("--repo", help="oscairn/<fork>, with --tag")
    v.add_argument("--tag")
    v.add_argument("--from", dest="from_", help="the release's files at another address (a test's local server)")
    v.add_argument("--git-base", default="https://github.com/", help="where the forks' git repositories are (a test's own)")
    v.add_argument("--out", required=True)
    v.add_argument("--packages", default=".")
    v.add_argument("--accept-license-change", action="store_true")
    v.add_argument("--first-release", action="store_true", help="the package id has no release here: import its first (refused if it has one)")
    c = steps.add_parser("plugin-check")
    c.add_argument("--candidate", required=True)
    c.add_argument("--platform", required=True)
    c.add_argument("--plugin-check", required=True)
    k = steps.add_parser("state-check")
    k.add_argument("--candidate", required=True)
    k.add_argument("--platform", required=True)
    k.add_argument("--plugin-check", required=True)
    k.add_argument("--source", required=True, help="a checkout of the plugin's repository at the release's source revision")
    k.add_argument("--host-commit", required=True, help="the Oscairn commit oscairn-plugin-check was built from")
    k.add_argument("--packages", default=".")
    g = steps.add_parser("collect-state-checks")
    g.add_argument("--candidate", required=True)
    g.add_argument("--from", dest="from_", required=True, help="where the state-check artifacts were downloaded, one folder each")
    q = steps.add_parser("compare")
    q.add_argument("--candidate", required=True)
    q.add_argument("--rederived", required=True, help="the candidate verify makes of the same release again")
    s = steps.add_parser("sign")
    s.add_argument("--candidate", required=True)
    s.add_argument("--key", required=True)
    s.add_argument("--oscairn-sign", required=True)
    r = steps.add_parser("record")
    r.add_argument("--host-commit", help="the Oscairn commit the state checks were built from (required for a release that claims opensStateFrom)")
    r.add_argument("--candidate", required=True)
    r.add_argument("--oscairn-sign", required=True)
    r.add_argument("--packages", default=".")
    args = ap.parse_args()
    try:
        {"verify": verify, "plugin-check": plugin_check, "state-check": state_check, "collect-state-checks": collect_state_checks, "compare": compare, "sign": sign, "record": record}[args.step](args)
    except (Refused, OSError, ValueError, KeyError, subprocess.TimeoutExpired, tarfile.TarError, zipfile.BadZipFile) as e:
        print(f"import-release: {e}", file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()
