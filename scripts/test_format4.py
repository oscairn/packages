#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Unit tests for package format 4 (RFC 0050) schema, zip safety, and oscairn-sign package assembly."""
import hashlib
import importlib.util
import io
import json
import tempfile
import unittest
import zipfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
SCHEMA = HERE.parent / "schemas" / "plugin-release.schema.json"


def load_module(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def make_zip(entries, symlink=None, executable=None, duplicate=None):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        for name, data in entries.items():
            info = zipfile.ZipInfo(name)
            info.create_system = 3
            info.compress_type = zipfile.ZIP_DEFLATED
            info.external_attr = (0o100755 if name == executable else 0o120777 if name == symlink else 0o100644) << 16
            z.writestr(info, data)
            if name == duplicate:
                z.writestr(info, data)
    return buf.getvalue()


class Format4ImportTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.imp = load_module("import_release", HERE / "import-release.py")
        cls.schema = json.loads(SCHEMA.read_bytes())

    def base_manifest(self):
        return {
            "format": "oscairn.plugin-release",
            "version": 1,
            "package": {"id": "org.oscairn.organ", "version": "1.0.0", "name": "Oscairn Organ", "summary": "Tonewheel organ."},
            "plugins": [{"format": "clap", "id": "org.oscairn.organ", "version": "1.0.0", "name": "Oscairn Organ", "kind": "synth"}],
            "builds": [{"platform": "linux-arm64", "file": "organ-linux-arm64.clap", "sha256": "a" * 64, "size": 100}],
            "source": {"url": "https://github.com/oscairn/setBfree", "revision": "b" * 40, "tag": "v1.0.0"},
            "license": "GPL-3.0-or-later",
            "licenseFiles": [{"file": "licenses/COPYING", "sha256": "c" * 64}],
            "clap": "1.2.10",
            "oscairnClap": "7b5c4e0",
        }

    def test_schema_accepts_assets_examples_and_plugin_assets(self):
        m = self.base_manifest()
        m["plugins"][0]["assets"] = [{"id": "org.oscairn.organ.voicings", "version": "1.0.0"}]
        m["assets"] = [{"id": "org.oscairn.organ.voicings", "version": "1.0.0", "name": "Organ voicings",
                        "file": "voicings-1.0.0.zip", "sha256": "d" * 64, "size": 1234}]
        m["examples"] = [{"id": "org.oscairn.organ.examples", "version": "1.0.0",
                          "file": "examples-1.0.0.zip", "sha256": "e" * 64, "size": 567}]
        self.assertEqual(self.imp.validate(m, self.schema), [])

    def test_schema_rejects_unknown_fields_in_parts(self):
        m = self.base_manifest()
        m["assets"] = [{"id": "org.oscairn.organ.voicings", "version": "1.0.0",
                        "file": "voicings.zip", "sha256": "d" * 64, "size": 10, "extra": True}]
        self.assertTrue(self.imp.validate(m, self.schema))

    def test_part_zip_accepts_valid_and_extracts(self):
        with tempfile.TemporaryDirectory() as td:
            zp = Path(td) / "voicings.zip"
            zp.write_bytes(make_zip({"Voicings/b3.json": b'{"drawbars":"888000000"}\n'}))
            dest = Path(td) / "out"
            self.assertEqual(self.imp.part_zip_problems(zp, "assets", dest=dest), [])
            self.assertEqual((dest / "Voicings" / "b3.json").read_bytes(), b'{"drawbars":"888000000"}\n')

    def test_part_zip_rejects_hostile_archives(self):
        cases = [
            ("traversal", make_zip({"a/../../evil": b"x"}), "climbs out"),
            ("absolute", make_zip({"/etc/passwd": b"x"}), "is absolute"),
            ("backslash", make_zip({"a\\b": b"x"}), "uses a backslash"),
            ("hidden", make_zip({"a/.secret": b"x"}), "is hidden"),
            ("symlink", make_zip({"a/link": b"/etc/passwd"}, symlink="a/link"), "symbolic link"),
            ("exec_mode", make_zip({"a/run": b"hi"}, executable="a/run"), "nothing executable"),
            ("elf_magic", make_zip({"a/bin": b"\x7fELF" + bytes(16)}), "executable file"),
            ("shebang", make_zip({"a/sh": b"#!/bin/sh\n"}), "executable file"),
            ("duplicate", make_zip({"a/f": b"1"}, duplicate="a/f"), "twice"),
            ("case_collision", make_zip({"a/F": b"1", "a/f": b"2"}), "differ only in case"),
            ("empty", make_zip({}), "has no files"),
        ]
        with tempfile.TemporaryDirectory() as td:
            for label, payload, expected in cases:
                with self.subTest(label):
                    zp = Path(td) / f"{label}.zip"
                    zp.write_bytes(payload)
                    dest = Path(td) / f"out-{label}"
                    problems = self.imp.part_zip_problems(zp, "assets", dest=dest)
                    self.assertTrue(any(expected in p for p in problems), f"{label}: {problems}")
                    self.assertFalse(dest.exists())

    def test_commands_assembles_oscairn_sign_package(self):
        plan = {
            "id": "org.oscairn.organ",
            "version": "1.0.0",
            "name": "Oscairn Organ",
            "license": "GPL-3.0-or-later",
            "licenseFiles": ["licenses/COPYING"],
            "source": {"url": "https://github.com/oscairn/setBfree", "revision": "b" * 40},
            "dependencies": [],
            "packageDependencies": [{"id": "org.oscairn.types", "version": "1.0.0"}],
            "plugins": [{"id": "org.oscairn.organ", "version": "1.0.0", "name": "Oscairn Organ",
                         "assets": [{"id": "org.oscairn.organ.voicings", "version": "1.0.0"},
                                    {"id": "org.oscairn.shared.waves", "version": "2.0.0"}]}],
            "builds": [{"platform": "linux-arm64", "path": "builds/linux-arm64/organ.clap"}],
            "assets": [{"id": "org.oscairn.organ.voicings", "version": "1.0.0", "name": "Organ voicings", "folder": "assets/org.oscairn.organ.voicings"}],
            "examples": [{"id": "org.oscairn.organ.examples", "version": "1.0.0", "name": "Organ examples", "folder": "examples/org.oscairn.organ.examples", "license": "CC0-1.0"}],
            "archive": "out/org.oscairn.organ-1.0.0.olib",
        }
        cmds = self.imp.commands(plan, "/key", "/oscairn-sign")
        self.assertEqual(len(cmds), 2)
        self.assertEqual(cmds[0], ["/oscairn-sign", "build", "/key", "clap", "org.oscairn.organ@1.0.0", "1.0.0", "linux-arm64", "builds/linux-arm64/organ.clap"])
        self.assertEqual(cmds[1], [
            "/oscairn-sign", "package", "--key", "/key",
            "--id", "org.oscairn.organ", "--name", "Oscairn Organ", "--release", "1.0.0",
            "--license", "GPL-3.0-or-later",
            "--license-file", "licenses/COPYING",
            "--source", "https://github.com/oscairn/setBfree", "b" * 40,
            "--package-dependency", "org.oscairn.types", "1.0.0",
            "--asset-dependency", "org.oscairn.shared.waves", "2.0.0",
            "--plugin", "org.oscairn.organ@1.0.0", "Oscairn Organ",
            "--build", "linux-arm64=builds/linux-arm64/organ.clap",
            "--assets", "org.oscairn.organ.voicings", "1.0.0", "Organ voicings", "assets/org.oscairn.organ.voicings",
            "--library", "org.oscairn.organ.examples", "1.0.0", "Organ examples", "examples/org.oscairn.organ.examples", "--optional",
            "--part-license", "library:org.oscairn.organ.examples", "CC0-1.0",
            "out/org.oscairn.organ-1.0.0.olib",
        ])


if __name__ == "__main__":
    unittest.main()
