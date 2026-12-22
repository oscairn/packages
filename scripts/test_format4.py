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

    def test_commands_omits_optional_for_required_examples_part(self):
        plan = {
            "id": "org.oscairn.va",
            "version": "1.0.0",
            "name": "Oscairn VA",
            "license": "GPL-3.0-or-later",
            "licenseFiles": ["licenses/COPYING"],
            "source": {"url": "https://github.com/oscairn/va", "revision": "b" * 40},
            "dependencies": [],
            "packageDependencies": [],
            "plugins": [{"id": "org.oscairn.va", "version": "1.0.0", "name": "Oscairn VA"}],
            "builds": [{"platform": "linux-arm64", "path": "builds/linux-arm64/va.clap"}],
            "examples": [
                {"id": "org.oscairn.va.types", "version": "1.0.0", "name": "VA types", "folder": "examples/org.oscairn.va.types", "license": "CC0-1.0", "required": True},
                {"id": "org.oscairn.va.examples", "version": "1.0.0", "name": "VA examples", "folder": "examples/org.oscairn.va.examples", "license": "CC0-1.0"},
            ],
            "archive": "out/org.oscairn.va-1.0.0.olib",
        }
        pkg = self.imp.commands(plan, "/key", "/oscairn-sign")[1]
        types_idx = pkg.index("org.oscairn.va.types")
        self.assertEqual(pkg[types_idx - 1:types_idx + 4], ["--library", "org.oscairn.va.types", "1.0.0", "VA types", "examples/org.oscairn.va.types"])
        self.assertNotEqual(pkg[types_idx + 4], "--optional")
        self.assertEqual(pkg[types_idx + 4:types_idx + 7], ["--part-license", "library:org.oscairn.va.types", "CC0-1.0"])
        ex_idx = pkg.index("org.oscairn.va.examples")
        self.assertEqual(pkg[ex_idx - 1:ex_idx + 5], ["--library", "org.oscairn.va.examples", "1.0.0", "VA examples", "examples/org.oscairn.va.examples", "--optional"])

    def test_old_init_library_extracts_format4_embedded_part(self):
        sample = b"SAMPLE-DATA"
        pack_bytes = make_zip({"Samples/s.osp": sample})
        pack_sha = hashlib.sha256(pack_bytes).hexdigest()
        listing = {
            "format": "oscairn.part",
            "version": 1,
            "files": [{"path": "Samples/s.osp", "sha256": hashlib.sha256(sample).hexdigest(), "size": len(sample), "pack": 0}],
            "packs": [{"sha256": pack_sha, "size": len(pack_bytes)}],
        }
        listing_bytes = json.dumps(listing).encode()
        listing_sha = hashlib.sha256(listing_bytes).hexdigest()
        manifest = {
            "format": "oscairn.package",
            "version": 4,
            "id": "org.oscairn.sampler",
            "name": "Oscairn Sampler",
            "release": "0.10.3",
            "license": "AGPL-3.0-or-later",
            "source": {"url": "https://github.com/oscairn/sampler", "revision": "a" * 40},
            "plugins": [],
            "parts": [{
                "kind": "library",
                "role": "required",
                "id": "org.oscairn.sampler.init",
                "version": "0.10.3",
                "name": "Sampler Init",
                "license": "CC0-1.0",
                "listing": {"sha256": listing_sha, "size": len(listing_bytes)},
                "items": [{"kind": "sound", "id": "abc123", "name": "Init", "path": "Sounds/Init abc123.osound"}],
            }],
        }
        with tempfile.TemporaryDirectory() as td:
            td = Path(td)
            olib = td / "0.10.3.olib"
            olib.write_bytes(make_zip({
                "library.json": json.dumps(manifest).encode(),
                f"blobs/{listing_sha[:2]}/{listing_sha}": listing_bytes,
                f"blobs/{pack_sha[:2]}/{pack_sha}": pack_bytes,
            }))
            result = self.imp.old_init_library(td, "org.oscairn.sampler", "0.10.3", olib=olib, dest=td / "out")
            self.assertIsNotNone(result)
            out_olib, sound_id = result
            self.assertEqual(sound_id, "abc123")
            with zipfile.ZipFile(out_olib) as oz:
                lib = json.loads(oz.read("library.json"))
                self.assertEqual(lib["version"], 3)
                self.assertEqual(lib["id"], "org.oscairn.sampler.init")
                self.assertEqual(lib["license"], "CC0-1.0")
                self.assertEqual(oz.read("Samples/s.osp"), sample)
                self.assertEqual(lib["files"]["Samples/s.osp"], hashlib.sha256(sample).hexdigest())
            self.assertIsNone(self.imp.old_init_library(td, "org.oscairn.other", "0.10.3", olib=olib, dest=td / "out2"))


    VOICING = {"format": "oscairn.type", "version": 1, "id": "org.oscairn.organ.voicing", "name": "Voicing", "plural": "Voicings",
               "recognize": {"folder": ".ovoicing", "document": "voicing.json", "format": "org.oscairn.organ.voicing"},
               "storage": "managed", "folder": "Voicings", "identity": "id", "fields": []}

    def test_managed_type_reads_a_model_type_and_refuses_others(self):
        t = self.imp.managed_type(json.dumps(self.VOICING).encode(), "org.oscairn.organ")
        self.assertEqual(t, {"id": "org.oscairn.organ.voicing", "folder": "Voicings", "suffix": ".ovoicing", "document": "voicing.json",
                             "format": "org.oscairn.organ.voicing", "version": 0})
        self.assertEqual(self.imp.managed_type(json.dumps({**self.VOICING, "recognize": {**self.VOICING["recognize"], "version": 2}}).encode(), "org.oscairn.organ")["version"], 2)
        items_voicing = {**self.VOICING, "folder": "Items/org.oscairn.organ.voicing"}
        self.assertEqual(
            self.imp.managed_type(json.dumps(items_voicing).encode(), "org.oscairn.organ"),
            {"id": "org.oscairn.organ.voicing", "folder": "Items/org.oscairn.organ.voicing", "suffix": ".ovoicing",
             "document": "voicing.json", "format": "org.oscairn.organ.voicing", "version": 0},
        )
        for case, body, owner in (
            ("another package's type", self.VOICING, "org.oscairn.effects"),
            ("a content type", {**self.VOICING, "storage": "content"}, "org.oscairn.organ"),
            ("a suffix over 16 characters", {**self.VOICING, "recognize": {**self.VOICING["recognize"], "folder": ".o" + "x" * 15}}, "org.oscairn.organ"),
            ("a document path", {**self.VOICING, "recognize": {**self.VOICING["recognize"], "document": "../voicing.json"}}, "org.oscairn.organ"),
            ("a document version 0", {**self.VOICING, "recognize": {**self.VOICING["recognize"], "version": 0}}, "org.oscairn.organ"),
            ("a folder that climbs out", {**self.VOICING, "folder": ".."}, "org.oscairn.organ"),
            ("an Items folder that climbs out", {**self.VOICING, "folder": "Items/.."}, "org.oscairn.organ"),
            ("an Items folder with extra depth", {**self.VOICING, "folder": "Items/org.oscairn.organ.voicing/extra"}, "org.oscairn.organ"),
            ("an Items folder with no type id", {**self.VOICING, "folder": "Items/"}, "org.oscairn.organ"),
            ("an ID in capitals", {**self.VOICING, "id": "org.oscairn.organ.Voicing"}, "org.oscairn.organ"),
        ):
            self.assertIsNone(self.imp.managed_type(json.dumps(body).encode(), owner), case)
        self.assertIsNone(self.imp.managed_type(b"{not json", "org.oscairn.organ"))

    def test_model_items_follow_their_type(self):
        t = self.imp.managed_type(json.dumps({**self.VOICING, "recognize": {**self.VOICING["recognize"], "version": 2}}).encode(), "org.oscairn.organ")
        types = {t["id"]: ("org.oscairn.organ", "0.5.0", t)}
        doc = lambda **over: json.dumps({"format": "org.oscairn.organ.voicing", "version": 2, "info": {"id": "b3", "name": "B3"}, **over})
        with tempfile.TemporaryDirectory() as td:
            tree = Path(td)
            (tree / "Voicings" / "B3.ovoicing").mkdir(parents=True)
            (tree / "Voicings" / "B3.ovoicing" / "voicing.json").write_text(doc())
            self.assertEqual(self.imp.model_item_problems(tree, types), [])
            (tree / "Voicings" / "B3.ovoicing" / "voicing.json").write_text(doc(version=1))
            self.assertEqual(len(self.imp.model_item_problems(tree, types)), 1)
            self.assertIn("version is not 2", self.imp.model_item_problems(tree, types)[0])
            self.assertIn("not an item of a type", self.imp.model_item_problems(tree, {})[0])

    def test_model_items_support_items_type_id_folders(self):
        items_voicing = {**self.VOICING, "folder": "Items/org.oscairn.organ.voicing",
                         "recognize": {**self.VOICING["recognize"], "version": 2}}
        t = self.imp.managed_type(json.dumps(items_voicing).encode(), "org.oscairn.organ")
        self.assertIsNotNone(t)
        types = {t["id"]: ("org.oscairn.organ", "0.5.0", t)}
        doc = lambda **over: json.dumps({"format": "org.oscairn.organ.voicing", "version": 2, "info": {"id": "b3", "name": "B3"}, **over})
        with tempfile.TemporaryDirectory() as td:
            tree = Path(td)
            item_dir = tree / "Items" / "org.oscairn.organ.voicing" / "B3.ovoicing"
            item_dir.mkdir(parents=True)
            (item_dir / "voicing.json").write_text(doc())
            (item_dir / "tonewheels.bin").write_bytes(b"data")
            self.assertEqual(self.imp.model_item_problems(tree, types), [])
            # A file directly under Items/<type-id>/ (not inside <Entry>.<suffix>/) is refused clearly.
            stray = tree / "Items" / "org.oscairn.organ.voicing" / "readme.txt"
            stray.write_text("stray")
            problems = self.imp.model_item_problems(tree, types)
            self.assertEqual(len(problems), 1)
            self.assertIn("is not in an item folder", problems[0])
            stray.unlink()
            # An undeclared type under Items/<other-type-id>/<Entry>.<suffix>/ reports the 3-segment place.
            unknown = self.imp.model_item_problems(tree, {})
            self.assertEqual(len(unknown), 1)
            self.assertIn("Items/org.oscairn.organ.voicing/B3.ovoicing is not an item of a type", unknown[0])

    SAMPLE = {"format": "oscairn.type", "version": 1, "id": "org.oscairn.sample-types.sample", "name": "Sample", "plural": "Samples",
              "recognize": {"extensions": [".osp"]}, "storage": "content", "folder": "Items/org.oscairn.sample-types.sample",
              "identity": "content", "handler": "sample", "fields": []}
    WAVEFORM = {**SAMPLE, "id": "org.oscairn.sample-types.waveform", "name": "Waveform", "plural": "Waveforms",
                "recognize": {"extensions": [".owf"]}, "folder": "Items/org.oscairn.sample-types.waveform", "handler": "waveform"}

    def test_kept_type_reads_only_oscairns_sample_types(self):
        kept = lambda body, owner="org.oscairn.sample-types": self.imp.kept_type(json.dumps(body).encode(), owner)
        self.assertEqual(kept(self.SAMPLE), {"id": "org.oscairn.sample-types.sample", "folder": "Items/org.oscairn.sample-types.sample", "extension": ".osp"})
        self.assertEqual(kept(self.WAVEFORM), {"id": "org.oscairn.sample-types.waveform", "folder": "Items/org.oscairn.sample-types.waveform", "extension": ".owf"})
        for case, body, owner in (
            ("another package's declaration", self.SAMPLE, "org.oscairn.organ"),
            ("another id", {**self.SAMPLE, "id": "org.oscairn.sample-types.midi"}, "org.oscairn.sample-types"),
            ("the other handler", {**self.SAMPLE, "handler": "waveform"}, "org.oscairn.sample-types"),
            ("another extension", {**self.SAMPLE, "recognize": {"extensions": [".wav"]}}, "org.oscairn.sample-types"),
            ("another folder", {**self.SAMPLE, "folder": "Samples"}, "org.oscairn.sample-types"),
            ("managed storage", {**self.SAMPLE, "storage": "managed"}, "org.oscairn.sample-types"),
            ("an array", [], "org.oscairn.sample-types"),
        ):
            self.assertIsNone(kept(body, owner), case)
        self.assertIsNone(self.imp.kept_type(b"{not json", "org.oscairn.sample-types"))

    def test_model_items_carry_samples_and_waveforms(self):
        voicing = self.imp.managed_type(json.dumps(self.VOICING).encode(), "org.oscairn.organ")
        types = {voicing["id"]: ("org.oscairn.organ", "0.5.0", voicing)}
        for t in (self.SAMPLE, self.WAVEFORM):
            types[t["id"]] = ("org.oscairn.sample-types", "1.0.2", self.imp.kept_type(json.dumps(t).encode(), "org.oscairn.sample-types"))
        samples, waveforms = self.SAMPLE["folder"], self.WAVEFORM["folder"]
        item = {"Voicings/B3.ovoicing/voicing.json": json.dumps({"format": "org.oscairn.organ.voicing", "version": 1, "info": {"id": "b3", "name": "B3"}})}

        def problems(files, known=types):
            with tempfile.TemporaryDirectory() as td:
                for name, text in files.items():
                    (Path(td) / name).parent.mkdir(parents=True, exist_ok=True)
                    (Path(td) / name).write_text(text)
                return self.imp.model_item_problems(Path(td), known)

        good = {f"{samples}/{'a1' * 32}.osp": "s", f"{waveforms}/{'0f' * 32}.owf": "w"}
        self.assertEqual(problems({**item, **good}), [])
        self.assertEqual(problems(good), ["holds no items"])  # samples ship with the models that play them
        for case, name in (
            ("63 digits", f"{samples}/{'a' * 63}.osp"),
            ("65 digits", f"{samples}/{'a' * 65}.osp"),
            ("capitals", f"{samples}/{'A' * 64}.osp"),
            ("not hex", f"{samples}/{'g' * 64}.osp"),
            ("a plain name", f"{samples}/piano.osp"),
            ("no extension", f"{samples}/{'a' * 64}"),
            ("another extension", f"{samples}/{'a' * 64}.wav"),
            ("a second extension", f"{samples}/{'a' * 64}.osp.json"),
            ("a waveform among the samples", f"{samples}/{'a' * 64}.owf"),
            ("a sample among the waveforms", f"{waveforms}/{'a' * 64}.osp"),
            ("a line feed at the end", f"{samples}/{'a' * 64}.osp\n"),
            ("a folder inside", f"{samples}/{'a' * 64}.osp/{'a' * 64}.osp"),
        ):
            found = problems({**item, name: "x"})
            self.assertEqual(len(found), 1, case)
            self.assertIn("is not named <64 lowercase hex digits>", found[0], case)
        # A sample anywhere else, or with no package here declaring its type, is refused.
        self.assertEqual(len(problems({**item, f"Samples/{'a' * 64}.osp": "x"})), 1)
        self.assertEqual(len(problems({**item, **good}, {voicing["id"]: types[voicing["id"]]})), 2)


if __name__ == "__main__":
    unittest.main()
