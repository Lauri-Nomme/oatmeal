import os
import sys
import unittest
import zipfile
import tempfile
import struct
import zlib

sys.path.insert(0, os.path.dirname(__file__))
import oatmeal_client as oc


class ClientTests(unittest.TestCase):
    def test_ed25519_rfc8032_vector(self):
        pk = bytes.fromhex("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")
        sig = bytes.fromhex(
            "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"
        )
        self.assertTrue(oc.ed25519_verify(pk, b"", sig))
        self.assertFalse(oc.ed25519_verify(pk, b"x", sig))
        self.assertFalse(oc.ed25519_verify(pk, b"", sig[:-1] + bytes([sig[-1] ^ 1])))

    def test_profile_normalization_and_full_path(self):
        crc = 0x12345678
        body = (struct.pack("<HHIII", len(b"/media/apps/x/app.apk"), 0, 0, crc, 1)
                + b"/media/apps/x/app.apk" + b"\x00")
        packed = zlib.compress(body)
        prof = b"pro\x00010\x00" + bytes([1]) + struct.pack("<II", len(body), len(packed)) + packed
        out = oc.normalize_profile(prof, {"classes.dex": crc}, "profile")
        self.assertEqual(out[:8], b"pro\x00010\x00")
        # normalize again is idempotent
        self.assertEqual(oc.normalize_profile(out, {"classes.dex": crc}, "profile"), out)
        # CRC mismatch rejected
        with self.assertRaises(oc.ClientError):
            oc.normalize_profile(prof, {"classes.dex": crc ^ 1}, "profile")

    def test_cache_key_deterministic_and_sensitive(self):
        rt = {
            "fingerprint": "a" * 64,
            "image": "img",
            "abi": "armeabi-v7a",
            "instruction_set": "arm",
            "instruction_features": "-div",
            "prep_stamp": "img 10 20",
            "boot_art_sha256": "b" * 64,
            "boot_oat_sha256": "c" * 64,
            "dex2oat_sha256": "d" * 64,
            "runtime_jars": [{"name": "b.jar", "sha256": "e" * 64, "size": 2},
                             {"name": "a.jar", "sha256": "f" * 64, "size": 1}],
        }
        m = {
            "schema": "atl-aot/1",
            "app": {"appid": "org.test", "dex_path": "/media/x/app.apk", "apk_sha256": "sha256:" + "1" * 64,
                    "dex_crc32": [{"entry": "classes2.dex", "crc32": 2}, {"entry": "classes.dex", "crc32": 1}]},
            "profile": {"sha256": "sha256:" + "2" * 64, "format": "art-profile-010", "kind": "baseline"},
            "compiler": {"filter": "speed-profile"},
        }
        k1 = oc.compute_cache_key(m, rt, "PCL[a];PCL[b]")
        k2 = oc.compute_cache_key(m, rt, "PCL[a];PCL[b]")
        self.assertEqual(k1, k2)
        m2 = dict(m, profile=dict(m["profile"], sha256="sha256:" + "3" * 64))
        self.assertNotEqual(k1, oc.compute_cache_key(m2, rt, "PCL[a];PCL[b]"))

    def test_art_cache_name(self):
        self.assertEqual(oc.art_cache_name("/media/dev/app.apk", "vdex"),
                         "media@dev@app.apk@classes.vdex")


if __name__ == "__main__":
    unittest.main()
