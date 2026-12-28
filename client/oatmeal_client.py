#!/usr/bin/env python3
"""oatmeal TV-side client for ATL WebOS.

Reads the local ATL runtime + app APK, computes the shared cache key, downloads or builds a
signed AOT artifact via the oatmeal service, verifies it, and atomically installs the ART cache
files into the app's wrapper run directory.

Standard library only; on the TV it uses the runtime's libzstd via ctypes for bundle decompression
and a small pure-Python Ed25519 verifier for signatures.
"""

import argparse
import ctypes
import hashlib
import http.client
import io
import json
import os
import re
import shutil
import ssl
import struct
import sys
import tarfile
import tempfile
import time
import urllib.parse
import zipfile
import zlib

CLIENT_VERSION = "0.1.0"
DEFAULT_MANAGER_ID = "io.github.sarahahzub.webosatl"
DEFAULT_APP_PREFIX = DEFAULT_MANAGER_ID + ".app."
DEFAULT_RUNTIME_JARS = [
    ("api-impl.jar", "lib/java/dex/android_translation_layer/api-impl.jar"),
    ("ghax.jar", "lib/java/dex/android_translation_layer/ghax.jar"),
    ("gstub.jar", "lib/java/dex/android_translation_layer/gstub.jar"),
]


class ClientError(Exception):
    pass


def canonical_json(obj):
    return json.dumps(obj, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def rand_hex(n=16):
    return os.urandom(n).hex()


def sha256_bytes(data):
    return hashlib.sha256(data).hexdigest()


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while True:
            b = f.read(1024 * 1024)
            if not b:
                break
            h.update(b)
    return h.hexdigest()


def normalize_name(name):
    """Returns (apk_entry_name, qualified_profile_name) or None."""
    if name == "classes.dex":
        return "classes.dex", "app.apk"
    if name.startswith("classes") and name.endswith(".dex"):
        mid = name[len("classes"):-4]
        if mid.isdigit() and not mid.startswith("0") and mid != "1":
            return name, "app.apk!" + name
    if name == "app.apk":
        return "classes.dex", "app.apk"
    if name.startswith("app.apk!classes") and name.endswith(".dex"):
        mid = name[len("app.apk!classes"):-4]
        if mid.isdigit() and not mid.startswith("0") and mid != "1":
            return "classes" + mid + ".dex", name
    # ProfileSaver may record the full APK location path for the dex location.
    base = name.rsplit("/", 1)[-1]
    if base == "app.apk":
        return "classes.dex", "app.apk"
    if base.startswith("app.apk!classes") and base.endswith(".dex"):
        mid = base[len("app.apk!classes"):-4]
        if mid.isdigit() and not mid.startswith("0") and mid != "1":
            return "classes" + mid + ".dex", "app.apk!classes" + mid + ".dex"
    return None


def normalize_profile(data, apk_dex_crcs, kind, max_bytes=16 * 1024 * 1024):
    if len(data) < 17 or data[:8] != b"pro\x00010\x00":
        raise ClientError("unsupported or malformed ART profile header")
    count = data[8]
    size, compressed = struct.unpack_from("<II", data, 9)
    if compressed != len(data) - 17:
        raise ClientError("profile compressed size does not match payload")
    if size == 0 or size > max_bytes:
        raise ClientError("profile size exceeds limit")
    try:
        dec = zlib.decompressobj()
        body = dec.decompress(data[17:], size + 1)
        if len(body) != size or not dec.eof or dec.unused_data:
            raise ClientError("malformed compressed profile body")
    except zlib.error as e:
        raise ClientError("malformed compressed profile body: %s" % e)
    out = bytearray()
    pos = 0
    seen = set()
    for _ in range(count):
        if pos + 16 > len(body):
            raise ClientError("truncated profile entry")
        length, _, _, crc, _ = struct.unpack_from("<HHIII", body, pos)
        end = pos + 16 + length
        if end > len(body):
            raise ClientError("truncated profile entry")
        try:
            name = body[pos + 16:end].decode("ascii")
        except UnicodeDecodeError:
            raise ClientError("profile dex entry name is not ASCII")
        names = normalize_name(name)
        if not names:
            raise ClientError("invalid profile dex entry %r" % name)
        entry, qualified = names
        if entry in seen:
            raise ClientError("duplicate profile dex entry %r" % entry)
        seen.add(entry)
        if entry not in apk_dex_crcs:
            raise ClientError("profile references missing dex %r" % entry)
        if apk_dex_crcs[entry] != crc:
            raise ClientError("profile dex CRC mismatch for %s" % entry)
        if len(qualified) > 0xFFFF:
            raise ClientError("qualified profile dex name too long")
        out += struct.pack("<H", len(qualified))
        out += body[pos + 2:pos + 16]
        out += qualified.encode("ascii")
        pos = end
    out += body[pos:]
    packed = zlib.compress(bytes(out))
    result = data[:9] + struct.pack("<II", len(out), len(packed)) + packed
    if len(result) > max_bytes:
        raise ClientError("normalized profile exceeds limit")
    return result


def apk_dex_info(apk_path):
    crcs = {}
    try:
        with zipfile.ZipFile(apk_path) as z:
            names = z.namelist()
            if len(names) > 4096:
                raise ClientError("APK has too many zip entries")
            seen = set()
            for info in z.infolist():
                n = info.filename
                if n in seen:
                    raise ClientError("APK has duplicate zip entry %r" % n)
                seen.add(n)
                if n == "classes.dex" or (n.startswith("classes") and n.endswith(".dex")):
                    mid = n[len("classes"):-4] if n != "classes.dex" else ""
                    if n == "classes.dex" or (mid.isdigit() and not mid.startswith("0") and mid != "1"):
                        crcs[n] = info.CRC
    except (OSError, zipfile.BadZipFile) as e:
        raise ClientError("cannot read APK: %s" % e)
    if not crcs:
        raise ClientError("APK contains no dex entries")
    return crcs


def apk_baseline_profile(apk_path, crcs):
    try:
        with zipfile.ZipFile(apk_path) as z:
            info = z.getinfo("assets/dexopt/baseline.prof")
            if info.file_size > 16 * 1024 * 1024:
                raise ClientError("APK baseline profile too large")
            data = z.read(info)
    except KeyError:
        raise ClientError("APK has no assets/dexopt/baseline.prof; supply --profile-file instead")
    except (OSError, zipfile.BadZipFile) as e:
        raise ClientError("cannot read APK baseline profile: %s" % e)
    return normalize_profile(data, crcs, "baseline")


def art_cache_name(dex_path, ext):
    return dex_path.lstrip("/").replace("/", "@") + "@classes." + ext


def runtime_record(manager_root, runtime_logical_root):
    rt = os.path.join(manager_root, "rt")
    atl = os.path.join(rt, "atl")
    try:
        image = open(os.path.join(rt, "IMAGE"), "r").read().strip()
    except OSError as e:
        raise ClientError("cannot read runtime IMAGE: %s" % e)
    boot_art = os.path.join(atl, "lib/java/dex/art/oat/arm/boot.art")
    boot_oat = os.path.join(atl, "lib/java/dex/art/oat/arm/boot.oat")
    dex2oat = os.path.join(atl, "bin/dex2oat-nr")
    dex2oat_elf = os.path.join(atl, "bin/.elf/dex2oat")
    for p in (boot_art, boot_oat, dex2oat):
        if not os.path.isfile(p):
            raise ClientError("missing runtime file %s" % p)
    boot_art_sha = sha256_file(boot_art)
    boot_oat_sha = sha256_file(boot_oat)
    h = hashlib.sha256()
    with open(dex2oat, "rb") as f:
        for b in iter(lambda: f.read(1024 * 1024), b""):
            h.update(b)
    if os.path.isfile(dex2oat_elf):
        with open(dex2oat_elf, "rb") as f:
            for b in iter(lambda: f.read(1024 * 1024), b""):
                h.update(b)
    dex2oat_sha = h.hexdigest()
    jars = []
    for name, rel in DEFAULT_RUNTIME_JARS:
        p = os.path.join(atl, rel)
        if not os.path.isfile(p):
            raise ClientError("missing runtime jar %s" % p)
        jars.append({"name": name, "sha256": sha256_file(p), "size": os.path.getsize(p)})
    jars.sort(key=lambda j: j["name"])
    prep_stamp = "%s %d %d" % (image, os.path.getsize(boot_art), os.path.getsize(boot_oat))
    rec = {
        "image": image,
        "abi": "armeabi-v7a",
        "instruction_set": "arm",
        "instruction_features": "-div,-atomic_ldrd_strd,-armv8a",
        "prep_stamp": prep_stamp,
        "boot_art_sha256": boot_art_sha,
        "boot_oat_sha256": boot_oat_sha,
        "dex2oat_sha256": dex2oat_sha,
        "runtime_jars": jars,
    }
    fingerprint = sha256_bytes(canonical_json(rec))
    return {
        "fingerprint": fingerprint,
        "image": image,
        "abi": rec["abi"],
        "instruction_set": rec["instruction_set"],
        "instruction_features": rec["instruction_features"],
        "prep_stamp": prep_stamp,
        "boot_art_sha256": boot_art_sha,
        "boot_oat_sha256": boot_oat_sha,
        "dex2oat_sha256": dex2oat_sha,
        "runtime_jars": jars,
        "root": atl,
        "logical_root": runtime_logical_root,
    }


def compute_cache_key(manifest, runtime, class_loader_context):
    jars = sorted(runtime["runtime_jars"], key=lambda j: j["name"])
    crcs = sorted(manifest["app"]["dex_crc32"], key=lambda d: d["entry"])
    key_input = {
        "schema": "atl-aot/1",
        "runtime": {
            "image": runtime["image"],
            "fingerprint": runtime["fingerprint"],
            "abi": runtime["abi"],
            "instruction_set": runtime["instruction_set"],
            "instruction_features": runtime["instruction_features"],
            "boot_art_sha256": runtime["boot_art_sha256"],
            "boot_oat_sha256": runtime["boot_oat_sha256"],
            "dex2oat_sha256": runtime["dex2oat_sha256"],
            "runtime_jars": [{"name": j["name"], "sha256": j["sha256"], "size": j["size"]} for j in jars],
        },
        "isa": [
            ["instruction_set", runtime["instruction_set"]],
            ["instruction_features", runtime["instruction_features"]],
        ],
        "app": {
            "appid": manifest["app"]["appid"],
            "dex_path": manifest["app"]["dex_path"],
            "apk_sha256": manifest["app"]["apk_sha256"].removeprefix("sha256:").lower(),
            "dex_crc32": [{"entry": d["entry"], "crc32": d["crc32"]} for d in crcs],
        },
        "profile": {
            "sha256": manifest["profile"]["sha256"].removeprefix("sha256:").lower(),
            "format": manifest["profile"]["format"],
            "kind": manifest["profile"]["kind"],
        },
        "compiler": {
            "filter": manifest["compiler"]["filter"],
            "class_loader_context": class_loader_context,
            "debug_info": False,
        },
    }
    return sha256_bytes(canonical_json(key_input))


# ------------------------------------------------------------------ Ed25519 (RFC 8032 verify, pure Python)
_ED_P = 2 ** 255 - 19
_ED_L = 2 ** 252 + 27742317777372353535851937790883648493
_ED_D = (-121665 * pow(121666, _ED_P - 2, _ED_P)) % _ED_P
_ED_I = pow(2, (_ED_P - 1) // 4, _ED_P)


def _ed_xrecover(y):
    xx = (y * y - 1) * pow(_ED_D * y * y + 1, _ED_P - 2, _ED_P) % _ED_P
    x = pow(xx, (_ED_P + 3) // 8, _ED_P)
    if (x * x - xx) % _ED_P != 0:
        x = (x * _ED_I) % _ED_P
    if x % 2 != 0:
        x = _ED_P - x
    return x


_ED_BY = 4 * pow(5, _ED_P - 2, _ED_P) % _ED_P
_ED_B = (_ed_xrecover(_ED_BY), _ED_BY)


def _ed_add(P, Q):
    x1, y1 = P
    x2, y2 = Q
    inv1 = pow(1 + _ED_D * x1 * x2 * y1 * y2 % _ED_P, _ED_P - 2, _ED_P)
    inv2 = pow(1 - _ED_D * x1 * x2 * y1 * y2 % _ED_P, _ED_P - 2, _ED_P)
    x3 = (x1 * y2 + x2 * y1) * inv1 % _ED_P
    y3 = (y1 * y2 + x1 * x2) * inv2 % _ED_P
    return x3, y3


def _ed_mul(P, e):
    R = (0, 1)
    Q = P
    while e > 0:
        if e & 1:
            R = _ed_add(R, Q)
        Q = _ed_add(Q, Q)
        e >>= 1
    return R


def _ed_decode(s):
    if len(s) != 32:
        raise ClientError("invalid Ed25519 point length")
    y = int.from_bytes(s, "little")
    sign = y >> 255
    y &= (1 << 255) - 1
    if y >= _ED_P:
        raise ClientError("invalid Ed25519 point")
    x = _ed_xrecover(y)
    if (x * x - (y * y - 1) * pow(_ED_D * y * y + 1, _ED_P - 2, _ED_P)) % _ED_P != 0:
        raise ClientError("invalid Ed25519 point")
    if x == 0 and sign:
        raise ClientError("invalid Ed25519 point")
    if x % 2 != sign:
        x = _ED_P - x
    return x, y


def ed25519_verify(public_key, message, signature):
    if len(public_key) != 32 or len(signature) != 64:
        return False
    try:
        A = _ed_decode(public_key)
        R = _ed_decode(signature[:32])
    except ClientError:
        return False
    S = int.from_bytes(signature[32:], "little")
    if S >= _ED_L:
        return False
    h = int.from_bytes(hashlib.sha512(signature[:32] + public_key + message).digest(), "little") % _ED_L
    return _ed_mul(_ED_B, S) == _ed_add(R, _ed_mul(A, h))


# ------------------------------------------------------------------ zstd via ctypes
class Zstd:
    class InBuffer(ctypes.Structure):
        _fields_ = [("src", ctypes.c_void_p), ("size", ctypes.c_size_t), ("pos", ctypes.c_size_t)]

    class OutBuffer(ctypes.Structure):
        _fields_ = [("dst", ctypes.c_void_p), ("size", ctypes.c_size_t), ("pos", ctypes.c_size_t)]

    def __init__(self, lib_paths):
        last = None
        lib = None
        for p in lib_paths:
            if not p:
                continue
            try:
                lib = ctypes.CDLL(p)
                break
            except OSError as e:
                last = e
        if lib is None:
            raise ClientError("cannot load libzstd (%s); set config zstd_lib" % last)
        self.lib = lib
        lib.ZSTD_createDStream.restype = ctypes.c_void_p
        lib.ZSTD_freeDStream.argtypes = [ctypes.c_void_p]
        lib.ZSTD_initDStream.argtypes = [ctypes.c_void_p]
        lib.ZSTD_initDStream.restype = ctypes.c_size_t
        lib.ZSTD_decompressStream.argtypes = [ctypes.c_void_p, ctypes.POINTER(self.OutBuffer), ctypes.POINTER(self.InBuffer)]
        lib.ZSTD_decompressStream.restype = ctypes.c_size_t
        lib.ZSTD_isError.argtypes = [ctypes.c_size_t]
        lib.ZSTD_isError.restype = ctypes.c_uint
        lib.ZSTD_getErrorName.argtypes = [ctypes.c_size_t]
        lib.ZSTD_getErrorName.restype = ctypes.c_char_p

    def _check(self, rc):
        if self.lib.ZSTD_isError(rc):
            raise ClientError("zstd error: %s" % self.lib.ZSTD_getErrorName(rc).decode("utf-8", "replace"))
        return rc

    def decompress_file(self, src_path, dst_file):
        dstream = self.lib.ZSTD_createDStream()
        if not dstream:
            raise ClientError("ZSTD_createDStream failed")
        try:
            self._check(self.lib.ZSTD_initDStream(dstream))
            out_buf = ctypes.create_string_buffer(131072)
            eof = False
            ret = 1
            with open(src_path, "rb") as f:
                while True:
                    chunk = f.read(131072)
                    if not chunk:
                        eof = True
                    if chunk:
                        in_raw = ctypes.create_string_buffer(chunk, len(chunk))
                        inb = self.InBuffer(ctypes.cast(in_raw, ctypes.c_void_p), len(chunk), 0)
                        while True:
                            outb = self.OutBuffer(ctypes.cast(out_buf, ctypes.c_void_p), len(out_buf), 0)
                            ret = self._check(self.lib.ZSTD_decompressStream(dstream, ctypes.byref(outb), ctypes.byref(inb)))
                            if outb.pos:
                                dst_file.write(out_buf.raw[:outb.pos])
                            if inb.pos >= inb.size:
                                break
                    if eof:
                        break
            if ret != 0:
                raise ClientError("truncated zstd stream")
        finally:
            self.lib.ZSTD_freeDStream(dstream)


# ------------------------------------------------------------------ HTTP client
class HttpClient:
    def __init__(self, base_url, token, ca_file=None, insecure_tls=False, timeout=60, zstd_paths=None):
        u = urllib.parse.urlparse(base_url)
        if u.scheme not in ("http", "https") or not u.hostname:
            raise ClientError("invalid server URL %r" % base_url)
        self.scheme = u.scheme
        self.host = u.hostname
        self.port = u.port or (443 if u.scheme == "https" else 80)
        self.base_path = u.path.rstrip("/")
        self.token = token
        self.timeout = timeout
        self.ctx = None
        if u.scheme == "https":
            if insecure_tls:
                self.ctx = ssl._create_unverified_context()
            else:
                self.ctx = ssl.create_default_context(cafile=ca_file) if ca_file else ssl.create_default_context()
        self.zstd = Zstd(zstd_paths or [])

    def _connect(self, timeout=None):
        t = timeout or self.timeout
        if self.scheme == "https":
            return http.client.HTTPSConnection(self.host, self.port, timeout=t, context=self.ctx)
        return http.client.HTTPConnection(self.host, self.port, timeout=t)

    def _path(self, path):
        return self.base_path + path

    def request(self, method, path, body=None, headers=None, timeout=None):
        h = {"Authorization": "Bearer " + self.token, "Connection": "close", "User-Agent": "oatmeal-client/" + CLIENT_VERSION}
        if headers:
            h.update(headers)
        if isinstance(body, (dict, list)):
            body = json.dumps(body).encode()
            h.setdefault("Content-Type", "application/json")
        conn = self._connect(timeout)
        try:
            conn.request(method, self._path(path), body=body, headers=h)
            resp = conn.getresponse()
            data = resp.read()
            return resp.status, dict(resp.getheaders()), data
        except OSError as e:
            raise ClientError("HTTP %s %s failed: %s" % (method, path, e))
        finally:
            conn.close()

    def json(self, method, path, body=None, headers=None, timeout=None):
        status, hdrs, data = self.request(method, path, body=body, headers=headers, timeout=timeout)
        try:
            obj = json.loads(data.decode("utf-8")) if data else None
        except ValueError:
            obj = None
        return status, hdrs, obj, data

    def upload_file(self, sha, file_path, content_type="application/octet-stream"):
        status, _, _, _ = self.json("HEAD", "/v1/blobs/" + sha)
        if status == 204:
            return False
        if status not in (404, 200):
            raise ClientError("HEAD blob %s failed: HTTP %d" % (sha, status))
        size = os.path.getsize(file_path)
        conn = self._connect(timeout=max(self.timeout, 300))
        try:
            conn.putrequest("PUT", self._path("/v1/blobs/" + sha))
            conn.putheader("Authorization", "Bearer " + self.token)
            conn.putheader("Content-Type", content_type)
            conn.putheader("Content-Length", str(size))
            conn.putheader("Connection", "close")
            conn.putheader("User-Agent", "oatmeal-client/" + CLIENT_VERSION)
            conn.endheaders()
            with open(file_path, "rb") as f:
                while True:
                    b = f.read(1024 * 1024)
                    if not b:
                        break
                    conn.send(b)
            resp = conn.getresponse()
            data = resp.read()
            if resp.status not in (201, 204):
                raise ClientError("PUT blob %s failed: HTTP %d %s" % (sha, resp.status, data[:200]))
            return resp.status == 201
        except OSError as e:
            raise ClientError("PUT blob %s failed: %s" % (sha, e))
        finally:
            conn.close()

    def download(self, path, dest_path, timeout=None):
        conn = self._connect(timeout=timeout)
        try:
            conn.request("GET", self._path(path), headers={"Authorization": "Bearer " + self.token, "Connection": "close", "User-Agent": "oatmeal-client/" + CLIENT_VERSION})
            resp = conn.getresponse()
            if resp.status != 200:
                data = resp.read()
                return resp.status, dict(resp.getheaders()), data
            with open(dest_path, "wb") as f:
                while True:
                    b = resp.read(1024 * 1024)
                    if not b:
                        break
                    f.write(b)
            return resp.status, dict(resp.getheaders()), None
        except OSError as e:
            raise ClientError("download %s failed: %s" % (path, e))
        finally:
            conn.close()


# ------------------------------------------------------------------ verification/install helpers
def verify_bundle(bundle_path, staging_dir, expected):
    tar_path = os.path.join(staging_dir, "bundle.tar")
    zstd = expected["zstd"]
    with open(tar_path, "wb") as out:
        zstd.decompress_file(bundle_path, out)
    expected_files = expected["expected_files"]
    vm = expected["verify_mode"]
    extracted = {}
    manifest_bytes = None
    sig_bytes = None
    try:
        tf = tarfile.open(tar_path, "r:")
    except tarfile.TarError as e:
        raise ClientError("artifact tar invalid: %s" % e)
    with tf:
        members = tf.getmembers()
        names = [m.name for m in members]
        if len(names) != len(set(names)):
            raise ClientError("artifact tar has duplicate entries")
        allowed = set(["manifest.json", "manifest.sig"]) | set(expected_files)
        for m in members:
            if m.name.startswith("/") or ".." in m.name.split("/") or "\\" in m.name:
                raise ClientError("unsafe tar entry %r" % m.name)
            if m.name not in allowed or not m.isfile():
                raise ClientError("unexpected tar entry %r" % m.name)
            if m.name == "manifest.json":
                if m.size > 1024 * 1024:
                    raise ClientError("manifest too large")
                manifest_bytes = tf.extractfile(m).read()
            elif m.name == "manifest.sig":
                if m.size > 8192:
                    raise ClientError("signature too large")
                sig_bytes = tf.extractfile(m).read()
            else:
                if m.size > expected["artifact_max_bytes"]:
                    raise ClientError("artifact file too large")
                dest = os.path.join(staging_dir, "out_" + m.name)
                h = hashlib.sha256()
                total = 0
                src = tf.extractfile(m)
                with open(dest, "wb") as out:
                    while True:
                        b = src.read(1024 * 1024)
                        if not b:
                            break
                        total += len(b)
                        if total > expected["artifact_max_bytes"]:
                            raise ClientError("artifact file too large")
                        h.update(b)
                        out.write(b)
                extracted[m.name] = (dest, h.hexdigest(), total)
    if manifest_bytes is None:
        raise ClientError("artifact has no manifest.json")
    for name in expected_files:
        if name not in extracted:
            raise ClientError("artifact missing %s" % name)
    try:
        manifest = json.loads(manifest_bytes.decode("utf-8"))
    except ValueError as e:
        raise ClientError("manifest.json invalid: %s" % e)
    if manifest.get("schema") != "atl-aot-artifact/1":
        raise ClientError("unexpected artifact schema %r" % manifest.get("schema"))
    if manifest.get("cache_key") != expected["cache_key"]:
        raise ClientError("artifact cache_key mismatch")
    rt = manifest.get("runtime") or {}
    if rt.get("fingerprint") != "sha256:" + expected["runtime"]["fingerprint"]:
        raise ClientError("artifact runtime fingerprint mismatch")
    if rt.get("prep_stamp") != expected["runtime"]["prep_stamp"]:
        raise ClientError("artifact prep_stamp mismatch")
    if rt.get("image") != expected["runtime"]["image"]:
        raise ClientError("artifact runtime image mismatch")
    app = manifest.get("app") or {}
    if app.get("appid") != expected["appid"]:
        raise ClientError("artifact appid mismatch")
    if app.get("dex_path") != expected["dex_path"]:
        raise ClientError("artifact dex_path mismatch")
    if app.get("apk_sha256") != "sha256:" + expected["apk_sha256"]:
        raise ClientError("artifact APK sha mismatch")
    prof = manifest.get("profile") or {}
    if prof.get("sha256") != "sha256:" + expected["profile_sha256"]:
        raise ClientError("artifact profile sha mismatch")
    if prof.get("format") != "art-profile-010" or prof.get("kind") != expected["profile_kind"]:
        raise ClientError("artifact profile metadata mismatch")
    comp = manifest.get("compiler") or {}
    if comp.get("filter") != expected["filter"]:
        raise ClientError("artifact compiler filter mismatch")
    if comp.get("dex2oat_sha256") != "sha256:" + expected["runtime"]["dex2oat_sha256"]:
        raise ClientError("artifact dex2oat hash mismatch")
    files_meta = {f["name"]: (f["sha256"], f["size"]) for f in manifest.get("files", [])}
    if set(files_meta) != set(expected_files):
        raise ClientError("artifact manifest files list mismatch")
    for name, (_, sha, size) in extracted.items():
        if files_meta[name] != (sha, size):
            raise ClientError("artifact file verification failed for %s" % name)
    signing = expected.get("signing") or {}
    pinned = expected.get("expected_public_key")
    if signing.get("enabled") or pinned:
        if sig_bytes is None:
            raise ClientError("server signing is enabled but artifact has no manifest.sig")
        try:
            env = json.loads(sig_bytes.decode("utf-8"))
        except ValueError:
            raise ClientError("manifest.sig is not valid JSON")
        if env.get("schema") != "atl-aot-signature/1" or env.get("algorithm") != "ed25519":
            raise ClientError("unsupported manifest signature format")
        if pinned:
            if env.get("public_key", "").lower() != pinned.lower():
                raise ClientError("manifest signature public key does not match pinned key")
        elif signing.get("public_key") and env.get("public_key", "").lower() != signing["public_key"].lower():
            raise ClientError("manifest signature public key does not match server capabilities")
        if env.get("key_id") != signing.get("key_id", env.get("key_id")):
            raise ClientError("manifest signature key_id mismatch")
        try:
            pk = bytes.fromhex(env["public_key"])
            sig = bytes.fromhex(env["signature"])
        except (KeyError, ValueError):
            raise ClientError("malformed manifest signature fields")
        if not ed25519_verify(pk, manifest_bytes, sig):
            raise ClientError("manifest Ed25519 signature is invalid")
    elif sig_bytes is not None:
        raise ClientError("unexpected manifest.sig when verification is not configured")
    sig_ver = sig_bytes.decode('utf-8') if sig_bytes is not None else None
    return manifest, {name: v[0] for name, v in extracted.items()}, sig_ver


def app_running(app_dir):
    try:
        lines = [l for l in open(os.path.join(app_dir, "run", "runs.log")).read().splitlines() if l.strip()]
        last = json.loads(lines[-1])
        uptime = float(open("/proc/uptime").read().split()[0])
        boot = time.time() - uptime
        return last.get("ev") == "start" and last.get("t", boot) > boot - 600
    except (OSError, IndexError, ValueError, TypeError):
        return False


def cache_dir_for(app_dir):
    p = os.path.join(app_dir, "run", "home", ".cache", "art", "arm")
    if os.path.islink(p):
        target = os.readlink(p)
        if not os.path.isabs(target):
            target = os.path.normpath(os.path.join(os.path.dirname(p), target))
        if not os.path.isdir(target):
            os.makedirs(target, exist_ok=True)
        return target
    os.makedirs(p, exist_ok=True)
    return p


def atomic_write(path, data, mode=0o644):
    """Write via temp+rename when the directory is writable, else overwrite an existing writable file."""
    try:
        tmp = path + ".oatmeal.tmp." + rand_hex(4)
        with open(tmp, "w") as f:
            f.write(data)
        os.chmod(tmp, mode)
        os.replace(tmp, path)
        return
    except OSError:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        with open(path, "w") as f:
            f.write(data)


def install_artifact(app_dir, manager_root, runtime, extracted, expected, manifest, signing):
    cache = cache_dir_for(app_dir)
    staging = os.path.dirname(next(iter(extracted.values())))
    backup_dir = os.path.join(staging, "backup")
    os.makedirs(backup_dir, exist_ok=True)
    names = expected["expected_files"]
    backups = {}
    for name in names:
        dst = os.path.join(cache, name)
        if os.path.isfile(dst) and not os.path.islink(dst):
            b = os.path.join(backup_dir, name)
            shutil.copy2(dst, b)
            backups[name] = b
    installed = []
    try:
        for name in names:
            src = extracted[name]
            dst = os.path.join(cache, name)
            tmp = dst + ".oatmeal.tmp." + rand_hex(8)
            shutil.copy2(src, tmp)
            os.chmod(tmp, 0o644)
            os.replace(tmp, dst)
            installed.append(name)
        stamp_path = os.path.join(cache, ".atl-prep")
        tmp = stamp_path + ".oatmeal.tmp"
        with open(tmp, "w") as f:
            f.write(runtime["prep_stamp"])
        os.chmod(tmp, 0o644)
        os.replace(tmp, stamp_path)
        # Link the manager's shared runtime jar ART outputs when available.
        stamp_key = hashlib.sha256(runtime["prep_stamp"].encode()).hexdigest()[:16]
        shared = os.path.join(manager_root, "run", "artshared", stamp_key)
        if os.path.isdir(shared):
            rt_dir = runtime["logical_root"].rstrip("/") + "/lib/art/../java/dex/android_translation_layer"
            for jar, _rel in DEFAULT_RUNTIME_JARS:
                for ext in ("vdex", "dex"):
                    aname = art_cache_name(rt_dir + "/" + jar, ext)
                    s = os.path.join(shared, aname)
                    if os.path.isfile(s):
                        d = os.path.join(cache, aname)
                        tmp = d + ".oatmeal.lnk." + rand_hex(8)
                        try:
                            os.symlink(s, tmp)
                            os.replace(tmp, d)
                        except OSError:
                            try:
                                os.unlink(tmp)
                            except OSError:
                                pass
        # Record startup mode in the manager's settings file.
        settings_path = os.path.join(app_dir, "run", "settings.conf")
        st = {}
        try:
            for line in open(settings_path):
                if "=" in line:
                    k, v = line.rstrip("\n").split("=", 1)
                    st[k] = v
        except OSError:
            pass
        st["STARTUP"] = "speed"
        text = "".join("%s=%s\n" % kv for kv in sorted(st.items()))
        atomic_write(settings_path, text, 0o644)
        now = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        state = {
            "schema": "atl-aot-install/1",
            "cache_key": expected["cache_key"],
            "profile_sha256": expected["profile_sha256"],
            "profile_kind": expected["profile_kind"],
            "filter": expected["filter"],
            "runtime_fingerprint": runtime["fingerprint"],
            "prep_stamp": runtime["prep_stamp"],
            "installed_at": now,
            "files": manifest.get("files"),
            "signature": (json.loads(signing) if signing else None),
        }
        state_text = json.dumps(state, indent=2, sort_keys=True)
        for path in (os.path.join(app_dir, "run", "oatmeal.json"), os.path.join(app_dir, "run", "oatmeal.last.json")):
            try:
                atomic_write(path, state_text, 0o644)
            except OSError as e:
                print("oatmeal-client: warning: cannot write %s: %s" % (path, e), file=sys.stderr)
    except Exception:
        for name in installed:
            dst = os.path.join(cache, name)
            try:
                if name in backups:
                    shutil.copy2(backups[name], dst)
                else:
                    os.unlink(dst)
            except OSError:
                pass
        raise
    return cache


def load_config(args):
    cfg = {
        "manager_root": "/media/developer/apps/usr/palm/applications/" + DEFAULT_MANAGER_ID,
        "apps_root": "/media/developer/apps/usr/palm/applications",
        "runtime_logical_root": "/tmp/atlnr/atl",
        "poll_timeout_seconds": 600,
        "poll_interval_seconds": 1.0,
        "min_free_mb": 20,
        "class_loader_context": "PCL[ghax.jar];PCL[api-impl.jar]",
        "filter": "speed-profile",
        "zstd_lib": None,
        "ca_file": None,
        "insecure_tls": False,
    }
    path = args.config or os.environ.get("OATMEAL_TV_CONFIG")
    if path:
        try:
            cfg.update(json.load(open(path)))
        except (OSError, ValueError) as e:
            raise ClientError("cannot load config %s: %s" % (path, e))
    if args.server:
        cfg["server"] = args.server
    if args.token_file:
        cfg["token_file"] = args.token_file
    if args.expected_public_key:
        cfg["expected_public_key"] = args.expected_public_key
    cfg["app_prefix"] = cfg.get("app_prefix", DEFAULT_APP_PREFIX)
    token = cfg.get("token")
    if not token and cfg.get("token_file"):
        try:
            token = open(cfg["token_file"]).read().strip()
        except OSError as e:
            raise ClientError("cannot read token file: %s" % e)
    if not token:
        raise ClientError("no bearer token configured (token or token_file)")
    if not cfg.get("server"):
        raise ClientError("server URL not configured")
    return cfg, token


def optimize(args):
    cfg, token = load_config(args)
    appid = args.app_id
    if not re.fullmatch(re.escape(cfg["app_prefix"]) + r"[A-Za-z0-9._-]+", appid):
        raise ClientError("invalid wrapper app id %r" % appid)
    app_dir = os.path.join(cfg["apps_root"], appid)
    apk_path = os.path.join(app_dir, "app.apk")
    if not os.path.isfile(apk_path) or os.path.islink(apk_path):
        raise ClientError("app APK missing or is a symlink: %s" % apk_path)
    if app_running(app_dir):
        raise ClientError("app is currently running; close it before installing startup code")
    free_mb = shutil.disk_usage(app_dir).free // (1024 * 1024)
    if free_mb < int(cfg.get("min_free_mb", 20)):
        raise ClientError("not enough free space (%d MB < %d MB)" % (free_mb, cfg["min_free_mb"]))

    runtime = runtime_record(cfg["manager_root"], cfg["runtime_logical_root"])
    apk_sha = sha256_file(apk_path)
    crcs = apk_dex_info(apk_path)
    if args.mode == "baseline":
        profile = apk_baseline_profile(apk_path, crcs)
        profile_kind = "baseline"
    elif args.mode == "profile":
        if not args.profile_file:
            raise ClientError("--profile-file is required with --mode profile")
        raw = open(args.profile_file, "rb").read()
        profile = normalize_profile(raw, crcs, "profile")
        profile_kind = "profile"
    else:
        raise ClientError("unknown mode %r" % args.mode)
    profile_sha = sha256_bytes(profile)
    dex_path = cfg["apps_root"].rstrip("/") + "/" + appid + "/app.apk"
    manifest = {
        "schema": "atl-aot/1",
        "runtime": {"image": runtime["image"], "fingerprint": "sha256:" + runtime["fingerprint"]},
        "app": {
            "appid": appid,
            "dex_path": dex_path,
            "apk_sha256": "sha256:" + apk_sha,
            "dex_crc32": [{"entry": k, "crc32": v} for k, v in sorted(crcs.items())],
        },
        "profile": {"sha256": "sha256:" + profile_sha, "format": "art-profile-010", "kind": profile_kind},
        "compiler": {"filter": cfg.get("filter", "speed-profile")},
    }
    cache_key = compute_cache_key(manifest, runtime, cfg["class_loader_context"])
    zstd_paths = [cfg.get("zstd_lib"),
                  os.path.join(cfg["manager_root"], "rt/atl/sys/lib/libzstd.so.1"),
                  "/tmp/atlnr/atl/sys/lib/libzstd.so.1", "libzstd.so.1"]
    http = HttpClient(cfg["server"], token, ca_file=cfg.get("ca_file"),
                      insecure_tls=bool(cfg.get("insecure_tls")), timeout=60,
                      zstd_paths=[p for p in zstd_paths if p])
    status, _, caps, raw = http.json("GET", "/v1/capabilities")
    if status != 200 or not isinstance(caps, dict):
        raise ClientError("GET capabilities failed: HTTP %d %s" % (status, raw[:200]))
    srv_runtimes = caps.get("runtimes") or []
    match = [r for r in srv_runtimes if r.get("fingerprint") == "sha256:" + runtime["fingerprint"]]
    if not match:
        raise ClientError("server does not support the local runtime fingerprint sha256:%s (supported: %s)" %
                          (runtime["fingerprint"], [r.get("fingerprint", "")[:24] for r in srv_runtimes]))
    srv_rt = match[0]
    if srv_rt.get("prep_stamp") != runtime["prep_stamp"] or srv_rt.get("image") != runtime["image"]:
        raise ClientError("server runtime prep_stamp/image mismatch")
    if cfg.get("filter", "speed-profile") not in (srv_rt.get("filters") or []):
        raise ClientError("server runtime does not allow compiler filter %r" % cfg.get("filter"))
    limits = caps.get("limits") or {}
    if os.path.getsize(apk_path) > int(limits.get("blob_max_bytes", 1 << 60)):
        raise ClientError("APK exceeds server blob limit")
    signing = caps.get("signing") or {}
    pinned = cfg.get("expected_public_key")
    if signing.get("enabled") and not pinned and not cfg.get("allow_unpinned_signing"):
        raise ClientError("server signing is enabled; configure expected_public_key in the client config")

    expected_files = [art_cache_name(dex_path, "vdex"), art_cache_name(dex_path, "dex")]
    expected = {
        "zstd": http.zstd,
        "expected_files": expected_files,
        "verify_mode": "signed" if signing.get("enabled") else "plain",
        "cache_key": cache_key,
        "runtime": runtime,
        "appid": appid,
        "dex_path": dex_path,
        "apk_sha256": apk_sha,
        "profile_sha256": profile_sha,
        "profile_kind": profile_kind,
        "filter": cfg.get("filter", "speed-profile"),
        "signing": signing,
        "expected_public_key": pinned,
        "artifact_max_bytes": int(limits.get("artifact_max_bytes", 512 * 1024 * 1024)),
    }
    staging = tempfile.mkdtemp(prefix="oatmeal-client-")
    try:
        bundle_path = os.path.join(staging, "artifact.tar.zst")
        status, _, _ = http.download("/v1/artifacts/" + cache_key, bundle_path, timeout=300)
        source = "cache"
        signature_json = None
        if status == 404:
            source = "compiled"
            with open(os.path.join(staging, "profile.prof"), "wb") as f:
                f.write(profile)
            http.upload_file(apk_sha, apk_path)
            http.upload_file(profile_sha, os.path.join(staging, "profile.prof"))
            idem = "tv-" + rand_hex(16)
            status, _, body, raw = http.json("POST", "/v1/compile", body=manifest,
                                             headers={"Idempotency-Key": idem})
            if status not in (200, 202):
                raise ClientError("POST compile failed: HTTP %d %s" % (status, raw[:300]))
            if status == 202:
                job = body.get("job")
                deadline = time.time() + float(cfg.get("poll_timeout_seconds", 600))
                while True:
                    st, _, jb, jr = http.json("GET", "/v1/jobs/" + job)
                    if st != 200:
                        raise ClientError("GET job failed: HTTP %d %s" % (st, jr[:200]))
                    if jb.get("status") in ("succeeded", "failed", "canceled"):
                        break
                    if time.time() > deadline:
                        raise ClientError("timed out waiting for compile job %s" % job)
                    time.sleep(float(cfg.get("poll_interval_seconds", 1.0)))
                if jb.get("status") != "succeeded":
                    raise ClientError("compile job %s ended %s: %s" % (job, jb.get("status"), jb.get("error")))
                key = jb.get("key")
                if key != cache_key:
                    raise ClientError("server cache key %s does not match local key %s" % (key, cache_key))
                status, _, _ = http.download("/v1/artifacts/" + key, bundle_path, timeout=300)
                if status != 200:
                    raise ClientError("GET artifact failed: HTTP %d" % status)
            else:
                if body.get("key") != cache_key:
                    raise ClientError("server cache key %s does not match local key %s" %
                                      (body.get("key"), cache_key))
                signature_json = json.dumps(body.get("signature")) if body.get("signature") else None
                status, _, _ = http.download("/v1/artifacts/" + cache_key, bundle_path, timeout=300)
                if status != 200:
                    raise ClientError("GET artifact failed: HTTP %d" % status)
        elif status != 200:
            raise ClientError("GET artifact failed: HTTP %d" % status)
        manifest_doc, extracted, verified_sig = verify_bundle(bundle_path, staging, expected)
        if verified_sig and not signature_json:
            signature_json = verified_sig
        cache = install_artifact(app_dir, cfg["manager_root"], runtime, extracted, expected,
                                 manifest_doc, signature_json)
        key = cache_key
        result = {
            "status": "ok",
            "source": source,
            "appid": appid,
            "cache_key": key,
            "profile_sha256": profile_sha,
            "profile_kind": profile_kind,
            "runtime_fingerprint": runtime["fingerprint"],
            "installed_cache": cache,
            "files": [f["name"] for f in manifest_doc.get("files", [])],
            "signed": bool(expected["signing"].get("enabled") or pinned),
        }
        if args.json:
            print(json.dumps(result, indent=2, sort_keys=True))
        else:
            print("installed %s compiled code for %s (key %s, profile %s/%s)" %
                  ("signed" if result["signed"] else "unsigned", appid, key[:16], profile_kind, profile_sha[:12]))
        return result
    finally:
        shutil.rmtree(staging, ignore_errors=True)


def main(argv=None):
    p = argparse.ArgumentParser(description="oatmeal ATL WebOS client")
    p.add_argument("--version", action="version", version=CLIENT_VERSION)
    p.add_argument("--config")
    p.add_argument("--server")
    p.add_argument("--token-file")
    p.add_argument("--expected-public-key")
    p.add_argument("--json", action="store_true")
    sub = p.add_subparsers(dest="cmd", required=True)
    o = sub.add_parser("optimize", help="compile/download/install ART cache for an app")
    o.add_argument("--app-id", required=True)
    o.add_argument("--mode", choices=("baseline", "profile"), default="baseline")
    o.add_argument("--profile-file")
    o.set_defaults(func=optimize)
    args = p.parse_args(argv)
    try:
        args.func(args)
        return 0
    except ClientError as e:
        print("oatmeal-client: %s" % e, file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
