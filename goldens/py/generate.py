#!/usr/bin/env python3
"""Generate cross-language golden vectors from authoritative Python references.

Materializes Hiro origin/main (default e3e24da) and Kotone main (default daa2d1a)
into a temporary directory via git archive (never touching working checkouts), then
writes deterministic JSON vectors consumed by test/parity/python-goldens.test.ts.

Run with the workspace virtualenv:
  /home/lyjw/Projects/SyngUp/.venv/bin/python goldens/py/generate.py
"""
from __future__ import annotations

import argparse
import hashlib
import hmac
import importlib.util
import json
import os
import random
import shutil
import struct
import subprocess
import sys
import tarfile
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SYNGUP_ROOT = Path(os.environ.get("SYNGUP_ROOT", Path.home() / "Projects" / "SyngUp"))
DEFAULT_HIRO = SYNGUP_ROOT / "Hiro"
DEFAULT_KOTONE = SYNGUP_ROOT / "Kotone"


def materialize(repo: Path, ref: str, dest: Path) -> None:
    if dest.exists():
        shutil.rmtree(dest)
    dest.mkdir(parents=True)
    archive = subprocess.check_output(["git", "-C", str(repo), "archive", ref])
    proc = subprocess.Popen(["tar", "-x", "-C", str(dest)], stdin=subprocess.PIPE)
    assert proc.stdin is not None
    proc.stdin.write(archive)
    proc.stdin.close()
    rc = proc.wait()
    if rc != 0:
        raise RuntimeError(f"tar extract failed for {repo}@{ref}")


def hx(b: bytes | bytearray | memoryview) -> str:
    return bytes(b).hex()


def stream_bytes(label: str, length: int) -> bytes:
    out = bytearray()
    ctr = 0
    while len(out) < length:
        out.extend(hashlib.sha256(f"{label}#{ctr}".encode("utf-8")).digest())
        ctr += 1
    return bytes(out[:length])


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--hiro", type=Path, default=DEFAULT_HIRO)
    ap.add_argument("--hiro-ref", default="origin/main")
    ap.add_argument("--kotone", type=Path, default=DEFAULT_KOTONE)
    ap.add_argument("--kotone-ref", default="main")
    ap.add_argument("--out", type=Path, default=Path(__file__).with_name("vectors.json"))
    args = ap.parse_args()

    tmp = Path(tempfile.mkdtemp(prefix="amcore-py-goldens-"))
    try:
        hiro_root = tmp / "hiro-ref"
        kotone_root = tmp / "kotone-ref"
        materialize(args.hiro, args.hiro_ref, hiro_root)
        materialize(args.kotone, args.kotone_ref, kotone_root)
        sys.path.insert(0, str(kotone_root))
        sys.path.insert(0, str(hiro_root))

        from hiro import classic, classic_keybag, classic_seed, classic_seed_expand, classic_sids, crypto, sbsync
        from hiro.auth import provisioning_adjust, tables_gen
        from tests._fixtures_mp4 import build_box, build_classic_mp4
        from tests.test_classic_seed import (
            _KEY_ID,
            _UID_VIDEO,
            _make_pkcs7_sinf2,
            _sinf2_with_metadata,
        )

        spec = importlib.util.spec_from_file_location("kotone_guid_f1_ref", kotone_root / "kotone" / "_guid_f1.py")
        assert spec and spec.loader
        kg = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(kg)

        vectors: dict[str, object] = {}

        # 1) GUID F1 (Kotone)
        f1_cases = []
        rng = random.Random(0xF1C0DE)
        aids = [
            "0000000000000000",
            "ffffffffffffffff",
            "0123456789abcdef",
            "4b83c5e60a33f2d6",
            "deadbeefcafebabe",
            *["".join(rng.choice("0123456789abcdef") for _ in range(16)) for _ in range(24)],
        ]
        for aid in aids:
            f1_cases.append({"aid": aid, "digest20": hx(kg.f1_digest20(aid))})
        vectors["guid_f1"] = f1_cases
        guid_batch_digests = []
        for i in range(128):
            aid = stream_bytes(f"guid-batch-{i}", 8).hex()
            guid_batch_digests.append(kg.f1_digest20(aid))
        vectors["guid_f1_batch"] = {
            "count": 128,
            "digestSha256": hashlib.sha256(b"".join(guid_batch_digests)).hexdigest(),
        }

        # 2) Provisioning seed/mixer adjust (Hiro)
        prov_cases = []
        rng = random.Random(0xA11D)
        for i in range(8):
            state = bytes(rng.randrange(256) for _ in range(384))
            out_len = 80 + (i * 23) % 177
            output = bytearray(rng.randrange(256) for _ in range(out_len))
            output_in = hx(output)
            parameters = bytes(rng.randrange(256) for _ in range(256))
            _, state_seed, _, _, _, _, _, _ = provisioning_adjust.adjust_hardware_seed(state, output, parameters)
            prov_cases.append({
                "kind": "seed",
                "state": hx(state),
                "output": output_in,
                "parameters": hx(parameters),
                "expectedState": hx(state_seed),
                "expectedOutput": hx(output),
            })
            state2 = bytes(rng.randrange(256) for _ in range(384))
            out2 = bytearray(rng.randrange(256) for _ in range(80 + (i * 17) % 177))
            output2_in = hx(out2)
            params2 = bytes(rng.randrange(256) for _ in range(256))
            _, state_mix, _, _, _, _, _, _ = provisioning_adjust.adjust_hardware_mixer(state2, out2, params2)
            prov_cases.append({
                "kind": "mixer",
                "state": hx(state2),
                "output": output2_in,
                "parameters": hx(params2),
                "expectedState": hx(state_mix),
                "expectedOutput": hx(out2),
            })
        vectors["provisioning_adjust"] = prov_cases
        seed_hasher = hashlib.sha256()
        mixer_hasher = hashlib.sha256()
        batch_count = 128
        for i in range(batch_count):
            state = stream_bytes(f"prov-seed-state-{i}", 384)
            params = stream_bytes(f"prov-seed-params-{i}", 256)
            out = bytearray(stream_bytes(f"prov-seed-out-{i}", 80 + (i * 17) % 177))
            _, state_seed, _, _, _, _, _, _ = provisioning_adjust.adjust_hardware_seed(state, out, params)
            seed_hasher.update(bytes(state_seed))
            seed_hasher.update(bytes(out))
            state2 = stream_bytes(f"prov-mix-state-{i}", 384)
            params2 = stream_bytes(f"prov-mix-params-{i}", 256)
            out2 = bytearray(stream_bytes(f"prov-mix-out-{i}", 80 + (i * 23) % 177))
            _, state_mix, _, _, _, _, _, _ = provisioning_adjust.adjust_hardware_mixer(state2, out2, params2)
            mixer_hasher.update(bytes(state_mix))
            mixer_hasher.update(bytes(out2))
        vectors["provisioning_adjust_batch"] = {
            "count": batch_count,
            "seedSha256": seed_hasher.hexdigest(),
            "mixerSha256": mixer_hasher.hexdigest(),
        }

        # 3) Static auth tables (Hiro)
        T = tables_gen.TABLES
        tables = {
            "sapDecoderConstants": hx(T["sap/data/session.hpp:decoder_constants"]),
            "adiParamRequestData": hx(T["adi/parameters.cpp:request_data"]),
            "adiParamEndData": hx(T["adi/parameters.cpp:end_data"]),
            "sapAESSBox": hx(T["sap/data/aes.hpp:aes_sbox"]),
            "sapAESInvSBox": hx(T["sap/data/aes.hpp:aes_inverse_sbox"]),
            "sapKeyMaterialMask": hx(T["sap/data/keys.hpp:key_material_mask"]),
            "sapInitialKeyStream": list(T["sap/data/keys.hpp:initial_key_stream_state"]),
            "sapKeyStreamCoeffs": list(T["sap/data/keys.hpp:key_stream_coefficients"]),
            "sapMacOffsets": list(T["sap/mac_key.hpp:offsets"]),
            "sapMacRawSources": list(T["sap/mac_key.hpp:sources"]),
            "sapPairSources": list(T["sap/mac_key.hpp:sources#2"]),
            "sapPairOutputs": list(T["sap/mac_key.hpp:outputs"]),
            "sapMacPairs": hx(T["sap/mac_key.hpp:pairs"]),
            "sapMacRows": hx(T["sap/mac_key.hpp:rows"]),
            "sapMacRcon": hx(T["sap/mac_key.hpp:rcon"]),
            "sapMacDivisors": hx(T["sap/mac_key.hpp:divisors"]),
            "sapMacWidths": hx(T["sap/mac_key.hpp:widths"]),
            "sapPairPermutation": hx(T["sap/mac_key.hpp:permutation"]),
            "sapPayloadPadding": hx(T["sap/data/session.hpp:payload_padding"]),
            "sapProfilePattern": hx(T["sap/session_blob.hpp:pattern"]),
            "adiProvSeedWorkingBase": hx(T["adi/provisioning/seed.cpp:working_base"]),
            "adiProvMixerWorkingBase": hx(T["adi/provisioning/mixer.cpp:working_base"]),
            "arithInitial": list(T["adi/data/tables.hpp:arithmetic_hash_initial_state"]),
            "arithRoundConsts": list(T["adi/data/tables.hpp:arithmetic_hash_round_constants"]),
            "seedCipherKey": hx(T["adi/parameters.cpp:request_data"][:16]),
            "seedCipherIV": hx(T["adi/parameters.cpp:request_data"][16:32]),
            "storeData": hx(T["adi/parameters.cpp:store_data"]),
        }
        vectors["tables"] = tables

        # 4) Classic SIDS snapshots and KDF vectors (Hiro)
        android_id = "0123456789abcdef"
        salt = b"\x11\x22\x33\x44"
        stride = 18
        src18 = classic_sids._device_source(android_id)
        ks = classic_sids._derive_parser_keystream(src18, salt, stride)
        ks_len = len(ks)
        div_ks = ks_len - 5
        m32 = 0xFFFFFFFF

        def ks_u32(offset: int) -> int:
            p = offset % div_ks
            return int.from_bytes(ks[p:p + 4], "big")

        def hdr_size(pos: int) -> int:
            return (
                (4 + (ks[pos % ks_len] % 5))
                + (ks[(0x137 * pos) % ks_len] % 13)
                + 8
                + ((ks[(0xD3 * pos) % ks_len] ^ 0x77) % 13)
            )

        def enc_tlv(pos: int, tag_id: int, body: bytes) -> bytes:
            tag_len = 4 + (ks[pos % ks_len] % 5)
            pad2 = ks[(0x137 * pos) % ks_len] % 13
            pad3 = (ks[(0xD3 * pos) % ks_len] ^ 0x77) % 13
            toff = tag_id + stride * (pos % (10 * stride))
            mul_k = ks_u32(0x14) | 1
            raw_len = (((len(body) ^ ks_u32(0x1BBC)) * mul_k) + ks_u32(0x226)) & m32
            hdr8 = bytearray(b"\x00\x00\x00\x00" + raw_len.to_bytes(4, "big"))
            for k in range(16):
                a = ks[(k + 17) % ks_len] & 7
                b = ks[(2 * k + 15) % ks_len] & 7
                if a != b:
                    hdr8[a], hdr8[b] = hdr8[b], hdr8[a]
            return ks[toff:toff + tag_len] + bytes(pad2) + bytes(hdr8) + bytes(pad3) + body

        def enc_affine(plain: bytes) -> bytes:
            return bytes(((plain[i] * (2 * i + 1)) + i) & 0xFF for i in range(len(plain)))

        def enc_rec_id(pos_body: int, rec_id: int) -> bytes:
            mul_id = ks_u32(0x11E3) | 1
            add_id = (ks_u32(0x2746) * ((2 * pos_body + 1) & m32)) & m32
            xor_id = ks_u32(0x193D)
            hi, lo = (rec_id >> 32) & m32, rec_id & m32
            hi_in = (((hi ^ add_id) * mul_id) + xor_id) & m32
            lo_in = (((lo ^ xor_id) * mul_id) + add_id) & m32
            return hi_in.to_bytes(4, "big") + lo_in.to_bytes(4, "big")

        def build_snapshot(spec) -> bytes:
            pt_base = 4 + len(salt) + 1
            pad0 = ks[0] % 35
            pos = pt_base + 12 + pad0
            mul_c = ks_u32(0x0C) | 1
            add_c = ks_u32(0x14A)
            xor_c = ks_u32(0x9FC)
            tlvs = bytearray()
            for rid, fields in spec:
                p = pos + hdr_size(pos)
                rparts = bytearray()
                if rid is not None:
                    t1 = enc_tlv(p, 1, enc_rec_id(p + hdr_size(p), rid))
                    rparts += t1
                    p += len(t1)
                if fields is not None:
                    x16_raw, c384_raw = fields
                    dp = p + hdr_size(p)
                    clen_raw = (((384 ^ xor_c) * mul_c) + add_c) & m32
                    t12 = enc_tlv(dp, 12, clen_raw.to_bytes(4, "big") + enc_affine(c384_raw))
                    dp += len(t12)
                    t13 = enc_tlv(dp, 13, enc_affine(x16_raw))
                    td = enc_tlv(p, 2, t12 + t13)
                    rparts += td
                    p += len(td)
                rec = enc_tlv(pos, 0, bytes(rparts))
                tlvs += rec
                pos += len(rec)
            raw = bytearray(bytes.fromhex("8a817f1c831a2b65") + stride.to_bytes(4, "big") + bytes(pad0) + tlvs)
            pad_byte = 16 - (len(raw) % 16)
            raw += bytes(pad_byte)
            h1 = classic_sids._compute_h1(salt, src18)
            h1_pre = bytes(a ^ b for a, b in zip(h1, classic_sids.PRE_CIPHER_XOR))
            k_aes = crypto.ecb_encrypt(classic_sids._S3_K_ENC1, h1_pre)
            ct = crypto.cbc_encrypt(k_aes, classic_sids._S3_CBC_IV, bytes(raw))
            body = b"\x00\x0a\x00\x02" + bytes([len(salt) + 1]) + salt + ct + bytes([pad_byte])
            mac = hmac.digest(classic_sids._derive_hmac_key_from_h1(h1), body, "sha1")
            return body + mac

        x16_a = bytes(range(16))
        c384_a = bytes((i * 7 + 3) & 0xFF for i in range(384))
        x16_b = bytes(range(16, 32))
        c384_b = bytes((i * 11 + 5) & 0xFF for i in range(384))
        snap_single = build_snapshot([(101, (x16_a, c384_a))])
        snap_full = build_snapshot([(101, (x16_a, c384_a)), (202, (x16_b, c384_b))])
        snap_partial = build_snapshot([(101, None), (202, (x16_b, c384_b))])
        snap_dup = build_snapshot([(101, (x16_a, c384_a)), (101, (x16_b, c384_b))])
        h1_vec = classic_sids._compute_h1(salt, src18)
        vectors["classic_sids"] = {
            "androidId": android_id,
            "deviceSources": {
                aid: hx(classic_sids._device_source(aid))
                for aid in (
                    "0123456789abcdef",
                    "0123456789ABCDEF",
                    "0123456789abcdef0123456789abcdef01234567",
                )
            },
            "salt": hx(salt),
            "h1": hx(h1_vec),
            "hmacKey": hx(classic_sids._derive_hmac_key_from_h1(h1_vec)),
            "decryptPlainSha256": hashlib.sha256(
                classic_sids._decrypt_sids_plaintext(bytes(range(32)), h1_vec)
            ).hexdigest(),
            "snapshots": {
                "single": hx(snap_single),
                "full": hx(snap_full),
                "partial": hx(snap_partial),
                "dup": hx(snap_dup),
            },
            "expected": {
                "singleFields": [[hx(classic_sids.encode(x16_a)), hx(c384_a)]],
                "singleX16": hx(classic_sids.encode(x16_a)),
                "fullRecords": [
                    [[hx(classic_sids.encode(x16_b)), hx(c384_b)]],
                    [[hx(classic_sids.encode(x16_a)), hx(c384_a)]],
                ],
                "fullRecord2": [hx(classic_sids.encode(x16_a)), hx(c384_a)],
                "dupRecords": [[[hx(classic_sids.encode(x16_a)), hx(c384_a)]]],
            },
        }

        # 5) Classic seed expansion (Hiro)
        mask = classic_seed._DESCRIPTOR_META_MASK
        seed_cases = []
        for x16, ctx, key60, m10, m18 in (
            (bytes(16), bytes(384), bytes(60), 0, 0),
            (
                bytes(range(16)),
                bytes(i & 0xFF for i in range(384)),
                bytes(range(60)),
                0x01020304 ^ mask,
                0x1122334455 ^ mask,
            ),
        ):
            seed_cases.append({
                "x16": hx(x16),
                "context": hx(ctx),
                "key60": hx(key60),
                "meta10": str(m10),
                "meta18": str(m18),
                "expected": hx(classic_seed_expand.derive_seed(x16, ctx, key60, m10, m18)),
            })
        vectors["classic_seed_expand"] = seed_cases

        # 6) Classic VM #1/#2/#3 + metadata + algebraic decoders (Hiro)
        vm = {}
        seed_a = bytes((0x30 + i) & 0xFF for i in range(384))
        seed_b = bytes((0x60 + i) & 0xFF for i in range(384))
        for name, run, iv_gen, body_gen in (
            ("video", classic._run_video_vm, lambda i: (i * 3 + 1) & 0xFF, lambda i: (i * 7 + 11) & 0xFF),
            ("audio", classic._run_audio_vm, lambda i: (i * 5 + 2) & 0xFF, lambda i: (i * 3 + 29) & 0xFF),
            ("text", classic._run_text_vm, lambda i: (i * 7 + 3) & 0xFF, lambda i: (i * 11 + 5) & 0xFF),
        ):
            iv = bytes(iv_gen(i) for i in range(16))
            body = bytes(body_gen(i) for i in range(320))
            cases = []
            for seed in (seed_a, seed_b):
                out, _ = run(iv, body, seed=seed)
                if isinstance(out, bytes):
                    payload = hx(out)
                else:
                    payload = [int(x) for x in out]
                cases.append({"iv": hx(iv), "body": hx(body), "seed": hx(seed), "out": payload})
            vm[name] = cases

        def invert_mat8(cols):
            tbl = [classic._mat8_apply(cols, x) for x in range(256)]
            inv = [0] * 256
            for x, y in enumerate(tbl):
                inv[y] = x
            return [inv[1 << b] for b in range(8)]

        # Synthetic valid d98 -> K0 (video algebraic solver)
        key_v = bytes.fromhex("00112233445566778899aabbccddeeff")
        dk = classic._aes128_eq_dec_schedule(key_v)
        m_fwd = {sh: invert_mat8(cols) for sh, cols in classic._VID_M_INV.items()}
        e_cols = [((1 << b) << 1 & 0xFF) | ((1 << b) >> 7) for b in range(8)]
        e_inv = invert_mat8(e_cols)
        x44 = [
            [classic._apply_uniform8(e_inv, classic._apply_diag8(m_fwd, dk[r][j])) for j in range(4)]
            for r in range(11)
        ]
        dw = [0] * 80
        for i in range(48, 80):
            dw[i] = (0xA5A50000 + i * 0x101) & 0xFFFFFFFF
        for r in range(11):
            for j in range(4):
                w0, w1 = classic._d98_pair_indices(r, j)
                dw[w0] = dw[w1] ^ classic._bswap32(x44[r][j] ^ classic._VID_G_MASK[r][j])
        d98 = struct.pack("<80I", *dw)
        vm["d98_to_k0"] = {"d98": hx(d98), "key": hx(classic._d98_to_k0(d98))}

        # RK88 decoders roundtrip (audio/text)
        for name, keyhex, order, minv, decode in (
            (
                "audio",
                "2b7e151628aed2a6abf7158809cf4f3c",
                [(2 * r, 2 * r + 1) for r in range(11)],
                classic._AUD_M_INV,
                classic._decode_audio_rk88,
            ),
            (
                "text",
                "5b28ad9268039fbfe4d3406a2d44e7a1",
                [(14, 21), (7, 18), (1, 19), (2, 13), (3, 20), (0, 8), (6, 17), (4, 16), (10, 11), (9, 12), (5, 15)],
                classic._TEXT_M_INV,
                classic._decode_text_rk88,
            ),
        ):
            key = bytes.fromhex(keyhex)
            sched = classic._aes128_eq_dec_schedule(key)
            m_fwd = {sh: invert_mat8(cols) for sh, cols in minv.items()}
            rk = [0] * 88
            for r, (g0, g1) in enumerate(order):
                c_r = (0x13572468 + r * 0x01010101) & 0xFFFFFFFF
                px_r = (0x99887766 ^ (r * 0x11111111)) & 0xFFFFFFFF
                for j in range(4):
                    v0 = classic._apply_diag8(m_fwd, sched[r][j] ^ c_r)
                    rk[4 * g0 + j] = v0
                    rk[4 * g1 + j] = v0 ^ px_r
            vm[f"decode_{name}"] = {"rk88": rk, "out": hx(decode(rk))}

        # Sinf2 metadata + derived account seed vectors
        sinf_meta = {}
        for label, blob in (
            ("pkcs7_video", _make_pkcs7_sinf2(fourcc=b"avc1", track_type=0x25, key_id=0x05000006)),
            ("pkcs7_audio", _make_pkcs7_sinf2(fourcc=b"mp4a", user_id_bytes=(0x0A0B0C0D0E).to_bytes(5, "big"), track_type=0x24, key_id=0x01020304)),
            ("pkcs7_sub", _make_pkcs7_sinf2(fourcc=b"c608", track_type=0x23, key_id=0x01020304)),
            (
                "pkcs7_big_uid",
                _make_pkcs7_sinf2(
                    fourcc=b"avc1",
                    user_id_bytes=(0x20000000000001).to_bytes(7, "big"),
                    track_type=0x25,
                    key_id=0x05000006,
                ),
            ),
            ("fallback_c608", _sinf2_with_metadata(_KEY_ID, _UID_VIDEO, fourcc=b"c608")),
        ):
            m10, m18 = classic_seed.parse_sinf2_metadata(blob)
            seed = classic_seed.derive_seed_for_account_fields(
                bytes(range(16)),
                bytes((i * 7 + 3) & 0xFF for i in range(384)),
                bytes(range(60)),
                blob,
            )
            try:
                iv_hex = hx(classic.iv_from_sinf2(blob))
            except Exception:
                iv_hex = None
            sinf_meta[label] = {
                "blob": hx(blob),
                "meta10": str(m10),
                "meta18": str(m18),
                "seed": hx(seed),
                "keyId": hx(classic.sinf2_key_id(blob) or b""),
                "trackType": classic.sinf2_track_type(blob),
                "iv": iv_hex,
            }
        vm["sinf2_metadata"] = sinf_meta

        # Classic MP4 non-fragmented decrypt + p608 patch fixture
        k_v, iv_v = bytes(range(16)), bytes(range(16, 32))
        k_a, iv_a = bytes(range(32, 48)), bytes(range(48, 64))
        k_s, iv_s = bytes(range(64, 80)), bytes(range(80, 96))
        vid_s0 = b"\x00\x00\x04\x00\x65" + b"HEADER_16B_" + (b"V" * 1200) + b"drms" + b"sinf" + b"TAIL7"
        vid_s1 = b"\x00\x00\x00\x20\x41" + b"CLEAR_PREFIX" + b"A" * 24
        aud_s0 = b"AUDIO_SAMPLE_0__" * 4 + b"TAIL3"
        aud_s1 = b"SHORT9BYT"
        sub_s0 = b"\x00\x00\x00\x20cdat" + b"HELLO_SUBTITLE!!" + b"END5"
        enc_mp4 = build_classic_mp4(
            video_samples=[vid_s0, vid_s1], video_key=k_v, video_iv=iv_v,
            audio_samples=[aud_s0, aud_s1], audio_key=k_a, audio_iv=iv_a,
            subtitle_samples=[sub_s0], subtitle_key=k_s, subtitle_iv=iv_s,
        )
        pt_mp4, stats_mp4 = classic_media_decrypt(enc_mp4, {"video": (k_v, iv_v), "audio": (k_a, iv_a), "subtitle": (k_s, iv_s)})
        enc_p608 = bytearray(enc_mp4)
        idx = enc_p608.find(b"c608")
        enc_p608[idx:idx + 4] = b"p608"
        pt_p608, stats_p608 = classic_media_decrypt(bytes(enc_p608), {"audio": (k_a, iv_a)})
        vm["mp4_classic"] = {
            "keys": {"video": [hx(k_v), hx(iv_v)], "audio": [hx(k_a), hx(iv_a)], "subtitle": [hx(k_s), hx(iv_s)]},
            "enc": hx(enc_mp4),
            "pt": hx(pt_mp4),
            "stats": stats_mp4,
            "handlers": [h.decode() for h in classic_media_handlers(enc_mp4)],
            "p608": {"enc": hx(enc_p608), "pt": hx(pt_p608), "stats": stats_p608},
        }

        # Multi-audio fixture: track 1 plaintext mp4a, track 2 encrypted drms (must not corrupt track 1).
        def _enc_full(sample: bytes, k: bytes, iv: bytes) -> bytes:
            nblk = (len(sample) // 16) * 16
            return (crypto.cbc_encrypt(k, iv, sample[:nblk]) if nblk else b"") + sample[nblk:]

        plain_sample = b"PLAINTEXT_AUDIO_SAMPLE_000000001"
        cipher_sample = _enc_full(plain_sample, k_a, iv_a)
        sinf_a = build_box("sinf", build_box("frma", b"mp4a"))
        ftyp_ma = build_box("ftyp", b"M4A " + bytes(4) + b"M4A mp42isom")

        def build_multi_audio(stsc_entry_count: int = 1) -> tuple[bytes, dict]:
            # Track specs: (handler, entry_tag, sample_entry_payload, samples)
            specs = [
                (b"soun", b"mp4a", bytes(8), [plain_sample]),
                (b"soun", b"drms", bytes(8) + sinf_a, [cipher_sample]),
            ]

            def make_moov(offsets: list[int]) -> tuple[bytes, dict]:
                traks = bytearray()
                marks: dict = {}
                for idx, (handler, entry_tag, entry_payload, samples) in enumerate(specs):
                    hdlr_payload = bytes(4) + bytes(4) + handler + bytes(12)
                    hdlr = build_box("hdlr", hdlr_payload)
                    sample_entry = build_box(entry_tag.decode("ascii"), entry_payload)
                    stsd = build_box("stsd", bytes(4) + (1).to_bytes(4, "big") + sample_entry)
                    stsz_payload = bytes(4) + bytes(4) + len(samples).to_bytes(4, "big")
                    for smp in samples:
                        stsz_payload += len(smp).to_bytes(4, "big")
                    stsz = build_box("stsz", stsz_payload)
                    if stsc_entry_count:
                        stsc_payload = bytes(4) + (1).to_bytes(4, "big") + (1).to_bytes(4, "big") + len(samples).to_bytes(4, "big") + (1).to_bytes(4, "big")
                    else:
                        stsc_payload = bytes(4) + (0).to_bytes(4, "big")
                    stsc = build_box("stsc", stsc_payload)
                    co_box = build_box("stco", bytes(4) + (1).to_bytes(4, "big") + offsets[idx].to_bytes(4, "big"))
                    stbl = build_box("stbl", stsd + stsz + stsc + co_box)
                    minf = build_box("minf", stbl)
                    mdia = build_box("mdia", hdlr + minf)
                    traks += build_box("trak", mdia)
                return build_box("moov", bytes(traks)), marks

            dummy_moov, _ = make_moov([0, 0])
            mdat_start = len(ftyp_ma) + len(dummy_moov) + 8
            offsets = [mdat_start, mdat_start + len(plain_sample)]
            moov_real, _ = make_moov(offsets)
            mdat = build_box("mdat", plain_sample + cipher_sample)
            out = ftyp_ma + moov_real + mdat
            # Locate the second track's entry/sinf tags and sample offsets.
            def find_nth(data: bytes, needle: bytes, n: int) -> int:
                pos = -1
                for _ in range(n):
                    pos = data.find(needle, pos + 1)
                return pos
            second_drms = find_nth(out, b"drms", 1)
            first_sinf = find_nth(out, b"sinf", 1)
            return out, {
                "sampleOffsets": offsets,
                "secondTypeOffset": second_drms,
                "sinfTypeOffset": first_sinf,
                "mdatStart": mdat_start,
            }

        multi_enc, multi_meta = build_multi_audio(1)
        vm["mp4_classic"]["multiAudio"] = {
            "enc": hx(multi_enc),
            "key": hx(k_a),
            "iv": hx(iv_a),
            "plain": hx(plain_sample),
            "cipher": hx(cipher_sample),
            **multi_meta,
        }
        invalid_enc, invalid_meta = build_multi_audio(0)
        vm["mp4_classic"]["invalidStsc"] = {
            "enc": hx(invalid_enc),
            "key": hx(k_a),
            "iv": hx(iv_a),
        }
        vectors["classic_vms"] = vm

        # 7) Classic keybag helpers + deterministic bootstrap plaintext
        dsid = 0x1122334455667788
        in60 = bytes(range(60))
        mid18 = bytes(range(18))
        pads_boot = [bytes([i + 1]) * l for i, l in enumerate([12, 8, 12, 12, 12, 8, 4, 12, 16, 16, 15, 8, 16, 12])]
        plain_boot = sbsync.build_bootstrap_plaintext_592(
            dsid=dsid,
            sync_type=302,
            in60=in60,
            timestamp=1796534400,
            nonce4=bytes.fromhex("01020304"),
            tlv8=bytes(range(48)),
            tlv_pads=pads_boot,
        )
        traw = classic_keybag.traw_from_sbsync(plain_boot, mid18)
        xraw = classic_keybag.x16_from_traw(traw)
        s_plain = bytes([*classic_keybag._D(xraw), *classic_keybag._D(traw)[16:255]])
        digest = hashlib.md5(struct.pack(">Q", dsid) + s_plain).digest()
        bag_inr = bytes(a ^ b for a, b in zip(digest, classic_keybag._INR_MASK))
        key_y = classic_keybag.run439(bag_inr)
        from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

        ecb = Cipher(algorithms.AES(classic_keybag._X439_KEY1), modes.ECB()).encryptor()
        bag_eff_key = ecb.update(bag_inr) + ecb.finalize()
        h3 = snap_full
        header_h3 = b"\x00\x08\x00\x09" + h3
        h2 = header_h3 + hmac.digest(classic_keybag._H2_MAC_KEY, header_h3, "sha1")
        pad = (16 - ((1 + len(h2)) % 16)) % 16 or 16
        plaintext_bag = bytes([pad]) + h2 + bytes(pad)
        cbc_enc = Cipher(algorithms.AES(bag_eff_key), modes.CBC(classic_keybag._X_IV)).encryptor()
        bag = b"\x00\x08\x00\x09" + bytes(4) + cbc_enc.update(plaintext_bag) + cbc_enc.finalize()
        bag_ctx = bytes(range(100, 112))
        pkt_bag = sbsync.generate_sbsync(
            dsid, 302, in60, mid18, context=bag_ctx, timestamp=1796534400,
            nonce4=bytes.fromhex("01020304"), tlv8=bytes(range(48)),
            tlv_pads=pads_boot, bootstrap=True,
        )
        h3_fields = classic_keybag.derive_h3_account_fields(h3, "0123456789abcdef")
        assert h3_fields is not None
        bound_blob = _make_pkcs7_sinf2(fourcc=b"avc1", track_type=0x25, key_id=0x05000006)
        bound_seed = classic_seed.derive_seed_for_account_fields(
            h3_fields[0], h3_fields[1], bytes(range(60)), bound_blob,
        )
        vectors["classic_keybag"] = {
            "plain": hx(plain_boot),
            "mid18": hx(mid18),
            "dsid": str(dsid),
            "traw": hx(traw),
            "xraw": hx(xraw),
            "inr": hx(bag_inr),
            "Y": hx(key_y),
            "h2": hx(h2),
            "h3": hx(h3),
            "h3Fields": [hx(h3_fields[0]), hx(h3_fields[1])],
            "boundBlob": hx(bound_blob),
            "boundSeed": hx(bound_seed),
            "pkt": hx(pkt_bag),
            "bagContext": hx(bag_ctx),
            "bag": hx(bag),
            "x16Vectors": [
                [hx(bytes(256)), hx(classic_keybag.x16_from_traw(bytes(256)))],
                [hx(bytes(range(256))), hx(classic_keybag.x16_from_traw(bytes(range(256))))],
            ],
            "run439Vectors": [
                [hx(bytes(16)), hx(classic_keybag.run439(bytes(16)))],
                [hx(bytes(range(16))), hx(classic_keybag.run439(bytes(range(16))))],
            ],
            "decrypt408Vectors": [
                [hx(ct), hx(classic_keybag.decrypt_408(ct, bytes(range(16))))]
                for ct in (b"", bytes(range(16)), bytes(range(64)))
            ],
        }

        # 8) 628B bootstrap + 708B sbsync packets (Hiro)
        ctx = bytes(range(100, 112))
        pads_708 = [bytes([i + 1]) * l for i, l in enumerate([12, 8, 12, 12, 12, 8, 4, 12, 16, 16, 9, 8, 16, 4])]
        p628 = sbsync.generate_sbsync(
            dsid, 302, in60, mid18,
            context=ctx, timestamp=1796534400, nonce4=bytes.fromhex("01020304"),
            tlv8=bytes(range(48)), tlv_pads=pads_boot, bootstrap=True,
        )
        p708 = sbsync.generate_sbsync(
            dsid, 302, in60, mid18,
            context=ctx, timestamp=1796534400, nonce4=bytes.fromhex("01020304"),
            tlv8=bytes(range(48)), tlv9=bytes(16), tlv10=bytes(range(103)),
            tlv11=bytes.fromhex("000000006b3c4334"), tlv_pads=pads_708, bootstrap=False,
        )
        dec628 = sbsync.decrypt_sbsync(p628, dsid, mid18)
        dec708 = sbsync.decrypt_sbsync(p708, dsid, mid18)
        vectors["sbsync"] = {
            "dsid": str(dsid),
            "in60": hx(in60),
            "mid18": hx(mid18),
            "context": hx(ctx),
            "p628": hx(p628),
            "p708": hx(p708),
            "plain628": hx(dec628["plaintext"]),
            "plain708": hx(dec708["plaintext"]),
        }

        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(json.dumps(vectors, indent=2) + "\n", encoding="utf-8")
        print(f"wrote {args.out} ({args.out.stat().st_size} bytes)")
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


# Imported lazily after hiro snapshot is on sys.path (defined as helpers here to keep top clean).
def classic_media_decrypt(data, keys):
    from hiro.media import decrypt_classic_mp4

    return decrypt_classic_mp4(data, keys)


def classic_media_handlers(data):
    from hiro.media import list_classic_track_handlers

    return list_classic_track_handlers(data)


if __name__ == "__main__":
    main()
