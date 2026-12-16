import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import * as cryptoMod from "../../src/crypto/index.js";
import * as fp from "../../src/fairplay/index.js";
import * as acc from "../../src/account/index.js";
import * as util from "../../src/util/index.js";
import type { HttpClient, HttpRequest, HttpResponse } from "../../src/net/http.js";

const V = {
  "cmac": [
    {
      "k": "00000000000000000000000000000000",
      "m": "",
      "out": "4387c14b46ef7e176dceefa862d72ff9"
    },
    {
      "k": "00000000000000000000000000000000",
      "m": "61",
      "out": "acea9ececb9fec3d7950989f9246470a"
    },
    {
      "k": "00000000000000000000000000000000",
      "m": "616263",
      "out": "36539e108b28e049c6c076f613e52fd6"
    },
    {
      "k": "00000000000000000000000000000000",
      "m": "30313233343536373839616263646566",
      "out": "ce9c9015e775cef644e208e5510e5c1b"
    },
    {
      "k": "00000000000000000000000000000000",
      "m": "3031323334353637383961626364656630",
      "out": "511ecb4bc3bd4656ba4393cb50692f15"
    },
    {
      "k": "00000000000000000000000000000000",
      "m": "716f9a1b6ffe32538cbc0698969261d64b7da620459ebf799463ed8011eb470973d75593f54ca91901dc456553969ccf4d59d82dd90c1331b8c5d18082d3bf049eb06a9add48479e9a10fd56d2dcf100ae93bc7b8b3784ba6dbbbb2539e42b01fafd6e91",
      "out": "b797cc8b81d50c7875069c340d513326"
    },
    {
      "k": "000102030405060708090a0b0c0d0e0f",
      "m": "",
      "out": "97dd6e5a882cbd564c39ae7d1c5a31aa"
    },
    {
      "k": "000102030405060708090a0b0c0d0e0f",
      "m": "61",
      "out": "6630ead3e2e9772ba2705472ebdd096a"
    },
    {
      "k": "000102030405060708090a0b0c0d0e0f",
      "m": "616263",
      "out": "0a54a6a425d48438c3f8bbe09bf944cc"
    },
    {
      "k": "000102030405060708090a0b0c0d0e0f",
      "m": "30313233343536373839616263646566",
      "out": "26b2421790208a8d539a6cd277a01ec3"
    },
    {
      "k": "000102030405060708090a0b0c0d0e0f",
      "m": "3031323334353637383961626364656630",
      "out": "2eb058b12ac2c445e4cf5a2308ecd598"
    },
    {
      "k": "000102030405060708090a0b0c0d0e0f",
      "m": "716f9a1b6ffe32538cbc0698969261d64b7da620459ebf799463ed8011eb470973d75593f54ca91901dc456553969ccf4d59d82dd90c1331b8c5d18082d3bf049eb06a9add48479e9a10fd56d2dcf100ae93bc7b8b3784ba6dbbbb2539e42b01fafd6e91",
      "out": "dd048836bc15492269f57420eb3db399"
    },
    {
      "k": "3d0a379dfd61bcc46e40ae034d741d54",
      "m": "",
      "out": "57f65cbf8d50137848b54a1271f76f92"
    },
    {
      "k": "3d0a379dfd61bcc46e40ae034d741d54",
      "m": "61",
      "out": "f75e48d9cd3f9d0dc12ef05213326a42"
    },
    {
      "k": "3d0a379dfd61bcc46e40ae034d741d54",
      "m": "616263",
      "out": "6cc5a715057692bd5d92b3c3d68f4d20"
    },
    {
      "k": "3d0a379dfd61bcc46e40ae034d741d54",
      "m": "30313233343536373839616263646566",
      "out": "88000a210d5543f743822cf44cdab59e"
    },
    {
      "k": "3d0a379dfd61bcc46e40ae034d741d54",
      "m": "3031323334353637383961626364656630",
      "out": "9527fddf8deb446d8b8437d10d269b58"
    },
    {
      "k": "3d0a379dfd61bcc46e40ae034d741d54",
      "m": "716f9a1b6ffe32538cbc0698969261d64b7da620459ebf799463ed8011eb470973d75593f54ca91901dc456553969ccf4d59d82dd90c1331b8c5d18082d3bf049eb06a9add48479e9a10fd56d2dcf100ae93bc7b8b3784ba6dbbbb2539e42b01fafd6e91",
      "out": "f96477093892bedfbfa98cbfa2c9e560"
    }
  ],
  "ext_plain_ts": "000102030405060708090a0b0c0d0e0f140801000000000411f6f527f61e64ad02427d69d92972b41e602d4f00000020101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f",
  "ext_block_ts": "0000000200000050e92c2ed8770c3303ccd8a474b1bf1d54132861534b200f6198fa7f1a6c39b4dffb77cdf73314d0cc32866c0598ff5983311018315bb8df0e84169a79e49673705c5001052df60a6a8956e1c14f73681e",
  "devid": "0000000100000000123456789abcdef0123456789abcdef0000000000000000000000000",
  "ckc": {
    "msg": "000000010000000091f9b63ff939ab485fe0b127494f257b00000090cf4786af029a405831e2b5f6cead89c088ed517d96173ec22f31ad718bc45fc8c451aa4b776153a93a5fa6ed95cf827d5805c6996bdbfb3a5f1400f777f7696fbf61932103e5eca0cf2002bfdda1f5f828bc2c4eae18e087ae70672dc41d9de514c9b8097dbca17c2f25f79b7d1538473d7b8d2cbd8ad0f1e789ddac2d29ea4eb39f40b208426b3858326a39002dd303",
    "r1": "66bb65f6f8d36902",
    "seed": "885d6193d419b69600448513438c50f1",
    "sk": "ddac3daac7e555cdf209903461137438",
    "key": "6547f994ad7ca7ee5c94d30ca169cbfa",
    "iv": "f94214f3e66c423cd588bd48227dd610",
    "r1_echo": "66bb65f6f8d36902"
  },
  "ckc_ext": {
    "msg": "000000010000000091f9b63ff939ab485fe0b127494f257b00000090c901bcc7c12aba5eb89d389986d2f41776972c9650e6144c999b409242a31f3c8cc5aa6aa717b2dc59a7dac1c7199e5453b5e927f4fe242ae5fef77a8047c999a14f82685e03a999b0ef402ec9bf1295931df81a2ae463d6527d2556f202e28c8961bf16cd1581e9a57eb956a8a5c5b5f3e60b5cd083b0481cb695c37f4bf1e109a5b64ec1d7b4beffb8c6ae6f89d81b",
    "ext": {
      "primary_len": 32,
      "extended_len": 17,
      "content_iv": "b1fe97baa37bdcd739b0d4e18063c60f",
      "wrapped_key": "4014ef56f6a28ec8e2de15c1e9cdcbfd",
      "header_version": 2765431160,
      "header_magic": 1395830987,
      "header_extra": "f33698d09e3f6c2d67dde4f2c35aed5dbb8fb995cebb07f9",
      "extended_blob": "98dab95bd7476e476dd2d6fceb3eed7d6c"
    },
    "meta": {
      "key_format_tag": 7313717760367325059,
      "session_key_version": null,
      "hdcp_level": null,
      "security_level_required": null
    }
  },
  "kbsync": {
    "guid": "ceccd00c9febfac929558f56d9c6f2e0399c0219.00000000000000.00000000000000.00000000000000.00000000000000.00000000000000",
    "hardware": "ceccd00c9febfac929558f56d9c6f2e0399c0219",
    "context": "63cb09308c556c4237539138",
    "dsid": 123456789012345,
    "pkt": "0004000463cb09308c556c423753913838eb6e22babe6b048551cd027d63d7f93cd5c73986203b3c91409d114919667e257315b6c7360368914f3f684b434af169d70e22f2320ae3dbbea126929bd4d81d04f166298245a66cc552d3511876a843ada8c23c9de28c18a147539fdef61a5c9fb31d734b2dd24419d12ba4914c93579e732209b406c105ce89927a1c8558ce01b397f64ccd821094e33c7f42037a22a5d8af",
    "inner": "7a65466908c9a40d1e2163e89e6415e9",
    "mac": "78a406ca966619176f3ca74fe05971b4",
    "verify": true,
    "dec": {
      "header": "00040004",
      "context": "63cb09308c556c4237539138",
      "inner_key": "7a65466908c9a40d1e2163e89e6415e9",
      "mac_key": "78a406ca966619176f3ca74fe05971b4",
      "record_length": 105,
      "magic_hi": 329,
      "zero8": "0000000000000000",
      "field_42": 66,
      "tlv_tag": 6,
      "tlv_len": 4,
      "tx_type": 1,
      "sub_len": 65,
      "sub_version": 1,
      "padded_1_val": 1,
      "padded_1_rand": 19088743,
      "fixed_magic": 2463764572,
      "padded_52_val": 52,
      "padded_52_rand": 1332856,
      "nonce31": 3430008,
      "payload48": "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f",
      "trailer16": "000102030405060708090a0b0c0d0e0f",
      "padding19": "00000000000000000000000000000000000000",
      "plaintext128": "00000069014900000000000000000042000600040000000100000041010a468acf92da105c35159e3400345678000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f000102030405060708090a0b0c0d0e0f00000000000000000000000000000000000000"
    }
  },
  "file_key": {
    "hardware_digest": "ffe2bc21329750cd40fd7551cfdb7be994f247fb",
    "prefix": "bf1a9fe5f71a514748",
    "binding": 305419896,
    "digest": "d0bd53652be666ea38c7cccc12853a8d"
  },
  "adi": {
    "seed": "8d2332b7c0bd5805abf97b8cb7ea8856528dbfcad2ed46ee67e64a3ba2e86a40",
    "counter": 1234567890,
    "dk": "da1b768cd86480d0b2f5d9cc6b695477",
    "androidHash": "413bfa708a98a3bfdec5c7bb02e5843d30625fa9376efff72d03fc56d811f26b",
    "androidOtp": "83674106d9c9cc01fa217b8c31e5a952",
    "winHash": "28cb28ae7be45ab4fc89c1572244ddc2573aef8df4b156bb77aaa67efbfdbce7",
    "winOtp": "6b7a3724161f6ff65c619372de69bf59",
    "macHash": "5c8f5c436388e4729e147676ea77db8ed211a2c4379ce00d5ad40f11319f4a79",
    "macOtp": "65076f2221faba320588d3a83a9c4dcc",
    "winGuid": "DDDA29D1.6469CAD3.38170FF9.4D51C750.120500F2.96FD564C.D0E11B7D"
  },
  "params": {
    "state": {
      "seed_key": "e3cb8696dcd69240310091ae69ed2ac2",
      "seed_iv": "5c022d990dfaacbea694e44d35c33187",
      "outer_tag": 809050163,
      "record_tags": [
        874526775,
        540370208,
        1664294965,
        839528496,
        1656633618,
        2406658076
      ],
      "body_program": "9e3f640541418ec49b60c0ceaf779dfe",
      "field_mask": "008a443fbb0994a6e5b681dbdfc0b168",
      "mixed_offsets": "2435bad3bfa7bbe3bbcd6498a6a075cf"
    },
    "store": {
      "secondary_key": "b43501b1d226eb95621897b02ebd69cc",
      "secondary_iv": "a304b22662115ce0c8412c4442306c46",
      "secondary_whitening": "2962e35e2962e35e2962e35e2962e35e"
    }
  },
  "state_file": {
    "data": "0000000300000000eb3feda23ddc422e572ef49fc800f3e23ed9e5c4c830ea7c577b9bdd563c05612c6c68b4646b1b61e461f5e23b8ca6ddeed48da7197e9d2d2104a6c6a899210d98fea697",
    "digest": "3fd95b2a0cae96798e6e7f9680bc4649",
    "tag": "eed48da7197e9d2d2104a6c6a899210d98fea697",
    "tagkey": "53ec3d0bb1befc89958bff404262d258"
  },
  "spc_v3": {
    "raw": "00000003000000006644ff2ba87c99b6ff9655270cd068a600e5f4f1ac90d32aa26ecdbdf243a5d7da6ed906e04982bdbf58c06e0d4640834972c332c52a7cab294f8d122a1cd4359eee8df0ed0f10e292ad927e08abe8fd09ddc7e9299ec1f45c4beba5f21cf269697718ae23aa40596ab0c07a6dee201918ad54f10d2e94afda38b450747d558d01f6982dcfb2539229c90759ecfe1044c9e2e72579271ab749aa46b301abfc472149f746fa5dba900e9ba80c936de9e5de89b5350f813f2c455dbec183d9e9e6cb620a9d2e0bbe5a08a6de565cfc116ad31d7e57fa4aff1ee39cd58f215e8596e039f3fba4f8f9472f1aa088884769e9a08ff5873eca313c1b45898a21e2b95e7b007b22f2f53b5c30c38bc0cadf76f3ae8c32cd27b9e20f828c09f1490408f7fedc6c8fb4c23f2b80b8895821bd444a00000000000000000000000000000040250b001e60bd40f48c279e646a7e4b66a70bd639a4c30c9ee70ba0c230ecf12283f6545bb2a0434eedee3987b90e647c5e12a8a22dbd7630b52edd6439a5e1c7cbbb089b7a9d7ad3c95a133d7e2849c2",
    "mk": "000102030405060708090a0b0c0d0e0f",
    "iv": "39c0b3e706db0c8fd5871266541df355",
    "plain": "01430c416bf719edf2827ad9708205e3c0a1dc89c82e3fe8a83146fa9089ee2fef806916d426ee61552f104923a5c7e506874ac868d3ade4df5d765bf5f9d53a",
    "der": "308202a23082018aa00302010202023039300d06092a864886f70d01010b050030143112301006035504030c096c6561662d74657374301e170d3236303130313030303030305a170d3236303130323030303030305a30143112301006035504030c096c6561662d7465737430820122300d06092a864886f70d01010105000382010f003082010a0282010100cc1ff1f01eb50293b200e7e7c1e1dd89ac284e380c5cfc50c1ad916a6159bc0bb50f78e576d7360eea3ff2ee50387badc1151a3e4963d4830ecbb3cb2de3b6c332b13553568c8d9a630e431c6f3be237b31d23fd9b103d50093f685abee6eec387c86a409d90797ad9d60e26c1beefb2f58dbe1d4a35c6a07fa4ba1e9b6fa39aa222534565558615df4b1902ac2d8a5d96500521e49d16aa2bddae427bca875af6e6e2a503f07170bb6ac3e28fb85684bf6a08c378f2cd7f8f5d17b02fec9982d7b185ec494ed2fea52eb1d71907c71719fffe6f1f09ed5b3e2936821c34e4cc21c103f4c1be6f94f6d04ebf939011acbbc8b6396585add877ca5d9b267dc53f0203010001300d06092a864886f70d01010b05000382010100299f39b308bf8f944659c828b86f4f1ac2fa634a5f752c3b167232d25f168145ab56d699de1b1e8202264efd52db94a108cc9b95a631c4ca82a83458025f883f7077ee3655ba4a48e5bf67e997bdd59bf47e23a88f48e51a675f7f2136a4d6edc67d9cd7d3623128f79804c111fde2361ed6865be90112e8c4ac3d85180c4c71bb16df213f282588397ed0e76e2ef899cbcd911c5080fa0451a0f5c7bb96f0f811c94e4e3493af66a49ec40ab52bb4759c6505358e3a8107118d2cc739ef25ed5d133d65f00f9f32bbecf4ee5303964a7a396fd6e5a09f0b90b4a27fc6117ad3a10f9716b26a83241de9f6a91a2318323c0d161b427e8e1b1fa2304cebea14c4"
  },
  "profile": {
    "hardware": "be45e387927f88d1f1181206b16da8798719b989",
    "country_jp": "jp",
    "region_jp": [
      "ja_JP",
      "Asia/Tokyo"
    ],
    "env": {
      "mac": [
        "akd/1.0",
        "<MacBookPro18,3> <macOS;13.1;22C65> <com.apple.AuthKit/1 (com.apple.akd/1.0)>",
        "akd"
      ],
      "iphone": [
        "akd/1.0",
        "<iPhone15,2> <iPhone OS;17.4;21E219> <com.apple.AuthKit/1 (com.apple.akd/1.0)>",
        "akd"
      ],
      "windows": [
        "iCloud/7.4",
        "<PC> <Windows;6.2(0,0);9200> <com.apple.AuthKitWin/1 (com.apple.iCloud/1)>",
        "Setup"
      ],
      "android": [
        "AppleMusic/4.9.6",
        "<Pixel 8> <Android;14;UQ1A.240205.004> <com.apple.AuthKit/1 (com.apple.android.music/4.9.6)>",
        "Music"
      ]
    }
  },
  "bundle_sha1": "11f6f527f61e64ad02427d69d92972b41e602d4f",
  "bundle_sha256": "ae8c32cd27b9e20f828c09f1490408f7fedc6c8fb4c23f2b80b8895821bd444a",
  "ext_body": "e92c2ed8770c3303ccd8a474b1bf1d548e35ee74c4b7717e145d326663c2d2b534757a5742c41d427f0e59e8b5a745dfdec1ad3c66c64a99c85b4be377d40e81631d44dd26c5ac26f45d1ce6217f5d8d"
} as const;
const hb = (s: string) => Uint8Array.from(Buffer.from(s, "hex"));
const hex = (b: Uint8Array) => Buffer.from(b).toString("hex");
const bundle = new Uint8Array(readFileSync(new URL("../fixtures/protocol_bundle.der", import.meta.url)));
// eslint-disable-next-line @typescript-eslint/no-explicit-any
const EXTRA: any = JSON.parse(readFileSync(new URL("../fixtures/protocol_stack_extra.json", import.meta.url), "utf8"));

describe("protocol stack (Kotone/Hiro parity vectors)", () => {
  it("AES-128-CMAC matches cryptography CMAC vectors", () => {
    for (const c of V.cmac) {
      expect(hex(cryptoMod.aesCmac(hb(c.k), hb(c.m)))).toBe(c.out);
    }
  });

  it("device-auth, macOS identity and SPC v3 container round-trip", async () => {
    const leaf = fp.selectLeafCertSync(bundle);
    expect(hex(leaf.sha1)).toBe(V.bundle_sha1);
    const nonce = hb("000102030405060708090a0b0c0d0e0f");
    const mat = hb("101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f");
    expect(hex(fp.encodeExtDeviceAuthPlaintext({ certDer: leaf.der, nonce, sessionMaterial: mat }))).toBe(V.ext_plain_ts);
    expect(hex(fp.encodeExtDeviceAuthBlock({ certDer: leaf.der, nonce, sessionMaterial: mat }))).toBe(V.ext_block_ts);
    expect(hex(fp.buildExtDeviceAuthBody(leaf.der, { nonce16: nonce, tail32: mat }))).toBe(V.ext_body);
    const dd = fp.decodeMacosDeviceIdentityValue(hb(V.devid));
    expect(dd.platformUuidStr).toBe("12345678-9ABC-DEF0-1234-56789ABCDEF0");
    expect(hex(fp.encodeMacosDeviceIdentityFromUuid("12345678-9ABC-DEF0-1234-56789ABCDEF0"))).toBe(V.devid);

    const parsed = fp.parseSpcV3Container(hb(V.spc_v3.raw), { expectedCertDer: leaf.der, masterKey: hb(V.spc_v3.mk) });
    expect(parsed.valid).toBe(true);
    expect(hex(parsed.plaintextTllv!)).toBe(V.spc_v3.plain);
    expect(hex(parsed.dataIv!)).toBe(V.spc_v3.iv);

    const built = await fp.buildSpcV3Container(hb(V.spc_v3.plain), bundle, { masterKey: hb(V.spc_v3.mk) });
    const round = fp.parseSpcV3Container(built.data, { expectedCertDer: leaf.der, masterKey: hb(V.spc_v3.mk) });
    expect(round.valid).toBe(true);
    expect(hex(round.plaintextTllv!)).toBe(V.spc_v3.plain);
    const validPlain = new Uint8Array(32);
    validPlain[8] = 0;
    validPlain[9] = 0;
    validPlain[10] = 0;
    validPlain[11] = 16;
    validPlain[12] = 0;
    validPlain[13] = 0;
    validPlain[14] = 0;
    validPlain[15] = 16;
    validPlain.fill(0x41, 16);
    const built2 = await fp.buildSpcV3Container(validPlain, bundle, { masterKey: hb(V.spc_v3.mk) });
    const inspected = fp.inspectSpc(built2.data, { expectedCertDer: leaf.der, spck: hb(V.spc_v3.mk) });
    expect(inspected.decrypted).toBe(true);
    expect((inspected.blocks as unknown[]).length).toBe(1);
  });

  it("CKC parsing and unwrap matches Kotone", () => {
    const key = fp.unwrapCkcMessage(
      fp.parseCkcMessage(hb(V.ckc.msg)),
      hb(V.ckc.r1),
      hb(V.ckc.seed),
      hb(V.ckc.sk),
    );
    expect(hex(key.key)).toBe(V.ckc.key);
    expect(hex(key.iv)).toBe(V.ckc.iv);
    const ext = fp.unwrapCkcExtended(
      fp.parseCkcMessage(hb(V.ckc_ext.msg)),
      hb(V.ckc.r1),
      hb(V.ckc.seed),
    );
    expect(hex(ext.extendedCk.contentIv)).toBe(V.ckc_ext.ext.content_iv);
    expect(ext.extendedCk.headerMagic).toBe(V.ckc_ext.ext.header_magic);
    expect(hex(ext.extendedCk.extendedBlob)).toBe(V.ckc_ext.ext.extended_blob);
  });

  it("kbsync and file-key kernels match Hiro", () => {
    const hw = hb(V.kbsync.hardware);
    const keys = acc.kbsync.deriveKeys(V.kbsync.dsid, hw, hb(V.kbsync.context));
    expect(hex(keys.innerKey)).toBe(V.kbsync.inner);
    expect(hex(keys.macKey)).toBe(V.kbsync.mac);
    expect(acc.kbsync.verifyKbsync(hb(V.kbsync.pkt), V.kbsync.dsid, hw)).toBe(true);
    expect(hex(acc.kbsync.hardwareFromGuid(V.kbsync.guid))).toBe(V.kbsync.hardware);
    const pkt = acc.kbsync.generateKbsync(V.kbsync.dsid, hw, {
      context: hb(V.kbsync.context),
      rand1: 0x1234567,
      rand52: 0x2345678,
      nonce31: 0x345678,
      payload48: Uint8Array.from({ length: 48 }, (_, i) => i),
      trailer16: Uint8Array.from({ length: 16 }, (_, i) => i),
    });
    expect(hex(pkt)).toBe(V.kbsync.pkt);
    expect(hex(acc.fileKey.deriveFileKeyDigest(
      hb(V.file_key.hardware_digest),
      hb(V.file_key.prefix),
      V.file_key.binding,
    ))).toBe(V.file_key.digest);
  });

  it("ADI profiles, static parameters and bound state-file tag match Hiro", () => {
    const seed = hb(V.adi.seed);
    const dk = hb(V.adi.dk);
    expect(hex(acc.androidHash(seed))).toBe(V.adi.androidHash);
    expect(hex(acc.generateAndroidOtp(seed, V.adi.counter, dk))).toBe(V.adi.androidOtp);
    expect(hex(acc.windowsGsaHash(seed))).toBe(V.adi.winHash);
    expect(hex(acc.generateWindowsOtp(seed, V.adi.counter, dk))).toBe(V.adi.winOtp);
    expect(hex(acc.macHash(seed))).toBe(V.adi.macHash);
    expect(hex(acc.generateMacOtp(seed, V.adi.counter, dk))).toBe(V.adi.macOtp);
    expect(acc.windowsMachineGuid(seed)).toBe(V.adi.winGuid);
    expect(hex(acc.stateParameters().seedCipher.key)).toBe(V.params.state.seed_key);
    expect(hex(acc.storeParameters().secondaryCipher.iv)).toBe(V.params.store.secondary_iv);
    expect(acc.storeParameters().schema.outerTag).toBe(V.params.state.outer_tag);
    expect(acc.storeParameters().bodyKey.programKey).toEqual(hb(V.params.state.body_program));
    const digest = hb(V.state_file.digest);
    const tagKey = acc.deriveStateFileTagKey(digest);
    expect(hex(tagKey)).toBe(V.state_file.tagkey);
    expect(hex(acc.computeStateFileTag(hb(V.state_file.data), tagKey))).toBe(V.state_file.tag);
    expect(acc.verifyStateFileTag(hb(V.state_file.data), tagKey)).toBe(true);
  });

  it("profile constants and TLLV option encoders match Kotone/Hiro", () => {
    expect(acc.profile.hardwareHash("abcdef0123456789")).toEqual(hb(V.profile.hardware));
    expect(acc.profile.storefrontCountry("143462-1,31")).toBe("jp");
    expect(acc.profile.storefrontRegion("143462-1,31")).toEqual(["ja_JP", "Asia/Tokyo"]);
    expect(acc.profile.CLIENT_ENVIRONMENTS.windows!.appName).toBe("Setup");
    expect(fp.Tag.SupportedKeyFormats).toBe(0x8d8e84fa6cc35eb7n);
    expect(fp.Tag.WindowsExtContext).toBe(0xc7c67fdbaf10fb7en);
    expect(hex(fp.encodeSupportedKeyFormats([0x1122334455667788n])!)).toBe(
      "0000000100000000000000011122334455667788",
    );
    expect(hex(fp.encodeDeviceInfo({ deviceType: fp.DEVICE_TYPE_WINDOWS, deviceOsVersion: 0, deviceClass: 1 })!)).toBe(
      "fffffffff1832ac90000000000000001",
    );
    expect(fp.windowsV3VideoOptions().deviceType).toBe(fp.DEVICE_TYPE_WINDOWS);
    expect(fp.macosClientOptions().kextDenyListVersion).toBe(0);
    const sess = acc.buildRunSession(
      { dsid: 123, passwordToken: "tok", cookies: { a: "b" }, account: { subscriptionStatus: { isSubscribed: true, email: "x@y.z" } } },
      { guid: "G1", userAgent: "UA" },
    );
    expect(sess.dsid).toBe("123");
    expect(sess.guid).toBe("G1");
    expect(sess.subscriptionStatus).toEqual({ isSubscribed: true });
    expect(acc.classifyGuidShape("00112233445566778899AABBCCDDEEFF0011" + "." + "0".repeat(14) + "." + "1".repeat(14) + "." + "2".repeat(14) + "." + "3".repeat(14) + "." + "4".repeat(14))).toBe("wrapper-111");
    expect(acc.NON_EXPIRED_SERVICE_CODES.has("3076")).toBe(true);
  });

  it("kbsync decryptKbsync, 6B/18B hardware, 64-bit DSID, paddedInteger, and MAC failure", () => {
    const dec = acc.kbsync.decryptKbsync(hb(V.kbsync.pkt), V.kbsync.dsid, hb(V.kbsync.hardware));
    expect(hex(dec.header)).toBe(V.kbsync.dec.header);
    expect(hex(dec.context)).toBe(V.kbsync.dec.context);
    expect(hex(dec.innerKey)).toBe(V.kbsync.dec.inner_key);
    expect(hex(dec.macKey)).toBe(V.kbsync.dec.mac_key);
    expect(dec.recordLength).toBe(V.kbsync.dec.record_length);
    expect(dec.magicHi).toBe(V.kbsync.dec.magic_hi);
    expect(dec.field42).toBe(V.kbsync.dec.field_42);
    expect(dec.tlvTag).toBe(V.kbsync.dec.tlv_tag);
    expect(dec.tlvLen).toBe(V.kbsync.dec.tlv_len);
    expect(dec.txType).toBe(V.kbsync.dec.tx_type);
    expect(dec.subLen).toBe(V.kbsync.dec.sub_len);
    expect(dec.subVersion).toBe(V.kbsync.dec.sub_version);
    expect(dec.padded1Val).toBe(V.kbsync.dec.padded_1_val);
    expect(dec.padded1Rand).toBe(V.kbsync.dec.padded_1_rand);
    expect(dec.fixedMagic).toBe(V.kbsync.dec.fixed_magic);
    expect(dec.padded52Val).toBe(V.kbsync.dec.padded_52_val);
    expect(dec.padded52Rand).toBe(V.kbsync.dec.padded_52_rand);
    expect(dec.nonce31).toBe(V.kbsync.dec.nonce31);
    expect(hex(dec.payload48)).toBe(V.kbsync.dec.payload48);
    expect(hex(dec.trailer16)).toBe(V.kbsync.dec.trailer16);
    expect(hex(dec.padding19)).toBe(V.kbsync.dec.padding19);
    expect(hex(dec.plaintext128)).toBe(V.kbsync.dec.plaintext128);

    const bad = hb(V.kbsync.pkt);
    bad[bad.length - 1] = bad[bad.length - 1]! ^ 0x01;
    expect(acc.kbsync.verifyKbsync(bad, V.kbsync.dsid, hb(V.kbsync.hardware))).toBe(false);
    expect(() => acc.kbsync.decryptKbsync(bad, V.kbsync.dsid, hb(V.kbsync.hardware))).toThrow(/HMAC-SHA1/);

    for (const c of EXTRA.kbsync_extra) {
      const dsid = BigInt(c.dsid);
      const hw = hb(c.hw);
      const pkt = acc.kbsync.generateKbsync(dsid, hw, {
        context: hb(c.ctx),
        txType: 2,
        rand1: 0x111111,
        rand52: 0x222222,
        nonce31: 0x333333,
        payload48: hb(c.p48),
        trailer16: hb(c.t16),
      });
      expect(hex(pkt)).toBe(c.pkt);
      expect(acc.kbsync.verifyKbsync(pkt, dsid, hw)).toBe(true);
      expect(acc.kbsync.decryptKbsync(pkt, dsid, hw).txType).toBe(2);
    }

    for (const val of [0, 1, 52, (1 << 27) - 1]) {
      const w = acc.kbsync.paddedInteger(val, 0x1234567);
      const [dv] = acc.kbsync.decodePaddedInteger(w);
      expect(dv).toBe(val);
    }
    expect(() => acc.kbsync.paddedInteger(1 << 27, 0)).toThrow(/27 bits/);
  });

  it("GrandSlamProvisioningSession round-trips Mac, Windows, and Android platforms", () => {
    const spim = hb(EXTRA.gsa_spim);
    for (const c of EXTRA.gsa_cases) {
      const sess = new acc.GrandSlamProvisioningSession(
        spim,
        hb(c.sel),
        hb(c.hw),
        {
          sessionRandom: hb(c.sr),
          firstNonce: hb(c.fn),
          secondNonce: hb(c.sn),
          padding: hb(c.pd),
        },
        hb(c.nonce),
        1796534400,
        { platform: c.plat },
      );
      expect(hex(sess.request())).toBe(c.req);
      const state = sess.finish(hb(c.ptm), hb(c.tk));
      expect(state.profile).toBe(acc.PROFILE_GRANDSLAM);
      expect(state.profile_data).toBe(c.profile_data);
      expect(state.secondary).toBe(c.secondary);
      expect(state.encrypted_seed).toBe(c.encrypted_seed);

      const badPtm = hb(c.ptm);
      badPtm[badPtm.length - 10] = badPtm[badPtm.length - 10]! ^ 0xff;
      expect(() => sess.finish(badPtm, hb(c.tk))).toThrow(/authentication/);
    }
    const badSpim = spim.slice();
    badSpim[330] = badSpim[330]! ^ 0x80;
    expect(
      () =>
        new acc.GrandSlamProvisioningSession(
          badSpim,
          hb(EXTRA.gsa_cases[0].sel),
          hb(EXTRA.gsa_cases[0].hw),
          {
            sessionRandom: hb(EXTRA.gsa_cases[0].sr),
            firstNonce: hb(EXTRA.gsa_cases[0].fn),
            secondNonce: hb(EXTRA.gsa_cases[0].sn),
            padding: hb(EXTRA.gsa_cases[0].pd),
          },
          hb(EXTRA.gsa_cases[0].nonce),
          1796534400,
          { platform: acc.PLATFORM_WINDOWS },
        ),
    ).toThrow(/SPIM/);
  });

  it("provisionWindowsDevice syncs AuthoritativeClock and completes Windows GSA exchange", async () => {
    const winCase = EXTRA.gsa_cases.find((c: { plat: number }) => c.plat === acc.PLATFORM_WINDOWS);
    const seenClientTimes: string[] = [];
    const targetEpochSec = 1796534400;
    const appleDateHeader = new Date(targetEpochSec * 1000).toUTCString();
    // Pre-skew clock offset so initial lookup sends a skewed timestamp, then Apple's authoritative Date syncs it.
    const clock = new acc.AuthoritativeClock();
    clock.offsetSeconds = targetEpochSec - Math.floor(Date.now() / 1000) - 3600;
    const hdrMap = () => new Map<string, string[]>([["date", [appleDateHeader]]]);
    const mockHttp: HttpClient = {
      async do(req: HttpRequest): Promise<HttpResponse> {
        if (req.headers?.["X-Apple-I-Client-Time"]) {
          seenClientTimes.push(req.headers["X-Apple-I-Client-Time"]);
        }
        if (req.url === acc.GSA_LOOKUP_URL) {
          return {
            status: 200,
            url: req.url,
            via: "direct",
            headers: hdrMap(),
            body: util.utf8(
              util.plistEncode({
                urls: {
                  midStartProvisioning: "https://gsa.apple.com/grandslam/GsService2/start",
                  midFinishProvisioning: "https://gsa.apple.com/grandslam/GsService2/finish",
                },
              }),
            ),
          };
        }
        if (req.url.endsWith("/start")) {
          return {
            status: 200,
            url: req.url,
            via: "direct",
            headers: hdrMap(),
            body: util.utf8(
              util.plistEncode({
                Response: {
                  Status: { ec: 0 },
                  spim: util.toB64(hb(EXTRA.gsa_spim)),
                },
              }),
            ),
          };
        }
        if (req.url.endsWith("/finish")) {
          const doc = util.plistDecodeDict(req.body!);
          const cpimB64 = (doc.Request as Record<string, unknown>).cpim as string;
          expect(hex(util.fromB64(cpimB64))).toBe(winCase.req);
          return {
            status: 200,
            url: req.url,
            via: "direct",
            headers: hdrMap(),
            body: util.utf8(
              util.plistEncode({
                Response: {
                  Status: { ec: 0 },
                  tk: util.toB64(hb(winCase.tk)),
                  ptm: util.toB64(hb(winCase.ptm)),
                  "X-Apple-I-MD-RINFO": "17106176",
                },
              }),
            ),
          };
        }
        throw new Error(`unexpected URL: ${req.url}`);
      },
    };
    const profile = await acc.provisionWindowsDevice(mockHttp, {
      deviceId: "12345678-1234-4abc-8def-000000000002",
      localUserHash: "BB".repeat(32),
      hardware: hb(winCase.hw),
      selectorRandom: hb(winCase.sel),
      nonce: hb(winCase.nonce),
      entropy: {
        sessionRandom: hb(winCase.sr),
        firstNonce: hb(winCase.fn),
        secondNonce: hb(winCase.sn),
        padding: hb(winCase.pd),
      },
      clock,
    });
    expect(profile.platform_name).toBe("windows");
    expect(profile.routing_info).toBe("17106176");
    expect(profile.state.profile).toBe(acc.PROFILE_GRANDSLAM);
    expect(profile.state.secondary).toBe(winCase.secondary);
    const expectedIso = new Date(targetEpochSec * 1000).toISOString().replace(/\.\d{3}Z$/, "Z");
    expect(seenClientTimes[0]).not.toBe(expectedIso);
    expect(Math.abs(Date.parse(seenClientTimes[1]!) - Date.parse(seenClientTimes[0]!) - 3600_000)).toBeLessThan(5_000);
    expect(seenClientTimes[1]).toBe(expectedIso);
    expect(seenClientTimes[2]).toBe(expectedIso);

    const tlsFailHttp: HttpClient = {
      async do(): Promise<HttpResponse> {
        throw new Error("unable to verify the first certificate");
      },
    };
    await expect(acc.provisionWindowsDevice(tlsFailHttp)).rejects.toThrow(/Apple GSA private root CA/);
  });

  it("bound state-file / state-import round-trips and preserves 64-bit option values", () => {
    const c = EXTRA.state_import_case;
    const loaded = acc.loadStateDirectoryFromBytes(JSON.stringify(c.ident), hb(c.blob), { name: c.name });
    expect(loaded.identity.guid).toBe(c.expected_guid);
    expect(hex(loaded.state.secondary)).toBe(c.expected_secondary);
    expect(loaded.state.option?.toString()).toBe(c.expected_option_str);
    const prof = acc.profileFromStoreIdentity(loaded.identity, loaded.state, "143462-1,31");
    expect(prof.platform_name).toBe("windows");
    expect(prof.state.option).toBe(c.expected_option_str);

    const tampered = hb(c.blob);
    tampered[tampered.length - 1] = tampered[tampered.length - 1]! ^ 0x01;
    expect(() =>
      acc.loadStateDirectoryFromBytes(JSON.stringify(c.ident), tampered, { name: c.name }),
    ).toThrow(/authentication failed/);
  });

  it("ADI deviceKeyFromState, otpHeaderFromState, and anisetteHeadersFromProfile match Hiro across all 4 profiles", () => {
    const a = EXTRA.adi_profiles_full;
    const mkState = (profile: string, secondary: string) => ({
      profile,
      profile_data: a.pd60,
      secondary,
      encrypted_seed: a.enc_seed,
      extra_data: "00".repeat(8),
    });
    const stWin = mkState(acc.PROFILE_GRANDSLAM, a.s_win);
    const stMac = mkState(acc.PROFILE_GRANDSLAM, a.s_mac);
    const stAnd = mkState(acc.PROFILE_GRANDSLAM, a.s_and);
    const stSto = mkState(acc.PROFILE_STORE, a.s_sto);

    expect(hex(acc.deviceKeyFromState(stWin))).toBe(a.dk_win);
    expect(hex(acc.deviceKeyFromState(stMac))).toBe(a.dk_mac);
    expect(hex(acc.deviceKeyFromState(stAnd))).toBe(a.dk_and);
    expect(hex(acc.deviceKeyFromState(stSto))).toBe(a.dk_sto);

    expect(acc.otpHeaderFromState(stWin, a.ts)).toBe(a.hdr_win);
    expect(acc.otpHeaderFromState(stMac, a.ts)).toBe(a.hdr_mac);
    expect(acc.otpHeaderFromState(stAnd, a.ts)).toBe(a.hdr_and);
    expect(acc.otpHeaderFromState(stSto, a.ts)).toBe(a.hdr_sto);

    const anisette = acc.anisetteHeadersFromProfile(
      {
        android_id: "",
        guid: "WIN-GUID",
        store_guid: "",
        device_id: "DEV-WIN",
        storefront: "143462-1,31",
        local_user_hash: "LU-WIN",
        routing_info: "17106176",
        platform_name: "windows",
        state: stWin,
      },
      a.ts,
    );
    expect(anisette).toEqual(a.anisette_win);
    expect(() => acc.anisetteHeadersFromProfile({ state: stSto }, a.ts)).toThrow(/GrandSlam/);
  });

  it("MovieIdGenerator, verifySessionKeyR1, deriveHuFromConfig, transformTllvStream, and buildSPCv3 defaults match Kotone", async () => {
    const gen = new fp.MovieIdGenerator({ seed: EXTRA.movieid.seed });
    for (const t of EXTRA.movieid.traces) {
      const got = gen.nextMovieIdWithTrace();
      expect(got.movieId.toString()).toBe(t.id);
      expect(got.movieIdHex).toBe(t.hex);
      expect(got.twists).toBe(t.twists);
      expect(got.mtiAfter).toBe(t.mti);
      expect(fp.isValidMovieId(got.movieId)).toBe(true);
    }
    expect(fp.isValidMovieId(0x0102030005060708n)).toBe(false);
    expect(
      fp.mixEntropySeed([0x11223344, 0x55667788, 0x99aabbcc], [[1796534400, 123456], [1796534400, 654321]]),
    ).toBe(EXTRA.movieid.mix_seed);

    const sk = EXTRA.session_key;
    const ver = fp.verifySessionKeyR1(hb(sk.r2), hb(sk.skr1), hb(sk.integ));
    expect(ver.valid).toBe(true);
    expect(ver.daskHex).toBe(sk.dask);
    expect(ver.skHex).toBe(sk.sk);
    expect(ver.huHex).toBe(sk.hu);
    expect(ver.r1Hex).toBe(sk.r1);
    const badInteg = hb(sk.integ);
    badInteg[0] = badInteg[0]! ^ 0xff;
    expect(fp.verifySessionKeyR1(hb(sk.r2), hb(sk.skr1), badInteg).valid).toBe(false);
    expect(hex(fp.deriveHuFromConfig("0xabcdef0123456789"))).toBe(sk.hu_cfg);

    // buildSPCv3 with omitted tllvOptions must default to Windows v3 video options (not Android v1 baseline).
    let s = 0x13572468;
    const seqRand = (n: number) => {
      const out = new Uint8Array(n);
      for (let i = 0; i < n; i++) {
        s = (Math.imul(s, 1664525) + 1013904223) >>> 0;
        out[i] = (s >>> 24) & 0xff;
      }
      return out;
    };
    const v3Default = await fp.buildSPCv3(bundle, "skd://12345", 12345n, seqRand);
    const inspected = fp.inspectSpc(v3Default.data, { expectedCertDer: bundle, spck: v3Default.materials.spck });
    expect(inspected.valid).toBe(true);
    expect(inspected.decrypted).toBe(true);
    const tllvs = inspected.tllvs as fp.TllvBlockSummary[];
    const byTag = new Map(tllvs.map((b) => [b.tag, b.value]));
    expect(util.u32be(byTag.get(fp.Tag.ProtocolVersionUsed)!, 0)).toBe(2);
    expect(util.u64be(byTag.get(fp.Tag.SecurityLevelReport)!, 8)).toBe(fp.SECURITY_LEVEL_MAIN);
    expect(util.u64be(byTag.get(fp.Tag.DeviceInfo)!, 0)).toBe(fp.DEVICE_TYPE_WINDOWS);
    expect(byTag.has(fp.Tag.SupportedKeyFormats)).toBe(true);
    expect(byTag.has(fp.Tag.WindowsExtFlags)).toBe(true);

    // transformTllvStream rewrites an existing stream with macOS options cleanly.
    const parsedV3 = fp.parseSpcV3Container(v3Default.data, { expectedCertDer: bundle, masterKey: v3Default.materials.spck });
    const rewritten = fp.transformTllvStream(parsedV3.plaintextTllv!, {
      options: fp.macosV3VideoOptions({ kextDenyListVersion: 7 }),
      rand: seqRand,
    });
    const rewrittenByTag = new Map(fp.parseTllvStream(rewritten).map((b) => [b.tag, b.value]));
    expect(util.u64be(rewrittenByTag.get(fp.Tag.DeviceInfo)!, 0)).toBe(fp.DEVICE_TYPE_MAC);
    expect(util.u32be(rewrittenByTag.get(fp.Tag.KextDenyList)!, 0)).toBe(7);
  });
});
