// Static ADI/account tables; losslessly folded into shared pools and
// materialized at module initialization (byte-identical to the generated tables).
import { fromHex } from "../util/bytes.js";
import { adiParamRequestData } from "./auth-tables.generated.js";

const h = fromHex;

export const arithInitial = Uint32Array.from([
  2793760220, 3346170408, 1863161121, 3383087366, 3165204637, 3751518635, 1381173525, 1853166609,
]);
export const arithRoundConsts = Uint32Array.from([
  568070428, 3077330881, 820458248, 2250987413, 2002361524, 3225084963, 1456847006, 677829154,
  2642168830, 832963941, 584386648, 1476832398, 3968580621, 2979088740, 2095888522, 2349349561,
  3490053935, 1142472797, 3053547476, 358600795, 1657663222, 3353748044, 3005889471, 2084127257,
  835874217, 1713438659, 3972573125, 1096142072, 4003124438, 3725258660, 2060468650, 4287125769,
  3072938591, 2704845429, 308171181, 2302882455, 3773293999, 1358870090, 4262608520, 3555875591,
  2406845296, 2973106792, 723035419, 2111714031, 2086226130, 462939453, 437288599, 1527464131,
  284917476, 3181590687, 1328377086, 3727828396, 2739991996, 1489585851, 4104765940, 170057509,
  4187766715, 3017670888, 226357377, 999000258, 1796002849, 1148400731, 210183908, 1299151292,
]);

// seedCipher key/iv are the first 32 bytes of the provisioning request parameters.
export const seedCipher = {
  key: adiParamRequestData.slice(0, 16),
  iv: adiParamRequestData.slice(16, 32),
};

// store_data layout: key(16) || iv(16) || whitening(16) || 4x8B output maps.
const storeData = h(
  "b43501b1d226eb95621897b02ebd69cca304b22662115ce0c8412c4442306c462962e35e2962e35e" +
  "2962e35e2962e35e851f0b0dbee0a661f52f2427140fcc77135e223a70dbd6c75b017714440ca2ce"
);
export const secondaryCipher = {
  key: storeData.slice(0, 16),
  iv: storeData.slice(16, 32),
  whitening: storeData.slice(32, 48),
  outputMaps: [0, 1, 2, 3].map((i) => storeData.slice(48 + i * 8, 56 + i * 8)),
};

const matrixColumnMaps = [
  h("3be0565d5be2b17c"),
  h("976b68fde9ac1bbf"),
  h("04ddabebbb4a8b17"),
  h("eb6ac441c644d75a"),
  h("7d4d9828d888fa4b"),
  h("1077aeafee292e5c"),
  h("671ccaab6b5c368f"),
  h("5eada1f7a7b26cfe"),
  h("20ee5d5fdd525cb8"),
  h("9d702baead71d83e"),
  h("08bb57d77794172e"),
  h("b30e65d5b52e1bc7"),
  h("ec8359756d8bc6f1"),
  h("0177eafaee92e2c5"),
  h("bea64c146c447da5"),
  h("2fd6d0fbd359367f"),
  h("fa9a3150b111f596"),
  h("f53562a06322eb2d"),
  h("ce389557d6b86c1f"),
  h("d7d489828d88afb4"),
  h("79b686df9ecab1fb"),
  h("cbb534fef4568ddf"),
  h("b2ea42a0fab13c2a"),
  h("0102040810204080"),
  h("2ebb1bf91ad505f3"),
  h("e4b4c133cdd5d2ee"),
  h("0c02dedf10e78592"),
  h("319f13e6dd1f08fc"),
  h("a5f0b811e879dd6a"),
  h("066090dea861dd89"),
  h("77910621291e229b"),
  h("dc4e7b64676a1987"),
  h("142954a198dd23db"),
  h("973cb226a44bc0cd"),
  h("3d17b3853edb10ae"),
  h("7dfe43bca7ea816e"),
  h("d6a4af5d750a100e"),
  h("6f25166d15128856"),
  h("2a60ce5215f4762d"),
  h("49353d310763f324"),
  h("70125a498cf29dbe"),
  h("665d89fc98dacc34"),
  h("6268756b7abed792"),
  h("c71b4c7612ff6e94"),
  h("486f32ae051fcc87"),
  h("5e8c508b6aea20b0"),
  h("a96bac64ea77d3bb"),
  h("702b75e5c6d5ba0e"),
  h("50b15580920ce2e5"),
  h("8bcddb18ba3b17cb"),
  h("0bfa16b0a8b4f62f"),
  h("8482f4124aff2666"),
  h("7c6d790ee3904a64"),
  h("5cf87798027d7447"),
];
const matrixCodecSpecs: {
  offset: number;
  basisOffset: Uint8Array;
  columns: readonly [number, number, number][];
}[] = [
  { offset: 22, basisOffset: h("7d19726c8dd349c4"), columns: [[17, 222, 0], [19, 94, 1], [28, 131, 2], [54, 42, 3], [58, 126, 4], [60, 146, 5], [61, 28, 6], [63, 252, 7]] },
  { offset: 59, basisOffset: h("4dd80248472dc497"), columns: [[12, 153, 8], [13, 227, 9], [32, 53, 10], [37, 140, 11], [39, 98, 7], [41, 89, 12], [52, 190, 13], [62, 221, 3]] },
  { offset: 43, basisOffset: h("448489532e7ef056"), columns: [[8, 85, 10], [10, 255, 14], [15, 192, 15], [18, 73, 16], [22, 211, 17], [33, 116, 18], [34, 131, 19], [47, 3, 7]] },
  { offset: 74, basisOffset: h("9e68a61015baadc3"), columns: [[5, 190, 0], [24, 195, 5], [27, 219, 20], [30, 169, 17], [31, 254, 21], [36, 185, 2], [46, 201, 19], [55, 30, 7]] },
  { offset: 0, basisOffset: h("380824d12cb4162a"), columns: [[1, 64, 22], [4, 1, 23], [6, 32, 24], [26, 2, 25], [40, 16, 26], [42, 8, 27], [43, 4, 28], [53, 128, 29]] },
  { offset: 0, basisOffset: h("f6422f461856ee70"), columns: [[0, 64, 30], [9, 1, 31], [16, 8, 32], [21, 32, 33], [25, 16, 34], [29, 4, 35], [35, 128, 36], [59, 2, 37]] },
  { offset: 0, basisOffset: h("717dd3b14a63e9d5"), columns: [[2, 2, 38], [14, 128, 39], [20, 8, 40], [23, 32, 41], [45, 16, 42], [48, 64, 43], [49, 4, 44], [56, 1, 45]] },
  { offset: 0, basisOffset: h("ed68fa637e1425a2"), columns: [[3, 16, 46], [7, 4, 47], [11, 32, 48], [38, 8, 49], [44, 2, 50], [50, 1, 51], [51, 128, 52], [57, 64, 53]] },
];
export const matrixCodecs = matrixCodecSpecs.map((spec) => ({
  offset: spec.offset,
  basisOffset: spec.basisOffset,
  columns: spec.columns.map(([sourceByte, rowMask, mapIndex]) => ({
    sourceByte,
    rowMask,
    columnMap: matrixColumnMaps[mapIndex]!,
  })),
}));

export const storeKeyOutputMaps = h("f003970a9582e0adaea6c73b82472864bff739ba1f979d68ed4fca3a50840442");
export const storeWordMask = h("8487ec68");
export const encodedKeyOffsets = h("b59b72dc2cc492e9d8be008de43d19c1");
export const decodedKeyOffsets = new Uint8Array(16);
export const counterModuli = Uint32Array.from([1000001393, 2524101529, 69541079, 878525863]);

export const goldenVector = {
  "deviceKey": "d4aac36f12778edc8fe97a0f43468e1c",
  "encryptedSeed": "4f40a03f42d5a82d4e2c9d9b7ac5f16e8ac20fef46d05d0e801e41e4e6fd35fe",
  "otp": "AAAABAAAABDJDhqOUbMgDDgwOJwMZVgu",
  "secondary": "39fd7743c0e32916b7d0281cde3fe22fa3f71099f636d5e9c7ad8aef95cdeb333c2ddf6e7b13809880dc7042b3908597f08cfcdad0ec6dd315790732653b326304ae130b0ccc10742e18b10968f9e28cf1efab2182085658b5ad4ea1177eafa22b6d3627d632effb3e3d15b8e2466d8a79ea6f9632eade989309ee9af50c424235a1daa4e04f6f88c79ba8c2650946f6719a884359c657bc5a2a015fb55ec4dd5b1cda11b49db3d096b1b47917ff4d7c9e290d1dc32dead75f97a43f1c80cd72dada2985ddc5f90d67aa03fe54509830361d1cbd79a8dd99212744d3cf57c5969840e8174cad392acb6391fcbf41c32768502303d4b5fd9ac623acf9242369096b79a9c2fd60758f5103cd7f7bf9bd23",
  "seed": "9856f5fdb7e96b2e896f1be20068818423e459528712277a7bcba9b33d48fbf5",
  "time": "1700000000"
} as const;
