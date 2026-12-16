// Static authentication tables for SAP/ADI/provisioning.
// Losslessly folded from Hiro@e3e24da hiro/auth/tables_gen.py: repeated decoder
// constants and sliced end_data are materialized once at module initialization.
import { INV_SBOX, SBOX } from "../crypto/aes.js";
import { concat, fromHex } from "../util/bytes.js";

const h = fromHex;

export const sapInitialKeyStream = Uint32Array.from([3014128225, 1242292121, 4110825849, 817951379]);
export const sapKeyStreamCoeffs = Uint32Array.from([318050783, 3271479243, 1979063045, 1985225001]);
export const sapMacOffsets = [256, 48, 160, 128, 80, 0, 192, 448] as const;
export const sapMacRawSources = [544, 260, 296, 156, 548, 264, 300, 400, 552, 268, 32, 404, 556, 128, 36, 408, 272, 132, 40, 412, 276, 136, 44, 560, 280, 140, 144, 564, 284, 288, 148, 568, 256, 292, 152, 572] as const;
export const sapPairSources = [160, 512, 96, 0, 448, 304, 480, 368, 336] as const;
export const sapPairOutputs = [512, 448, 192, 0, 80, 128, 160, 48, 256] as const;

export const adiParamRequestData = h(
  "e3cb8696dcd69240310091ae69ed2ac25c022d990dfaacbea694e44d35c331872448637c31d38c499b5b4dc7d3ffa7e3139f" +
  "71c093e90d9af193571c29648bf181e514eb47e8a5df35713a00434135d782b24e404ac8e82eaa8ffb5286f4a7a9b2814551" +
  "4f5d0b3a3980ee04a35a65753da3564b0a8aa965dfbe5d691dc4a2991f10a42856b4d669d8702013388350e2a46dea0e8d03" +
  "042d27d08f057e4bf269571b9c5d829290293d712360e834bdfc3a0ba53e660a511cdfd4d024b93a38bc921c7dda19a749a8" +
  "fb83c76ef8788529b367d998b9e82a37f72be12ba934c43478ae51f283dd4250d01b79292df3aeb6dd4146c4c397d40372ab" +
  "7fef32a55b7215390c95fb56b554e8f5cca1d09e82e9a8a22e001adbccdbd39c58a05d4bf4b76d4495bd23aa1de7464a9562" +
  "41a716907438280c194f6b8f0baae342da01d97d5b9c0d2343a4f2a1a128e10d95faa90adc8eb099f5e55f7c317d1dbf37c7" +
  "016a0043bd070143fafb650208a8e56ae98715ba1b1302ba1ba8e56ae9871519808715ba1ba8e56ae91d206ae98715ba1ba8" +
  "e52240e98715ba1ba8e56a240115ba1ba8e56ae9872d041ba8e56ae98715ba3410e56ae98715ba1ba800b5edd2cd7a7593a5" +
  "1108a9a8540e77711b5f18045fa9a8540e77711b1c20540e77711b5fa9a82110a8540e77711b5fa923400e77711b5fa9a854" +
  "298077711b5fa9a8540e32021b5fa9a8540e77713c01711b5fa9a8540e770079fd38da80415876041052d4de10ebc13cf507" +
  "043cf552d4de10ebc10f08f552d4de10ebc13c1402c13cf552d4de10eb1e01ebc13cf552d4de10258010ebc13cf552d4de26" +
  "40de10ebc13cf552d42c20d4de10ebc13cf552006901ca4277f7812b0501dba587582c88c6cf0b80cfdba587582c88c60e08" +
  "582c88c6cfdba5871502a587582c88c6cfdb1a40c6cfdba587582c88332088c6cfdba587582c38102c88c6cfdba587583d04" +
  "87582c88c6cfdba515ba1ba8e56ae987711b5fa9a8540e77ebc13cf552d4de10dba587582c88c6cf127ad36fe41f7e8ab8b1" +
  "98e3e6847349760e1208f779d9c972e428672a6c5fc30f8b9fa4fbc469db6773a9f10813d7aceb95f4c657f2fc44b66c982b" +
  "8995bea06910ec563ef5ff075898c2d515227b4ce98230287b313d377ec80d7614f0a9c3518a870035bd7b348382ca0fd71c" +
  "80ab8012e451986215ef02c091b38d9cbe133751ebf62641b44c0f9382b7a0a8cb1c907d28842b9f967c9a1d4f81f548eacf" +
  "7221b81d4711f41708c8c1e33567cd00a891a527c98c3a870ffec1320038b205a9df0e39f09b4b08b2bc6a86a2c0e1563795" +
  "020c05f77009cbfeaa78a5bcb3175bad60b9deaaaa8d15d665c629357ea0a16e56fcb8c4523b4430938f67d8444cb52ce20a" +
  "2bddf27e5e5b8be3a3a00a915632d1f3bfd30fa5"
);

// ADI end_data shares its first 628 bytes (spim + response_key) with request_data[320:948].
const adiParamEndDataTail = h("87fd495171c65b9a871ee16561d68bb832fd8fd54681b8b0af03436181dafc13");
export const adiParamEndData = concat(adiParamRequestData.subarray(320, 948), adiParamEndDataTail);

export const adiProvSeedWorkingBase = h(
  "d2d17cdc807700a85456593d31219ee5199ed1bb1ca1e615dc4c00d9889cfc9d1abad564c439bbfa00a133acf9fdc521a2808d9adcd603e1c66d8c02f2a7e5b6"
);
export const adiProvMixerWorkingBase = h(
  "c9e816954d702c67b80728695e1ceceb6220e3161094ba04cab40039adedbb2ce81aeafde157416800ed8d826b843069de7d31fa4b1325c54d177ad2975c81dc"
);

export const sapKeyMaterialMask = h("cf983b55b7be6f56360952d45a9c35a5");
export const sapAESSBox = SBOX.slice();
export const sapAESInvSBox = INV_SBOX.slice();

function buildSapDecoderConstants(keyMaterialMask: Uint8Array): Uint8Array {
  const headerRepeat = h("0ccf73dd2564d2e42b2eac989e831bff");
  const wordBias = h("db150d4d");
  const linearColumn = h("86fae76d0b9ed2af");
  const roundConstants = [
    "32d22418", "3b68509a", "05a458a3", "c6d5e4fc",
    "5729cecb", "a31838ce", "a746b9ec", "1694563b",
  ].map(h);
  const pairMaskBase = h("5819dc7c7f4cc68fa637cb82603698a3");
  const pairMaskRowXors = h(
    "002b6b3ef7103b4d593d4a34aa64af5cafc78b111699fe1201eafa68e5c01b7a310ea32969d91375" +
    "267da7538df3f267aadc52df8d4b0fe4e578e6f926c55ad07bee4169b8eb00c313dda8747b56bcea" +
    "9a9236306c3778bd31a49e8704bc6c230583ff1f27fac9ec5810192512e23b481af1a707734520a5" +
    "651b77ce39b702c86421a4ab592aca40727ff3c00586bf46"
  );
  const parts: Uint8Array[] = [keyMaterialMask, headerRepeat, headerRepeat, wordBias];
  const roundColumns = new Uint8Array(64);
  for (let i = 0; i < 8; i++) roundColumns.set(linearColumn, i * 8);
  for (const constant of roundConstants) {
    parts.push(roundColumns, constant);
  }
  for (const rowXor of pairMaskRowXors) {
    const row = new Uint8Array(16);
    for (let i = 0; i < 16; i++) row[i] = pairMaskBase[i]! ^ rowXor;
    parts.push(row);
  }
  return concat(...parts);
}

export const sapDecoderConstants = buildSapDecoderConstants(sapKeyMaterialMask);
export const sapPayloadPadding = h("72c4300a3ee81cae1a8cf8");
export const sapProfilePattern = h("abcdef");
export const sapMacPairs = h("04000b0e");
export const sapMacRows = h("01000203");
export const sapMacRcon = h("0001020408102040801b36");
export const sapMacDivisors = h("071b2f4d091d314f05192d4b");
export const sapMacWidths = h("03030501");
export const sapPairPermutation = h("0106030800040b0e020d09050a0f0c07");
