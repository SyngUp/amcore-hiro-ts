// @ts-nocheck
// Classic media seed expander kernel + static tables, from Hiro@e3e24da classic_seed_expand.py.
import { fromHex } from "../util/bytes.js";

const _M32 = 0xffffffff;
const _M16 = 0xffff;
const _INV_A7 = 0x17;

function pdiv(a: number, b: number): number { return Math.floor(a / b); }
function pmod(a: number, b: number): number { return ((a % b) + b) % b; }
function pshl(a: number, b: number): number { return a * 2 ** b; }
function pshr(a: number, b: number): number { return Math.floor(a / 2 ** b); }
function _rotl32(value: number, shift: number): number {
  shift &= 31;
  return (((value << shift) | (value >>> ((32 - shift) & 31))) >>> 0);
}
function _rotr32(value: number, shift: number): number {
  shift &= 31;
  return (((value >>> shift) | (value << ((32 - shift) & 31))) >>> 0);
}

export const _RSI16 = fromHex(
  "45197e322a912e5429bd1d38cad4c4a9"
);
export const _C_TAIL = fromHex(
  "fd1236f09bff2529d0a28ab06e7af53e"
);
export const _K_WRAP = fromHex(
  "27054d79ae15323e73132a677f8e5129"
);
export const _P0_BASE = fromHex(
  "eb816cabf3e86db3e2f519a2f38964b3ec756dacea6a86aae39964a335de6575ba0af67aeba13cab993265d9c24cb082fb91" +
  "3cbbc2777d82b2759972039934c3f8417d38baa8447af36934b389a27549caec708afb714cbb141d75d4d2a23e92cb614c8b" +
  "8d764d4dc2da7682d36944938f944d4fcacb678ac379448335de4575"
);
export const _T_980 = fromHex(
  "4471c7df05ed13519f0fbeeb9b661b672bcfe9b893ddaef05d768fc127c97ee1c03e8d0cafb915bb0b4a06245bea20c33392" +
  "6948a1b17fd02997d58622b0a25f7cec7a18bafec52596214c5423fd04f74d6f505660344601ca8b72bd773830dcd7b7e719" +
  "f453cc6c1db62fa602eecedb0da5fc581fd1166428b3abc8d387c22d3214e85e553f7d4ffb6e8145686d949d8eb4982a61a8" +
  "b52cbc9c6b1c37e5a9d9de74e28ca3627b47a7f50e1e2e5a9ed41aef8803da89909a75fa5912bfc69542112678d2f25cac84" +
  "b2f182e443910acd85e052ff3580e609a48ad6c43daa4b3608f9706599730757493ae3103c41a063396acbd8003b40f631f3" +
  "ad174ef87983"
);
export const _T_40A90 = fromHex(
  "122cdb56bf3875600fb84b9830ad8de34208f897f077ceeeae0d7ddf252070ed1d86ccd23a503b824935dc63807a59172e1c" +
  "d364a54389f2fd51e1310ea06ffc782d189440b3d8452b5d0527092484b1ca9a6ef30255cff79b818a32c5742ac176f48c68" +
  "cba44c5ab2dd1a87a6fb62e92214889f0b0385d7d15fc2e8a28b926736fe5c1ec848651341abe0f1a1e566d5c9c75b57af11" +
  "c33dea610ad9999ca3ba26de07b95e3e714d4ae41b00346928471fb610b08fbdf615be79bbff7eb5b78e334ed4a944537301" +
  "2f3f2152f99e23bc543793834fa7c09d7febd0e66cc4cd0cdad695e704f591fa6a6b966d197caa72b429c6e23c06169046ac" +
  "587bef39eca8"
);
export const _T_770 = fromHex(
  "eb9fb4ef89abe3263ef9ccdbb99dddf3863713a26997e25a3d92fbf772de59659ad62528ec216dee79cb81733307d91b246c" +
  "8ab11cd12b5c1fce9582341766c7714698834a8ce69e0e5b506bbf763ba00a312c7bb20fedd394b3a615ac0199529003e5fd" +
  "6862427a417f6493560b3ffebbe1b878048e70bdb736b6541dd7dabcc69167396a40e753aef67712512fc81196b5437c4ba3" +
  "2220f51902742d55ead8f4c3d2cdc49c45a97dbefce8e98ba710c94d584f3a300cff88a43c7e639b873208c1badff0c0854c" +
  "2ea544c25f5d2738d000dcb0cff1ad610623a8fa8f4780e48448d5f875a1e02a6e144eaac5495e0d1a6035ca096fd41eaf05" +
  "2957188df216"
);
export const _T_1160 = fromHex(
  "82c10a02a344f6286e61cbb23351c21f7d568f775276907e1341dd68a14b00bc0f30a2e81474789d8332a722b05fb80872ad" +
  "a5e9477ba9069e8a9817191c8bf5ee953cc650f7fc6d4555402dce3fcd1a39cf04fe0c7966c3cc2b154c5c3df8de07d9595b" +
  "d4e7f9e0edf24da8af3e5712d36f42d6ef26d22f970e0523485ee1297cbd730999164eaa2c3b87ea384f60ebec8c7084a069" +
  "810dba37bb643a5ddfac9b75b453c4364a858d93f36bfa92c71167f11e105494f0012186d7fbdb9603ca586235e5258ec90b" +
  "dac8b6b92aff6cf42e63e6b171c0315ae2b3a624ae4320e3ab9f80fdbebf1d34d57a657fd16a279149b7d89a1b46dc9cb5a4" +
  "c5e418d08889"
);
export const _T_98F10 = fromHex(
  "807b0c201e14fc6e6cbd8e2b7467b592c0f2fe2a4a42f855c448d4a0d07156ae221045a5f45dcfcb7c1dc716baea247a349f" +
  "38de63d9fab3ed3adbccd3e78699522c5ca470dd5fe8f600e329a6945947b76afb4e286f9cf3b06db96ba88d96849d0bec73" +
  "0a57bfb8b462820e7d31abff8753f04cd1b1bbc12f401fc504ca3d3eafa9e67fad23ce915e185078368926d21be944779751" +
  "d7394bee61dcd6f9330327c8493ceb132d098bd59b75214d79b29e4f06f7e1cdc646b62e7e8a15e5c3f18330051a8f0d3f41" +
  "253b938869be351caa68a207bc76da43aca1e48c649532819a1285585465721998665a0fd8e2c9dfe0c237fd9011eff5025b" +
  "01a360a71708"
);
export const _T_CC8F0 = fromHex(
  "1e4c5d99b7c058c465c22d7eba021a2a10b55919531cec5efe6866c60522f8c7f22ed27262a2aaa97b9b4e0e5f523b42a461" +
  "0845d780bb37822688e6f3356bf56ded69af14234d29db8f013a94344f9dc8dc0421eb17a079eaa3be609f1f4ac332768d00" +
  "393d4787f65777c591d4816ab4ca92bc78cb2bf99ee2b249360c7131ceb946a87598541d7d1667e8ff6f0badcdf055bda103" +
  "a73fb3075c12aca6903ccc442ceeda13b6ddd54b649584fc403043d04815ae115a6c737fd883c9f4d6efe08bfd9a18e970e7" +
  "d17ae47438b820d9f7e124978ee327d31b967c9c41c18906b00ab1cfdeabfb6e6385500d28df5ba551fa3325f12f09863e93" +
  "0f8c8ae5bf56"
);
export const _T_44240 = fromHex(
  "9d7baec022c28eb438bc1135f52862b290d2ca1286963e60fa66d9cdeeb18b4dbed636bf5448c5f8755d99a3a9d1c1adc31b" +
  "cf230a7af9de2485f3b90e1955b38717723165f4e50743eb0df6bdcbcc5e0c49ac1678f2e3abaa13469c3c269fb6b04182e2" +
  "087d05844745d39452a76e2d10a6e99a40535f8c763aec5b2e3020974bb82a7101c414731cd7d0f021ed1abb6329e1dc58f1" +
  "e627eafd066b344e4aff038a9b001d6f8318df2ba0817c88a59e0fc9a8a2337761745a3237fe93e41f44a4a12551098970da" +
  "e76c4cb55c2f02423d397ff7e86dd58dce59d40b1e561550ddef958ffbe0922caf79bafc6480d8c77edb6a696768c83f4f98" +
  "04c6573bb791"
);
export const _T_B64A0 = fromHex(
  "78d70d40f5e9674b15353d51c741c4c600a52575c1593b89d9e4ceb1ead2a2ef65b6ad243fb906100a11a486cb531f7f12dd" +
  "7619e5dffafd8db2a03e3a4d6f2e38f6daffbe0bf45b022bbdb0a8904c60431699fe91b318a182e89fd49d72969a016caf14" +
  "4e28b7e73620db1ac95585626b931c225204e28a641dfc9cbc0546f277ee304fc58cd55c2f4a2cd6c361aeec806a8f7bb429" +
  "7e5083c09868dc0c2a8bc85723568ed8ca8833c2def1792d0eb8970fd1cdb5e008f9585de3ac6d39bf94eb7d21aa13e18466" +
  "ba7c7445bb73a77131e6d0a3176995fb8770449ecf7a9b371b423c3203923454811e6307f7ab5f262709d348f3a6cc49eda9" +
  "5af05e6e47f8"
);
export const _T0 = fromHex(
  "0987eca3b977dc68ca99029c8508de52aad6892e7ffba064da7cc2959a4f307b929326ce8bdbb31542f6705bdd6ea510c96d" +
  "29c8390d9e540e7d94feb7c0f3605775344098d1d572e53fa61c65d237206a1b3388550080cded1953173d6962488e81f901" +
  "cf4b71e2d8077a8f13e4d0fdb8145e5d2a7847e81ea9903bbb06510c59ae86eb5cf57e73a2fa6f239b1fc7d4a466adccc5bf" +
  "6738f22f91bef4abe3b15861f1af279dea50dfb5364d184546cb221663f7c30b126bacba43f80feeb6748483b4b244fc2405" +
  "4a5a82d7d3e62b4c793103ef35a1493e1ab09f5f2104c1f011d98d96ff3a76250ae7bce91d2c418ce1563c8ac4a86cbd97e0" +
  "2832c6a72d4e"
);
export const _T1 = fromHex(
  "d5a15f498ac560cbbff97d91fec62493942a36756d5b611d52e1fcc2c1aa8f254169de426cc4babb673a3ead7316e6cc8210" +
  "68457ccdd45a0ed3b2f283d040f6eb17f4f5dae266e3db9d9aca063f02281f3172dceeff89bd7eb7128897a090113250fd9b" +
  "2215808e46c8a9219eb8d6005119e805f134ac86430f032eb3c38c870a2308584d1471efc7983ba8a509f32d3920480bbcb9" +
  "4ca644be1c334a388b56a3e7ecc9b0d2d101fb74f7cf27536f92df138d2f702cfa7ba40454e9af4f7f996e0d7a59075d5c30" +
  "1b18ce3776e577c062f8b6b1ab63d796356a3c1eb4a7edb526e085791a652995813d4edd6b9f6447a2e49cea2b5eae4b840c" +
  "78d9d8f05755"
);
export const _T2 = fromHex(
  "46646862c19cb6b44c4a8c0643d6880797eb5ca752320093f4d578b1607c11b81cc455bfec9a94b20ad74d6f7950ceaee959" +
  "e8e2ab3a206ac97a3e858116fe08f217fd044738953154ddf749f8ff42e1b3d8f93919a6ba15bc1e5672c32b803c3fd15bc8" +
  "e70f92c79109188735dacf7ec2402f14d0ea7b6665211a3b710369753674982501d2b5fbf3a02dc602b9d49d7dcd6d824505" +
  "0ddca9443722eedfccbb245f0caf77e351e41d2ebe5da81fe66ed38a7fd9ca34635e8458a4de895ab74b262796efa14f76f0" +
  "c5a3a2122a8f9e90992c578d9f0b8b41db13108ec03d61e5e0f128a54e1b86f630edbdb06bfacbadf5aa48298370679b23fc" +
  "ac73536c330e"
);
export const _T3 = fromHex(
  "206a58a03445e2ad4ed3af3844b15a0a8fdf76424099236d03c56fe1642ad984809c16bf79ed24f65604a8c8192d0083c670" +
  "c1c2cf4a75fc90bb0cb3dab51813b6ae662f7ec493951792f9a1e46b09a326e05c3eba2e02cb01b4416c714d35e512732b9a" +
  "faa7d00ecc8b77882149323a4bb92829975fd674517c37153f7a4f1d9da678855bdbcde8b0c3698c1c070ba4916e399bf133" +
  "4c52628e1e1bc9a5f85d9fecde6008f5caa982b861e6ee94d2d78ab7fb653b43e706463c11ac2c556327ab59ce3614d19ef4" +
  "4857d58df325dde9f09868d4eaa222c70f7ff2aa6754bcd889867d7b53fd47bef75030e3810dfedcebef961abd3d8731c072" +
  "ff05b2105e1f"
);
export const _CT_MASK = fromHex(
  "507ecb24507ecb24507ecb24507ecb24"
);
export const _D0 = fromHex(
  "15705e204872068a9d0152f53626f260021c4456c796d640b7673c683219cf34a60c05079cff4b2ddda53fc9f0caf4852564" +
  "c033659f4f7e7184379ec6abc3b25386a22c6aecd980b17dc5a7d403972992bde5faa9b349eaacba8c76e355a4871bdcb4df" +
  "5f12f9e75a6e389b0ae64c8d5c1e221081ceaf88ae43d189c4a82439d263182850bc7fbbf1d04e51fc0ffd46c12709c86c23" +
  "35778b3eccb0a12aad904d411f6983a078eddbc26db962573b8fb866bfd80bcdd3fb7461947a007c04992fda6b5d584a982e" +
  "82e81495ee11aa1a7b6f3d752130e40efeb69a7354de0d17e23a1d42e0f35b8eeb13cbd5a393591679474531f8ef2be908f6" +
  "f7beb5e1d791"
);
export const _D1 = fromHex(
  "1295c83a48fce2b91b3dbd668eb4966333b60320cea39f6be6908b56d06c28f0f11c4fe783045d92cd6116a1721db106d2de" +
  "7fa567764dc11a0ec78251e3ec65372b210c4a5f08d4fa442d94bccf35d7a6143219c5f52cc481ebd3a0f75b3b934eea0f78" +
  "398a69f84b25777dc9d5bb297cbee9f3131747f46e42e89d4c23fbff07d1857e7187ee62d8ab3184dae549f2df9e15fe26c6" +
  "cb50b78679435cefa724530518a2bf01302e75a91eb28cdd026f3410aa0b590d00b5acad6497542afd22604655741fb3ed9a" +
  "cc406aa4b04536af737af611093e8041a8e19be46d7b91d9c0c39888f968e0b8dbca27c2899c0a3f2fae52d63c5abadc708f" +
  "8d58575e9938"
);
export const _D2 = fromHex(
  "003691bb642170f4e6831c1a9fdd26e86eedf001ad196b7c0a574681b0c4d354b333051f3e79037a55156196f82b9e78d98f" +
  "3ca9230cb188d43489d00dde3810eb95318718c611167dfbaea62e86e4a47e935e996f40e3a29a6614f12f52f5ce539cd502" +
  "e7bfec2a5b209b4f71606a4763e1bda0c58b76aa25e2ee85515984ff32cbdfa51eccf222c70bef4830d12807975ddba317da" +
  "92e9423bf9f34190cd7268e537dc6dc34caf7f0f6c445c5a49fd77a14a981dac13121be08dcafea843f6eac009be65c1357b" +
  "625fd282803f2d5004d8274d8e8c73fc3974f7b94bb8bac806d73d9d29ab243a6758b7c9564e2cb694c28ab5d608b4fa45bc" +
  "0eb269cf75a7"
);
export const _D3 = fromHex(
  "969926bea09810914ee562dcc206a3455c79ca28b42f41abbb0b0d3ed29b4257c06e03d415f2fe7f6727a5390776cc11db22" +
  "652e1338360f972abca9f6f0df29bdd96b511f05b356609aee3ce78c3dd85a64c8580e30f7ff6f33858334cea8acc76ae370" +
  "ea4a694424715b432b1de9b68aeda1939ea67b5daff48d726c54eb484b7e0135de553174b7ecae94203f781e043ae6d35f17" +
  "16c18f7c02404d4cb2c31bd582facde863fc4721cf5046521a23499d86b5c52cf1d1199f5395ba7ae2f3778761c632b88489" +
  "ef6daae08ecb3725fdb080fb3b12815e180ac9887d1cc4f9080c8bf875dad79c14dd90bf09e1e46800b9ada4b1f5732dd659" +
  "a2a7924f66d0"
);
export const _D8 = fromHex(
  "5c391769013b4fc3d4481bbc7f6fbb294b550d1f8edf9f09fe2e75217b50867def454c4ed5b6026494ec7680b983bdcc6c2d" +
  "897a2cd6063738cd7ed78fe28afb1acfeb6523a590c9f8348cee9d4ade60dbf4acb3e0fa00a3e5f3c53faa1cedce5295fd96" +
  "165bb0ae132771d243af05c415576b59c887e6c1e70a98c08de16d709b2a516119f536f2b8990718b546b40f886e4081256a" +
  "7c3ec27785f9e863e4d904085620cae931a4928b24f02b1e72c6f12ff69142849ab23d28dd3349354dd0669322141103d167" +
  "cba15ddca758e3533226743c6879ad47b7ffd33a1d97445eab73540ba9ba12c7a25a829ceada105f300e0c78b1a662a041bf" +
  "bef7fca89ed8"
);
export const _D_XOR = fromHex(
  "0000000000a08db1008ccde60a0000e5"
);

const _S8_TAIL = _RSI16.map((v, i) => v ^ _C_TAIL[i]! ^ 0x4a);
const _T_BASE = [_T0, _T1, _T2, _T3] as const;
const _D_MAP = [_D0, _D1, _D2, _D3, _D0, _D1, _D2, _D3, _D8, _D1, _D2, _D3, _D8, _D1, _D2, _D3] as const;
export const _D_TAB = _D_MAP.map((d, i) => d.map((b) => b ^ _D_XOR[i]!));
export { _M32, _M16, _INV_A7, _S8_TAIL, _T_BASE };

export function deriveKey16Kernel(u_in16: Uint8Array, key60: Uint8Array, tag_a: number, tag_b: number): Uint8Array {
  let _: any;
  let a_idx: any;
  let a_r: any;
  let al: any;
  let al_c: any;
  let ax: any;
  let ax_1: any;
  let ax_50: any;
  let ax_c: any;
  let ax_d: any;
  let ax_k: any;
  let ax_t: any;
  let ax_t2: any;
  let ax_v: any;
  let b0: any;
  let b1: any;
  let b2: any;
  let b3: any;
  let b_a: any;
  let b_c: any;
  let b_p1: any;
  let b_p2: any;
  let b_p4: any;
  let b_t116: any;
  let b_t980: any;
  let b_t98f: any;
  let b_u1: any;
  let b_u2: any;
  let bp: any;
  let bu: any;
  let bx: any;
  let bx_50: any;
  let bx_r: any;
  let c: any;
  let c1: any;
  let c2: any;
  let c_b: any;
  let c_prev: any;
  let c_r: any;
  let c_tmp: any;
  let cl: any;
  let col: any;
  let cur_c: any;
  let cur_r: any;
  let cx: any;
  let cx_2: any;
  let cx_50: any;
  let cx_cmp: any;
  let cx_d: any;
  let cx_di: any;
  let cx_r: any;
  let d_sq: any;
  let di: any;
  let di_new: any;
  let di_next: any;
  let di_t: any;
  let di_u: any;
  let di_x: any;
  let dil: any;
  let dl: any;
  let dl_k: any;
  let dx: any;
  let dx_cmp: any;
  let eax: any;
  let eax_2: any;
  let eax_mod: any;
  let eax_n: any;
  let ecx_98: any;
  let ecx_p1: any;
  let ecx_s: any;
  let ecx_u2: any;
  let edi: any;
  let edi_2: any;
  let edi_3: any;
  let edi_50: any;
  let edi_98: any;
  let edi_cm: any;
  let edi_k: any;
  let edi_u: any;
  let edx: any;
  let edx_c: any;
  let edx_k: any;
  let edx_m50: any;
  let edx_outer: any;
  let edx_p2: any;
  let edx_u1: any;
  let esi_c1: any;
  let esi_s: any;
  let i: any;
  let it: any;
  let k16: any;
  let k_idx: any;
  let m16: any;
  let m32: any;
  let m5: any;
  let m50: any;
  let m50_new: any;
  let m50_next: any;
  let m50_u: any;
  let m_38: any;
  let m_40: any;
  let m_58: any;
  let m_60: any;
  let m_68: any;
  let m_80: any;
  let m_88: any;
  let m_98: any;
  let m_a0: any;
  let m_b0: any;
  let mat: any;
  let net_rot: any;
  let new_c: any;
  let old_c: any;
  let p0: any;
  let p1: any;
  let p128: any;
  let p128_raw: any;
  let p2: any;
  let plain128: any;
  let prev_raw: any;
  let r: any;
  let r1: any;
  let r10_50m: any;
  let r10_t: any;
  let r10_v: any;
  let r10d: any;
  let r11: any;
  let r11_m: any;
  let r11_n: any;
  let r11_new: any;
  let r11_t: any;
  let r11_val: any;
  let r11_w: any;
  let r12: any;
  let r12_0: any;
  let r12_50: any;
  let r12_68: any;
  let r12_k: any;
  let r12_r: any;
  let r12_t: any;
  let r12_val: any;
  let r13: any;
  let r13_di: any;
  let r13_flag: any;
  let r13_n: any;
  let r13_x: any;
  let r14_n: any;
  let r14_nm: any;
  let r15: any;
  let r15_flag: any;
  let r15_loop: any;
  let r15_s: any;
  let r15d: any;
  let r2: any;
  let r8: any;
  let r8_0: any;
  let r8_flag: any;
  let r8_n: any;
  let r8_new: any;
  let r8_t1: any;
  let r8_u: any;
  let r8_v: any;
  let r9: any;
  let r9_50: any;
  let r9_new: any;
  let r9_next: any;
  let r9d: any;
  let r_row: any;
  let raw_p: any;
  let rcx_outer: any;
  let rdi_90: any;
  let rot_val: any;
  let row: any;
  let rsi_s7: any;
  let s: any;
  let si_50: any;
  let si_50m: any;
  let si_d: any;
  let si_t3: any;
  let sil: any;
  let src_c: any;
  let src_r: any;
  let t1: any;
  let t116: any;
  let t2: any;
  let t3: any;
  let t40a: any;
  let t442: any;
  let t770: any;
  let t980: any;
  let t98f: any;
  let t_44: any;
  let t_770: any;
  let t_b1: any;
  let t_b2: any;
  let t_b4: any;
  let t_b6: any;
  let t_b6_2: any;
  let t_cc: any;
  let t_final: any;
  let t_in: any;
  let tb64: any;
  let tcc8: any;
  let tmp_r11: any;
  let tmp_r9: any;
  let u2: any;
  let v0: any;
  let v1: any;
  let v2: any;
  let v3: any;
  let v_cur: any;
  let v_nxt: any;
  let x: any;
  m32 = _M32;
  m16 = _M16;
  t980 = _T_980;
  t40a = _T_40A90;
  t770 = _T_770;
  t116 = _T_1160;
  t98f = _T_98F10;
  tcc8 = _T_CC8F0;
  t442 = _T_44240;
  tb64 = _T_B64A0;
  p0 = _P0_BASE;
  plain128 = new Uint8Array(128);
  for (i = 0; i < 128; i++) {
    x = p0[i];
    if ((pmod(i, 3) === 2)) {
      x = (((x - 47) & 255) >>> 0);
    }
    if ((pmod(i, 4) === 1)) {
      x = ((x ^ ((pshr(tag_b, pshr(i, 2)) & 255) >>> 0)) >>> 0);
    }
    if ((pmod(i, 3) === 1)) {
      x = ((x ^ ((pshr(tag_a, pshr(i, 2)) & 255) >>> 0)) >>> 0);
    }
    if ((pmod(i, 3) === 2)) {
      x = (((x + 47) & 255) >>> 0);
    }
    plain128[i] = ((x ^ key60[pmod(i, 60)]) >>> 0);
  }
  p128 = new Uint8Array(plain128);
  p128_raw = Uint8Array.from(p128, (b) => (((_INV_A7 * (((b - 18) & 255) >>> 0)) & 255) >>> 0));
  k16 = Uint8Array.from({length: Math.max(0, Math.ceil((16 - 0) / 1))}, (__i, i) => ((((t980[u_in16[i]] ^ t40a[p128[i]]) >>> 0) ^ 32) >>> 0));
  r11 = 52912;
  m50 = 44003;
  di = 41668;
  r9 = 54815;
  mat = Array.from({length: Math.max(0, Math.ceil((20 - 0) / 1))}, (__i, _) => new Array(19).fill(0));
  for (c = 0; c < 19; c++) {
    c_prev = pmod((c - 1), 19);
    for (r = 0; r < 20; r++) {
      di_u = ((((di ^ 21346) >>> 0) & m16) >>> 0);
      b0 = u_in16[((((((di_u ^ 7) >>> 0) + (2 * di_u)) + 9) & 15) >>> 0)];
      b1 = u_in16[(((r11 + 4) & 15) >>> 0)];
      b2 = p128[(((r9 + 5) & 127) >>> 0)];
      b3 = p128[((((m50 & 127) >>> 0) ^ 20) >>> 0)];
      s = ((((((b0 | pshl(b2, 8)) >>> 0) | pshl(b1, 16)) >>> 0) | pshl(b3, 24)) >>> 0);
      if (((r > 1) && (c > 1))) {
        prev_raw = ((mat[pmod((r - 1), 20)][c_prev] ^ 1230705266) >>> 0);
        s = ((((s + _rotl32(prev_raw, 17)) + 238020057) & m32) >>> 0);
      }
      mat[r][c] = ((s ^ 1230705266) >>> 0);
      a_idx = ((((m50 ^ 35182) >>> 0) & m16) >>> 0);
      b_a = u_in16[((((((a_idx ^ 11) >>> 0) + (2 * ((a_idx & 3) >>> 0))) + 5) & 15) >>> 0)];
      b_c = p128[(((r11 + 115) & 127) >>> 0)];
      r9 = (((((r9 + (3072 * s)) + (38361 * b_a)) + 61844) & m16) >>> 0);
      r11 = (((r11 + 9055) & m16) >>> 0);
      m50 = ((((m50 ^ 61946) >>> 0) & m16) >>> 0);
      di = (((((((di_u + (23702 * s)) + (23940 * b_c)) + 59604) & m16) >>> 0) ^ 21346) >>> 0);
    }
  }
  for (col = 0; col < 19; col++) {
    rcx_outer = (29325 + col);
    edx_outer = (((rcx_outer + 2699934098) & m32) >>> 0);
    for (row = 0; row < 20; row++) {
      r15_loop = (19454 + row);
      m_40 = r9;
      di_x = ((((di ^ 21346) >>> 0) & m16) >>> 0);
      src_r = pmod(((((row ^ di_x) >>> 0) & m16) >>> 0), 20);
      r12 = ((r9 & m16) >>> 0);
      src_c = pmod((((((r12 + ((r12 < 9723) ? 65536 : 0)) + edx_outer) + 1594994150) & m32) >>> 0), 19);
      rot_val = _rotr32(((mat[src_r][src_c] ^ 1230705266) >>> 0), 17);
      net_rot = (((969044918 - rot_val) & m32) >>> 0);
      r11_w = ((r11 & m16) >>> 0);
      r15_flag = ((r11_w < 19436) ? 65536 : 0);
      b_t980 = t980[u_in16[(((r11_w + 4) & 15) >>> 0)]];
      eax_n = (((((((mat[row][col] ^ 1230705266) >>> 0) + ((b_t980 ^ 3800565963) >>> 0)) - (2 * ((((b_t980 ^ 66) >>> 0) & 86) >>> 0))) + net_rot) & m32) >>> 0);
      r11_val = (((eax_n + 489928009) & m32) >>> 0);
      r13 = ((r11_val ^ 1230705266) >>> 0);
      mat[row][col] = r13;
      r8 = r11;
      b_u1 = u_in16[(((r12 + 1594994149) & 15) >>> 0)];
      edx_u1 = (((((b_u1 ^ 4273978743) >>> 0) + (2 * ((b_u1 & 119) >>> 0))) & m32) >>> 0);
      si_50 = ((((m50 ^ 30868) >>> 0) & m16) >>> 0);
      r12_50 = ((((si_50 ^ 3667164983) >>> 0) & m32) >>> 0);
      r10_50m = ((si_50 & 32567) >>> 0);
      b_u2 = t770[u_in16[((((r12_50 + (2 * r10_50m)) + 9) & 15) >>> 0)]];
      ecx_u2 = (((((b_u2 ^ 1994386806) >>> 0) + (2 * ((((b_u2 ^ 8) >>> 0) & 60) >>> 0))) & m32) >>> 0);
      ecx_s = (((((((12253 * ecx_u2) + (9814 * edx_u1)) + (((127920 * r11_val) & 4032) >>> 0)) + (((63960 * r11_val) ^ 34790) >>> 0)) + 22356) & m32) >>> 0);
      esi_s = ((((((ecx_s ^ 27631) >>> 0) + di_x) + (2 * ((ecx_s & 4294962159) >>> 0))) & m32) >>> 0);
      di = (((((esi_s + 4418) & m16) >>> 0) ^ 21346) >>> 0);
      cx_di = ((((di ^ 21346) >>> 0) & m16) >>> 0);
      m_98 = ((cx_di & 43863) >>> 0);
      m_58 = ((((cx_di ^ 533441367) >>> 0) & m32) >>> 0);
      b_p1 = p128[((((m_58 + (2 * m_98)) + 41) & 127) >>> 0)];
      ecx_p1 = (((((b_p1 ^ 2045984253) >>> 0) + (2 * ((b_p1 & 4294967293) >>> 0))) & m32) >>> 0);
      b_p2 = t116[p128[((((r12_50 + (2 * r10_50m)) + 73) & 127) >>> 0)]];
      edx_p2 = (((((b_p2 ^ 46840) >>> 0) + (2 * ((((b_p2 ^ 6) >>> 0) & 4294967278) >>> 0))) & m32) >>> 0);
      r14_n = (((((((49259 * edx_p2) + (50822 * ecx_p1)) + (((20082 * r11_val) & 40860) >>> 0)) + (((10041 * r11_val) ^ 53198) >>> 0)) + 6730) & m32) >>> 0);
      r11_n = (((((r14_n ^ 32127) >>> 0) + m_40) & m32) >>> 0);
      t_in = ((((r11_w + r15_flag) + 51788052) & m32) >>> 0);
      b_t116 = t116[((((((((t_in & 255) >>> 0) - (((2 * t_in) & 366) >>> 0)) + 1300104375) ^ 1300104375) >>> 0) & 255) >>> 0)];
      r8 = ((((((r8 - r15_loop) + ((((b_t116 ^ 4294951431) >>> 0) & m32) >>> 0)) - (((2 * ((b_t116 ^ 6) >>> 0)) & 4294967260) >>> 0)) + 4294948486) & m16) >>> 0);
      b_t98f = t98f[((((r12_50 + (2 * r10_50m)) + 201) & 255) >>> 0)];
      edi_98 = ((((((b_t98f ^ 31255) >>> 0) + rcx_outer) + (2 * ((((b_t98f ^ 96) >>> 0) & 115) >>> 0))) & m32) >>> 0);
      ecx_98 = (((((((edi_98 + 4294963136) - ((((2 * edi_98) + 4294926882) & 4294939682) >>> 0)) + 2914) ^ m50) >>> 0) & m32) >>> 0);
      m50 = ((((ecx_98 ^ 18961) >>> 0) & m16) >>> 0);
      cx_cmp = ((((ecx_98 ^ 12933) >>> 0) & m16) >>> 0);
      r14_nm = ((r14_n & 4294966655) >>> 0);
      dx_cmp = ((((r11_n + (2 * r14_nm)) + 10304) & m16) >>> 0);
      if ((dx_cmp >= cx_cmp)) {
        k_idx = ((((m_58 + (2 * m_98)) + 9) & 15) >>> 0);
        c_b = ((((r13 & 255) >>> 0) ^ 148) >>> 0);
        c_b = ((((((c_b - (((2 * c_b) & 4294967282) >>> 0)) + 14073) ^ 5343) >>> 0) & m32) >>> 0);
        c_b = ((((((c_b - (((2 * c_b) & 17080) >>> 0)) + 152991068) ^ 152983452) >>> 0) & 255) >>> 0);
        k16[k_idx] = (((k16[k_idx] + ((tcc8[c_b] ^ 22) >>> 0)) & 255) >>> 0);
      }
      r9 = ((((r11_n + (2 * r14_nm)) + 20027) & m16) >>> 0);
      r11 = r8;
    }
  }
  for (it = 0; it < 98; it++) {
    r12 = (15225 + it);
    b_p1 = p128[(((r11 + 20) & 127) >>> 0)];
    r8 = ((((m50 ^ 30868) >>> 0) & m16) >>> 0);
    r10d = (((((r8 ^ 1266661351) >>> 0) + (2 * ((r8 & 47079) >>> 0))) & m32) >>> 0);
    r15d = (((r10d + 25) & m32) >>> 0);
    dl = ((b_p1 ^ t442[p128[((r15d & 127) >>> 0)]]) >>> 0);
    dl = (((((((((((2 * dl) & 122) >>> 0) ^ 237) >>> 0) + ((dl ^ 9) >>> 0)) + 62) ^ 61) >>> 0) & 255) >>> 0);
    di = ((((di ^ ((((dl - (((2 * dl) & 116) >>> 0)) + 15930) & m32) >>> 0)) >>> 0) & m32) >>> 0);
    m_b0 = di;
    b_u1 = u_in16[((((di & 15) >>> 0) ^ 8) >>> 0)];
    t_b6 = tb64[u_in16[(((r9 + 5) & 15) >>> 0)]];
    edx = (((((((b_u1 ^ 6134) >>> 0) + (2 * ((b_u1 & 246) >>> 0))) + ((t_b6 ^ 20635) >>> 0)) - (2 * ((((t_b6 ^ 27) >>> 0) & 95) >>> 0))) & m32) >>> 0);
    edx = (((((edx + 4294940522) - ((((2 * edx) + 4294913748) & 4294959506) >>> 0)) + 28873) & m32) >>> 0);
    r9d = (((((r9 + 4294957573) ^ edx) >>> 0) & m32) >>> 0);
    edx = ((((r9d ^ 28873) >>> 0) & m32) >>> 0);
    edi = ((((edx - (2 * ((((r9d & 2) >>> 0) ^ ((edx & 24191) >>> 0)) >>> 0))) + 24189) & m32) >>> 0);
    m_40 = edi;
    t_770 = t770[((((((((r15d & 255) >>> 0) - ((((2 * r10d) + 50) & 402) >>> 0)) + 1535064265) ^ 1535064265) >>> 0) & 255) >>> 0)];
    d_sq = (((it * it) & m32) >>> 0);
    edx = ((((((((d_sq ^ 28671) >>> 0) + r11) + (2 * ((d_sq & 4294963199) >>> 0))) + ((t_770 ^ 4294966564) >>> 0)) + (2 * ((((t_770 ^ 74) >>> 0) & 110) >>> 0))) & m32) >>> 0);
    r15_s = ((((edx - ((((2 * edx) + 4294937936) & 4294963736) >>> 0)) + 4294950836) & m32) >>> 0);
    ax = (((((((((r12 + 135) & 255) >>> 0) - ((((2 * r12) + 270) & 440) >>> 0)) + 15580) ^ 15580) >>> 0) & m16) >>> 0);
    t_44 = t442[((ax & 255) >>> 0)];
    eax = ((((((t_44 ^ 4294943291) >>> 0) + r8) - (((2 * ((t_44 ^ 9) >>> 0)) & 4294967194) >>> 0)) & m32) >>> 0);
    r8_n = (((((eax + 24014) - ((((2 * eax) + 48028) & 4294952344) >>> 0)) + 25292) & m32) >>> 0);
    r8_u = ((((r8_n ^ 25292) >>> 0) & m16) >>> 0);
    r12_r = ((((r8_u ^ 4261367791) >>> 0) & m32) >>> 0);
    a_r = ((r8_u & 20463) >>> 0);
    row = pmod(((((r12_r + (2 * a_r)) + 33599505) & m32) >>> 0), 20);
    edi_u = ((((edi ^ 24189) >>> 0) & m16) >>> 0);
    edx_c = ((((edi_u ^ 1409154397) >>> 0) & m32) >>> 0);
    edi_cm = ((edi_u & 64861) >>> 0);
    col = pmod(((((edx_c + (2 * edi_cm)) + 2885812899) & m32) >>> 0), 19);
    c_tmp = (((edx_c + (2 * edi_cm)) & m32) >>> 0);
    cx = ((t770[(((((((((c_tmp + 163) & 255) >>> 0) - ((((2 * c_tmp) + 326) & 496) >>> 0)) + 371473144) ^ 371473144) >>> 0) & 255) >>> 0)] ^ 74) >>> 0);
    m_b0 = ((((m_b0 ^ ((((cx - (((2 * cx) & 4294967286) >>> 0)) + 18683) & m32) >>> 0)) >>> 0) & m32) >>> 0);
    cx = ((((r15_s & 255) >>> 0) ^ 218) >>> 0);
    cx = ((((((cx - (((2 * cx) & 368) >>> 0)) + 20920) ^ 4294947176) >>> 0) & m32) >>> 0);
    cx = ((((((cx - (((2 * cx) & 29490) >>> 0)) + 4294949273) ^ 22943) >>> 0) & m16) >>> 0);
    ax_1 = ((t116[((cx & 255) >>> 0)] ^ 22) >>> 0);
    r12_k = ((((ax_1 - (2 * ((ax_1 & 108) >>> 0))) + 5228) & m32) >>> 0);
    c_r = (((r12_r + (2 * a_r)) & m32) >>> 0);
    cx_2 = ((t98f[(((((((((c_r + 17) & 255) >>> 0) - ((((2 * c_r) + 34) & 48) >>> 0)) + 1370509080) ^ 1370509080) >>> 0) & 255) >>> 0)] ^ 100) >>> 0);
    edi_2 = ((((((cx_2 - (2 * ((cx_2 & 77) >>> 0))) + 9805) ^ r15_s) >>> 0) & m32) >>> 0);
    cx = ((((m_b0 & 255) >>> 0) ^ 229) >>> 0);
    cx = ((((((cx - (((2 * cx) & 4294967274) >>> 0)) + 4294950389) ^ 15607) >>> 0) & m32) >>> 0);
    cx = ((((((cx - (((2 * cx) & 3130) >>> 0)) + 4294962717) ^ 28505) >>> 0) & m16) >>> 0);
    cx = ((t442[((cx & 255) >>> 0)] ^ 9) >>> 0);
    edx_m50 = ((((cx - (2 * ((cx & 79) >>> 0))) + 3663) & m32) >>> 0);
    m_88 = mat[row][col];
    cx = ((((edi_2 & 255) >>> 0) ^ 106) >>> 0);
    cx = ((((((cx - (((2 * cx) & 4294967290) >>> 0)) + 4294949373) ^ 27645) >>> 0) & m32) >>> 0);
    cx = ((((((cx - (((2 * cx) & 8278) >>> 0)) + 4294946859) ^ 25088) >>> 0) & m16) >>> 0);
    t_cc = tcc8[((cx & 255) >>> 0)];
    eax = ((((((((t_cc ^ 17122) >>> 0) - r12) - (((2 * ((t_cc ^ 2) >>> 0)) & 22) >>> 0)) + ((edi_2 ^ 24385) >>> 0)) + 4294965381) & m32) >>> 0);
    edi_3 = (((((eax ^ 23551) >>> 0) + (2 * ((eax & 4294958079) >>> 0))) & m32) >>> 0);
    r11_new = (((edi_3 + 4294963181) & m32) >>> 0);
    t_b6_2 = tb64[((ax & 255) >>> 0)];
    eax_2 = ((((((((edx_m50 ^ r8_n) >>> 0) ^ 27779) >>> 0) + ((t_b6_2 ^ 23496) >>> 0)) + (2 * ((((t_b6_2 ^ 51) >>> 0) & 4294967283) >>> 0))) & m32) >>> 0);
    m50_new = (((((eax_2 + 4294943757) & m16) >>> 0) ^ 30868) >>> 0);
    edx_k = ((((m50_new ^ m_b0) >>> 0) & m32) >>> 0);
    di_new = ((((edx_k ^ 50913) >>> 0) & m32) >>> 0);
    m50_u = ((((m50_new ^ 30868) >>> 0) & m16) >>> 0);
    r11_w = ((r11_new & m16) >>> 0);
    r12_val = ((((((((r12_k ^ m_40) >>> 0) ^ 18961) >>> 0) - edi_3) + 31282) & m32) >>> 0);
    eax_mod = ((((((((m50_u ^ 1606410239) >>> 0) + r11_w) + ((r11_w < 19436) ? 65536 : 0)) + (2 * ((m50_u & 57343) >>> 0))) + 2688537621) & m32) >>> 0);
    r9_new = ((((((r12_val ^ 4294961151) >>> 0) + (2 * ((r12_val & 4294961151) >>> 0))) + 15868) & m32) >>> 0);
    if ((pmod(eax_mod, 22) === 0)) {
      al = (((((r12_val ^ 4294961151) >>> 0) + (2 * ((r12_val & 4294961151) >>> 0))) & 255) >>> 0);
      al = ((((al - ((((2 * al) + 2) & 210) >>> 0)) + 106) & 255) >>> 0);
      k_idx = ((((edx_k & 15) >>> 0) ^ 3) >>> 0);
      k16[k_idx] = ((k16[k_idx] ^ ((al ^ 105) >>> 0)) >>> 0);
    }
    di = ((di_new & m16) >>> 0);
    r9 = ((r9_new & m16) >>> 0);
    r11 = ((r11_new & m16) >>> 0);
    m50 = ((m50_new & m16) >>> 0);
    if ((row < 19)) {
      cur_r = row;
      cur_c = col;
      m_60 = ((m_88 ^ 1230705266) >>> 0);
      ax_t = ((((m_88 & 31) >>> 0) ^ 15) >>> 0);
      ax_t = ((((((ax_t - (((2 * ax_t) & 4294967284) >>> 0)) + 54112090) ^ 20573531) >>> 0) & m32) >>> 0);
      r13_flag = ((((ax_t - (((2 * ax_t) & 33846) >>> 0)) + 1641864731) & m32) >>> 0);
      while ((cur_r < 19)) {
        old_c = cur_c;
        if ((cur_c === 0)) {
          ax_c = (((m_60 + 1) & m32) >>> 0);
          ax_c = ((((((ax_c ^ 1302018047) >>> 0) + (2 * ((ax_c & 3449501695) >>> 0))) + 914299334) & m32) >>> 0);
          di_u = ((((di ^ 21346) >>> 0) & m16) >>> 0);
          bp = p128[((((((di_u ^ 71) >>> 0) + (2 * ((di_u & 7) >>> 0))) + 57) & 127) >>> 0)];
          ax_c = ((((((bp ^ 2078649915) >>> 0) + ax_c) + (2 * ((bp & 59) >>> 0))) & m32) >>> 0);
          new_c = (((((Math.imul(ax_c, 0xAAAAAAAB) >>> 0) & m32) >>> 0) < 1431655766) ? 1 : 0);
        } else if ((cur_c === 18)) {
  m50_u = ((((m50 ^ 30868) >>> 0) & m16) >>> 0);
  al_c = ((((m_88 + 1) - p128_raw[((((((m50_u ^ 95) >>> 0) + (2 * ((m50_u & 31) >>> 0))) + 33) & 127) >>> 0)]) & 1) >>> 0);
  new_c = ((al_c === 0) ? 17 : 18);
} else {
  if ((pmod(m_60, 12) === 0)) {
    cl = (((((((((2 * m_88) & 78) >>> 0) ^ 68) >>> 0) + ((((m_88 & 255) >>> 0) ^ 213) >>> 0)) + 87) & 255) >>> 0);
    m50_u = ((((m50 ^ 30868) >>> 0) & m16) >>> 0);
    k_idx = ((((((m50_u ^ 14) >>> 0) + (2 * ((m50_u & 6) >>> 0))) + 2) & 15) >>> 0);
    k16[k_idx] = (((k16[k_idx] + cl) & 255) >>> 0);
  }
  bu = u_in16[(((r11 + 4) & 15) >>> 0)];
  ax_c = ((((((bu ^ 4025482235) >>> 0) + (((m_60 + 269485061) & m32) >>> 0)) + (2 * ((bu & 4294967291) >>> 0))) & m32) >>> 0);
  ax_c = ((((((ax_c ^ 1530918846) >>> 0) + (2 * ((ax_c & 3678402494) >>> 0))) + 2764048450) & m32) >>> 0);
  new_c = ((cur_c + pmod(ax_c, 3)) - 1);
}
        v_cur = mat[cur_r][old_c];
        v_nxt = mat[(cur_r + 1)][new_c];
        r8_new = (((((r11 + ((v_cur ^ 27805) >>> 0)) + (((((2 * v_cur) & 4294966750) >>> 0) ^ 9412) >>> 0)) + 22714) & m32) >>> 0);
        r11_t = ((((((m50 ^ 30868) >>> 0) + ((v_nxt ^ 4294954831) >>> 0)) + (((((2 * v_nxt) & 4294949498) >>> 0) ^ 8288) >>> 0)) & m32) >>> 0);
        r10_t = ((((r11_t + 4294944639) - ((((2 * r11_t) + 4294921982) & 4294963496) >>> 0)) & m32) >>> 0);
        m50_next = (((r10_t + 30868) & m32) >>> 0);
        di_t = ((((((di ^ 21346) >>> 0) + ((v_cur ^ 24941) >>> 0)) + (((((2 * v_cur) & 4294960702) >>> 0) ^ 9252) >>> 0)) & m32) >>> 0);
        di_next = (((((di_t + 4294960726) & m16) >>> 0) ^ 21346) >>> 0);
        r9_next = (((((r9 + ((v_nxt ^ 3865) >>> 0)) + (((((2 * v_nxt) & 15062) >>> 0) ^ 8388) >>> 0)) + 4294946355) & m32) >>> 0);
        if ((r13_flag === 1675402247)) {
          k_idx = (((((r10_t + 4294938900) & 15) >>> 0) ^ 4) >>> 0);
          dl_k = ((((((((2 * di_next) & 6) >>> 0) ^ 251) >>> 0) + ((((di_next & 255) >>> 0) ^ 30) >>> 0)) & 255) >>> 0);
          k16[k_idx] = ((((k16[k_idx] + dl_k) + 133) & 255) >>> 0);
        }
        mat[cur_r][old_c] = v_nxt;
        di = ((di_next & m16) >>> 0);
        r9 = ((r9_next & m16) >>> 0);
        r11 = ((r8_new & m16) >>> 0);
        m50 = ((m50_next & m16) >>> 0);
        cur_r = (cur_r + 1);
        cur_c = new_c;
      }
      mat[19][cur_c] = m_88;
    } else {
      mat[19][col] = m_88;
    }
  }
  for (_ = 0; _ < 32; _++) {
    di_u = ((((di ^ 21346) >>> 0) & m16) >>> 0);
    ax = u_in16[((((((di_u ^ 9) >>> 0) + (2 * ((di_u & 1) >>> 0))) + 7) & 15) >>> 0)];
    ax = (((((((ax - (2 * ((ax & 108) >>> 0))) + 19052) ^ 4294963329) >>> 0) + 1) & m32) >>> 0);
    r9 = (((((r9 + ((ax ^ 23529) >>> 0)) + (2 * ((ax & 4294958057) >>> 0))) + 4294943767) & m16) >>> 0);
    r8_flag = ((r9 < 9723) ? 65536 : 0);
    p1 = p128[(((r9 + 1671065477) & 127) >>> 0)];
    r15 = (((((di_u - p1) & m16) >>> 0) ^ 21346) >>> 0);
    u2 = u_in16[(((r11 + 4) & 15) >>> 0)];
    ax = (((((u2 ^ 27838) >>> 0) + (2 * ((u2 & 190) >>> 0))) & m32) >>> 0);
    ax = ((((ax - ((((2 * ax) + 8692) & 4294937880) >>> 0)) + 22406) & m32) >>> 0);
    m50 = ((((m50 ^ ax) >>> 0) & m16) >>> 0);
    si_50 = ((((m50 ^ 15896) >>> 0) & m16) >>> 0);
    bx_50 = ((((si_50 ^ 2125398007) >>> 0) & m32) >>> 0);
    si_50m = ((si_50 & 4294967287) >>> 0);
    p2 = p128[((((bx_50 + (2 * si_50m)) + 9) & 127) >>> 0)];
    ax = ((((p2 - (2 * ((p2 & 75) >>> 0))) + 8011) & m32) >>> 0);
    r11_t = (((((r11 + 4294947860) ^ ax) >>> 0) & m32) >>> 0);
    r12_t = ((((r11_t ^ 4294964404) >>> 0) & m32) >>> 0);
    r11_m = (((((((2 * r11_t) & 4294957054) >>> 0) ^ 5782) >>> 0) & m32) >>> 0);
    r1 = pmod(((((r11_m + r12_t) + 5121) & m16) >>> 0), 20);
    esi_c1 = ((((bx_50 + (2 * si_50m)) + 2169569289) & m32) >>> 0);
    c1 = pmod(esi_c1, 19);
    r2 = pmod(((((r15 ^ 21346) >>> 0) & m16) >>> 0), 20);
    c2 = pmod(((((r9 + r8_flag) + 4294957573) & m32) >>> 0), 19);
    v1 = mat[r1][c1];
    mat[r1][c1] = mat[r2][c2];
    mat[r2][c2] = v1;
    m50 = ((((m50 ^ 18060) >>> 0) & m16) >>> 0);
    if ((pmod(esi_c1, 12) === 0)) {
      k_idx = ((((v1 & 15) >>> 0) ^ 2) >>> 0);
      sil = ((((((((2 * r15) & 180) >>> 0) ^ 132) >>> 0) + ((((r15 & 255) >>> 0) ^ 56) >>> 0)) & 255) >>> 0);
      k16[k_idx] = ((((k16[k_idx] + sil) + 30) & 255) >>> 0);
    }
    di = r15;
    r11 = ((((r11_m + r12_t) + 24557) & m16) >>> 0);
  }
  rsi_s7 = 952798133;
  m_68 = 1176365149;
  m_38 = 967080275;
  for (it = 0; it < 48; it++) {
    r8_0 = (((it + 3736698350) & m32) >>> 0);
    r12_0 = (((it + 1286692004) & m32) >>> 0);
    if (((((r12_0 - m50) & 1) >>> 0) === 0)) {
      t1 = t980[u_in16[((((m_38 + r12_0) + 9) & 15) >>> 0)]];
      rdi_90 = ((((((t1 ^ 3221221343) >>> 0) + (2 * ((((t1 ^ 32) >>> 0) & 4294967229) >>> 0))) + 1862268520) & m32) >>> 0);
      t2 = t40a[u_in16[(((((m_38 + r12_0) + m_68) + 12) & 15) >>> 0)]];
      ax_t2 = (((((t2 ^ 971962653) >>> 0) + (2 * ((((t2 ^ 66) >>> 0) & 95) >>> 0))) & m32) >>> 0);
      m_38 = (((ax_t2 + 4290084852) & m32) >>> 0);
      t3 = t770[p128[(((((rsi_s7 + r12_0) + m_38) + 85) & 127) >>> 0)]];
      si_t3 = (((((t3 ^ 3326082837) >>> 0) + (2 * ((((t3 ^ 74) >>> 0) & 95) >>> 0))) & m32) >>> 0);
      r12_68 = (((si_t3 + 2145249534) & m32) >>> 0);
      t_final = t116[p128[(((((((ax_t2 + r12_0) + 4290084852) + rdi_90) + (2 * si_t3)) + 38) & 127) >>> 0)]];
    } else {
      t1 = t98f[u_in16[((((rsi_s7 + r12_0) + 7) & 15) >>> 0)]];
      r8_t1 = (((((t1 ^ 2936008665) >>> 0) + (2 * ((((t1 ^ 36) >>> 0) & 4294967229) >>> 0))) & m32) >>> 0);
      rdi_90 = (((r8_t1 + 2147481192) & m32) >>> 0);
      t2 = t442[u_in16[(((((m_38 + r12_0) + (3 * m_68)) + 2) & 15) >>> 0)]];
      m_38 = ((((((t2 ^ 3220110322) >>> 0) + (2 * ((((t2 ^ 9) >>> 0) & 4294967291) >>> 0))) + 2041937240) & m32) >>> 0);
      t3 = tb64[p128[(((((rsi_s7 + r12_0) + rdi_90) + 5) & 127) >>> 0)]];
      r12_68 = ((((((t3 ^ 3604868324) >>> 0) + (2 * ((((t3 ^ 27) >>> 0) & 4294967263) >>> 0))) + 1866464126) & m32) >>> 0);
      t_final = tcc8[p128[(((((((r12_0 + r8_t1) + 2147481192) + m_38) + r12_68) + 7) & 127) >>> 0)]];
    }
    m_a0 = (((((t_final ^ 1020197793) >>> 0) + (2 * ((((t_final ^ 22) >>> 0) & 4294967223) >>> 0))) & m32) >>> 0);
    rsi_s7 = (((m_a0 + 4227567614) & m32) >>> 0);
    t_b1 = t980[u_in16[(((rdi_90 + 11) & 15) >>> 0)]];
    tmp_r11 = ((((r11 + ((t_b1 ^ 4294942108) >>> 0)) + (2 * ((((t_b1 ^ 98) >>> 0) & 4294967294) >>> 0))) & m32) >>> 0);
    m_80 = (((tmp_r11 + 32638) & m32) >>> 0);
    r11 = (((tmp_r11 + 25090) & m16) >>> 0);
    m_68 = r12_68;
    raw_p = p128_raw[(((r12_68 + 35) & 127) >>> 0)];
    dl = ((((((167 * raw_p) + 18) & 255) >>> 0) ^ 4) >>> 0);
    cl = ((((((((((((178 * raw_p) + 26) & 60) >>> 0) ^ 203) >>> 0) + dl) + 31) ^ 30) >>> 0) & 255) >>> 0);
    t_b2 = t40a[cl];
    edi_50 = ((((((m50 ^ 30868) >>> 0) + ((t_b2 ^ 4294955114) >>> 0)) - (((2 * ((t_b2 ^ 66) >>> 0)) & 4294967214) >>> 0)) & m32) >>> 0);
    m50 = (((((edi_50 + 12248) & m16) >>> 0) ^ 30868) >>> 0);
    bx = ((t770[u_in16[(((m_38 + 13) & 15) >>> 0)]] ^ 74) >>> 0);
    r13_di = ((((di ^ ((((bx - (2 * ((bx & 116) >>> 0))) + 28532) & m32) >>> 0)) >>> 0) & m32) >>> 0);
    b_p4 = p128[(((m_a0 + 73) & 127) >>> 0)];
    t_b4 = t116[((((((((b_p4 ^ 77) >>> 0) - (((2 * b_p4) & 36) >>> 0)) + 18) ^ 18) >>> 0) & 255) >>> 0)];
    tmp_r9 = ((((r9 + ((t_b4 ^ 4294954209) >>> 0)) + (2 * ((((t_b4 ^ 22) >>> 0) & 4294967287) >>> 0))) & m32) >>> 0);
    r15_s = (((tmp_r9 + 32637) & m32) >>> 0);
    m_40 = (((tmp_r9 + 13065) & m32) >>> 0);
    r9 = ((m_40 & m16) >>> 0);
    k_idx = (((r8_0 + 2) & 15) >>> 0);
    m5 = pmod(it, 5);
    if ((m5 === 0)) {
      r13_x = ((((r13_di ^ 15382) >>> 0) & m32) >>> 0);
      ax = ((((r13_x - m_80) + 26984) & m32) >>> 0);
      dx = ((((((ax ^ 4294964918) >>> 0) + r13_x) + (2 * ((ax & 4294964918) >>> 0))) & m32) >>> 0);
      r13_n = (((((dx + 2378) & m16) >>> 0) ^ 21346) >>> 0);
      v0 = mat[pmod((((r8_0 + 558268947) & m32) >>> 0), 20)][pmod((((m_38 - 967080275) & m32) >>> 0), 19)];
      v1 = mat[pmod((((r8_0 + 558269159) & m32) >>> 0), 20)][pmod((((m_68 - 1176365149) & m32) >>> 0), 19)];
      v2 = mat[pmod(((((717 * r12_0) + 859801773) & m32) >>> 0), 20)][pmod((((m_a0 + 3274769481) & m32) >>> 0), 19)];
      v3 = mat[pmod(((((7 * r12_0) + 3878057869) & m32) >>> 0), 20)][pmod((((rdi_90 + 3506444763) & m32) >>> 0), 19)];
      bx = ((((r13_n ^ 21346) >>> 0) & m16) >>> 0);
      edi_k = ((((((((((((((bx ^ 254) >>> 0) + r11) + (2 * ((bx & 126) >>> 0))) + ((((v0 & 255) >>> 0) ^ 3757621128) >>> 0)) + (((((2 * v0) & 500) >>> 0) ^ 228) >>> 0)) + ((((pshr(v1, 8) & 255) >>> 0) ^ 469482925) >>> 0)) + ((((pshr(v1, 7) & 382) >>> 0) ^ 36) >>> 0)) + ((pshr(v2, 16) ^ 3687693994) >>> 0)) + ((((pshr(v2, 15) & 226) >>> 0) ^ 162) >>> 0)) + ((pshr(v3, 24) ^ 254) >>> 0)) + ((((pshr(v3, 23) & 110) >>> 0) ^ 2) >>> 0)) & m32) >>> 0);
      dil = (((edi_k + 181) & 255) >>> 0);
      k16[k_idx] = (((k16[k_idx] + dil) & 255) >>> 0);
      di = ((r13_n & m16) >>> 0);
      cx_50 = ((((m50 ^ 30868) >>> 0) & m32) >>> 0);
      m50 = ((((cx_50 - ((((2 * cx_50) + 4294953828) & 4294963496) >>> 0)) + 4294958662) & m16) >>> 0);
    } else if ((m5 === 1)) {
  v0 = mat[pmod(it, 20)][pmod((((rdi_90 + 3506444763) & m32) >>> 0), 19)];
  v1 = mat[pmod(((((3 * r12_0) + 434891285) & m32) >>> 0), 20)][pmod((((m_68 - 1176365149) & m32) >>> 0), 19)];
  r10_v = (((((((v0 ^ 1230705266) >>> 0) + ((pshr(v1, 8) ^ 28683305) >>> 0)) + ((((pshr(v1, 7) & 33156726) >>> 0) ^ 9479716) >>> 0)) + 4261611717) & m32) >>> 0);
  v2 = mat[pmod((((r8_0 + 558268951) & m32) >>> 0), 20)][pmod((((m_38 + 3327887021) & m32) >>> 0), 19)];
  v3 = mat[pmod(((((151 * r12_0) + 3278003019) & m32) >>> 0), 20)][pmod((((m_a0 + 3274769481) & m32) >>> 0), 19)];
  ax = ((((((((r11 + ((pshr(v2, 16) ^ 207) >>> 0)) + ((pshr(v3, 24) ^ 163) >>> 0)) + ((((pshr(v2, 15) & 21800) >>> 0) ^ 32) >>> 0)) + ((((pshr(v3, 23) & 212) >>> 0) ^ 144) >>> 0)) + ((r10_v ^ 254) >>> 0)) + (2 * ((r10_v & 126) >>> 0))) & m32) >>> 0);
  al = (((ax + 152) & 255) >>> 0);
  k16[k_idx] = (((k16[k_idx] + al) & 255) >>> 0);
  r9 = ((((m_40 + m_80) + 4294940312) & m16) >>> 0);
  cx_di = ((((r13_di ^ 4294952139) >>> 0) & m32) >>> 0);
  di = (((((cx_di + 1) & m16) >>> 0) ^ 21346) >>> 0);
} else if ((m5 === 2)) {
  r9_50 = ((((m50 ^ 30868) >>> 0) & m32) >>> 0);
  ax_50 = (((r9_50 + r15_s) & m32) >>> 0);
  r_row = pmod(it, 20);
  v0 = mat[r_row][pmod((((rdi_90 + 3506444763) & m32) >>> 0), 19)];
  v1 = mat[r_row][pmod((((m_38 - 967080275) & m32) >>> 0), 19)];
  ax_v = (((((((v0 ^ 1230705266) >>> 0) + ((pshr(v1, 8) ^ 3891652339) >>> 0)) + ((((pshr(v1, 7) & 24738754) >>> 0) ^ 1061376) >>> 0)) + 407061023) & m32) >>> 0);
  v2 = mat[pmod(((((17 * r12_0) + 3896039880) & m32) >>> 0), 20)][pmod((((m_a0 + 3274769481) & m32) >>> 0), 19)];
  v3 = mat[pmod((((r8_0 + 558269045) & m32) >>> 0), 20)][pmod((((m_68 - 1176365149) & m32) >>> 0), 19)];
  m50 = (((((ax_50 + 4294938001) & m16) >>> 0) ^ 30868) >>> 0);
  si_50 = ((((m50 ^ 30868) >>> 0) & m16) >>> 0);
  ax_k = (((((((((((si_50 ^ 181) >>> 0) + (2 * ((si_50 & 53) >>> 0))) + ((pshr(v2, 16) ^ 227) >>> 0)) + ((pshr(v3, 24) ^ 183) >>> 0)) + ((((pshr(v2, 15) & 118640) >>> 0) ^ 48) >>> 0)) + ((((pshr(v3, 23) & 252) >>> 0) ^ 144) >>> 0)) + ((ax_v ^ 183) >>> 0)) + (2 * ((ax_v & 55) >>> 0))) & m32) >>> 0);
  al = (((ax_k + 222) & 255) >>> 0);
  k16[k_idx] = (((k16[k_idx] + al) & 255) >>> 0);
  di = ((((((r13_di ^ ((it ^ 18746) >>> 0)) >>> 0) ^ 9806) >>> 0) & m16) >>> 0);
  r11 = (((m_80 + 4294959749) & m16) >>> 0);
} else {
  v0 = mat[pmod(it, 20)][pmod((((m_68 - 1176365149) & m32) >>> 0), 19)];
  cx_r = ((((2 * r8_0) + 1116537892) & m32) >>> 0);
  bx_r = pmod(((((((cx_r ^ 2143681534) >>> 0) + (2 * ((cx_r & 4291165182) >>> 0))) + 2151285769) & m32) >>> 0), 20);
  v1 = mat[bx_r][pmod((((rdi_90 + 3506444763) & m32) >>> 0), 19)];
  r8_v = (((((((v0 ^ 1230705266) >>> 0) + ((pshr(v1, 8) ^ 1336190310) >>> 0)) + ((((pshr(v1, 7) & 31194344) >>> 0) ^ 9614368) >>> 0)) + 2953970060) & m32) >>> 0);
  v2 = mat[pmod(((((7 * r12_0) + 3878058002) & m32) >>> 0), 20)][pmod((((m_a0 + 3274769481) & m32) >>> 0), 19)];
  v3 = mat[pmod(((((57 * r12_0) + 3967967291) & m32) >>> 0), 20)][pmod((((m_38 - 967080275) & m32) >>> 0), 19)];
  cx_d = (((((m_80 - 26984) ^ 4294940666) >>> 0) & m32) >>> 0);
  si_d = ((((((((2 * m_80) + 4294913328) & 4294942686) >>> 0) ^ 4294938634) >>> 0) & m32) >>> 0);
  ax_d = ((((((((si_d + cx_d) + 4294946833) ^ r13_di) >>> 0) ^ 15382) >>> 0) & m16) >>> 0);
  ax_k = (((((((((((ax_d ^ 253) >>> 0) + (2 * ((ax_d & 125) >>> 0))) + ((pshr(v2, 16) ^ 132) >>> 0)) + ((pshr(v3, 24) ^ 167) >>> 0)) + ((((pshr(v2, 15) & 122814) >>> 0) ^ 182) >>> 0)) + ((((pshr(v3, 23) & 220) >>> 0) ^ 144) >>> 0)) + ((r8_v ^ 235) >>> 0)) + (2 * ((r8_v & 107) >>> 0))) & m32) >>> 0);
  al = (((ax_k + 75) & 255) >>> 0);
  k16[k_idx] = (((k16[k_idx] + al) & 255) >>> 0);
  r11 = ((((si_d + cx_d) + 4294966269) & m16) >>> 0);
  di = ((((r13_di ^ 28532) >>> 0) & m16) >>> 0);
  r9 = (((r15_s + 26271) & m16) >>> 0);
}
  }
  return Uint8Array.from({length: Math.max(0, Math.ceil((16 - 0) / 1))}, (__i, i) => ((k16[i] ^ _S8_TAIL[i]) >>> 0));
}
