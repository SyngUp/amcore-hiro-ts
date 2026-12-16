// Pure-TS port of Hiro@e3e24da hiro/auth/profile.py protocol constants and helpers.
import { sha1 } from "../crypto/sha1.js";
import { utf8 } from "../util/bytes.js";

export const GSA_LOOKUP_URL = "https://gsa.apple.com/grandslam/GsService2/lookup";
export const GSA_LOOKUP = GSA_LOOKUP_URL;
export const STORE_BAG_URL = "https://init.itunes.apple.com/bag.xml?ix=6";
export const CONTROL_AGENT = "akd/1.0";
export const CLIENT_INFO = "<MacBookPro18,3> <macOS;13.1;22C65> <com.apple.AuthKit/1 (com.apple.akd/1.0)>";

export interface ClientEnvironment {
  userAgent: string;
  clientInfo: string;
  appName: string;
}

export const CLIENT_ENVIRONMENTS: Record<string, ClientEnvironment> = {
  mac: { userAgent: "akd/1.0", clientInfo: CLIENT_INFO, appName: "akd" },
  iphone: {
    userAgent: "akd/1.0",
    clientInfo: "<iPhone15,2> <iPhone OS;17.4;21E219> <com.apple.AuthKit/1 (com.apple.akd/1.0)>",
    appName: "akd",
  },
  windows: {
    userAgent: "iCloud/7.4",
    clientInfo: "<PC> <Windows;6.2(0,0);9200> <com.apple.AuthKitWin/1 (com.apple.iCloud/1)>",
    appName: "Setup",
  },
  android: {
    userAgent: "AppleMusic/4.9.6",
    clientInfo:
      "<Pixel 8> <Android;14;UQ1A.240205.004> <com.apple.AuthKit/1 (com.apple.android.music/4.9.6)>",
    appName: "Music",
  },
};

export const STOREFRONT_COUNTRY_CODES: Record<string, string> = {
  "143441": "us", "143442": "fr", "143443": "de", "143444": "gb", "143445": "at",
  "143446": "be", "143447": "fi", "143448": "gr", "143449": "ie", "143450": "it",
  "143451": "lu", "143452": "nl", "143453": "pt", "143454": "es", "143455": "ca",
  "143456": "se", "143457": "no", "143458": "dk", "143459": "ch", "143460": "au",
  "143461": "nz", "143462": "jp", "143463": "hk", "143464": "sg", "143465": "cn",
  "143466": "kr", "143467": "in", "143468": "mx", "143469": "ru", "143470": "tw",
  "143471": "vn", "143472": "za", "143473": "my", "143474": "ph", "143475": "th",
  "143476": "id", "143478": "pl", "143479": "sa", "143480": "tr", "143481": "ae",
  "143482": "hu", "143483": "cl", "143489": "cz", "143491": "il", "143492": "ua",
  "143501": "co", "143503": "br", "143505": "ar", "143507": "pe", "143515": "mo",
  "143516": "eg", "143561": "ng",
};

export const STOREFRONT_REGION: Record<string, [string, string]> = {
  us: ["en_US", "America/New_York"],
  gb: ["en_GB", "Europe/London"],
  cn: ["zh_CN", "Asia/Shanghai"],
  jp: ["ja_JP", "Asia/Tokyo"],
  hk: ["zh_HK", "Asia/Hong_Kong"],
  mo: ["zh_MO", "Asia/Macau"],
  tw: ["zh_TW", "Asia/Taipei"],
  kr: ["ko_KR", "Asia/Seoul"],
  de: ["de_DE", "Europe/Berlin"],
  fr: ["fr_FR", "Europe/Paris"],
  au: ["en_AU", "Australia/Sydney"],
  ca: ["en_CA", "America/Toronto"],
  it: ["it_IT", "Europe/Rome"],
  es: ["es_ES", "Europe/Madrid"],
  nl: ["nl_NL", "Europe/Amsterdam"],
  br: ["pt_BR", "America/Sao_Paulo"],
  mx: ["es_MX", "America/Mexico_City"],
  in: ["en_IN", "Asia/Kolkata"],
  sg: ["en_SG", "Asia/Singapore"],
  nz: ["en_NZ", "Pacific/Auckland"],
  se: ["sv_SE", "Europe/Stockholm"],
  no: ["nb_NO", "Europe/Oslo"],
  dk: ["da_DK", "Europe/Copenhagen"],
  fi: ["fi_FI", "Europe/Helsinki"],
  at: ["de_AT", "Europe/Vienna"],
  ch: ["de_CH", "Europe/Zurich"],
  be: ["nl_BE", "Europe/Brussels"],
  ie: ["en_IE", "Europe/Dublin"],
  pt: ["pt_PT", "Europe/Lisbon"],
  gr: ["el_GR", "Europe/Athens"],
  lu: ["fr_LU", "Europe/Luxembourg"],
  tr: ["tr_TR", "Europe/Istanbul"],
  ru: ["ru_RU", "Europe/Moscow"],
  vn: ["vi_VN", "Asia/Ho_Chi_Minh"],
  za: ["en_ZA", "Africa/Johannesburg"],
  my: ["ms_MY", "Asia/Kuala_Lumpur"],
  ph: ["en_PH", "Asia/Manila"],
  th: ["th_TH", "Asia/Bangkok"],
  id: ["id_ID", "Asia/Jakarta"],
  pl: ["pl_PL", "Europe/Warsaw"],
  sa: ["ar_SA", "Asia/Riyadh"],
  ae: ["ar_AE", "Asia/Dubai"],
  hu: ["hu_HU", "Europe/Budapest"],
  cl: ["es_CL", "America/Santiago"],
  cz: ["cs_CZ", "Europe/Prague"],
  il: ["he_IL", "Asia/Jerusalem"],
  ua: ["uk_UA", "Europe/Kyiv"],
  co: ["es_CO", "America/Bogota"],
  ar: ["es_AR", "America/Argentina/Buenos_Aires"],
  pe: ["es_PE", "America/Lima"],
  eg: ["ar_EG", "Africa/Cairo"],
  ng: ["en_NG", "Africa/Lagos"],
};

export function clientEnvironment(platformName: string): ClientEnvironment {
  return CLIENT_ENVIRONMENTS[platformName] ?? CLIENT_ENVIRONMENTS.mac!;
}

export function storefrontCountry(storefront: string | null | undefined, fallback = "us"): string {
  if (!storefront) return fallback;
  const raw = String(storefront).trim();
  if (!raw) return fallback;
  if (raw.length === 2 && /^[a-zA-Z]+$/.test(raw)) return raw.toLowerCase();
  const head = raw.split("-", 1)[0]!.split(",", 1)[0]!.trim();
  if (head in STOREFRONT_COUNTRY_CODES) return STOREFRONT_COUNTRY_CODES[head]!;
  if (head.length === 2 && /^[a-zA-Z]+$/.test(head)) return head.toLowerCase();
  return fallback;
}

export function storefrontRegion(
  storefront: string | null | undefined,
  fallback = "us",
): [string, string] {
  const country = storefrontCountry(storefront, fallback);
  return STOREFRONT_REGION[country] ?? STOREFRONT_REGION.us!;
}

/** Deterministic 20-byte hardware binding digest from android_id (Hiro hardware_hash). */
export function hardwareHash(androidID: string): Uint8Array {
  return sha1(utf8(`hiro:hardware:v1:${androidID}`));
}

export const profile = {
  GSA_LOOKUP_URL,
  STORE_BAG_URL,
  CONTROL_AGENT,
  CLIENT_INFO,
  CLIENT_ENVIRONMENTS,
  STOREFRONT_COUNTRY_CODES,
  STOREFRONT_REGION,
  clientEnvironment,
  storefrontCountry,
  storefrontRegion,
  hardwareHash,
};
