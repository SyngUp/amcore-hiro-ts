// State, credential, and key-cache storage abstractions.
// JSON schemas are strictly compatible with Hiro and amcore-hiro-go (device.json / session.json).

export interface AdiStateJSON {
  profile: number | string;
  profile_data: string;
  secondary: string;
  encrypted_seed: string;
  extra_data: string;
  option?: number | string | null;
  dsid?: number;
  hardware_id?: string;
  machine_id?: string;
}

export interface DeviceProfileFile {
  android_id: string;
  device_id: string;
  store_guid: string;
  guid: string;
  storefront: string;
  local_user_hash?: string;
  routing_info?: string;
  platform_name?: string;
  user_agent?: string;
  state: AdiStateJSON;
}

export interface SessionCookie {
  name: string;
  value: string;
  domain?: string;
  path?: string;
  expires?: number;
}

export interface StoreSessionFile {
  dsid: string | number;
  passwordToken: string;
  storefront?: string;
  cookies?: SessionCookie[] | Record<string, string>;
  userAgent?: string;
  guid?: string;
  machine_id?: string;
  // Optional subscription & account metadata cached from Store login / status probes (Hiro-compatible)
  subscriptionStatus?: Record<string, unknown>;
  accountFlags?: Record<string, unknown>;
  // AMP token cache fields (compatible with amcore-hiro-go/account/amp_token.go)
  apiToken?: string;
  apiTokenExpiresAt?: number;
  mediaUserToken?: string;
  ampAcquiredAt?: number;
}

export interface AccountRecord {
  id: string;
  username?: string;
  region?: string;
  device: DeviceProfileFile;
  session: StoreSessionFile;
  /** Optional base64-encoded `IC-Info.sids` for Classic media seed derivation (Go #67 / classic_seed.go). */
  sidsB64?: string;
  updatedAt: number;
}

export interface StateStore {
  get(key: string): Promise<string | undefined>;
  set(key: string, value: string): Promise<void>;
  delete(key: string): Promise<void>;
  list(prefix?: string): Promise<string[]>;
}

export interface CachedFairPlayKey {
  keyHex: string;
  ivHex: string;
  cachedAt: number;
}

export interface KeyCacheStore {
  get(cacheKey: string): Promise<CachedFairPlayKey | undefined>;
  set(cacheKey: string, entry: CachedFairPlayKey): Promise<void>;
  delete(cacheKey: string): Promise<void>;
  clear(): Promise<void>;
}
