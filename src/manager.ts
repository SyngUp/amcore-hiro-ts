// In-process multi-account native Apple Music Manager (aligned with amcore-hiro-go/manager.go).
// Handles account registry, selector routing (id / username / region / default),
// interactive Apple ID + 2FA login, single-flight KeyStore, Leases, Live Radio, and Device Slots.

import { ClassicSeedContext, validateSidsFraming } from "./account/classic-seed.js";
import { provisionAndLogin, type LoginOptions } from "./account/login.js";
import type { SubscriptionStatus } from "./account/session-status.js";
import type { DeviceSlotList } from "./account/slots.js";
import {
  convertWrapperFiles,
  type WrapperBundle,
  type WrapperConvertOptions,
  type WrapperFileMap,
} from "./account/wrapper-migrate.js";
import type { CatalogSong } from "./ampapi/client.js";
import {
  Client,
  type ClassicDispatchResult,
  type DispatchResult,
} from "./client.js";
import type { WebPlaybackLicenseResult, WebPlaybackResult } from "./ampapi/client.js";
import { sha256 } from "./crypto/sha256.js";
import type { SpcTllvOptions } from "./fairplay/primitives.js";
import { KeyStore, type FairPlayKey } from "./keystore.js";
import {
  DEFAULT_LEASE_RENEW_BUFFER_MS,
  isLeaseExpired,
  leaseNeedsRenew,
  stopLease as releaseLocalLease,
  type LeaseState,
} from "./lease.js";
import type { HttpClient, RouteTraceEntry } from "./net/http.js";
import type { RadioAsset, RadioStationInfo } from "./radio.js";
import { MemoryStateStore } from "./store/memory.js";
import type {
  AccountRecord,
  DeviceProfileFile,
  KeyCacheStore,
  StateStore,
  StoreSessionFile,
} from "./store/types.js";
import { fromB64, fromHex, toB64, toHex, utf8 } from "./util/bytes.js";
import { CoreError } from "./util/errors.js";

function decodeProfileData60(raw?: string): Uint8Array | undefined {
  if (!raw) return undefined;
  const trimmed = raw.trim();
  if (/^[0-9a-fA-F]{120}$/.test(trimmed)) {
    return fromHex(trimmed);
  }
  try {
    const b = fromB64(trimmed);
    if (b.byteLength === 60) return b;
  } catch {
    // ignore malformed base64
  }
  return undefined;
}

const ACCOUNT_PREFIX = "accounts/";
const DEFAULT_ACCOUNT_KEY = "meta/default-account";

export interface ManagerOptions {
  /** Control-plane HTTP client (PureTsWispHttpClient in browser, NodeHttpClient in Node). */
  http: HttpClient;
  /** Optional direct browser fetch() client for CDN data plane. */
  directHttp?: HttpClient;
  /** Pluggable persistence backend (IndexedDBStateStore, NodeFsStateStore, or MemoryStateStore). */
  stateStore?: StateStore;
  /** Pluggable FairPlay key cache (defaults to in-memory LRU+TTL). */
  keyCache?: KeyCacheStore;
  /** Optional factory creating a ClassicSeedContext for each loaded account. */
  classicSeedContextFactory?: (record: AccountRecord) => ClassicSeedContext;
}

export interface ManagedAccountSummary {
  id: string;
  username?: string;
  region?: string;
  dsid: string;
  storefront: string;
  isDefault: boolean;
}

interface ManagedAccount {
  record: AccountRecord;
  client: Client;
}

export function deriveAccountId(usernameOrDsid: string): string {
  const norm = usernameOrDsid.trim().toLowerCase();
  return toHex(sha256(utf8(norm)).subarray(0, 16));
}

export class Manager {
  readonly http: HttpClient;
  readonly directHttp?: HttpClient;
  readonly stateStore: StateStore;
  readonly keys: KeyStore;

  private readonly accounts = new Map<string, ManagedAccount>();
  private readonly classicSeedContextFactory?: (record: AccountRecord) => ClassicSeedContext;
  private readonly leases = new Map<string, LeaseState>();
  private readonly leaseFlights = new Map<string, Promise<LeaseState>>();
  private readonly loginFlights = new Map<string, Promise<ManagedAccountSummary>>();
  private readonly persistQueues = new Map<string, Promise<void>>();
  private defaultAccountId = "";

  private constructor(opts: ManagerOptions) {
    this.http = opts.http;
    this.directHttp = opts.directHttp;
    this.stateStore = opts.stateStore ?? new MemoryStateStore();
    this.keys = new KeyStore(opts.keyCache);
    this.classicSeedContextFactory = opts.classicSeedContextFactory;
  }

  static async open(opts: ManagerOptions): Promise<Manager> {
    const m = new Manager(opts);
    await m.reload();
    return m;
  }

  async reload(): Promise<void> {
    this.accounts.clear();
    const keys = await this.stateStore.list(ACCOUNT_PREFIX);
    for (const k of keys) {
      if (!k.endsWith(".json")) continue;
      const raw = await this.stateStore.get(k);
      if (!raw) continue;
      let record: AccountRecord;
      try {
        record = JSON.parse(raw) as AccountRecord;
      } catch {
        // skip corrupted account entry
        continue;
      }
      if (record?.id && record.device?.guid && record.session?.dsid) {
        this.registerInMemory(record);
      }
    }
    const def = (await this.stateStore.get(DEFAULT_ACCOUNT_KEY))?.trim() ?? "";
    if (def && this.accounts.has(def)) {
      this.defaultAccountId = def;
    } else {
      this.defaultAccountId = this.accounts.keys().next().value ?? "";
    }
  }

  private buildSeedContextForRecord(record: AccountRecord, override?: ClassicSeedContext): ClassicSeedContext | undefined {
    if (override) return override;
    if (this.classicSeedContextFactory) return this.classicSeedContextFactory(record);
    if (record.sidsB64 && record.device.android_id && record.device.state?.profile_data) {
      try {
        const sids = fromB64(record.sidsB64);
        const mid60 = decodeProfileData60(record.device.state.profile_data);
        if (mid60) {
          return new ClassicSeedContext({
            accountMaterial: [sids, record.device.android_id, mid60],
          });
        }
      } catch {
        // Ignore malformed persisted SIDS; caller can still re-bind via subKeyBag or setAccountSids.
      }
    }
    return undefined;
  }

  private enqueuePersist(id: string, task: () => Promise<void>): Promise<void> {
    const prev = this.persistQueues.get(id) ?? Promise.resolve();
    const next = prev.catch(() => undefined).then(task);
    const tail = next.finally(() => {
      if (this.persistQueues.get(id) === tail) this.persistQueues.delete(id);
    });
    this.persistQueues.set(id, tail);
    return next;
  }

  private registerInMemory(record: AccountRecord, classicSeedContext?: ClassicSeedContext): ManagedAccount {
    let client!: Client;
    client = new Client(record.device, record.session, {
      http: this.http,
      directHttp: this.directHttp,
      classicSeedContext: this.buildSeedContextForRecord(record, classicSeedContext),
      onSessionUpdated: async (updatedSession) => {
        await this.enqueuePersist(record.id, async () => {
          // Guard against stale Client instances overwriting a newer login or resurrecting a deleted account.
          const current = this.accounts.get(record.id);
          if (!current || current.client !== client) return;
          record.session = structuredClone(updatedSession);
          record.updatedAt = Date.now();
          await this.stateStore.set(`${ACCOUNT_PREFIX}${record.id}.json`, JSON.stringify(record));
        });
      },
    });
    const entry: ManagedAccount = { record, client };
    this.accounts.set(record.id, entry);
    return entry;
  }

  listAccounts(): ManagedAccountSummary[] {
    return [...this.accounts.values()].map(({ record, client }) => ({
      id: record.id,
      username: record.username,
      region: record.region,
      dsid: String(record.session.dsid),
      storefront: client.storefront,
      isDefault: record.id === this.defaultAccountId,
    }));
  }

  async setDefaultAccount(selector: string): Promise<void> {
    const acc = this.resolveAccount(selector);
    this.defaultAccountId = acc.record.id;
    await this.stateStore.set(DEFAULT_ACCOUNT_KEY, this.defaultAccountId);
  }

  async importAccount(input: {
    device: DeviceProfileFile;
    session: StoreSessionFile;
    sids?: Uint8Array;
    username?: string;
    region?: string;
    setDefault?: boolean;
    makeDefault?: boolean;
    classicSeedContext?: ClassicSeedContext;
    classicFallbackSeed?: Uint8Array;
    classicAccountMaterial?: [Uint8Array, string, Uint8Array];
  }): Promise<ManagedAccountSummary> {
    const id = deriveAccountId(input.username || String(input.session.dsid));
    let sidsB64: string | undefined;
    let derivedMaterial = input.classicAccountMaterial;
    if (input.sids && input.sids.byteLength > 0) {
      const validSids = validateSidsFraming(input.sids);
      sidsB64 = toB64(validSids);
      if (!derivedMaterial && input.device.android_id && input.device.state?.profile_data) {
        const mid60 = decodeProfileData60(input.device.state.profile_data);
        if (mid60) {
          derivedMaterial = [validSids, input.device.android_id, mid60];
        }
      }
    }
    const record: AccountRecord = {
      id,
      username: input.username?.trim() || undefined,
      region: input.region?.trim().toLowerCase() || undefined,
      device: input.device,
      session: input.session,
      sidsB64,
      updatedAt: Date.now(),
    };
    const seedCtx =
      input.classicSeedContext ??
      (input.classicFallbackSeed || derivedMaterial
        ? new ClassicSeedContext({
            fallbackSeed: input.classicFallbackSeed,
            accountMaterial: derivedMaterial,
          })
        : undefined);
    const entry = this.registerInMemory(record, seedCtx);
    await this.enqueuePersist(id, async () => {
      if (this.accounts.get(id)?.client !== entry.client) return;
      await this.stateStore.set(`${ACCOUNT_PREFIX}${id}.json`, JSON.stringify(record));
    });
    if (input.setDefault || input.makeDefault || !this.defaultAccountId) {
      this.defaultAccountId = id;
      await this.stateStore.set(DEFAULT_ACCOUNT_KEY, id);
    }
    return {
      id,
      username: record.username,
      region: record.region,
      dsid: String(record.session.dsid),
      storefront: entry.client.storefront,
      isDefault: id === this.defaultAccountId,
    };
  }

  /** Persists and hot-loads `IC-Info.sids` for an existing account without restart (Go #67). */
  async setAccountSids(selector: string, sids: Uint8Array): Promise<void> {
    const acc = this.resolveAccount(selector);
    const valid = validateSidsFraming(sids);
    acc.record.sidsB64 = toB64(valid);
    acc.record.updatedAt = Date.now();
    if (acc.record.device.android_id && acc.record.device.state?.profile_data) {
      const mid60 = decodeProfileData60(acc.record.device.state.profile_data);
      if (mid60) {
        acc.client.classicSeedContext.setAccountMaterial(valid, acc.record.device.android_id, mid60);
      }
    }
    await this.enqueuePersist(acc.record.id, async () => {
      if (this.accounts.get(acc.record.id)?.client !== acc.client) return;
      await this.stateStore.set(`${ACCOUNT_PREFIX}${acc.record.id}.json`, JSON.stringify(acc.record));
    });
  }

  /**
   * Migrates and imports a complete legacy wrapper directory file map into this Manager,
   * persisting credentials (through `stateStore`, including any `EncryptedStateStore` codec)
   * and binding `IC-Info.sids` for Classic playback when valid.
   */
  async importWrapperFiles(
    files: WrapperFileMap,
    opts?: WrapperConvertOptions & {
      username?: string;
      region?: string;
      setDefault?: boolean;
    },
  ): Promise<{
    account: ManagedAccountSummary;
    bundle: WrapperBundle;
  }> {
    const bundle = convertWrapperFiles(files, opts);
    let validSids: Uint8Array | undefined;
    try {
      validSids = validateSidsFraming(bundle.sids);
    } catch {
      // Allow synthetic/non-framed SIDS blobs during migration; real IC-Info.sids auto-binds Classic.
    }
    const account = await this.importAccount({
      device: bundle.device,
      session: bundle.session,
      sids: validSids,
      username: opts?.username,
      region: opts?.region,
      setDefault: opts?.setDefault ?? true,
    });
    return { account, bundle };
  }

  exportAccount(selector = ""): { device: DeviceProfileFile; session: StoreSessionFile; sids?: Uint8Array } {
    const acc = this.resolveAccount(selector);
    return {
      device: structuredClone(acc.record.device),
      session: structuredClone(acc.record.session),
      sids: acc.record.sidsB64 ? fromB64(acc.record.sidsB64) : undefined,
    };
  }

  async removeAccount(selector: string): Promise<void> {
    const acc = this.resolveAccount(selector);
    this.accounts.delete(acc.record.id);
    await this.enqueuePersist(acc.record.id, async () => {
      if (this.accounts.has(acc.record.id)) return;
      await this.stateStore.delete(`${ACCOUNT_PREFIX}${acc.record.id}.json`);
    });
    if (this.defaultAccountId === acc.record.id) {
      this.defaultAccountId = this.accounts.keys().next().value ?? "";
      if (this.defaultAccountId) await this.stateStore.set(DEFAULT_ACCOUNT_KEY, this.defaultAccountId);
      else await this.stateStore.delete(DEFAULT_ACCOUNT_KEY);
    }
  }

  /**
   * Provisions a device (if needed) and logs in with Apple ID + password (+ optional 6-digit 2FA code).
   * Serializes concurrent logins/automatic relogins for the same email so callers share one
   * refreshed session instead of racing (Hiro `1c870e1`).
   * Throws TwoFactorRequiredError if Apple requests a 6-digit code (-22947).
   */
  async login(
    email: string,
    password: string,
    opts?: LoginOptions & { region?: string; setDefault?: boolean },
  ): Promise<ManagedAccountSummary> {
    const flightKey = email.trim().toLowerCase();
    const existingFlight = this.loginFlights.get(flightKey);
    if (existingFlight) return existingFlight;

    let flight!: Promise<ManagedAccountSummary>;
    flight = (async () => {
      try {
        const existing = this.findAccount(email);
        const { device, session } = await provisionAndLogin(this.http, email, password, {
          ...opts,
          existingDevice: opts?.existingDevice ?? existing?.record.device ?? null,
        });
        if (existing) existing.client.replaceSession(session);
        return await this.importAccount({
          device,
          session,
          sids: existing?.record.sidsB64 ? fromB64(existing.record.sidsB64) : undefined,
          username: email,
          region: opts?.region ?? existing?.record.region,
          setDefault: opts?.setDefault ?? true,
        });
      } finally {
        if (this.loginFlights.get(flightKey) === flight) {
          this.loginFlights.delete(flightKey);
        }
      }
    })();
    this.loginFlights.set(flightKey, flight);
    return flight;
  }

  private findAccount(selector: string): ManagedAccount | undefined {
    const sel = selector.trim();
    if (!sel) {
      return this.defaultAccountId
        ? this.accounts.get(this.defaultAccountId)
        : this.accounts.values().next().value;
    }
    const direct = this.accounts.get(sel);
    if (direct) return direct;
    const low = sel.toLowerCase();
    // Prefer defaultAccount when picking by region (amcore-hiro-go ee8b11d).
    const defAcc = this.defaultAccountId ? this.accounts.get(this.defaultAccountId) : undefined;
    if (defAcc && defAcc.record.region?.toLowerCase() === low) {
      return defAcc;
    }
    for (const acc of this.accounts.values()) {
      if (acc.record.username?.toLowerCase() === low) return acc;
      if (String(acc.record.session.dsid) === sel) return acc;
    }
    for (const acc of this.accounts.values()) {
      if (acc.record.region?.toLowerCase() === low) return acc;
    }
    return undefined;
  }

  resolveAccount(selector = ""): ManagedAccount {
    const found = this.findAccount(selector);
    if (!found) {
      throw new CoreError(
        "signIn",
        "manager.resolveAccount",
        selector ? `no account matching "${selector}"` : "no signed-in Apple Music accounts",
      );
    }
    return found;
  }

  client(selector = ""): Client {
    return this.resolveAccount(selector).client;
  }

  // --- High-level Multi-Account Operations ---

  dispatch(
    adamId: string,
    opts?: { selector?: string; bootstrap?: boolean; signal?: AbortSignal; onTrace?: (entry: RouteTraceEntry) => void },
  ): Promise<DispatchResult> {
    return this.client(opts?.selector).dispatch(adamId, opts);
  }

  key(
    adamId: string,
    keyUri: string,
    opts?: {
      selector?: string;
      certUrl?: string;
      tllvOptions?: SpcTllvOptions;
      forceRefresh?: boolean;
      signal?: AbortSignal;
      onTrace?: (entry: RouteTraceEntry) => void;
    },
  ): Promise<FairPlayKey> {
    const acc = this.resolveAccount(opts?.selector);
    return this.keys.getOrFetch(
      acc.record.id,
      keyUri,
      () => acc.client.fetchKey(adamId, keyUri, opts),
      opts?.forceRefresh,
    );
  }

  mediaUserToken(opts?: { selector?: string; forceRefresh?: boolean; signal?: AbortSignal }): Promise<string> {
    return this.client(opts?.selector).mediaUserToken(opts?.forceRefresh, opts?.signal);
  }

  webPlayback(
    adamId: string,
    opts?: { selector?: string; signal?: AbortSignal },
  ): Promise<WebPlaybackResult> {
    return this.client(opts?.selector).webPlayback(adamId, opts?.signal);
  }

  acquireWebPlaybackLicense(opts: {
    selector?: string;
    adamId: string;
    keySystem: string;
    keyUri: string;
    challenge: Uint8Array | string;
    isLibrary?: boolean;
    userInitiated?: boolean;
    signal?: AbortSignal;
  }): Promise<WebPlaybackLicenseResult> {
    return this.client(opts.selector).acquireWebPlaybackLicense(opts);
  }

  acquireFairPlayMusicVideoKey(
    adamId: string,
    keyUri: string,
    opts?: {
      selector?: string;
      keyServerUrl?: string;
      keyCertUrl?: string;
      certDer?: Uint8Array;
      forceRefresh?: boolean;
      signal?: AbortSignal;
    },
  ): Promise<FairPlayKey> {
    const acc = this.resolveAccount(opts?.selector);
    const cacheKey = opts?.keyServerUrl?.trim()
      ? `mv:${opts.keyServerUrl.trim()}|${keyUri.trim()}`
      : `mv:${keyUri.trim()}`;
    return this.keys.getOrFetch(
      acc.record.id,
      cacheKey,
      () => acc.client.acquireFairPlayMusicVideoKey(adamId, keyUri, opts),
      opts?.forceRefresh,
    );
  }

  classicDispatch(
    adamId: string,
    opts?: {
      selector?: string;
      media?: "audio" | "video" | "all";
      includeSubtitles?: boolean;
      signal?: AbortSignal;
    },
  ): Promise<ClassicDispatchResult> {
    return this.client(opts?.selector).classicDispatch(adamId, opts);
  }

  checkSubscriptionStatus(
    selector = "",
    opts?: { allowOnline?: boolean; signal?: AbortSignal },
  ): Promise<SubscriptionStatus> {
    return this.client(selector).checkSubscriptionStatus(opts);
  }

  checkSession(
    selector = "",
    signal?: AbortSignal,
  ): Promise<{ valid: boolean; subscription: SubscriptionStatus; reason?: string }> {
    return this.client(selector).checkSession(signal);
  }

  startLease(selector = "", signal?: AbortSignal): Promise<LeaseState> {
    return this.client(selector).startLease(signal);
  }

  renewLease(selector = "", lease?: LeaseState | null, adamId?: string, signal?: AbortSignal): Promise<LeaseState> {
    return this.client(selector).renewLease(lease, adamId, signal);
  }

  downloadLease(selector: string, adamId: string, signal?: AbortSignal): Promise<LeaseState> {
    return this.client(selector).downloadLease(adamId, signal);
  }

  /**
   * Single-flight subscription playback lease manager (aligned with amcore-hiro-go 28086d1):
   * returns the active cached lease if valid, or starts/renews it once across concurrent callers.
   */
  async ensurePlaybackLease(
    selector = "",
    opts?: { adamId?: string; renewBufferMs?: number; signal?: AbortSignal },
  ): Promise<LeaseState> {
    const acc = this.resolveAccount(selector);
    const id = acc.record.id;
    const now = Date.now();
    const bufferMs = opts?.renewBufferMs ?? DEFAULT_LEASE_RENEW_BUFFER_MS;
    const existing = this.leases.get(id);
    if (existing && !isLeaseExpired(existing, now) && !leaseNeedsRenew(existing, now, bufferMs)) {
      return existing;
    }
    const inFlight = this.leaseFlights.get(id);
    if (inFlight) return inFlight;

    const flight = (async () => {
      try {
        const fresh =
          existing && existing.active && !isLeaseExpired(existing, Date.now())
            ? await acc.client.renewLease(existing, opts?.adamId, opts?.signal)
            : await acc.client.startLease(opts?.signal);
        this.leases.set(id, fresh);
        return fresh;
      } finally {
        this.leaseFlights.delete(id);
      }
    })();
    this.leaseFlights.set(id, flight);
    return flight;
  }

  /** Releases local cached lease state for an account (0 HTTP calls). */
  stopLease(selector = ""): void {
    const acc = this.findAccount(selector);
    if (!acc) return;
    const existing = this.leases.get(acc.record.id);
    if (existing) {
      releaseLocalLease(existing);
      this.leases.delete(acc.record.id);
    }
  }

  radioStation(
    stationId: string,
    opts?: { selector?: string; storefront?: string; signal?: AbortSignal },
  ): Promise<RadioStationInfo> {
    return this.client(opts?.selector).radioStation(stationId, opts?.storefront, opts?.signal);
  }

  radioStationNextTracks(
    stationId: string,
    opts?: { selector?: string; limit?: number; signal?: AbortSignal },
  ): Promise<CatalogSong[]> {
    return this.client(opts?.selector).radioStationNextTracks(stationId, {
      limit: opts?.limit,
      signal: opts?.signal,
    });
  }

  radioPlayAsset(
    playParams: Record<string, unknown>,
    opts?: { selector?: string; allowedKeyServers?: readonly string[]; signal?: AbortSignal },
  ): Promise<RadioAsset> {
    return this.client(opts?.selector).radioPlayAsset(playParams, {
      allowedKeyServers: opts?.allowedKeyServers,
      signal: opts?.signal,
    });
  }

  radioKey(
    keyUri: string,
    certUrlOrDer: string | Uint8Array,
    opts?: {
      selector?: string;
      keyServerUrl?: string;
      event?: string;
      stationId?: string;
      queryParameters?: Record<string, unknown>;
      allowedKeyServers?: readonly string[];
      forceRefresh?: boolean;
      signal?: AbortSignal;
    },
  ): Promise<FairPlayKey> {
    const acc = this.resolveAccount(opts?.selector);
    return this.keys.getOrFetch(
      acc.record.id,
      keyUri,
      () => acc.client.fetchRadioKey(keyUri, certUrlOrDer, opts),
      opts?.forceRefresh,
    );
  }

  listDeviceSlots(selector = "", signal?: AbortSignal): Promise<DeviceSlotList> {
    return this.client(selector).listDeviceSlots(signal);
  }

  removeDeviceSlot(selector: string, guid: string, signal?: AbortSignal): Promise<void> {
    return this.client(selector).removeDeviceSlot(guid, signal);
  }
}
