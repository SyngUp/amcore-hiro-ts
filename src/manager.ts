// In-process multi-account native Apple Music Manager (aligned with amcore-hiro-go/manager.go).
// Handles account registry, selector routing (id / username / region / default),
// interactive Apple ID + 2FA login, single-flight KeyStore, Leases, Live Radio, and Device Slots.

import { provisionAndLogin, type LoginOptions } from "./account/login.js";
import type { DeviceSlotList } from "./account/slots.js";
import { Client, type DispatchResult } from "./client.js";
import { sha256 } from "./crypto/sha256.js";
import { KeyStore, type FairPlayKey } from "./keystore.js";
import type { LeaseState } from "./lease.js";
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
import { toHex, utf8 } from "./util/bytes.js";
import { CoreError } from "./util/errors.js";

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
  private defaultAccountId = "";

  private constructor(opts: ManagerOptions) {
    this.http = opts.http;
    this.directHttp = opts.directHttp;
    this.stateStore = opts.stateStore ?? new MemoryStateStore();
    this.keys = new KeyStore(opts.keyCache);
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
      try {
        const record = JSON.parse(raw) as AccountRecord;
        if (record?.id && record.device?.guid && record.session?.dsid) {
          this.registerInMemory(record);
        }
      } catch {
        // skip corrupted account entry
      }
    }
    const def = (await this.stateStore.get(DEFAULT_ACCOUNT_KEY))?.trim() ?? "";
    if (def && this.accounts.has(def)) {
      this.defaultAccountId = def;
    } else {
      this.defaultAccountId = this.accounts.keys().next().value ?? "";
    }
  }

  private registerInMemory(record: AccountRecord): ManagedAccount {
    const client = new Client(record.device, record.session, {
      http: this.http,
      directHttp: this.directHttp,
      onSessionUpdated: async (updatedSession) => {
        record.session = updatedSession;
        record.updatedAt = Date.now();
        await this.stateStore.set(`${ACCOUNT_PREFIX}${record.id}.json`, JSON.stringify(record));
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
    username?: string;
    region?: string;
    setDefault?: boolean;
  }): Promise<ManagedAccountSummary> {
    const id = deriveAccountId(input.username || String(input.session.dsid));
    const record: AccountRecord = {
      id,
      username: input.username?.trim() || undefined,
      region: input.region?.trim().toLowerCase() || undefined,
      device: input.device,
      session: input.session,
      updatedAt: Date.now(),
    };
    const entry = this.registerInMemory(record);
    await this.stateStore.set(`${ACCOUNT_PREFIX}${id}.json`, JSON.stringify(record));
    if (input.setDefault || !this.defaultAccountId) {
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

  exportAccount(selector = ""): { device: DeviceProfileFile; session: StoreSessionFile } {
    const acc = this.resolveAccount(selector);
    return {
      device: structuredClone(acc.record.device),
      session: structuredClone(acc.record.session),
    };
  }

  async removeAccount(selector: string): Promise<void> {
    const acc = this.resolveAccount(selector);
    this.accounts.delete(acc.record.id);
    await this.stateStore.delete(`${ACCOUNT_PREFIX}${acc.record.id}.json`);
    if (this.defaultAccountId === acc.record.id) {
      this.defaultAccountId = this.accounts.keys().next().value ?? "";
      if (this.defaultAccountId) await this.stateStore.set(DEFAULT_ACCOUNT_KEY, this.defaultAccountId);
      else await this.stateStore.delete(DEFAULT_ACCOUNT_KEY);
    }
  }

  /**
   * Provisions a device (if needed) and logs in with Apple ID + password (+ optional 6-digit 2FA code).
   * Throws TwoFactorRequiredError if Apple requests a 6-digit code (-22947).
   */
  async login(
    email: string,
    password: string,
    opts?: LoginOptions & { region?: string; setDefault?: boolean },
  ): Promise<ManagedAccountSummary> {
    const existing = this.findAccount(email);
    const { device, session } = await provisionAndLogin(this.http, email, password, {
      ...opts,
      existingDevice: opts?.existingDevice ?? existing?.record.device ?? null,
    });
    return this.importAccount({
      device,
      session,
      username: email,
      region: opts?.region,
      setDefault: opts?.setDefault ?? true,
    });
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
    for (const acc of this.accounts.values()) {
      if (acc.record.username?.toLowerCase() === low) return acc;
      if (String(acc.record.session.dsid) === sel) return acc;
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
    opts?: { selector?: string; signal?: AbortSignal; onTrace?: (entry: RouteTraceEntry) => void },
  ): Promise<DispatchResult> {
    return this.client(opts?.selector).dispatch(adamId, opts);
  }

  key(
    adamId: string,
    keyUri: string,
    opts?: {
      selector?: string;
      certUrl?: string;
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

  startLease(selector = "", signal?: AbortSignal): Promise<LeaseState> {
    return this.client(selector).startLease(signal);
  }

  renewLease(selector = "", lease?: LeaseState | null, adamId?: string, signal?: AbortSignal): Promise<LeaseState> {
    return this.client(selector).renewLease(lease, adamId, signal);
  }

  downloadLease(selector: string, adamId: string, signal?: AbortSignal): Promise<LeaseState> {
    return this.client(selector).downloadLease(adamId, signal);
  }

  radioStation(
    stationId: string,
    opts?: { selector?: string; storefront?: string; signal?: AbortSignal },
  ): Promise<RadioStationInfo> {
    return this.client(opts?.selector).radioStation(stationId, opts?.storefront, opts?.signal);
  }

  radioPlayAsset(
    playParams: Record<string, unknown>,
    opts?: { selector?: string; signal?: AbortSignal },
  ): Promise<RadioAsset> {
    return this.client(opts?.selector).radioPlayAsset(playParams, opts?.signal);
  }

  radioKey(
    keyUri: string,
    certUrlOrDer: string | Uint8Array,
    opts?: { selector?: string; keyServerUrl?: string; event?: string; forceRefresh?: boolean; signal?: AbortSignal },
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
