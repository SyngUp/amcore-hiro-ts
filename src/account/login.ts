// Pure-TS port of amcore-hiro-go/account/store.go (CookieJar, Bag, SAP, Store Login & 2FA).
import {
  androidIDFromUsername,
  androidUserAgent,
  buildIdentity,
  guidF2,
  identityFromUsername,
  normalizeAndroidUserAgent,
} from "../fairplay/identity.js";
import { header, headerValues, type HttpClient, type HttpResponse } from "../net/http.js";
import { plistEncode, type PlistDict } from "../util/plist.js";
import type { DeviceProfileFile, SessionCookie, StoreSessionFile } from "../store/types.js";
import { fromB64, utf8 } from "../util/bytes.js";
import { machineIDHeaderFromState, otpHeaderFromState } from "./adi.js";
import { AuthoritativeClock } from "./clock.js";
import {
  DEFAULT_AGENT,
  DEFAULT_STOREFRONT,
  STORE_BAG_URL,
  bagRequestUrl,
  decodePlistOrJSON,
  deviceProfileUserAgent,
  provisionStore,
  provisionStoreFromChallenge,
  storefrontRegion,
} from "./provisioning.js";
import { openSAPSession, type SAPSession } from "./sap.js";
import {
  extractDialogMessage,
  sanitizeAccountFlags,
  sanitizeSubscriptionStatus,
  serviceErrorHint,
} from "./session-status.js";

export const AMD_DATA_HEADER = "x-apple-amd-data";
export const AMD_ACTION_HEADER = "x-apple-amd-action";

export type LoginProvisioner = (
  spim: Uint8Array,
  result: PlistDict,
  response: HttpResponse,
) => Promise<DeviceProfileFile> | DeviceProfileFile;

export class TwoFactorRequiredError extends Error {
  constructor(message = "需要 6 位 Apple ID 双重认证验证码 (-22947)") {
    super(message);
    this.name = "TwoFactorRequiredError";
  }
}

export class CookieJar {
  private cookies: SessionCookie[] = [];

  updateFromHeaders(rawURL: string, headers: Map<string, string[]>): void {
    let u: URL;
    try {
      u = new URL(rawURL);
    } catch {
      return;
    }
    const host = u.hostname;
    const path = u.pathname || "/";
    const setCookies = headerValues({ headers }, "set-cookie");
    for (const sc of setCookies) {
      const parts = sc.split(";");
      if (parts.length === 0) continue;
      const first = parts[0]!.trim();
      const eq = first.indexOf("=");
      if (eq <= 0) continue;
      const name = first.slice(0, eq).trim();
      const value = first.slice(eq + 1).trim();
      if (!name) continue;
      const cookie: SessionCookie = { name, value, domain: host, path };
      for (let i = 1; i < parts.length; i++) {
        const attr = parts[i]!.trim();
        const low = attr.toLowerCase();
        if (low.startsWith("domain=")) {
          cookie.domain = attr.slice(7).trim();
        } else if (low.startsWith("path=")) {
          cookie.path = attr.slice(5).trim();
        } else if (low.startsWith("expires=")) {
          const ts = Date.parse(attr.slice(8).trim());
          if (!Number.isNaN(ts)) cookie.expires = Math.floor(ts / 1000);
        } else if (low.startsWith("max-age=")) {
          const secs = Number.parseInt(attr.slice(8).trim(), 10);
          if (Number.isFinite(secs)) cookie.expires = Math.floor(Date.now() / 1000) + secs;
        }
      }
      this.cookies = this.cookies.filter(
        (existing) => existing.name !== cookie.name || existing.domain !== cookie.domain,
      );
      this.cookies.push(cookie);
    }
  }

  headerFor(rawURL: string): string {
    let u: URL;
    try {
      u = new URL(rawURL);
    } catch {
      return "";
    }
    const host = u.hostname.toLowerCase();
    const path = u.pathname || "/";
    const now = Date.now() / 1000;
    return this.cookies
      .filter((c) => {
        if (c.expires !== undefined && c.expires <= now) return false;
        const dom = (c.domain || ".apple.com").replace(/^\./, "").toLowerCase();
        if (host !== dom && !host.endsWith("." + dom)) return false;
        return path.startsWith(c.path || "/");
      })
      .sort((a, b) => (b.path || "/").length - (a.path || "/").length)
      .map((c) => `${c.name}=${c.value}`)
      .join("; ");
  }

  mergeBodyCookies(rawURL: string, bodyCookies: unknown): void {
    const dict = asDict(bodyCookies);
    if (!dict) return;
    let fallbackHost = "";
    try {
      fallbackHost = new URL(rawURL).hostname;
    } catch {
      fallbackHost = "";
    }
    for (const [cname, rawEntry] of Object.entries(dict)) {
      if (!cname) continue;
      const entry = asDict(rawEntry);
      if (!entry) continue;
      const cvalue = typeof entry.value === "string" ? entry.value : "";
      if (!cvalue) continue;
      const cdomain =
        typeof entry.domain === "string" && entry.domain.trim()
          ? entry.domain.trim()
          : fallbackHost;
      const cpath = typeof entry.path === "string" && entry.path.trim() ? entry.path.trim() : "/";
      let expires: number | undefined;
      if (entry.expires instanceof Date && !Number.isNaN(entry.expires.getTime())) {
        expires = Math.floor(entry.expires.getTime() / 1000);
      } else if (typeof entry.expires === "string" && entry.expires.trim()) {
        const ts = Date.parse(entry.expires.trim());
        if (!Number.isNaN(ts)) expires = Math.floor(ts / 1000);
      } else if (typeof entry.expires === "number" && Number.isFinite(entry.expires)) {
        expires = Math.trunc(entry.expires);
      }
      this.cookies = this.cookies.filter(
        (existing) => existing.name !== cname || existing.domain !== cdomain,
      );
      this.cookies.push({ name: cname, value: cvalue, domain: cdomain, path: cpath, expires });
    }
  }

  all(): SessionCookie[] {
    return this.cookies.map((c) => ({ ...c }));
  }
}

function stringField(doc: PlistDict | undefined, key: string): string {
  if (!doc) return "";
  const v = doc[key];
  if (typeof v === "string") return v;
  if (typeof v === "number" && Number.isFinite(v)) return String(Math.trunc(v));
  if (typeof v === "bigint") return v.toString();
  return "";
}

function asDict(v: unknown): PlistDict | undefined {
  return v && typeof v === "object" && !Array.isArray(v) && !(v instanceof Uint8Array)
    ? (v as PlistDict)
    : undefined;
}

function storefrontFromBag(bag: PlistDict): string {
  const id = stringField(bag, "storeFrontId");
  if (!id) return "";
  return id + stringField(bag, "storefront-header-suffix");
}

function isSpChallenge(result: PlistDict, resp: HttpResponse): boolean {
  const msg = stringField(result, "customerMessage");
  if (msg.startsWith("AMD-Action::SP")) return true;
  return header(resp, AMD_ACTION_HEADER).trim().toUpperCase() === "SP";
}

export interface StoreAuthClientOptions {
  clock?: AuthoritativeClock;
  guid?: string;
  userAgent?: string;
  storefront?: string;
  provisioner?: LoginProvisioner;
}

export class StoreAuthClient {
  private bag: PlistDict | null = null;
  private sap: SAPSession | null = null;
  private storefront: string;
  private userAgent: string;
  private guid: string;
  readonly clock: AuthoritativeClock;

  private readonly http: HttpClient;
  private device: DeviceProfileFile | null;
  provisioner?: LoginProvisioner;

  constructor(
    http: HttpClient,
    device: DeviceProfileFile | null,
    clockOrOpts: AuthoritativeClock | StoreAuthClientOptions = new AuthoritativeClock(),
  ) {
    const opts: StoreAuthClientOptions =
      clockOrOpts instanceof AuthoritativeClock ? { clock: clockOrOpts } : clockOrOpts;
    this.http = http;
    this.device = device;
    this.clock = opts.clock ?? new AuthoritativeClock();
    this.storefront = opts.storefront || device?.storefront || "143441";
    this.guid = opts.guid || device?.guid || device?.store_guid || "";
    this.userAgent = opts.userAgent || (device ? deviceProfileUserAgent(device) : DEFAULT_AGENT);
    this.provisioner = opts.provisioner;
  }

  get activeDevice(): DeviceProfileFile | null {
    return this.device;
  }

  get activeUserAgent(): string {
    return this.userAgent;
  }

  get activeStorefront(): string {
    return this.storefront;
  }

  /** Rebinds AMD proofs, GUID, and User-Agent from a freshly provisioned DeviceProfileFile. */
  adoptDevice(device: DeviceProfileFile): void {
    this.device = device;
    if (device.guid) this.guid = device.guid;
    const ua = deviceProfileUserAgent(device);
    if (ua) this.userAgent = ua;
  }

  bagRequestUrl(): string {
    const sf = this.device?.storefront || this.storefront;
    return bagRequestUrl(STORE_BAG_URL, sf);
  }

  async loadBag(signal?: AbortSignal): Promise<PlistDict> {
    if (this.bag) return this.bag;
    const targetUrl = this.bagRequestUrl();
    const resp = await this.http.do({
      method: "GET",
      url: targetUrl,
      headers: { "User-Agent": this.userAgent },
      signal,
    });
    this.clock.updateFromResponse(targetUrl, resp.headers);
    if (resp.status !== 200) throw new Error(`auth: load bag HTTP ${resp.status}`);
    let doc = decodePlistOrJSON(resp.body);
    const ub = asDict(doc.urlBag);
    if (ub) doc = ub;
    const sf = storefrontFromBag(doc);
    if (sf) this.storefront = sf;
    this.bag = doc;
    return doc;
  }

  baseHeaders(): Record<string, string> {
    const { locale } = storefrontRegion(this.storefront);
    const hdrs: Record<string, string> = {
      "User-Agent": this.userAgent,
      "Content-Type": "application/x-apple-plist",
      "Accept-Language": locale.replace("_", "-"),
      "X-Apple-Store-Front": this.storefront,
    };
    if (this.device) {
      const now = this.clock.nowSeconds();
      hdrs["X-Apple-AMD-M"] = machineIDHeaderFromState(this.device.state);
      hdrs["X-Apple-AMD"] = otpHeaderFromState(this.device.state, now);
    }
    return hdrs;
  }

  async ensureSAP(signal?: AbortSignal): Promise<SAPSession> {
    if (this.sap && this.sap.ready()) return this.sap;
    const bag = await this.loadBag(signal);
    const { locale } = storefrontRegion(this.storefront);
    const common = {
      "User-Agent": this.userAgent,
      "Content-Type": "application/x-apple-plist",
      "Accept-Language": locale.replace("_", "-"),
    };
    const sap = await openSAPSession(this.http, bag, common, signal);
    this.sap = sap;
    return sap;
  }

  async login(
    email: string,
    password: string,
    opts?: {
      twoFactorCode?: string;
      onTwoFactorRequired?: () => Promise<string>;
      onStage?: (stage: string) => void;
      signal?: AbortSignal;
    },
  ): Promise<StoreSessionFile> {
    if (!email || !password) throw new Error("请输入 Apple ID 邮箱和密码");
    opts?.onStage?.("加载 Store 配置 (Bag)");
    const bag = await this.loadBag(opts?.signal);
    let authURL = typeof bag.authenticateAccount === "string" ? bag.authenticateAccount : "";
    if (!authURL.startsWith("https://")) {
      throw new Error("auth: bag missing authenticateAccount URL");
    }

    opts?.onStage?.("建立 FairPlay SAP 签名会话");
    const sap = await this.ensureSAP(opts?.signal);

    const jar = new CookieJar();
    let code = (opts?.twoFactorCode ?? "").replace(/\s+/g, "");
    let retried = false;
    let storefrontSwitched = false;
    let redirects = 0;
    // A client that already carries a valid ADI must never bootstrap via SP:
    // re-provisioning would overwrite a working device.json (Hiro 5b25dbe).
    let provisioned = Boolean(this.device?.state?.profile_data);

    for (;;) {
      const guid = this.device?.guid || this.device?.store_guid || this.guid;
      if (!guid) throw new Error("auth: device missing guid");
      const attempt = code || retried ? "2" : "1";
      opts?.onStage?.(code ? "提交二次验证码" : "验证 Apple ID 登录");
      const body = utf8(
        plistEncode({
          attempt,
          appleId: email,
          password: password + code,
          rmp: "0",
          createSession: "true",
          why: "signIn",
          guid,
        }),
      );
      const hdrs = this.baseHeaders();
      const cookieHdr = jar.headerFor(authURL);
      if (cookieHdr) hdrs["Cookie"] = cookieHdr;
      hdrs["X-Apple-ActionSignature"] = sap.base64Sign(body);

      const resp = await this.http.do({
        method: "POST",
        url: authURL,
        headers: hdrs,
        body,
        redirect: "manual",
        signal: opts?.signal,
      });
      jar.updateFromHeaders(authURL, resp.headers);
      this.clock.updateFromResponse(authURL, resp.headers);

      if (resp.status === 302 || resp.status === 307) {
        const loc = header(resp, "location");
        redirects++;
        if (!loc || redirects > 3) {
          throw new Error("auth: invalid store authentication redirect");
        }
        authURL = loc.startsWith("/") ? new URL(loc, authURL).toString() : loc;
        continue;
      }
      if (resp.status !== 200) {
        throw new Error(`auth: store authentication HTTP ${resp.status}`);
      }

      const res = decodePlistOrJSON(resp.body);
      if (!provisioned && this.provisioner && isSpChallenge(res, resp)) {
        let blob = header(resp, AMD_DATA_HEADER).trim();
        if (!blob) {
          throw new Error("auth: AMD provisioning challenge carried no amd-data header");
        }
        const rem = blob.length % 4;
        if (rem !== 0) blob += "=".repeat(4 - rem);
        const spimBytes = fromB64(blob);
        opts?.onStage?.("响应 AMD-Action::SP 挑战完成设备置备");
        const newDevice = await this.provisioner(spimBytes, res, resp);
        this.adoptDevice(newDevice);
        provisioned = true;
        continue;
      }

      const action = asDict(res.action);
      const actionKind = stringField(action, "kind");
      const mAllowed = res["m-allowed"] === true;
      const dsid = stringField(res, "dsPersonId");
      const pwTok = stringField(res, "passwordToken");

      // Native endpoints may confirm a session directly (m-allowed + dsPersonId/passwordToken)
      // without wrapping a SetUserAndReset action (Hiro d2c8a1a).
      const accepted = mAllowed && (actionKind === "SetUserAndReset" || !action || !actionKind);
      if (accepted && dsid && pwTok) {
        jar.mergeBodyCookies(authURL, res.cookies);
        const sf =
          header(resp, "x-set-apple-store-front") ||
          header(resp, "x-apple-store-front") ||
          this.storefront ||
          DEFAULT_STOREFRONT;
        const sessionOut: StoreSessionFile = {
          dsid,
          passwordToken: pwTok,
          storefront: sf,
          cookies: jar.all(),
          userAgent: this.userAgent,
          guid,
          machine_id: this.device ? machineIDHeaderFromState(this.device.state) : "",
        };
        const subStatus = sanitizeSubscriptionStatus(res.subscriptionStatus);
        if (subStatus) sessionOut.subscriptionStatus = subStatus;
        const acctFlags = sanitizeAccountFlags(res.accountFlags);
        if (acctFlags) sessionOut.accountFlags = acctFlags;
        return sessionOut;
      }

      const errCode = stringField(res, "errorCode");
      const failure = stringField(res, "failureType");
      const custMsg = stringField(res, "customerMessage");
      const statusStr = stringField(res, "status");
      const nextStorefront = header(resp, "x-set-apple-store-front").trim();
      if (
        !storefrontSwitched &&
        actionKind === "SetUserAndReset" &&
        !failure &&
        !errCode &&
        nextStorefront &&
        nextStorefront !== this.storefront
      ) {
        this.storefront = nextStorefront;
        storefrontSwitched = true;
        // Clear any already-consumed 2FA code before retrying on the new
        // storefront so Apple can accept the session cookies or issue a fresh challenge.
        code = "";
        continue;
      }
      if (errCode === "-22947" || (!failure && custMsg === "MZFinance.BadLogin.Configurator_message")) {
        if (code) throw new Error("验证码无效或已过期 (-22947)");
        if (!opts?.onTwoFactorRequired) throw new TwoFactorRequiredError();
        const rawCode = await opts.onTwoFactorRequired();
        const clean = rawCode.replace(/\s+/g, "");
        if (!/^\d{6}$/.test(clean)) throw new Error("验证码必须为 6 位数字");
        code = clean;
        continue;
      }
      if (failure === "-5000" && !retried && !code) {
        retried = true;
        continue;
      }
      const parts: string[] = [`failure ${failure || "unknown"}`];
      if (errCode) parts.push(`errorCode ${errCode}`);
      parts.push(`customer ${custMsg || "-"}`);
      parts.push(`action ${actionKind || "-"}`);
      if (res["m-allowed"] === false) {
        parts.push("m-allowed false");
      } else if (actionKind === "SetUserAndReset") {
        const missing: string[] = [];
        if (!mAllowed) missing.push("m-allowed");
        if (!dsid) missing.push("dsPersonId");
        if (!pwTok) missing.push("passwordToken");
        if (missing.length > 0) parts.push(`missing ${missing.join("/")}`);
      }
      if (statusStr && statusStr !== "0") parts.push(`status ${statusStr}`);
      const dialog = asDict(res.dialog);
      const dialogKind = stringField(dialog, "kind") || stringField(dialog, "type");
      if (dialogKind) parts.push(`dialog ${dialogKind}`);
      const dialogMsg = extractDialogMessage(res as Record<string, unknown>);
      if (dialogMsg) parts.push(`message ${dialogMsg}`);
      const hint = serviceErrorHint(errCode, failure, statusStr, custMsg);
      const base = `登录失败 (${parts.join(", ")})`;
      throw new Error(hint ? `${base} — ${hint}` : base);
    }
  }
}

export interface LoginOptions {
  existingDevice?: DeviceProfileFile | null;
  /** Optional explicit GSA/GSD pre-provisioning before login instead of first-boot SP bootstrap. */
  preProvision?: boolean;
  clock?: AuthoritativeClock;
  twoFactorCode?: string;
  onTwoFactorRequired?: () => Promise<string>;
  onDeviceReady?: (device: DeviceProfileFile) => void;
  onStage?: (stage: string) => void;
  signal?: AbortSignal;
}

export async function provisionAndLogin(
  http: HttpClient,
  email: string,
  password: string,
  opts?: LoginOptions,
): Promise<{ device: DeviceProfileFile; session: StoreSessionFile }> {
  const cleanEmail = email.trim();
  const expectedAid = androidIDFromUsername(cleanEmail);
  const existing = opts?.existingDevice ?? null;

  // Preserve an existing device's F2 segment (including legacy all-zero F2)
  // across re-provisioning or login-time SP challenges (Hiro 37e8a30).
  let id = identityFromUsername(cleanEmail);
  if (existing?.android_id) {
    const existingF2 = guidF2(existing.guid);
    if (existing.android_id === expectedAid) {
      id = identityFromUsername(cleanEmail, existingF2);
    } else {
      id = buildIdentity(existing.android_id, existingF2);
    }
  }

  let device: DeviceProfileFile | null =
    existing && existing.state?.secondary && (existing.guid === id.guid || existing.android_id === id.androidId)
      ? existing
      : null;

  const clock = opts?.clock ?? new AuthoritativeClock();

  if (!device && opts?.preProvision) {
    opts?.onStage?.("创建确定性设备凭证 (GSA/GSD Provisioning)");
    device = await provisionStore(http, id, DEFAULT_STOREFRONT, opts?.signal, { clock });
    opts?.onDeviceReady?.(device);
  }

  const authClient = new StoreAuthClient(http, device, {
    clock,
    guid: device?.guid || id.guid,
    userAgent: device ? deviceProfileUserAgent(device) : androidUserAgent(id.androidId),
    storefront: device?.storefront || DEFAULT_STOREFRONT,
  });

  // Attach AMD-Action::SP challenge provisioner ONLY for genuinely fresh
  // devices (no ADI yet): an existing provisioned profile must never be
  // overwritten by an unexpected SP challenge (Hiro 5b25dbe).
  if (!device) {
    authClient.provisioner = async (spim, _result, response) => {
      let finishUrl: string | undefined;
      try {
        const bag = await authClient.loadBag(opts?.signal);
        if (typeof bag["amd-finish-provisioning"] === "string") {
          finishUrl = bag["amd-finish-provisioning"];
        }
      } catch {
        // provisionStoreFromChallenge will fetch bag if finishUrl is absent
      }
      const spStorefront =
        header(response, "x-set-apple-store-front").trim() ||
        header(response, "x-apple-store-front").trim() ||
        authClient.activeStorefront ||
        DEFAULT_STOREFRONT;
      const provisioned = await provisionStoreFromChallenge(http, id, spim, {
        storefront: spStorefront,
        finishUrl,
        userAgent: authClient.activeUserAgent,
        clock: authClient.clock,
        signal: opts?.signal,
      });
      device = provisioned;
      opts?.onDeviceReady?.(provisioned);
      return provisioned;
    };
  }

  const session = await authClient.login(cleanEmail, password, {
    twoFactorCode: opts?.twoFactorCode,
    onTwoFactorRequired: opts?.onTwoFactorRequired,
    onStage: opts?.onStage,
    signal: opts?.signal,
  });

  if (authClient.activeDevice) {
    device = authClient.activeDevice;
  }
  if (!device) {
    // Fallback to explicit GSA/GSD provisioning only if Apple confirmed login
    // without issuing an AMD-Action::SP challenge.
    opts?.onStage?.("补齐设备凭证 (GSA/GSD Provisioning)");
    device = await provisionStore(http, id, session.storefront || DEFAULT_STOREFRONT, opts?.signal, {
      clock: authClient.clock,
    });
    opts?.onDeviceReady?.(device);
  }

  // Sync resolved storefront (and heal legacy dt!=66 Android UA) back to device profile.
  const platformLower = (device.platform_name || "").toLowerCase();
  const isAndroidPlatform = platformLower === "" || platformLower === "store" || platformLower === "android";
  const fixedUA =
    device.user_agent && isAndroidPlatform ? normalizeAndroidUserAgent(device.user_agent) : device.user_agent;
  if ((session.storefront && device.storefront !== session.storefront) || fixedUA !== device.user_agent) {
    device = {
      ...device,
      storefront: session.storefront || device.storefront,
      ...(fixedUA !== undefined ? { user_agent: fixedUA } : {}),
    };
  }
  if (!session.machine_id && device.state?.profile_data) {
    session.machine_id = machineIDHeaderFromState(device.state);
  }
  return { device, session };
}
