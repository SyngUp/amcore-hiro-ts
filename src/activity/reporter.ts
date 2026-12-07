// MusicKit play-activity reporting state machine (aligned with amcore-hiro-go/activity/activity.go).
// Zero DOM dependency; callers wire browser `pagehide`/`visibilitychange` directly to `flush()`.

import { assertAllowedCredentialURL, type HttpClient } from "../net/http.js";
import { utf8 } from "../util/bytes.js";
import { cryptoRandom } from "../util/rng.js";

export const DEFAULT_ACTIVITY_ENDPOINT = "https://universal-activity-service.itunes.apple.com/play";

export const ActivityEvent = {
  End: 0,
  Start: 1,
} as const;

export const EndReason = {
  Other: 1,
  SkippedForward: 2,
  Paused: 3,
  ChangedItem: 5,
  NaturalEnd: 7,
  ScrubBegin: 12,
  ScrubEnd: 13,
  SkippedBackward: 14,
  Exited: 17,
} as const;

export const ContainerType = {
  None: 0,
  Radio: 1,
  Playlist: 2,
  Album: 3,
  Artist: 4,
} as const;

export interface ActivityContainer {
  type: number;
  ids?: Record<string, unknown>;
  feature?: string;
}

export interface ActivityMode {
  autoplay?: boolean;
  shuffle?: boolean;
  /** 0 = off, 1 = repeat all, 2 = repeat one */
  repeat?: number;
}

export interface ActivityTrack {
  id: string;
  durationSec: number;
  isLibrary?: boolean;
  container?: ActivityContainer;
}

export interface ActivityReporterConfig {
  http: HttpClient;
  getAuth: () => Promise<{ developerToken: string; mediaUserToken: string; storefront: string } | null>;
  endpoint?: string;
  origin?: string;
  userAgent?: string;
  buildVersion?: string;
  /** Optional hook for unit testing or custom transport (e.g. sendBeacon fallback). */
  onDeliver?: (payload: Record<string, unknown>) => Promise<void> | void;
}

function randomUuid(): string {
  const b = cryptoRandom(16);
  b[6] = (b[6]! & 0x0f) | 0x40;
  b[8] = (b[8]! & 0x3f) | 0x80;
  const hex = [...b].map((x) => x.toString(16).padStart(2, "0")).join("");
  return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}-${hex.slice(20)}`;
}

function sameContainer(a?: ActivityContainer, b?: ActivityContainer): boolean {
  if (!a && !b) return true;
  if (!a || !b) return false;
  if (a.type !== b.type) return false;
  const ka = Object.keys(a.ids ?? {}).sort();
  const kb = Object.keys(b.ids ?? {}).sort();
  if (ka.length !== kb.length) return false;
  for (let i = 0; i < ka.length; i++) {
    if (ka[i] !== kb[i] || String(a.ids?.[ka[i]!]) !== String(b.ids?.[kb[i]!])) return false;
  }
  return true;
}

function encodePlayMode(m: ActivityMode): { autoPlayMode: number; shuffleMode: number; repeatMode: number } {
  return {
    autoPlayMode: m.autoplay ? 2 : 1,
    shuffleMode: m.shuffle ? 2 : 1,
    repeatMode: m.repeat === 2 ? 2 : m.repeat === 1 ? 3 : 1,
  };
}

interface ActiveSpan {
  track: ActivityTrack;
  startPosSec: number;
  startedAtMs: number;
  sessionId: string;
}

export class ActivityReporter {
  private readonly cfg: ActivityReporterConfig;
  private readonly endpoint: string;
  private readonly origin: string;
  private readonly userAgent: string;
  private readonly buildVersion: string;

  private mode: ActivityMode = {};
  private active: ActiveSpan | null = null;
  private lastContainer?: ActivityContainer;
  private pendingChain: Promise<void> = Promise.resolve();

  constructor(cfg: ActivityReporterConfig) {
    this.cfg = cfg;
    this.endpoint = cfg.endpoint || DEFAULT_ACTIVITY_ENDPOINT;
    this.origin = cfg.origin || "https://music.apple.com";
    this.userAgent =
      cfg.userAgent ||
      "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.0 Safari/605.1.15";
    this.buildVersion = cfg.buildVersion || "2644.9.0-external";
  }

  setMode(mode: ActivityMode): void {
    this.mode = { ...mode };
  }

  /** Begin playing a track (automatically closes any prior active span with ChangedItem). */
  start(track: ActivityTrack, positionSec = 0): void {
    if (this.active) {
      this.endActive(positionSec, EndReason.ChangedItem);
    }
    const containerChanged = !sameContainer(this.lastContainer, track.container);
    this.lastContainer = track.container;
    const sessionId = randomUuid();
    this.active = {
      track,
      startPosSec: Math.max(0, positionSec),
      startedAtMs: Date.now(),
      sessionId,
    };
    this.enqueueEvent(this.buildPayload(this.active, ActivityEvent.Start, positionSec, undefined, containerChanged));
  }

  pause(positionSec: number): void {
    this.endActive(positionSec, EndReason.Paused);
  }

  scrub(fromSec: number, toSec: number): void {
    if (!this.active) return;
    const track = this.active.track;
    this.endActive(fromSec, EndReason.ScrubBegin);
    const sessionId = randomUuid();
    this.active = {
      track,
      startPosSec: Math.max(0, toSec),
      startedAtMs: Date.now(),
      sessionId,
    };
    this.enqueueEvent(this.buildPayload(this.active, ActivityEvent.Start, toSec, EndReason.ScrubEnd, false));
  }

  skipForward(positionSec: number): void {
    this.endActive(positionSec, EndReason.SkippedForward);
  }

  skipBackward(positionSec: number): void {
    this.endActive(positionSec, EndReason.SkippedBackward);
  }

  naturalEnd(positionSec: number): void {
    this.endActive(positionSec, EndReason.NaturalEnd);
  }

  /** Flush current active span (e.g. on pagehide / visibilitychange / app exit). */
  async flush(positionSec?: number): Promise<void> {
    if (this.active) {
      const pos = positionSec ?? this.active.startPosSec + (Date.now() - this.active.startedAtMs) / 1000;
      this.endActive(pos, EndReason.Exited);
    }
    await this.pendingChain;
  }

  private endActive(positionSec: number, endReason: number): void {
    if (!this.active) return;
    const span = this.active;
    this.active = null;
    this.enqueueEvent(this.buildPayload(span, ActivityEvent.End, positionSec, endReason, false));
  }

  private buildPayload(
    span: ActiveSpan,
    eventType: number,
    positionSec: number,
    endReason: number | undefined,
    containerChanged: boolean,
  ): Record<string, unknown> {
    const now = Date.now();
    const container = span.track.container;
    const event: Record<string, unknown> = {
      "event-type": eventType,
      "event-timestamp": now,
      "item-type": 1,
      "media-type": 0,
      "build-version": this.buildVersion,
      "client-type": 16,
      "feature-name": container?.feature || "music_kit-integration",
      "item-id": span.track.id,
      "item-duration": Math.round(Math.max(0, span.track.durationSec) * 1000),
      "media-duration": Math.round(Math.max(0, span.track.durationSec) * 1000),
      "start-position": Math.round(span.startPosSec * 1000),
      "end-position": Math.round(Math.max(0, positionSec) * 1000),
      "play-session-id": span.sessionId,
      "container-type": container?.type ?? ContainerType.None,
      "container-ids": container?.ids ?? {},
      "start-reason-hint": containerChanged ? 1 : 0,
      ...encodePlayMode(this.mode),
    };
    if (endReason !== undefined) event["end-reason-type"] = endReason;
    if (span.track.isLibrary) event["library-item-id"] = span.track.id;
    return { events: [event] };
  }

  private enqueueEvent(payload: Record<string, unknown>): void {
    this.pendingChain = this.pendingChain
      .then(() => this.deliver(payload))
      .catch(() => {
        // Play activity is best-effort telemetry; never break playback.
      });
  }

  private async deliver(payload: Record<string, unknown>): Promise<void> {
    if (this.cfg.onDeliver) {
      await this.cfg.onDeliver(payload);
      return;
    }
    const auth = await this.cfg.getAuth();
    if (!auth || !auth.developerToken || !auth.mediaUserToken) return;
    assertAllowedCredentialURL(this.endpoint);
    await this.cfg.http.do({
      method: "POST",
      url: this.endpoint,
      headers: {
        Authorization: `Bearer ${auth.developerToken}`,
        "Media-User-Token": auth.mediaUserToken,
        Origin: this.origin,
        Referer: `${this.origin}/`,
        "User-Agent": this.userAgent,
        "Content-Type": "application/json",
        "X-Apple-Store-Front": auth.storefront,
      },
      body: utf8(JSON.stringify(payload)),
    });
  }
}
