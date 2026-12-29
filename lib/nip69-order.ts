// NIP-69 (nips/69.md): P2P order events — kind 38383, tag z=order

export const nip69OrderKind = 38383;

const msHour = 60 * 60 * 1000;
const msDay = 24 * msHour;
const nip69PendingMaxAgeDays = 90;
const nip69RepublishGraceDays = 7; // keep if created_at recent despite past expiration

const tagValue = (tags: string[][], name: string): string | undefined => {
  const tag = tags.find((t) => t[0] === name);
  return tag?.[1];
};

const parseUnixSeconds = (value: string | undefined): number | undefined => {
  if (value === undefined) return undefined;
  const n = Number(value);
  return Number.isFinite(n) ? n : undefined;
};

export type Nip69OrderEvent = {
  kind: number;
  created_at: number;
  tags: string[][];
};

export const isNip69Order = (event: Nip69OrderEvent): boolean =>
  event.kind === nip69OrderKind && tagValue(event.tags, "z") === "order";

/** Retention for NIP-69 orders; replaces tier age limits for this kind. */
export const shouldKeepNip69Order = (event: {
  created_at: number;
  tags: string[][];
}): boolean => {
  const now = Date.now();
  const ageMs = now - event.created_at * 1000;
  const status = tagValue(event.tags, "s")?.toLowerCase();
  const expirationSec = parseUnixSeconds(tagValue(event.tags, "expiration"));
  const expiresAtSec = parseUnixSeconds(tagValue(event.tags, "expires_at"));

  if (
    expirationSec !== undefined &&
    expirationSec * 1000 < now &&
    ageMs > nip69RepublishGraceDays * msDay
  ) {
    return false;
  }
  if (
    (status === "canceled" || status === "expired") &&
    ageMs > 48 * msHour
  ) {
    return false;
  }
  if (status === "success" && ageMs > 30 * msDay) {
    return false;
  }
  if (status === "pending") {
    if (
      expiresAtSec !== undefined &&
      expiresAtSec * 1000 < now &&
      ageMs > 24 * msHour
    ) {
      return false;
    }
    if (
      expiresAtSec === undefined &&
      expirationSec === undefined &&
      ageMs > nip69PendingMaxAgeDays * msDay
    ) {
      return false;
    }
  }
  if (status === "in-progress" && ageMs > 7 * msDay) {
    return false;
  }
  return true;
};
