// iroh relay wire protocol (iroh-relay 1.7.0), the subset a relay server needs.
//
// Every WebSocket binary message is one frame: a QUIC varint frame type, then a payload.
// Handshake payloads are postcard-encoded; data payloads are raw bytes.
// Source: iroh-relay-1.7.0/src/protos/{common,handshake,relay}.rs

import { ed25519 } from "@noble/curves/ed25519";
import { blake3 } from "@noble/hashes/blake3";

export const FrameType = {
  ServerChallenge: 0,
  ClientAuth: 1,
  ServerConfirmsAuth: 2,
  ServerDeniesAuth: 3,
  ClientToRelayDatagram: 4,
  ClientToRelayDatagramBatch: 5,
  RelayToClientDatagram: 6,
  RelayToClientDatagramBatch: 7,
  EndpointGone: 8,
  Ping: 9,
  Pong: 10,
  Health: 11,
  Restarting: 12,
  Status: 13,
} as const;

export const Status = { Healthy: 0, SameEndpointIdConnected: 1, RateLimited: 2 } as const;

export type ProtocolVersion = "iroh-relay-v1" | "iroh-relay-v2" | "iroh-relay-v3";
const SUPPORTED: ProtocolVersion[] = ["iroh-relay-v3", "iroh-relay-v2", "iroh-relay-v1"];

/** Pick the highest version the client offers in Sec-WebSocket-Protocol. */
export function pickVersion(header: string | null): ProtocolVersion | null {
  // A client that sends no header speaks v1.
  if (!header) return "iroh-relay-v1";
  const offered = header.split(",").map((s) => s.trim());
  return SUPPORTED.find((v) => offered.includes(v)) ?? null;
}

const DOMAIN_SEP_CHALLENGE = "iroh-relay handshake v1 challenge signature";
const DOMAIN_SEP_CHALLENGE_V3 = "iroh-relay handshake v3 challenge signature";

// --- QUIC varint (RFC 9000 §16) ---------------------------------------------------------
export function encodeVarint(n: number): Uint8Array {
  if (n < 64) return Uint8Array.of(n);
  if (n < 16384) return Uint8Array.of(0x40 | (n >> 8), n & 0xff);
  if (n < 2 ** 30) return Uint8Array.of(0x80 | (n >>> 24), (n >> 16) & 0xff, (n >> 8) & 0xff, n & 0xff);
  throw new Error("varint too large for this prototype");
}

export function decodeVarint(buf: Uint8Array, off = 0): [number, number] {
  if (off >= buf.length) throw new Error("varint: unexpected end");
  const first = buf[off];
  const len = 1 << (first >> 6);
  if (off + len > buf.length) throw new Error("varint: unexpected end");
  let v = first & 0x3f;
  for (let i = 1; i < len; i++) v = v * 256 + buf[off + i];
  return [v, off + len];
}

export function frame(type: number, ...parts: Uint8Array[]): Uint8Array {
  const head = encodeVarint(type);
  const total = head.length + parts.reduce((a, p) => a + p.length, 0);
  const out = new Uint8Array(total);
  out.set(head, 0);
  let o = head.length;
  for (const p of parts) {
    out.set(p, o);
    o += p.length;
  }
  return out;
}

export function parseFrame(msg: Uint8Array): { type: number; payload: Uint8Array } {
  const [type, off] = decodeVarint(msg, 0);
  return { type, payload: msg.subarray(off) };
}

/** postcard's length prefix: unsigned LEB128. */
export function leb128(n: number): Uint8Array {
  const out: number[] = [];
  do {
    let b = n & 0x7f;
    n >>>= 7;
    if (n) b |= 0x80;
    out.push(b);
  } while (n);
  return Uint8Array.from(out);
}

// --- Handshake ---------------------------------------------------------------------------

/** ServerChallenge { challenge: [u8; 16] }: postcard writes a fixed array as raw bytes. */
export function serverChallengeFrame(challenge: Uint8Array): Uint8Array {
  return frame(FrameType.ServerChallenge, challenge);
}

/** ServerConfirmsAuth is a unit struct: empty payload. */
export function serverConfirmsAuthFrame(): Uint8Array {
  return frame(FrameType.ServerConfirmsAuth);
}

/** ServerDeniesAuth { reason: String }: postcard length (LEB128, not a QUIC varint) + UTF-8. */
export function serverDeniesAuthFrame(reason: string): Uint8Array {
  const r = new TextEncoder().encode(reason.slice(0, 120));
  return frame(FrameType.ServerDeniesAuth, leb128(r.length), r);
}

/**
 * ClientAuth { public_key: PublicKey, signature: serde_bytes [u8; 64] }.
 * PublicKey serialises as a fixed 32-byte array (raw); the signature goes through
 * serde_bytes, so it carries a varint length prefix (64 = 0x40).
 */
export function parseClientAuth(payload: Uint8Array): { publicKey: Uint8Array; signature: Uint8Array } {
  if (payload.length < 32 + 64) throw new Error("ClientAuth too short");
  const publicKey = payload.slice(0, 32);
  let off = 32;
  if (payload.length > 32 + 64) {
    // postcard length prefix: a LEB128 varint (64 = 0x40)
    if (payload[off] !== 64) throw new Error(`ClientAuth: bad signature length (${payload.length} bytes)`);
    off += 1;
  }
  const signature = payload.slice(off, off + 64);
  return { publicKey, signature };
}

/** The bytes a client signs for a challenge (blake3 derive_key, bound to the relay URL in v3). */
export function messageToSign(challenge: Uint8Array, relayUrlCanonical: string | null): Uint8Array {
  if (relayUrlCanonical === null) {
    return blake3(challenge, { context: utf8(DOMAIN_SEP_CHALLENGE) });
  }
  const url = utf8(relayUrlCanonical);
  const msg = new Uint8Array(challenge.length + url.length);
  msg.set(challenge, 0);
  msg.set(url, challenge.length);
  return blake3(msg, { context: utf8(DOMAIN_SEP_CHALLENGE_V3) });
}

export function verifyClientAuth(
  challenge: Uint8Array,
  auth: { publicKey: Uint8Array; signature: Uint8Array },
  relayUrlCanonical: string | null,
): boolean {
  try {
    return ed25519.verify(auth.signature, messageToSign(challenge, relayUrlCanonical), auth.publicKey);
  } catch {
    return false;
  }
}

/**
 * The canonical relay URL a v3 client signs over: RelayUrl::signature_canonical in
 * iroh-base. scheme http/https, host without trailing dot, port only if not default,
 * path ending in "/". The client dials `<relay url>` + "relay", so we strip that.
 */
export function canonicalRelayUrl(requestUrl: string, forwardedProto?: string | null): string {
  const u = new URL(requestUrl);
  let scheme = u.protocol.replace(":", "");
  if (forwardedProto) scheme = forwardedProto;
  if (scheme === "ws") scheme = "http";
  if (scheme === "wss") scheme = "https";
  const defaultPort = scheme === "https" ? "443" : "80";
  const host = u.hostname.replace(/\.$/, "");
  const port = u.port && u.port !== defaultPort ? `:${u.port}` : "";
  let path = u.pathname;
  if (path.endsWith("/relay")) path = path.slice(0, -"relay".length);
  if (!path.endsWith("/")) path += "/";
  return `${scheme}://${host}${port}${path}`;
}

// --- Data frames -------------------------------------------------------------------------

/**
 * Client→relay datagrams become relay→client datagrams: swap the 32-byte destination id
 * for the 32-byte source id and keep the rest (ECN byte, optional segment size, contents).
 */
export function toRelayToClient(
  type: number,
  payload: Uint8Array,
  src: Uint8Array,
): { dst: Uint8Array; out: Uint8Array } {
  if (payload.length < 33) throw new Error("datagram frame too short");
  const dst = payload.slice(0, 32);
  const outType =
    type === FrameType.ClientToRelayDatagram ? FrameType.RelayToClientDatagram : FrameType.RelayToClientDatagramBatch;
  return { dst, out: frame(outType, src, payload.subarray(32)) };
}

export function statusFrame(status: number): Uint8Array {
  return frame(FrameType.Status, Uint8Array.of(status));
}

export function endpointGoneFrame(id: Uint8Array): Uint8Array {
  return frame(FrameType.EndpointGone, id);
}

export function pongFrame(data: Uint8Array): Uint8Array {
  return frame(FrameType.Pong, data.subarray(0, 8));
}

// --- helpers -----------------------------------------------------------------------------
export function utf8(s: string): Uint8Array {
  return new TextEncoder().encode(s);
}

export function hex(b: Uint8Array): string {
  return Array.from(b, (x) => x.toString(16).padStart(2, "0")).join("");
}

export function unhex(s: string): Uint8Array {
  const out = new Uint8Array(s.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(s.slice(i * 2, i * 2 + 2), 16);
  return out;
}
