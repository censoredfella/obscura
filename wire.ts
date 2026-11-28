// Wire format with length-hiding padding.
//
// The AEAD ciphertext must not be padded (it would break the tag). Instead the
// transport blob is:  [2-byte ciphertext length][ciphertext][random padding]
// padded to a fixed bucket. This hides the true message length from the relay
// and any network observer, defeating trivial size-based traffic analysis.
//
// The header stays separate and small; the bucket size is the anonymity set.

import { randomBytes } from "node:crypto";

export const BUCKET = 1024; // bytes; tune to your anonymity/perf trade-off

function u16be(n: number): Buffer {
  const b = Buffer.alloc(2);
  b.writeUInt16BE(n, 0);
  return b;
}

/** Wrap a ciphertext into a fixed-size padded transport blob. */
export function toWire(ciphertext: Uint8Array, bucket: number = BUCKET): Buffer {
  if (ciphertext.length + 2 > bucket) {
    throw new Error(`ciphertext too large for bucket ${bucket}`);
  }
  const padLen = bucket - 2 - ciphertext.length;
  return Buffer.concat([u16be(ciphertext.length), Buffer.from(ciphertext), randomBytes(padLen)]);
}

/** Recover the ciphertext from a transport blob (ignores padding). */
export function fromWire(blob: Uint8Array): Uint8Array {
  const b = Buffer.from(blob);
  const len = b.readUInt16BE(0);
  return new Uint8Array(b.subarray(2, 2 + len));
}