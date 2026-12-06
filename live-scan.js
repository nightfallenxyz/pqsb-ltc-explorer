// live-scan.js — find PQSB spends in raw Litecoin blocks, in the browser.
//
// The static index.json is the verified record. This covers the gap after
// it: blocks the index has not reached yet. It calls litecoinspace.org
// directly from the page (its API sends Access-Control-Allow-Origin: *),
// fetches each new block raw, and looks for the PQSB spend shape.
//
// A PQSB spend is unmistakable in shape: one P2WSH input whose witness
// has exactly 51 items, the last one the 1,985-byte witness script ending
// in a 33-byte compressed pubkey push (0x21) + OP_CHECKSIG (0xac).
// That is a SHAPE match only — it does not run the model verifier, so
// matches are listed as unverified until the scanner confirms them.
// Funding transactions cannot be recognised from block data alone: any
// P2WSH output could be a vault, so the live check finds spends only.
//
// Same file is used by the page (index.html) and by the Node test
// (test_live_scan.mjs in the explorer repo), so the parser must stay
// free of browser-only APIs except fetch, which the test stubs.

'use strict';

// ---- minimal synchronous SHA-256 (FIPS 180-4), for txids ----
function sha256(bytes) {
  const K = [0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2];
  let h0=0x6a09e667,h1=0xbb67ae85,h2=0x3c6ef372,h3=0xa54ff53a,h4=0x510e527f,h5=0x9b05688c,h6=0x1f83d9ab,h7=0x5be0cd19;
  const l = bytes.length, bitLen = l * 8;
  const padded = new Uint8Array((((l + 9 + 63) >> 6) << 6));
  padded.set(bytes);
  padded[l] = 0x80;
  const dv = new DataView(padded.buffer);
  dv.setUint32(padded.length - 4, bitLen >>> 0);
  dv.setUint32(padded.length - 8, Math.floor(bitLen / 0x100000000));
  const w = new Uint32Array(64);
  const rotr = (x, n) => (x >>> n) | (x << (32 - n));
  for (let off = 0; off < padded.length; off += 64) {
    for (let i = 0; i < 16; i++) w[i] = dv.getUint32(off + i * 4);
    for (let i = 16; i < 64; i++) {
      const s0 = rotr(w[i-15], 7) ^ rotr(w[i-15], 18) ^ (w[i-15] >>> 3);
      const s1 = rotr(w[i-2], 17) ^ rotr(w[i-2], 19) ^ (w[i-2] >>> 10);
      w[i] = (w[i-16] + s0 + w[i-7] + s1) | 0;
    }
    let a=h0,b=h1,c=h2,d=h3,e=h4,f=h5,g=h6,h=h7;
    for (let i = 0; i < 64; i++) {
      const S1 = rotr(e,6)^rotr(e,11)^rotr(e,25), ch = (e & f) ^ (~e & g);
      const t1 = (h + S1 + ch + K[i] + w[i]) | 0;
      const S0 = rotr(a,2)^rotr(a,13)^rotr(a,22), maj = (a & b) ^ (a & c) ^ (b & c);
      const t2 = (S0 + maj) | 0;
      h=g; g=f; f=e; e=(d+t1)|0; d=c; c=b; b=a; a=(t1+t2)|0;
    }
    h0=(h0+a)|0; h1=(h1+b)|0; h2=(h2+c)|0; h3=(h3+d)|0; h4=(h4+e)|0; h5=(h5+f)|0; h6=(h6+g)|0; h7=(h7+h)|0;
  }
  const out = new Uint8Array(32), ov = new DataView(out.buffer);
  [h0,h1,h2,h3,h4,h5,h6,h7].forEach((v,i) => ov.setUint32(i*4, v));
  return out;
}
const doubleSha256 = b => sha256(sha256(b));

// ---- raw block parsing ----
function readVarint(dv, o) {
  const b = dv.getUint8(o);
  if (b < 0xfd) return [b, o + 1];
  if (b === 0xfd) return [dv.getUint16(o + 1, true), o + 3];
  if (b === 0xfe) return [dv.getUint32(o + 1, true), o + 5];
  return [Number(dv.getBigUint64(o + 1, true)), o + 9];
}

// Find PQSB spends in one raw block. Returns [{txid, position}] in block order.
// `raw` is a Uint8Array of the block as served by /api/block/<hash>/raw.
function findPqsbSpends(raw) {
  const dv = new DataView(raw.buffer, raw.byteOffset, raw.byteLength);
  let o = 80; // block header
  const [txCount, afterCount] = readVarint(dv, o);
  o = afterCount;
  const found = [];
  for (let t = 0; t < txCount; t++) {
    const txStart = o;
    o += 4; // version
    let segwit = false, flag = 0;
    if (dv.getUint8(o) === 0) { // marker: a segwit-style tx
      flag = dv.getUint8(o + 1); o += 2;
      segwit = (flag & 1) === 1;
      if (flag === 0) o -= 2; // not segwit after all: rewind, the 0x00 was the input count (Core's rule)
      // flag 0x08 is real on mainnet (block 3224866, tx 001886a1…):
      // marker + a nonzero flag with bit 0 clear, and a single 0x00
      // byte where the witness would be. It has no witness data: its
      // wtxid is its txid (verified against that block's merkle root
      // and witness commitment). Skip that one byte below; do not read
      // a witness per input or the parse runs off the end of the block.
    }
    const [nIn, afterIn] = readVarint(dv, o); o = afterIn;
    for (let i = 0; i < nIn; i++) {
      o += 36; // prev txid + vout
      const [sl, a] = readVarint(dv, o); o = a + sl; // scriptSig
      o += 4; // sequence
    }
    const [nOut, afterOut] = readVarint(dv, o); o = afterOut;
    for (let i = 0; i < nOut; i++) {
      o += 8; // value
      const [sl, a] = readVarint(dv, o); o = a + sl; // scriptPubKey
    }
    let witness = null;
    if (segwit) {
      witness = [];
      for (let i = 0; i < nIn; i++) {
        const [nItems, a] = readVarint(dv, o); o = a;
        const items = [];
        for (let j = 0; j < nItems; j++) {
          const [il, b] = readVarint(dv, o); o = b;
          items.push([o, il]); o += il;
        }
        witness.push(items);
      }
    } else if (flag !== 0) {
      o += 1; // flag 0x08: one 0x00 byte, no witness data (see above)
    }
    o += 4; // locktime
    // PQSB spend shape: one input, 51 witness items, last item the
    // 1,985-byte script ending 0x21 <33 bytes> 0xac.
    if (nIn === 1 && witness && witness[0].length === 51) {
      const items = witness[0], last = items[items.length - 1];
      if (last[1] === 1985) {
        const script = raw.subarray(last[0], last[0] + last[1]);
        if (script[script.length - 1] === 0xac && script[script.length - 35] === 0x21) {
          found.push({ txid: txidOf(raw, txStart, o, flag), position: t });
        }
      }
    }
  }
  return found;
}

// Re-serialise the tx without witness data and hash it, for the txid.
// `flag` is the tx's flag byte (0 = no marker, 1 = segwit, 8 = the
// flag-0x08 shape: marker + one 0x00 witness byte, no witness data).
function txidOf(raw, txStart, txEnd, flag) {
  const dv = new DataView(raw.buffer, raw.byteOffset, raw.byteLength);
  let o = txStart + 4; // version
  const parts = [raw.subarray(txStart, txStart + 4)];
  if (flag !== 0) o += 2; // skip marker + flag
  const inStart = o;
  const [nIn, afterIn] = readVarint(dv, o); o = afterIn;
  for (let i = 0; i < nIn; i++) {
    o += 36;
    const [sl, a] = readVarint(dv, o); o = a + sl;
    o += 4;
  }
  const [nOut, afterOut] = readVarint(dv, o); o = afterOut;
  for (let i = 0; i < nOut; i++) {
    o += 8;
    const [sl, a] = readVarint(dv, o); o = a + sl;
  }
  const outEnd = o;
  if ((flag & 1) === 1) {
    for (let i = 0; i < nIn; i++) {
      const [nItems, a] = readVarint(dv, o); o = a;
      for (let j = 0; j < nItems; j++) {
        const [il, b] = readVarint(dv, o); o = b + il;
      }
    }
  } else if (flag !== 0) {
    o += 1; // flag 0x08: one 0x00 byte, no witness data
  }
  // o is now at locktime; txEnd should equal o + 4
  parts.push(raw.subarray(inStart, outEnd));
  parts.push(raw.subarray(o, o + 4)); // locktime
  const len = parts.reduce((a, p) => a + p.length, 0);
  const buf = new Uint8Array(len);
  let p = 0;
  for (const part of parts) { buf.set(part, p); p += part.length; }
  const hash = doubleSha256(buf);
  return [...hash].reverse().map(b => b.toString(16).padStart(2, '0')).join('');
}

// ---- live check against litecoinspace.org, from the page ----
const API = 'https://litecoinspace.org/api';

// Scan blocks (from, to] for PQSB spends. `fetchFn` defaults to fetch.
// Returns {scanned, found: [{txid, height, blockHash, position}]}.
async function liveScan(fromHeight, toHeight, fetchFn = fetch) {
  const found = [];
  let scanned = 0;
  for (let h = fromHeight + 1; h <= toHeight; h++) {
    const hash = (await (await fetchFn(`${API}/block-height/${h}`)).text()).trim();
    const raw = new Uint8Array(await (await fetchFn(`${API}/block/${hash}/raw`)).arrayBuffer());
    const time = new DataView(raw.buffer, raw.byteOffset, raw.byteLength).getUint32(68, true);
    for (const m of findPqsbSpends(raw)) found.push({ ...m, height: h, blockHash: hash, time });
    scanned++;
  }
  return { scanned, found };
}

if (typeof module !== 'undefined') module.exports = { findPqsbSpends, liveScan, sha256 };
