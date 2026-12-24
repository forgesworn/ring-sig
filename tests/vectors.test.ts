import { describe, it, expect } from 'vitest';
import { readFileSync } from 'node:fs';
import { secp256k1 } from '@noble/curves/secp256k1.js';
import { bytesToHex, hexToBytes, utf8ToBytes } from '@noble/hashes/utils.js';
import { ringVerify, lsagVerify, computeKeyImage, type RingSignature, type LsagSignature } from '../src/index.js';
import { hashToPoint, hashToScalar, scalarToHex } from '../src/utils.js';

// Frozen vectors made by the released 3.0.4 signer, and two named hand-made,
// built outside it to hold responses it would not draw. Signing is randomised,
// so these are the only fixed signatures the suite holds: a change that makes
// any of them fail has changed the wire format. Never regenerate vectors.json.

interface Vectors {
  keys: { privateKey: string; publicKey: string; oddY: boolean }[];
  /** `counter` is the try-and-increment counter the input needs, where it is not 0 or 1 */
  hashToPoint: { dataHex: string; point: string; counter?: number }[];
  hashToScalar: { domain: string; partsHex: string[]; scalar: string }[];
  keyImages: { key: number; electionId: string; keyImage: string }[];
  sag: { name: string; signerKey: number; signature: RingSignature }[];
  lsag: { name: string; signerKey: number; signature: LsagSignature }[];
}

const vectors = JSON.parse(readFileSync(new URL('./vectors.json', import.meta.url), 'utf8')) as Vectors;

/** Another canonical scalar: one less, or one where the scalar is zero. */
function nudge(scalarHex: string): string {
  const scalar = BigInt('0x' + scalarHex);
  return scalarToHex(scalar === 0n ? 1n : scalar - 1n);
}

describe('frozen vectors', () => {
  it('cover signers whose key has an even and an odd y', () => {
    const oddY = (privateKey: string) => secp256k1.Point.BASE.multiply(BigInt('0x' + privateKey)).toAffine().y % 2n === 1n;
    for (const key of vectors.keys) expect(oddY(key.privateKey)).toBe(key.oddY);
    for (const set of [vectors.sag, vectors.lsag]) {
      const parities = new Set(set.map((v) => oddY(vectors.keys[v.signerKey].privateKey)));
      expect(parities.size).toBe(2);
    }
  });

  describe('hashToPoint', () => {
    for (const v of vectors.hashToPoint) {
      it(`maps ${v.dataHex.length / 2} bytes to the frozen point`, () => {
        expect(bytesToHex(hashToPoint(hexToBytes(v.dataHex)).toBytes(true))).toBe(v.point);
      });
    }
  });

  describe('hashToScalar', () => {
    for (const [i, v] of vectors.hashToScalar.entries()) {
      it(`maps input ${i} (${v.partsHex.length} parts) to the frozen scalar`, () => {
        const scalar = hashToScalar(utf8ToBytes(v.domain), ...v.partsHex.map((p) => hexToBytes(p)));
        expect(scalarToHex(scalar)).toBe(v.scalar);
      });
    }

    it('keeps field boundaries apart', () => {
      // ('', 'ab', 'c') and ('a', 'bc', '') hold the same bytes in a different split
      const domain = utf8ToBytes('lsag-v1');
      const [empty, a, ab, bc, c] = ['', 'a', 'ab', 'bc', 'c'].map((t) => utf8ToBytes(t));
      expect(hashToScalar(domain, empty, ab, c)).not.toBe(hashToScalar(domain, a, bc, empty));
    });
  });

  describe('computeKeyImage', () => {
    for (const v of vectors.keyImages) {
      it(`key ${v.key} in ${JSON.stringify(v.electionId)}`, () => {
        const key = vectors.keys[v.key];
        expect(computeKeyImage(key.privateKey, key.publicKey, v.electionId)).toBe(v.keyImage);
      });
    }
  });

  describe('SAG', () => {
    for (const { name, signature } of vectors.sag) {
      it(`verifies: ${name}`, () => {
        expect(ringVerify(signature)).toBe(true);
      });

      it(`turns away every altered field: ${name}`, () => {
        expect(ringVerify({ ...signature, message: signature.message + 'x' })).toBe(false);
        expect(ringVerify({ ...signature, c0: nudge(signature.c0) })).toBe(false);
        for (let i = 0; i < signature.responses.length; i++) {
          const responses = [...signature.responses];
          responses[i] = nudge(responses[i]);
          expect(ringVerify({ ...signature, responses })).toBe(false);
        }
        expect(ringVerify({ ...signature, ring: [...signature.ring].reverse() })).toBe(false);
        expect(ringVerify({ ...signature, domain: 'another-domain' })).toBe(false);
      });
    }
  });

  describe('LSAG', () => {
    for (const { name, signerKey, signature } of vectors.lsag) {
      it(`verifies: ${name}`, () => {
        expect(lsagVerify(signature)).toBe(true);
      });

      it(`carries the signer's key image: ${name}`, () => {
        const key = vectors.keys[signerKey];
        expect(computeKeyImage(key.privateKey, key.publicKey, signature.electionId)).toBe(signature.keyImage);
      });

      it(`turns away every altered field: ${name}`, () => {
        expect(lsagVerify({ ...signature, message: signature.message + 'x' })).toBe(false);
        expect(lsagVerify({ ...signature, electionId: signature.electionId + 'x' })).toBe(false);
        expect(lsagVerify({ ...signature, c0: nudge(signature.c0) })).toBe(false);
        for (let i = 0; i < signature.responses.length; i++) {
          const responses = [...signature.responses];
          responses[i] = nudge(responses[i]);
          expect(lsagVerify({ ...signature, responses })).toBe(false);
        }
        expect(lsagVerify({ ...signature, ring: [...signature.ring].reverse() })).toBe(false);
        expect(lsagVerify({ ...signature, domain: 'another-domain' })).toBe(false);
        const otherImage = vectors.keyImages.find((v) => v.keyImage !== signature.keyImage)!.keyImage;
        expect(lsagVerify({ ...signature, keyImage: otherImage })).toBe(false);
      });
    }

    it('links two signatures by one key in one election and no others', () => {
      const [, , , first, second, elsewhere] = vectors.lsag;
      const key = vectors.keys[first.signerKey];
      const image = (electionId: string) => computeKeyImage(key.privateKey, key.publicKey, electionId);
      expect(second.signerKey).toBe(first.signerKey);
      expect(elsewhere.signerKey).toBe(first.signerKey);
      expect(first.signature.keyImage).toBe(image(first.signature.electionId));
      expect(second.signature.keyImage).toBe(image(second.signature.electionId));
      expect(second.signature.electionId).toBe(first.signature.electionId);
      expect(elsewhere.signature.keyImage).toBe(image(elsewhere.signature.electionId));
      expect(image(elsewhere.signature.electionId)).not.toBe(image(first.signature.electionId));
    });
  });
});
