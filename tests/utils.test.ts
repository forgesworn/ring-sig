import { describe, it, expect } from 'vitest';
import { utf8ToBytes } from '@noble/hashes/utils.js';
import { G, N, Point, hashToPoint, hashToScalar, safeMultiply, scalarToHex, hexToScalar } from '../src/utils.js';
import { ValidationError } from '../src/errors.js';

describe('scalar hex canonicalisation', () => {
  describe('scalarToHex (sign path) emits canonical 64-char lowercase', () => {
    // Representative values: smallest, a value with high nibbles set, and the
    // largest valid scalar. Proves the encoder never emits short or uppercase
    // hex, so tightening hexToScalar cannot reject a legitimately-signed value.
    const values = [1n, 255n, 0x0abcdefn, (N - 1n) / 2n, N - 1n];

    it('always matches /^[0-9a-f]{64}$/', () => {
      for (const v of values) {
        expect(scalarToHex(v)).toMatch(/^[0-9a-f]{64}$/);
      }
    });

    it('round-trips through hexToScalar', () => {
      for (const v of values) {
        expect(hexToScalar(scalarToHex(v))).toBe(v);
      }
    });
  });

  describe('hexToScalar requires canonical form', () => {
    it('accepts an exactly-64 lowercase hex scalar', () => {
      const canonical = '0'.repeat(63) + '1';
      expect(hexToScalar(canonical)).toBe(1n);
    });

    it('rejects an upper-cased twin that decodes to the same value', () => {
      const lower = 'abcdef' + '0'.repeat(58);
      const upper = lower.toUpperCase();
      // Both strings denote the same integer...
      expect(BigInt('0x' + upper)).toBe(hexToScalar(lower));
      // ...but only the canonical (lowercase) form is accepted.
      expect(() => hexToScalar(upper)).toThrow(ValidationError);
    });

    it('rejects a stripped leading-zero-nibble twin', () => {
      // '1' and the 64-char padded form both decode to 1n; only the padded
      // (canonical) form is accepted, killing length malleability.
      expect(hexToScalar('0'.repeat(63) + '1')).toBe(1n);
      expect(() => hexToScalar('1')).toThrow(ValidationError);
    });

    it('rejects a value that is not a string, even one that reads as canonical hex', () => {
      const canonical = '0'.repeat(63) + '1';
      for (const value of [[canonical], { toString: () => canonical }, 1, undefined, null]) {
        expect(() => hexToScalar(value as unknown as string)).toThrow(ValidationError);
      }
    });

    it('rejects a scalar >= curve order N', () => {
      expect(() => hexToScalar(N.toString(16).padStart(64, '0'))).toThrow('curve order');
    });
  });
});

describe('public multiplication', () => {
  // The verifiers multiply with multiplyUnsafe where the signers use
  // safeMultiply. The two must give the same point for every canonical scalar.
  it('gives the point safeMultiply gives, from zero to the largest scalar', () => {
    const points = [
      G,
      hashToPoint(utf8ToBytes('public multiplication')),
      Point.fromHex('02' + '05caeeae79e88ce0d0005a203185088a457481282af1baf1f9dc88fecc52d6d3'),
    ];
    const hashed = [0, 1, 2, 3].map((i) => hashToScalar(utf8ToBytes('public multiplication'), new Uint8Array([i])));
    const scalars = [0n, 1n, 2n, 3n, (N - 1n) / 2n, N - 2n, N - 1n, ...hashed];
    for (const point of points) {
      for (const scalar of scalars) {
        expect(point.multiplyUnsafe(scalar).equals(safeMultiply(point, scalar)), `scalar ${scalar}`).toBe(true);
      }
    }
  });

  it('refuses a scalar outside the canonical range', () => {
    expect(() => G.multiplyUnsafe(N)).toThrow();
    expect(() => G.multiplyUnsafe(-1n)).toThrow();
  });
});
