import { describe, it, expect, vi } from 'vitest';
import { secp256k1, schnorr } from '@noble/curves/secp256k1.js';
import { bytesToHex } from '@noble/hashes/utils.js';
import {
  MAX_RING_SIZE,
  MAX_MESSAGE_BYTES,
  ringSign,
  ringVerify,
  type RingSignature,
} from '../src/sag.js';
import { ValidationError } from '../src/errors.js';
import * as utils from '../src/utils.js';

function generateKeyPair(): { privateKey: string; publicKey: string } {
  const priv = secp256k1.utils.randomSecretKey();
  const pub = schnorr.getPublicKey(priv);
  return { privateKey: bytesToHex(priv), publicKey: bytesToHex(pub) };
}

describe('ring-signature (SAG)', () => {
  function makeRing(size: number) {
    const keys = Array.from({ length: size }, () => generateKeyPair());
    return {
      keys,
      pubkeys: keys.map((k) => k.publicKey),
    };
  }

  describe('ringSign / ringVerify', () => {
    it('signs and verifies with ring size 2', () => {
      const { keys, pubkeys } = makeRing(2);
      const sig = ringSign('hello', pubkeys, 0, keys[0].privateKey);
      expect(ringVerify(sig)).toBe(true);
    });

    it('verifies a complete signature using public-scalar multiplication', () => {
      const { keys, pubkeys } = makeRing(3);
      const multiply = vi.spyOn(utils, 'safeMultiply');
      try {
        // Signing goes through safeMultiply, which shows the spy sees the calls
        const sig = ringSign('verify public scalars', pubkeys, 0, keys[0].privateKey);
        expect(multiply).toHaveBeenCalled();
        multiply.mockClear();
        expect(ringVerify(sig)).toBe(true);
        expect(multiply).not.toHaveBeenCalled();
      } finally {
        multiply.mockRestore();
      }
    });

    it('returns false where a commitment is the point at infinity', () => {
      // The ring member is G itself, so s*G + c*P with s = N-5 and c = 5 is infinity
      const generator = secp256k1.Point.BASE.toAffine().x.toString(16).padStart(64, '0');
      const { pubkeys } = makeRing(1);
      const order = secp256k1.Point.Fn.ORDER;
      const scalar = (value: bigint) => value.toString(16).padStart(64, '0');
      const sig = { ring: [generator, pubkeys[0]], c0: scalar(5n), responses: [scalar(order - 5n), scalar(7n)], message: 'infinity' };
      expect(ringVerify(sig)).toBe(false);
    });

    it('signs and verifies with ring size 5', () => {
      const { keys, pubkeys } = makeRing(5);
      const sig = ringSign('test message', pubkeys, 3, keys[3].privateKey);
      expect(ringVerify(sig)).toBe(true);
    });

    it('signs and verifies with ring size 10', () => {
      const { keys, pubkeys } = makeRing(10);
      const sig = ringSign('larger ring', pubkeys, 7, keys[7].privateKey);
      expect(ringVerify(sig)).toBe(true);
    });

    it('any position in the ring can be the signer', () => {
      const { keys, pubkeys } = makeRing(5);
      for (let i = 0; i < 5; i++) {
        const sig = ringSign(`position-${i}`, pubkeys, i, keys[i].privateKey);
        expect(ringVerify(sig)).toBe(true);
      }
    });

    it('rejects tampered message', () => {
      const { keys, pubkeys } = makeRing(3);
      const sig = ringSign('original', pubkeys, 1, keys[1].privateKey);
      sig.message = 'tampered';
      expect(ringVerify(sig)).toBe(false);
    });

    it('rejects tampered responses', () => {
      const { keys, pubkeys } = makeRing(3);
      const sig = ringSign('test', pubkeys, 0, keys[0].privateKey);
      // XOR the first byte to guarantee a different value
      const r = BigInt('0x' + sig.responses[1]);
      sig.responses[1] = (r ^ 1n).toString(16).padStart(64, '0');
      expect(ringVerify(sig)).toBe(false);
    });

    it('rejects wrong ring member', () => {
      const { keys, pubkeys } = makeRing(3);
      const outsider = generateKeyPair();
      // Replace one ring member
      const modifiedRing = [...pubkeys];
      modifiedRing[2] = outsider.publicKey;

      const sig = ringSign('test', pubkeys, 0, keys[0].privateKey);
      sig.ring = modifiedRing;
      expect(ringVerify(sig)).toBe(false);
    });

    it('rejects ring size 1', () => {
      const keys = generateKeyPair();
      expect(() => ringSign('test', [keys.publicKey], 0, keys.privateKey)).toThrow('at least 2');
    });

    it('rejects ring size exceeding MAX_RING_SIZE in ringSign', () => {
      const dummyKey = 'a'.repeat(64);
      const oversizedRing = Array(MAX_RING_SIZE + 1).fill(dummyKey);
      expect(() => ringSign('test', oversizedRing, 0, 'b'.repeat(64))).toThrow(
        `Ring size ${MAX_RING_SIZE + 1} exceeds maximum of ${MAX_RING_SIZE}`
      );
    });

    it('rejects ring size exceeding MAX_RING_SIZE in ringVerify', () => {
      const dummyKey = 'a'.repeat(64);
      const oversizedRing = Array(MAX_RING_SIZE + 1).fill(dummyKey);
      const sig = {
        ring: oversizedRing,
        c0: 'a'.repeat(64),
        responses: Array(MAX_RING_SIZE + 1).fill('b'.repeat(64)),
        message: 'test',
      };
      expect(ringVerify(sig)).toBe(false);
    });
  });

  describe('custom domain', () => {
    it('signs and verifies with a custom domain', () => {
      const { keys, pubkeys } = makeRing(3);
      const sig = ringSign('domain test', pubkeys, 1, keys[1].privateKey, 'custom-domain-v1');
      expect(sig.domain).toBe('custom-domain-v1');
      expect(ringVerify(sig)).toBe(true);
    });

    it('omits domain field when using default', () => {
      const { keys, pubkeys } = makeRing(3);
      const sig = ringSign('default domain', pubkeys, 0, keys[0].privateKey);
      expect(sig.domain).toBeUndefined();
      expect(ringVerify(sig)).toBe(true);
    });

    it('cross-domain incompatibility: domain A sig fails with domain B', () => {
      const { keys, pubkeys } = makeRing(3);
      const sig = ringSign('cross-domain', pubkeys, 0, keys[0].privateKey, 'domain-A');
      expect(ringVerify(sig)).toBe(true);
      // Tamper domain to B — must fail
      sig.domain = 'domain-B';
      expect(ringVerify(sig)).toBe(false);
    });
  });

  describe('encoding malleability (canonical scalar form)', () => {
    it('rejects a re-encoded (upper-cased) twin of a valid signature', () => {
      const { keys, pubkeys } = makeRing(3);
      const sig = ringSign('malleability', pubkeys, 0, keys[0].privateKey);
      expect(ringVerify(sig)).toBe(true);

      // Upper-case the first scalar field that contains a hex letter — the same
      // integer, a different encoding. A malleable verifier would accept it.
      const fields = [sig.c0, ...sig.responses];
      const idx = fields.findIndex((f) => /[a-f]/.test(f));
      expect(idx).toBeGreaterThanOrEqual(0); // essentially always true for random scalars
      const twin = { ...sig, responses: [...sig.responses] };
      if (idx === 0) twin.c0 = sig.c0.toUpperCase();
      else twin.responses[idx - 1] = sig.responses[idx - 1].toUpperCase();

      expect(ringVerify(twin)).toBe(false);
    });

    it('rejects a stripped leading-zero-nibble twin of c0', () => {
      const { keys, pubkeys } = makeRing(3);
      const sig = ringSign('strip', pubkeys, 0, keys[0].privateKey);
      // A 63-char encoding of the same value must be rejected as non-canonical.
      const shortC0 = BigInt('0x' + sig.c0).toString(16); // no padStart -> may drop leading zeros
      const twin = { ...sig, c0: shortC0 };
      if (shortC0.length !== 64) {
        expect(ringVerify(twin)).toBe(false);
      }
      // The canonical original always verifies.
      expect(ringVerify(sig)).toBe(true);
    });

    it('rejects c0 wrapped in a list, which reads as the same hex', () => {
      const { keys, pubkeys } = makeRing(3);
      const sig = ringSign('malleability', pubkeys, 0, keys[0].privateKey);
      const twin = { ...sig, c0: [sig.c0] } as unknown as RingSignature;
      expect(ringVerify(twin)).toBe(false);
    });

    it('rejects responses wrapped in lists', () => {
      const { keys, pubkeys } = makeRing(3);
      const sig = ringSign('malleability', pubkeys, 0, keys[0].privateKey);
      const twin = { ...sig, responses: sig.responses.map((r) => [r]) } as unknown as RingSignature;
      expect(ringVerify(twin)).toBe(false);
    });
  });

  describe('fields of the wrong type', () => {
    const wrong = [undefined, null, 42, true, {}, [], ['x'], 'x'];

    it('returns false, and never throws, whatever a field holds', () => {
      const { keys, pubkeys } = makeRing(3);
      const sig = ringSign('wrong types', pubkeys, 0, keys[0].privateKey);
      for (const field of ['c0', 'responses', 'ring', 'message'] as const) {
        for (const value of wrong) {
          const altered = { ...sig, [field]: value } as unknown as RingSignature;
          expect(ringVerify(altered), `${field}: ${JSON.stringify(value)}`).toBe(false);
        }
      }
      for (const value of [42, true, {}, [], ['sag-v1']]) {
        expect(ringVerify({ ...sig, domain: value } as unknown as RingSignature), `domain: ${JSON.stringify(value)}`).toBe(false);
      }
      for (const value of [undefined, null, 42, 'not an object', []]) {
        expect(ringVerify(value as unknown as RingSignature)).toBe(false);
      }
    });

    it('reads a domain of null or undefined as the default', () => {
      const { keys, pubkeys } = makeRing(3);
      const sig = ringSign('wrong types', pubkeys, 0, keys[0].privateKey);
      expect(ringVerify({ ...sig, domain: undefined })).toBe(true);
      expect(ringVerify({ ...sig, domain: null } as unknown as RingSignature)).toBe(true);
    });
  });

  describe('lists are read once, entry by entry', () => {
    it('rejects responses given as an object shaped like a list', () => {
      const { keys, pubkeys } = makeRing(3);
      const sig = ringSign('lists', pubkeys, 0, keys[0].privateKey);
      const shaped: Record<string, unknown> = { length: sig.responses.length };
      sig.responses.forEach((r, i) => { shaped[i] = r; });
      expect(ringVerify({ ...sig, responses: shaped } as unknown as RingSignature)).toBe(false);
    });

    it('refuses a list that claims a length without end before reading it', () => {
      const { keys, pubkeys } = makeRing(3);
      const sig = ringSign('lists', pubkeys, 0, keys[0].privateKey);
      let reads = 0;
      const endless = new Proxy([...sig.responses], {
        get: (target, key, receiver) => {
          if (key === 'length') return Infinity;
          if (typeof key === 'string' && /^\d+$/.test(key)) reads++;
          return Reflect.get(target, key, receiver) ?? sig.c0;
        },
      });
      expect(ringVerify({ ...sig, responses: endless } as unknown as RingSignature)).toBe(false);
      expect(reads).toBe(0);
    });

    it('rejects ring members given as String objects', () => {
      const { keys, pubkeys } = makeRing(3);
      const sig = ringSign('lists', pubkeys, 0, keys[0].privateKey);
      const boxed = sig.ring.map((pk) => new String(pk));
      expect(ringVerify({ ...sig, ring: boxed } as unknown as RingSignature)).toBe(false);
    });

    it('reads the ring it is given, not what a map of its own returns', () => {
      const { keys, pubkeys } = makeRing(3);
      const sig = ringSign('lists', pubkeys, 0, keys[0].privateKey);
      const signedRing = [...sig.ring];
      // The entries name the ring in another order, which does not verify, while
      // the list's own map hands back the ring that was signed
      const shown = Object.assign([...sig.ring].reverse(), { map: () => signedRing });
      expect(ringVerify({ ...sig, ring: [...sig.ring].reverse() })).toBe(false);
      expect(ringVerify({ ...sig, ring: shown } as unknown as RingSignature)).toBe(false);
    });
  });

  describe('domain is read as sig.domain reads it', () => {
    it('verifies a signature whose inherited domain is the one it was made under', () => {
      const { keys, pubkeys } = makeRing(3);
      const { domain, ...rest } = ringSign('inherit', pubkeys, 0, keys[0].privateKey, 'my-app-v1');
      const sent = Object.assign(Object.create({ domain }) as object, rest) as RingSignature;
      expect(Object.prototype.hasOwnProperty.call(sent, 'domain')).toBe(false);
      expect(ringVerify(sent)).toBe(true);
    });

    it('does not verify under the default a signature whose inherited domain passes a pin', () => {
      const { keys, pubkeys } = makeRing(3);
      const underDefault = ringSign('inherit', pubkeys, 0, keys[0].privateKey);
      // What Object.assign({}, JSON.parse(body)) makes of a body holding "__proto__"
      const sent = Object.assign(Object.create({ domain: 'my-app-v1' }) as object, underDefault) as RingSignature;
      expect(Object.prototype.hasOwnProperty.call(sent, 'domain')).toBe(false);
      expect(sent.domain).toBe('my-app-v1');
      expect(ringVerify(sent)).toBe(false);
      expect(ringVerify(underDefault)).toBe(true);
    });
  });

  describe('message length cap (DoS bound)', () => {
    it('signs and verifies a message at exactly MAX_MESSAGE_BYTES', () => {
      const { keys, pubkeys } = makeRing(3);
      const message = 'a'.repeat(MAX_MESSAGE_BYTES);
      const sig = ringSign(message, pubkeys, 0, keys[0].privateKey);
      expect(ringVerify(sig)).toBe(true);
    });

    it('rejects an over-length message in ringSign', () => {
      const { keys, pubkeys } = makeRing(3);
      const message = 'a'.repeat(MAX_MESSAGE_BYTES + 1);
      expect(() => ringSign(message, pubkeys, 0, keys[0].privateKey))
        .toThrow(`exceeds maximum of ${MAX_MESSAGE_BYTES} bytes`);
    });

    it('rejects an over-length message in ringVerify', () => {
      const { keys, pubkeys } = makeRing(3);
      const sig = ringSign('short', pubkeys, 0, keys[0].privateKey);
      sig.message = 'a'.repeat(MAX_MESSAGE_BYTES + 1);
      expect(ringVerify(sig)).toBe(false);
    });
  });

  describe('input validation', () => {
    it('rejects non-integer signerIndex (NaN)', () => {
      const { keys, pubkeys } = makeRing(3);
      expect(() => ringSign('test', pubkeys, NaN, keys[0].privateKey))
        .toThrow(ValidationError);
    });

    it('rejects non-integer signerIndex (Infinity)', () => {
      const { keys, pubkeys } = makeRing(3);
      expect(() => ringSign('test', pubkeys, Infinity, keys[0].privateKey))
        .toThrow(ValidationError);
    });

    it('rejects non-integer signerIndex (float)', () => {
      const { keys, pubkeys } = makeRing(3);
      expect(() => ringSign('test', pubkeys, 0.5, keys[0].privateKey))
        .toThrow(ValidationError);
    });

    it('rejects mismatched private key', () => {
      const { keys, pubkeys } = makeRing(3);
      // Use keys[1] private key but claim to be at index 0
      expect(() => ringSign('test', pubkeys, 0, keys[1].privateKey))
        .toThrow(ValidationError);
    });

    it('rejects non-string message', () => {
      const { keys, pubkeys } = makeRing(3);
      expect(() => ringSign(123 as any, pubkeys, 0, keys[0].privateKey))
        .toThrow(ValidationError);
    });

    it('rejects non-array ring', () => {
      const { keys } = makeRing(3);
      expect(() => ringSign('test', 'not-an-array' as any, 0, keys[0].privateKey))
        .toThrow(ValidationError);
    });

    it('rejects non-string privateKey', () => {
      const { pubkeys } = makeRing(3);
      expect(() => ringSign('test', pubkeys, 0, 123 as any))
        .toThrow(ValidationError);
    });

    it('detects mixed-case hex duplicate ring members', () => {
      const { keys, pubkeys } = makeRing(3);
      const upper = pubkeys[0].toUpperCase();
      const dupeRing = [pubkeys[0], upper, pubkeys[2]];
      expect(() => ringSign('test', dupeRing, 0, keys[0].privateKey))
        .toThrow('duplicate');
    });

    it('handles uppercase hex pubkeys correctly', () => {
      const { keys, pubkeys } = makeRing(3);
      const upperRing = pubkeys.map(pk => pk.toUpperCase());
      const sig = ringSign('upper test', upperRing, 0, keys[0].privateKey);
      // Ring is normalised to lowercase in the returned signature
      expect(sig.ring).toEqual(pubkeys.map(pk => pk.toLowerCase()));
      expect(ringVerify(sig)).toBe(true);
    });

    it('verifies a signature whose stored ring has uppercase keys', () => {
      const { keys, pubkeys } = makeRing(3);
      const sig = ringSign('test', pubkeys, 0, keys[0].privateKey);
      // Simulate deserialisation with uppercase ring
      const upperSig = { ...sig, ring: sig.ring.map(pk => pk.toUpperCase()) };
      expect(ringVerify(upperSig)).toBe(true);
    });
  });
});
