import { describe, it, expect } from 'vitest';
import * as api from '../src/index.js';
import * as sag from '../src/sag.js';
import * as lsag from '../src/lsag.js';

describe('package entry point', () => {
  it('exports the three limits', () => {
    expect(api.MAX_RING_SIZE).toBe(1000);
    expect(api.MAX_MESSAGE_BYTES).toBe(65536);
    expect(api.MAX_ELECTION_ID_BYTES).toBe(512);
  });

  it('holds one value for each limit, whichever module it is read from', () => {
    expect(sag.MAX_RING_SIZE).toBe(api.MAX_RING_SIZE);
    expect(lsag.MAX_RING_SIZE).toBe(api.MAX_RING_SIZE);
    expect(sag.MAX_MESSAGE_BYTES).toBe(api.MAX_MESSAGE_BYTES);
    expect(lsag.MAX_MESSAGE_BYTES).toBe(api.MAX_MESSAGE_BYTES);
    expect(lsag.MAX_ELECTION_ID_BYTES).toBe(api.MAX_ELECTION_ID_BYTES);
  });

  it('exports nothing else new', () => {
    expect(Object.keys(api).sort()).toEqual([
      'CryptoError',
      'MAX_ELECTION_ID_BYTES',
      'MAX_MESSAGE_BYTES',
      'MAX_RING_SIZE',
      'RingSignatureError',
      'ValidationError',
      'computeKeyImage',
      'hasDuplicateKeyImage',
      'lsagSign',
      'lsagVerify',
      'ringSign',
      'ringVerify',
    ]);
  });
});
