// Limits on what is signed and verified
export {
  MAX_RING_SIZE,
  MAX_MESSAGE_BYTES,
  MAX_ELECTION_ID_BYTES,
} from './limits.js';

// SAG — Spontaneous Anonymous Group signatures
export {
  type RingSignature,
  ringSign,
  ringVerify,
} from './sag.js';

// LSAG — Linkable SAG (double-action prevention via key images)
export {
  type LsagSignature,
  computeKeyImage,
  hasDuplicateKeyImage,
  lsagSign,
  lsagVerify,
} from './lsag.js';

// Errors
export {
  RingSignatureError,
  ValidationError,
  CryptoError,
} from './errors.js';
