// Limits shared by sag.ts and lsag.ts, and exported from the package entry point.

/** Maximum number of members in a ring, to prevent denial-of-service via unbounded computation. */
export const MAX_RING_SIZE = 1000;

/** Maximum signed-message length in bytes. The verifier re-hashes the message
 *  once per ring member, so unbounded message length would make verification
 *  cost O(n·len) in attacker-controlled work. 64 KiB is far above any realistic
 *  message while bounding worst-case verification work. */
export const MAX_MESSAGE_BYTES = 65536;

/** Maximum electionId length in bytes. electionId is hashed to a curve point
 *  once per ring member during verification (O(n·len)), so it is bounded too.
 *  An election identifier is small by nature; 512 bytes is generous. */
export const MAX_ELECTION_ID_BYTES = 512;
