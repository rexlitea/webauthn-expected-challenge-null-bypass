import assert from 'node:assert/strict';

/**
 * Generic fail-closed WebAuthn challenge guard.
 * Demonstrates rejecting undefined, null, empty, short, and expired challenges
 * before invoking any WebAuthn verification library.
 */
function consumeChallenge(store, key, now = Date.now()) {
  const entry = store.get(key);
  // Always delete first (consume-once semantics)
  store.delete(key);

  if (!entry || typeof entry.value !== 'string' || entry.value.length < 32) {
    throw new Error('ERR_MISSING_CHALLENGE');
  }
  if (typeof entry.expiresAt !== 'number' || now > entry.expiresAt) {
    throw new Error('ERR_EXPIRED_CHALLENGE');
  }
  return entry.value;
}

// 1. Reject missing (undefined) challenge
{
  const store = new Map();
  assert.throws(() => consumeChallenge(store, 'login'), /ERR_MISSING_CHALLENGE/);
}

// 2. Reject cleared (null) challenge
{
  const store = new Map([['login', { value: null, expiresAt: Date.now() + 60_000 }]]);
  assert.throws(() => consumeChallenge(store, 'login'), /ERR_MISSING_CHALLENGE/);
}

// 3. Reject expired challenge
{
  const now = 1_700_000_000_000;
  const store = new Map([
    ['login', { value: 'a'.repeat(43), expiresAt: now - 1 }],
  ]);
  assert.throws(() => consumeChallenge(store, 'login', now), /ERR_EXPIRED_CHALLENGE/);
}

// 4. Accept valid challenge exactly once (second attempt fails -> blocks replay)
{
  const now = 1_700_000_000_000;
  const validChallenge = 'b'.repeat(43);
  const store = new Map([
    ['login', { value: validChallenge, expiresAt: now + 60_000 }],
  ]);

  assert.equal(consumeChallenge(store, 'login', now), validChallenge);
  assert.throws(() => consumeChallenge(store, 'login', now), /ERR_MISSING_CHALLENGE/);
}

console.log('All fail-closed WebAuthn challenge guard tests passed.');
