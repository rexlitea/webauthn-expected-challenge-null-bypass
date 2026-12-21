# webauthn-expected-challenge-null-bypass

> **Anonymized Security Research Case Study**
>
> - **Domain:** Authentication / FIDO2 & WebAuthn Server-Side Security
> - **Vulnerability Classes:** `CWE-287` (Improper Authentication), `CWE-294` (Authentication Bypass by Capture-replay), `CWE-306` (Missing Authentication for Critical Function)
> - **Disclosure Note:** Vendor name, application identifiers, endpoints, versions, and proprietary code are intentionally omitted in accordance with coordinated disclosure and embargo terms.

---

## Summary

Server-side WebAuthn / FIDO2 authentication relies on a cryptographically random, single-use **challenge** issued by the server and signed by the authenticator. A subtle but high-impact vulnerability arises when a server passes `device.challenges[action]` directly into a WebAuthn verification library without validating that the stored challenge is a **non-empty string**.

When a challenge has never been issued (`undefined`) or has been cleared after a previous login (`null`), passing that falsy value as `expectedChallenge` can cause certain verification wrappers or older library versions to skip challenge comparison entirely. In multi-factor and passkey deployments, this leads to:

1. **Step-Up / Factor-1 Bypass:** Attackers can invoke the WebAuthn verification endpoint directly without completing Factor 1 (e.g., PIN or password) and without triggering rate-limit/lockout counters.
2. **Indefinite Assertion Replay (`signCount === 0`):** Modern platform authenticators and synced passkeys (Touch ID, Face ID, Windows Hello, iCloud Keychain, Google Password Manager) legitimately report `signCount === 0` on every assertion. Because monotonic counter checks cannot detect replays for `signCount === 0`, challenge verification is the **only** replay protection—once bypassed, a single captured assertion can be replayed indefinitely.

---

## Root Cause Pattern

### Vulnerable Pattern (Generic Illustration)

```js
// Step 1: Challenge issuance (intended to run only after Factor 1 succeeds)
async function issueChallenge(device, action) {
  const challenge = crypto.randomBytes(32).toString('base64url');
  device.challenges[action] = challenge;
  await saveDevice(device);
  return challenge;
}

// Step 2: Assertion verification (VULNERABLE)
async function verifyLoginAssertion(device, action, assertionResponse) {
  // BUG 1: No check that device.challenges[action] is a non-empty string.
  //        On a fresh device this is `undefined`; after a prior login it is `null`.
  // BUG 2: No check that Factor 1 (PIN/password) actually succeeded in this flow.
  const expectedChallenge = device.challenges[action];

  const verification = await verifyAuthenticationResponse({
    response: assertionResponse,
    expectedChallenge, // <-- undefined or null passed directly!
    expectedOrigin: ORIGIN,
    expectedRPID: RP_ID,
    authenticator: device.authenticator,
  });

  if (verification.verified) {
    // Clearing to `null` instead of rejecting missing challenges leaves the
    // endpoint permanently open to replay for signCount === 0 authenticators.
    device.challenges[action] = null;
    await saveDevice(device);
    return issueSessionToken(device);
  }
  throw new Error('Authentication failed');
}
```

### Why `signCount === 0` Makes This Critical

Per the WebAuthn specification, authenticators that do not implement a signature counter (including most modern synced passkeys and platform biometrics) return `signCount = 0`. Compliant verifiers must accept `newSignCount === 0` when `storedSignCount === 0`. Consequently, if `expectedChallenge` validation is skipped or accepts `null`/`undefined`, any previously captured assertion remains valid forever.

---

## Secure Remediation Pattern

Enforce a **fail-closed challenge lifecycle** with atomic consumption, expiration, and explicit factor-state binding:

```js
const CHALLENGE_TTL_MS = 2 * 60 * 1000; // 2 minutes
const MIN_CHALLENGE_LEN = 32;

async function verifyLoginAssertionSafe(device, action, assertionResponse) {
  const record = device.challenges?.[action];

  // 1. Fail closed on missing, null, non-string, or expired challenges
  if (
    !record ||
    typeof record.value !== 'string' ||
    record.value.length < MIN_CHALLENGE_LEN ||
    Date.now() > record.expiresAt
  ) {
    throw new Error('Missing or expired WebAuthn challenge');
  }

  // 2. Enforce Factor-1 binding for step-up / 2FA flows
  if (action === 'step_up_2fa' && !record.factor1Verified) {
    throw new Error('Primary factor verification required');
  }

  // 3. Atomically consume challenge BEFORE verification (prevents race/replay)
  delete device.challenges[action];
  await saveDevice(device);

  const verification = await verifyAuthenticationResponse({
    response: assertionResponse,
    expectedChallenge: record.value,
    expectedOrigin: ORIGIN,
    expectedRPID: RP_ID,
    authenticator: device.authenticator,
  });

  if (!verification.verified) {
    throw new Error('WebAuthn verification failed');
  }

  return issueSessionToken(device);
}
```

See [`examples/challenge-guard.test.mjs`](examples/challenge-guard.test.mjs) for a standalone Node.js regression test verifying the fail-closed guard against `undefined`, `null`, empty strings, and expired challenges.

---

## WebAuthn Server Audit Checklist

- [ ] Confirm `expectedChallenge` is strictly validated as a non-empty, high-entropy string (`typeof === 'string' && length >= 32`) before calling the verifier.
- [ ] Verify challenges are **atomically consumed** (`delete` / Redis `GETDEL`) *before* or unconditionally around verification so concurrent or failed attempts cannot reuse them.
- [ ] Enforce short challenge TTLs (60–120 seconds) to limit the window of unused challenges.
- [ ] In multi-factor flows, verify that Factor 2 challenge issuance is strictly gated behind Factor 1 completion and bound to the same server-side transaction/nonce.
- [ ] Test replay resistance specifically with **`signCount === 0`** authenticators—never rely on `signCount` alone to prevent assertion replay.
- [ ] Audit legacy API versions (`/v1`, `/v2`, `/v3`) alongside the current version; older WebAuthn library versions frequently have looser challenge-type checks.
