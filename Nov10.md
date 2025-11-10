# Pubky + Snow: the clean path to the outcome

This is a point-by-point reply to your notes, aligned with Pubky’s model and ready to implement.

---

## TL;DR

* Do not modify Snow internals and do not reimplement Noise.
* Do not store user secrets on the homeserver (Unless John, and ai, is truly missing some unusual need for an unusual pattern).
* Inject our static key into Snow with `Builder::local_private_key(&x_sk)`. Set the peer’s static with `remote_public_key(&x_pk_srv)`.
* Publish and verify PKARR: server advertises `static_x25519_pub` plus an Ed25519 signature and an `epoch`. Clients verify before IK.
* Bind identity inside the first encrypted payload and include `epoch` so revocation is deterministic.
* Rotation and revoke is an epoch bump in PKARR. Everything else follows.
* Cold-Ring: device can handshake and chat while Ring is offline by using a deterministic delegated static. Ring can always recreate and revoke it.

---

## Replies to your specific points

> Snow’s Builder seems to generate keys internally with `resolve_rng()`. Should we use a custom resolver or modify HandshakeState or CipherState?

You do not need either. Snow only generates a static if you do not provide one. We must provide our own:

```rust
let mut hs = snow::Builder::new("Noise_IK_25519_ChaChaPoly_BLAKE2s".parse()?)
    .local_private_key(&x_sk)                 // client static from Ring (or cached delegated)
    .remote_public_key(&server_x_pk_from_pkarr)
    .prologue(b"pubky-noise-v1")
    .build_initiator()?;
```

No custom `CryptoResolver`. No internal patches. No risk.

---

> Fetch the Pkarr key on the homeserver and store it in a wrapper over Snow?

Do not. Homeserver should never hold user secrets. PKARR is public material only:

* `suite`
* `epoch`
* `static_x25519_pub`
* `ed25519_sig = Sign_ed25519("pubky-noise-v1" || epoch || static_x25519_pub)`

Secrets come from Ring on the client side or from a deterministic delegated key that the device can cache when Ring is cold.

---

> How does a client that fetches its public key from the homeserver pass the secret key to Snow?

It should not fetch any secret from the homeserver. The flow is:

1. Client obtains `x_sk` deterministically from Ring once and may cache it. It is per-device and per-epoch and domain-separated. Ring can always recreate it.
2. Client gives `x_sk` directly to Snow via `local_private_key(&x_sk)`, then zeroizes that buffer.
3. Server static is taken from PKARR and verified before IK.

---

> Use a custom BoxedCryptoResolver so keys come from Ring?

Not needed. The SDK or the Ring bridge returns the 32-byte static. Snow accepts raw bytes.

---

> Modify Snow’s internal key state?

Do not. Snow’s state machine is correct and reviewed. We plug in our keys and payloads.

---

## The correct IK handshake for Pubky

### 1) PKARR (server public record)

Server publishes:

```json
{
  "suite": "Noise_IK_25519_ChaChaPoly_BLAKE2s",
  "epoch": <u32>,
  "static_x25519_pub": "<32 bytes>",
  "ed25519_sig": "Sign_ed25519('pubky-noise-v1' || epoch_le || static_x25519_pub)",
  "expires_at": "<optional u64>"
}
```

Client must fetch and verify this before starting Noise.

### 2) Client keys (cold-Ring compatible)

Client uses a deterministic device + epoch static. Ring can recreate it, device can cache it:

```
x_sk = derive_x25519_for_device_epoch(ed25519_seed, device_id, epoch)
```

Inject into Snow with `local_private_key(&x_sk)` and zeroize the copy after Snow consumes it.

### 3) Identity-binding payload (first encrypted message)

Payload fields:

* `ed25519_pub` (client)
* `noise_x25519_pub` (client’s Noise static pub)
* `epoch`
* `role` and optional `server_hint`
* `sig = Sign_ed25519(binding_hash)`

`binding_hash` covers:

```
"pubky-noise-bind:v1" ||
pattern_tag ||
prologue ||
ed25519_pub ||
local_noise_pub ||
remote_noise_pub ||
epoch ||
role ||
server_hint
```

This binds the session to Pubky identity and the current epoch and defends against transcript confusion and downgrades.

### 4) Server policy

* Server derives its own device + epoch static and builds a responder.
* After decrypting the first message the server:

  * verifies the client payload signature
  * checks client epoch via PKARR or your directory service, and enforces current or monotonic policy
  * proceeds to transport mode

### 5) Rotation and revoke

* Bump `epoch` in PKARR.
* Server enforces client epoch and rejects old ones.
* Server rotates its own static to match its published epoch.
* Devices derive the new static next time they come online.

---

## Minimal pseudocode

**Client**

```rust
let rec = pkarr.fetch(server_id)?;
verify_pkarr_sig(rec)?; // "pubky-noise-v1" || epoch || static_x25519_pub

let x_sk = ring.derive_device_x25519(kid, device_id, rec.epoch)?;
let mut hs = Builder::new(PARAMS)
    .local_private_key(&x_sk)
    .remote_public_key(&rec.static_x25519_pub)
    .prologue(b"pubky-noise-v1")
    .build_initiator()?;
// zeroize x_sk after Snow holds it

let payload = make_identity_payload_and_sign(
    kid,
    local_noise_pub,
    rec.static_x25519_pub,
    rec.epoch,
)?;
let msg1 = hs.write_message(&payload, &mut out)?;
```

**Server**

```rust
let x_sk_srv = ring.derive_device_x25519(server_kid, server_device, current_epoch)?;
let mut hs = Builder::new(PARAMS)
    .local_private_key(&x_sk_srv)
    .prologue(b"pubky-noise-v1")
    .build_responder()?;
// zeroize x_sk_srv

let n = hs.read_message(&msg1, &mut buf)?;
let payload = parse_identity_payload(&buf[..n])?;
let expected_client_epoch = pkarr.client_epoch(&payload.ed25519_pub)?;
if payload.epoch != expected_client_epoch {
    return Err(Policy("client epoch not accepted"));
}
verify_identity_binding(payload)?;
```

---

## Why this fits Pubky and unblocks Paykit

* Secrets live where they should (Ring), and devices hold only deterministic delegated keys that Ring can recreate and revoke.
* No Snow surgery. We use the library as intended.
* Revocation is deterministic via PKARR epoch and server policy.
* Cold-Ring compatible. Once provisioned, the app can operate offline. Ring is needed only on rotation or capability refresh.
* SDK surface is minimal and clean:

  * `derive_device_x25519(kid, device_id, epoch) -> [u8; 32]`
  * `ed25519_pubkey(kid) -> [u8; 32]`
  * `sign_ed25519(kid, msg) -> [u8; 64]`

If there is a workflow that truly demands server-side secrets, describe it and we will redesign the workflow, not the trust model.
