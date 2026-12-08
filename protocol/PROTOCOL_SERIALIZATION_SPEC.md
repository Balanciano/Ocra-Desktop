# Ocra Deterministic Protocol Serialization Specification

Status: Normative for Ocra 7.6.0

Serialization identifier: `GPQP`

Serialization version: `1`

This document defines the exact deterministic CBOR bytes used for cryptographic protocol messages. Implementations must reject any encoding or field not explicitly permitted here. Nostr relay commands and events remain JSON because Nostr requires JSON, but protected Ocra content carried by those events is a `GPQCBOR1:` base64url string containing a protocol packet defined here.

## 1. Integer and byte order

All CBOR additional integer bytes are unsigned big-endian. Integers must use the shortest RFC 8949 encoding. Protocol code accepts only integers representable exactly as JavaScript safe integers. Negative integers use CBOR major type 1 and value `-1-n`.

## 2. Allowed deterministic CBOR subset

Allowed values are `null`, `false`, `true`, safe integers, UTF-8 text strings, byte strings, fixed-length arrays, and fixed-length maps. Map keys must be text or integer values and must be sorted by encoded-key length, then bytewise lexical order. Duplicate keys are forbidden.

The decoder rejects indefinite-length values, tags, floats, undefined, unassigned simple values, invalid UTF-8, duplicate keys, unordered maps, non-shortest integers, trailing bytes, nesting deeper than 20 levels, arrays larger than 4,096 items, and maps larger than 512 entries. It decodes, re-encodes, and compares the complete byte sequence before accepting it.

## 3. Protocol envelope

Every packet is deterministic CBOR for this two-element array:

```text
packet = DCBOR([envelope, transcript_hash])
```

The envelope is the following 11-element array:

```text
envelope = [
  h'47505150',
  serialization_version,
  protocol_id,
  protocol_version,
  message_type,
  message_version,
  sequence,
  created_at_ms,
  expires_at_ms,
  replay_id_16_bytes,
  body
]
```

The first field is exactly hexadecimal `47505150`, the ASCII bytes `GPQP`. Serialization, protocol, and message versions are numeric. Version substitution and downgrade are rejected before the body is used. Sequence, creation, and expiration values are non-negative integers. An expiration value of zero means the message type has no envelope expiration. Otherwise, expiration must be later than creation and the decoder rejects an expired packet. Replay identifiers are exactly 16 bytes.

## 4. Transcript hash, signature input, and authenticated-data input

Let `E` be the exact deterministic-CBOR bytes of `envelope`, not a decoded object and not JSON.

```text
transcript_hash = SHA-256(
  DCBOR([
    "GooglePQShare/ProtocolTranscript/v1",
    message_domain,
    E
  ])
)

signature_input = DCBOR([
  "GooglePQShare/ProtocolSignature/v1",
  message_domain,
  transcript_hash
])

aad_input = DCBOR([
  "GooglePQShare/ProtocolAAD/v1",
  message_domain,
  transcript_hash
])
```

ML-DSA identity, device-certificate, and group-governance signatures sign `signature_input` exactly. Protocol transcript hashes are stored as 32 raw bytes in `packet`. A message domain is unique to one semantic message type, so a valid signature for one type cannot be reused as another type.

## 5. Encryption boundaries

- Group key packages encrypt the complete `group_key_package` packet.
- GPQG4 join and admission plaintexts encrypt complete `bootstrap_join` and `bootstrap_admission` packets. Their AES-GCM envelope is a complete `bootstrap_envelope` packet before NIP-59 transport wrapping.
- Mailbox encryption encrypts the complete `mailbox_event` or `mailbox_snapshot` packet. Ciphertext material is carried by `mailbox_ciphertext`, `mailbox_compressed`, and `mailbox_dht_wrapper` packets.
- Full-data object chunks, manifests, stream frames, and stream heads encrypt complete `full_data_message` packets. Nonce, ciphertext, and tag are carried by `full_data_ciphertext` packets.
- Onion rendezvous encryption encrypts a complete `onion_rendezvous` packet. Nostr and DHT ciphertexts are complete `onion_rendezvous_ciphertext` packets.
- Media relay WebSocket authentication, subscriptions, acknowledgements, drop notices, and errors are complete typed packets. Encrypted frame metadata and keyframe requests are also complete typed packets inside the AES-256-GCM media frame.
- Identity-transparency checkpoints and witness attestations sign complete typed checkpoint-core and witness-core packets. Their signed wrappers are complete checkpoint-hash and witness-hash packets before encrypted Nostr or DHT gossip transport.

Existing AES-GCM family-specific context strings remain additional authenticated data at their call sites. They are UTF-8 bytes and are never JSON. The protocol packet itself supplies the typed, transcript-hashed plaintext or ciphertext wrapper.

## 6. Sequence, expiration, replay, and unknown-field rules

Sequence values are monotonic within the scope defined by the message family: identity sequence per identity, transparency-checkpoint sequence per identity, governance epoch or message sequence per group, mailbox event ordering per mailbox, full-data frame or chunk sequence per channel/object, relay control sequence per WebSocket connection, and media control sequence per sender key. Receivers reject replay identifiers already accepted in their bounded replay window and reject non-increasing checkpoint, relay-control, and media-control sequences.

All required fields must appear exactly once. Optional fields may be omitted. Every other top-level body field is forbidden. A decoder must not retain, reinterpret, or forward unknown fields. Nested structures are bounded by their encoded size and by their owning protocol validator.

## 7. Registered message types

### 7.1.1 `identity_device_certificate_core`

- Protocol ID: `1`
- Protocol version: `1`
- Message type: `1`
- Message version: `1`
- Domain: `GooglePQShare/Protocol/IdentityDeviceCertificate/v1`
- Maximum body size: `49152` bytes
- Unknown fields: `reject`

| Field | Presence | Exact constraint |
|---|---|---|
| `version` | Required | integer 1 through 1 |
| `deviceFingerprint` | Required | UTF-8 text, at most 64 encoded bytes |
| `devicePublicKey` | Required | UTF-8 text, at most 16384 encoded bytes |
| `algorithm` | Required | UTF-8 text, at most 64 encoded bytes |
| `label` | Required | UTF-8 text, at most 64 encoded bytes |
| `issuedAt` | Required | UTF-8 text, at most 32 encoded bytes |
| `authorizationSequence` | Required | integer 1 through 1000000000 |
| `issuerFingerprint` | Required | UTF-8 text, at most 64 encoded bytes |

### 7.1.2 `identity_record_core`

- Protocol ID: `1`
- Protocol version: `1`
- Message type: `2`
- Message version: `1`
- Domain: `GooglePQShare/Protocol/IdentityRecord/v1`
- Maximum body size: `262144` bytes
- Unknown fields: `reject`

| Field | Presence | Exact constraint |
|---|---|---|
| `protocol` | Required | UTF-8 text, at most 64 encoded bytes |
| `identityFingerprint` | Required | UTF-8 text, at most 64 encoded bytes |
| `identityPublicKey` | Required | UTF-8 text, at most 16384 encoded bytes |
| `sequence` | Required | integer 1 through 1000000000 |
| `previousRecordHash` | Required | UTF-8 text, at most 64 encoded bytes |
| `issuedAt` | Required | UTF-8 text, at most 32 encoded bytes |
| `devices` | Required | array, at most 32 items and 200704 encoded bytes |
| `revokedDevices` | Required | array, at most 32 items and 4096 encoded bytes |
| `routes` | Required | deterministic-CBOR map, at most 65536 encoded bytes |

### 7.1.3 `identity_record_hash`

- Protocol ID: `1`
- Protocol version: `1`
- Message type: `3`
- Message version: `1`
- Domain: `GooglePQShare/Protocol/IdentityRecordHash/v1`
- Maximum body size: `327680` bytes
- Unknown fields: `reject`

| Field | Presence | Exact constraint |
|---|---|---|
| `core` | Required | deterministic-CBOR map, at most 262144 encoded bytes |
| `signature` | Required | UTF-8 text, at most 16384 encoded bytes |

### 7.1.4 `identity_gossip_bundle`

- Protocol ID: `1`
- Protocol version: `1`
- Message type: `4`
- Message version: `1`
- Domain: `GooglePQShare/Protocol/IdentityGossip/v1`
- Maximum body size: `524288` bytes
- Unknown fields: `reject`

| Field | Presence | Exact constraint |
|---|---|---|
| `protocol` | Required | UTF-8 text, at most 64 encoded bytes |
| `historyTail` | Required | array, at most 16 items and 393216 encoded bytes |
| `presentedRoutes` | Required | deterministic-CBOR map, at most 65536 encoded bytes |
| `claims` | Required | array, at most 128 items and 98304 encoded bytes |

### 7.2.1 `group_state`

- Protocol ID: `2`
- Protocol version: `1`
- Message type: `1`
- Message version: `1`
- Domain: `GooglePQShare/Protocol/GroupState/v1`
- Maximum body size: `262144` bytes
- Unknown fields: `reject`

| Field | Presence | Exact constraint |
|---|---|---|
| `version` | Required | integer 1 through 1 |
| `id` | Required | UTF-8 text, at most 36 encoded bytes |
| `name` | Required | UTF-8 text, at most 64 encoded bytes |
| `epoch` | Required | integer 0 through 1000000 |
| `mailboxKeyVersion` | Required | integer 1 through 1000000 |
| `mediaRelays` | Required | array, at most 4 items and 8192 encoded bytes |
| `members` | Required | array, at most 512 items and 196608 encoded bytes |

### 7.2.2 `group_key_package`

- Protocol ID: `2`
- Protocol version: `1`
- Message type: `2`
- Message version: `1`
- Domain: `GooglePQShare/Protocol/GroupKeyPackage/v1`
- Maximum body size: `196608` bytes
- Unknown fields: `reject`

| Field | Presence | Exact constraint |
|---|---|---|
| `groupSecret` | Required | UTF-8 text, at most 4096 encoded bytes |
| `groupRoutingSecret` | Required | UTF-8 text, at most 4096 encoded bytes |
| `keyVersion` | Required | integer 1 through 1000000 |
| `bootstrapSecret` | Optional | UTF-8 text, at most 4096 encoded bytes |
| `bootstrapKemPrivateKey` | Optional | UTF-8 text, at most 8192 encoded bytes |
| `bootstrapKemPublicKey` | Optional | UTF-8 text, at most 4096 encoded bytes |
| `bootstrapCapability` | Optional | UTF-8 text, at most 128 encoded bytes |
| `bootstrapCapabilityId` | Optional | UTF-8 text, at most 64 encoded bytes |
| `bootstrapAbusePolicy` | Optional | deterministic-CBOR map, at most 8192 encoded bytes |

### 7.2.3 `governance_proposal`

- Protocol ID: `2`
- Protocol version: `1`
- Message type: `3`
- Message version: `1`
- Domain: `GooglePQShare/Protocol/GovernanceProposal/v1`
- Maximum body size: `196608` bytes
- Unknown fields: `reject`

| Field | Presence | Exact constraint |
|---|---|---|
| `version` | Required | integer 1 through 1 |
| `proposalId` | Required | UTF-8 text, at most 36 encoded bytes |
| `groupId` | Required | UTF-8 text, at most 36 encoded bytes |
| `epoch` | Required | integer 0 through 1000000 |
| `baseStateHash` | Required | UTF-8 text, at most 64 encoded bytes |
| `action` | Required | UTF-8 text, at most 64 encoded bytes |
| `payload` | Required | deterministic-CBOR map, at most 163840 encoded bytes |
| `proposerFingerprint` | Required | UTF-8 text, at most 95 encoded bytes |
| `proposerPubkey` | Required | UTF-8 text, at most 64 encoded bytes |
| `createdAt` | Required | integer 0 through 9007199254740991 |
| `expiresAt` | Required | integer 0 through 9007199254740991 |

### 7.2.4 `governance_vote`

- Protocol ID: `2`
- Protocol version: `1`
- Message type: `4`
- Message version: `1`
- Domain: `GooglePQShare/Protocol/GovernanceVote/v1`
- Maximum body size: `32768` bytes
- Unknown fields: `reject`

| Field | Presence | Exact constraint |
|---|---|---|
| `version` | Required | integer 1 through 1 |
| `voteId` | Required | UTF-8 text, at most 36 encoded bytes |
| `groupId` | Required | UTF-8 text, at most 36 encoded bytes |
| `proposalId` | Required | UTF-8 text, at most 36 encoded bytes |
| `epoch` | Required | integer 0 through 1000000 |
| `voterFingerprint` | Required | UTF-8 text, at most 95 encoded bytes |
| `voterPubkey` | Required | UTF-8 text, at most 64 encoded bytes |
| `approve` | Required | Boolean |
| `createdAt` | Required | integer 0 through 9007199254740991 |

### 7.2.5 `governance_commit`

- Protocol ID: `2`
- Protocol version: `1`
- Message type: `5`
- Message version: `1`
- Domain: `GooglePQShare/Protocol/GovernanceCommit/v1`
- Maximum body size: `524288` bytes
- Unknown fields: `reject`

| Field | Presence | Exact constraint |
|---|---|---|
| `version` | Required | integer 1 through 1 |
| `commitId` | Required | UTF-8 text, at most 36 encoded bytes |
| `groupId` | Required | UTF-8 text, at most 36 encoded bytes |
| `epoch` | Required | integer 0 through 1000000 |
| `previousState` | Required | deterministic-CBOR map, at most 262144 encoded bytes |
| `previousStateHash` | Required | UTF-8 text, at most 64 encoded bytes |
| `resultingStateHash` | Required | UTF-8 text, at most 64 encoded bytes |
| `proposal` | Required | deterministic-CBOR map, at most 196608 encoded bytes |
| `votes` | Required | array, at most 64 items and 196608 encoded bytes |
| `threshold` | Required | integer 1 through 512 |
| `committerFingerprint` | Required | UTF-8 text, at most 95 encoded bytes |
| `committerPubkey` | Required | UTF-8 text, at most 64 encoded bytes |
| `committedAt` | Required | integer 0 through 9007199254740991 |

### 7.3.1 `bootstrap_invitation`

- Protocol ID: `3`
- Protocol version: `1`
- Message type: `1`
- Message version: `1`
- Domain: `GooglePQShare/Protocol/BootstrapInvitation/v1`
- Maximum body size: `24576` bytes
- Unknown fields: `reject`

| Field | Presence | Exact constraint |
|---|---|---|
| `version` | Required | integer 4 through 4 |
| `suite` | Required | UTF-8 text, at most 64 encoded bytes |
| `kem` | Required | UTF-8 text, at most 32 encoded bytes |
| `groupId` | Required | UTF-8 text, at most 36 encoded bytes |
| `groupName` | Required | UTF-8 text, at most 64 encoded bytes |
| `bootstrapPubkey` | Required | UTF-8 text, at most 64 encoded bytes |
| `bootstrapKemPublicKey` | Required | UTF-8 text, at most 2048 encoded bytes |
| `capability` | Required | UTF-8 text, at most 64 encoded bytes |
| `capabilityId` | Required | UTF-8 text, at most 32 encoded bytes |
| `abusePolicy` | Required | deterministic-CBOR map, at most 4096 encoded bytes |
| `relays` | Required | array, at most 8 items and 16384 encoded bytes |
| `createdAt` | Required | integer 0 through 9007199254740991 |
| `expiresAt` | Required | integer 0 through 9007199254740991 |

### 7.3.2 `bootstrap_join`

- Protocol ID: `3`
- Protocol version: `1`
- Message type: `2`
- Message version: `1`
- Domain: `GooglePQShare/Protocol/BootstrapJoin/v1`
- Maximum body size: `24576` bytes
- Unknown fields: `reject`

| Field | Presence | Exact constraint |
|---|---|---|
| `version` | Required | integer 4 through 4 |
| `type` | Required | UTF-8 text, at most 64 encoded bytes |
| `requestId` | Required | UTF-8 text, at most 36 encoded bytes |
| `groupId` | Required | UTF-8 text, at most 36 encoded bytes |
| `createdAt` | Required | integer 0 through 9007199254740991 |
| `expiresAt` | Required | integer 0 through 9007199254740991 |
| `replyPubkey` | Required | UTF-8 text, at most 64 encoded bytes |
| `replyKemPublicKey` | Required | UTF-8 text, at most 2048 encoded bytes |
| `applicant` | Required | deterministic-CBOR map, at most 16384 encoded bytes |

### 7.3.3 `bootstrap_admission`

- Protocol ID: `3`
- Protocol version: `1`
- Message type: `3`
- Message version: `1`
- Domain: `GooglePQShare/Protocol/BootstrapAdmission/v1`
- Maximum body size: `196608` bytes
- Unknown fields: `reject`

| Field | Presence | Exact constraint |
|---|---|---|
| `version` | Required | integer 4 through 4 |
| `type` | Required | UTF-8 text, at most 64 encoded bytes |
| `groupId` | Required | UTF-8 text, at most 36 encoded bytes |
| `requestId` | Required | UTF-8 text, at most 36 encoded bytes |
| `expiresAt` | Required | integer 0 through 9007199254740991 |
| `inviteCode` | Required | UTF-8 text, at most 65536 encoded bytes |
| `responderFingerprint` | Required | UTF-8 text, at most 95 encoded bytes |
| `responderPubkey` | Required | UTF-8 text, at most 64 encoded bytes |
| `commit` | Required | deterministic-CBOR map, at most 98304 encoded bytes |

### 7.3.4 `bootstrap_envelope`

- Protocol ID: `3`
- Protocol version: `1`
- Message type: `4`
- Message version: `1`
- Domain: `GooglePQShare/Protocol/BootstrapEnvelope/v1`
- Maximum body size: `327680` bytes
- Unknown fields: `reject`

| Field | Presence | Exact constraint |
|---|---|---|
| `version` | Required | integer 3 through 3 |
| `suite` | Required | UTF-8 text, at most 64 encoded bytes |
| `kem` | Required | UTF-8 text, at most 32 encoded bytes |
| `messageType` | Required | UTF-8 text, at most 64 encoded bytes |
| `groupId` | Required | UTF-8 text, at most 36 encoded bytes |
| `kemCiphertext` | Required | UTF-8 text, at most 2048 encoded bytes |
| `protection` | Required | deterministic-CBOR map, at most 8192 encoded bytes |
| `salt` | Required | UTF-8 text, at most 64 encoded bytes |
| `nonce` | Required | UTF-8 text, at most 32 encoded bytes |
| `ciphertext` | Required | UTF-8 text, at most 393216 encoded bytes |
| `tag` | Required | UTF-8 text, at most 32 encoded bytes |

### 7.4.1 `mailbox_event`

- Protocol ID: `4`
- Protocol version: `1`
- Message type: `1`
- Message version: `1`
- Domain: `GooglePQShare/Protocol/MailboxEvent/v1`
- Maximum body size: `393216` bytes
- Unknown fields: `reject`

| Field | Presence | Exact constraint |
|---|---|---|
| `version` | Required | integer 1 through 1 |
| `id` | Required | UTF-8 text, at most 36 encoded bytes |
| `kind` | Required | UTF-8 text, at most 80 encoded bytes |
| `sentAt` | Required | integer 0 through 9007199254740991 |
| `expiresAt` | Required | integer 0 through 9007199254740991 |
| `senderFingerprint` | Required | UTF-8 text, at most 256 encoded bytes |
| `groupId` | Required | UTF-8 text, at most 36 encoded bytes |
| `text` | Optional | UTF-8 text, at most 16000 encoded bytes |
| `replyTo` | Optional | UTF-8 text, at most 36 encoded bytes |
| `name` | Optional | UTF-8 text, at most 720 encoded bytes |
| `mime` | Optional | UTF-8 text, at most 128 encoded bytes |
| `size` | Optional | integer 0 through 9007199254740991 |
| `sha256` | Optional | UTF-8 text, at most 64 encoded bytes |
| `data` | Optional | UTF-8 text, at most 368640 encoded bytes |
| `objectId` | Optional | UTF-8 text, at most 36 encoded bytes |
| `dataTransports` | Optional | deterministic-CBOR map, at most 8192 encoded bytes |
| `targetId` | Optional | UTF-8 text, at most 36 encoded bytes |
| `deleteKind` | Optional | UTF-8 text, at most 16 encoded bytes |
| `groupSecret` | Optional | UTF-8 text, at most 64 encoded bytes |
| `keyVersion` | Optional | integer 1 through 1000000 |
| `removedFingerprint` | Optional | UTF-8 text, at most 256 encoded bytes |
| `memberFingerprints` | Optional | array, at most 32 items and 16384 encoded bytes |
| `routeVersion` | Optional | integer 1 through 1000000 |
| `bundleId` | Optional | UTF-8 text, at most 36 encoded bytes |
| `members` | Optional | array, at most 32 items and 196608 encoded bytes |
| `callId` | Optional | UTF-8 text, at most 36 encoded bytes |
| `mode` | Optional | UTF-8 text, at most 32 encoded bytes |
| `transport` | Optional | UTF-8 text, at most 64 encoded bytes |
| `mediaSuite` | Optional | UTF-8 text, at most 64 encoded bytes |
| `mediaTypes` | Optional | array, at most 16 items and 4096 encoded bytes |
| `relaySetHash` | Optional | UTF-8 text, at most 64 encoded bytes |
| `senderKeyId` | Optional | integer 1 through 4294967295 |
| `senderKey` | Optional | UTF-8 text, at most 64 encoded bytes |
| `initial` | Optional | Boolean |
| `targetFingerprint` | Optional | UTF-8 text, at most 256 encoded bytes |
| `signalType` | Optional | UTF-8 text, at most 64 encoded bytes |
| `onionInvite` | Optional | UTF-8 text, at most 65536 encoded bytes |
| `sdp` | Optional | UTF-8 text, at most 131072 encoded bytes |
| `muted` | Optional | Boolean |
| `camera` | Optional | Boolean |
| `screen` | Optional | Boolean |
| `bootstrapPubkey` | Optional | UTF-8 text, at most 64 encoded bytes |
| `bootstrapKemPublicKey` | Optional | UTF-8 text, at most 2048 encoded bytes |
| `bootstrapKemPrivateKey` | Optional | UTF-8 text, at most 4096 encoded bytes |
| `bootstrapKemPrivateKeyWrapped` | Optional | deterministic-CBOR map, at most 8192 encoded bytes |
| `bootstrapCapability` | Optional | UTF-8 text, at most 64 encoded bytes |
| `bootstrapCapabilityId` | Optional | UTF-8 text, at most 32 encoded bytes |
| `bootstrapAbusePolicy` | Optional | deterministic-CBOR map, at most 8192 encoded bytes |
| `bootstrapRelays` | Optional | array, at most 8 items and 16384 encoded bytes |
| `inviteCreatedAt` | Optional | integer 0 through 9007199254740991 |
| `inviteExpiresAt` | Optional | integer 0 through 9007199254740991 |
| `governance` | Optional | deterministic-CBOR map, at most 196608 encoded bytes |
| `status` | Optional | UTF-8 text, at most 16 encoded bytes |

### 7.4.2 `mailbox_snapshot`

- Protocol ID: `4`
- Protocol version: `1`
- Message type: `2`
- Message version: `1`
- Domain: `GooglePQShare/Protocol/MailboxSnapshot/v1`
- Maximum body size: `524288` bytes
- Unknown fields: `reject`

| Field | Presence | Exact constraint |
|---|---|---|
| `version` | Required | integer 2 through 2 |
| `topic` | Required | UTF-8 text, at most 128 encoded bytes |
| `events` | Required | array, at most 96 items and 491520 encoded bytes |

### 7.4.3 `mailbox_ciphertext`

- Protocol ID: `4`
- Protocol version: `1`
- Message type: `3`
- Message version: `1`
- Domain: `GooglePQShare/Protocol/MailboxCiphertext/v1`
- Maximum body size: `524288` bytes
- Unknown fields: `reject`

| Field | Presence | Exact constraint |
|---|---|---|
| `version` | Required | integer 1 through 1 |
| `nonce` | Required | byte string, at most 12 bytes |
| `ciphertext` | Required | byte string, at most 393216 bytes |
| `tag` | Required | byte string, at most 16 bytes |

### 7.4.4 `mailbox_compressed`

- Protocol ID: `4`
- Protocol version: `1`
- Message type: `4`
- Message version: `1`
- Domain: `GooglePQShare/Protocol/MailboxCompressed/v1`
- Maximum body size: `131072` bytes
- Unknown fields: `reject`

| Field | Presence | Exact constraint |
|---|---|---|
| `version` | Required | integer 1 through 1 |
| `compressed` | Required | UTF-8 text, at most 131072 encoded bytes |

### 7.4.5 `mailbox_dht_wrapper`

- Protocol ID: `4`
- Protocol version: `1`
- Message type: `5`
- Message version: `1`
- Domain: `GooglePQShare/Protocol/MailboxDhtWrapper/v1`
- Maximum body size: `163840` bytes
- Unknown fields: `reject`

| Field | Presence | Exact constraint |
|---|---|---|
| `version` | Required | integer 1 through 1 |
| `topic` | Required | UTF-8 text, at most 128 encoded bytes |
| `envelope` | Required | deterministic-CBOR map, at most 147456 encoded bytes |

### 7.5.1 `full_data_message`

- Protocol ID: `5`
- Protocol version: `1`
- Message type: `1`
- Message version: `1`
- Domain: `GooglePQShare/Protocol/FullData/v1`
- Maximum body size: `1048576` bytes
- Unknown fields: `reject`

| Field | Presence | Exact constraint |
|---|---|---|
| `kind` | Required | UTF-8 text, at most 64 encoded bytes |
| `sequence` | Required | integer 0 through 9007199254740991 |
| `createdAt` | Required | integer 0 through 9007199254740991 |
| `expiresAt` | Required | integer 0 through 9007199254740991 |
| `replayId` | Required | UTF-8 text, at most 128 encoded bytes |
| `payload` | Required | deterministic-CBOR map, at most 983040 encoded bytes |

### 7.5.2 `full_data_ciphertext`

- Protocol ID: `5`
- Protocol version: `1`
- Message type: `2`
- Message version: `1`
- Domain: `GooglePQShare/Protocol/FullDataCiphertext/v1`
- Maximum body size: `1048576` bytes
- Unknown fields: `reject`

| Field | Presence | Exact constraint |
|---|---|---|
| `version` | Required | integer 1 through 1 |
| `nonce` | Required | byte string, at most 12 bytes |
| `ciphertext` | Required | byte string, at most 1048576 bytes |
| `tag` | Required | byte string, at most 16 bytes |

### 7.6.1 `media_relay_hello`

- Protocol ID: `6`
- Protocol version: `1`
- Message type: `1`
- Message version: `1`
- Domain: `GooglePQShare/Protocol/MediaRelayHello/v1`
- Maximum body size: `4096` bytes
- Unknown fields: `reject`

| Field | Presence | Exact constraint |
|---|---|---|
| `version` | Required | integer 1 through 1 |
| `roomId` | Required | UTF-8 text, at most 64 encoded bytes |
| `accessToken` | Required | UTF-8 text, at most 43 encoded bytes |
| `clientId` | Required | UTF-8 text, at most 32 encoded bytes |
| `maximumLayer` | Required | integer 0 through 2 |
| `sequence` | Required | integer 0 through 9007199254740991 |
| `createdAt` | Required | integer 0 through 9007199254740991 |
| `expiresAt` | Required | integer 0 through 9007199254740991 |
| `replayId` | Required | UTF-8 text, at most 32 encoded bytes |

### 7.6.2 `media_relay_subscription`

- Protocol ID: `6`
- Protocol version: `1`
- Message type: `2`
- Message version: `1`
- Domain: `GooglePQShare/Protocol/MediaRelaySubscription/v1`
- Maximum body size: `2048` bytes
- Unknown fields: `reject`

| Field | Presence | Exact constraint |
|---|---|---|
| `version` | Required | integer 1 through 1 |
| `maximumLayer` | Required | integer 0 through 2 |
| `sequence` | Required | integer 0 through 9007199254740991 |
| `createdAt` | Required | integer 0 through 9007199254740991 |
| `expiresAt` | Required | integer 0 through 9007199254740991 |
| `replayId` | Required | UTF-8 text, at most 32 encoded bytes |

### 7.6.3 `media_relay_welcome`

- Protocol ID: `6`
- Protocol version: `1`
- Message type: `3`
- Message version: `1`
- Domain: `GooglePQShare/Protocol/MediaRelayWelcome/v1`
- Maximum body size: `2048` bytes
- Unknown fields: `reject`

| Field | Presence | Exact constraint |
|---|---|---|
| `version` | Required | integer 1 through 1 |
| `maximumLayer` | Required | integer 0 through 2 |
| `sequence` | Required | integer 0 through 9007199254740991 |
| `createdAt` | Required | integer 0 through 9007199254740991 |
| `expiresAt` | Required | integer 0 through 9007199254740991 |
| `replayId` | Required | UTF-8 text, at most 32 encoded bytes |

### 7.6.4 `media_relay_drop`

- Protocol ID: `6`
- Protocol version: `1`
- Message type: `4`
- Message version: `1`
- Domain: `GooglePQShare/Protocol/MediaRelayDrop/v1`
- Maximum body size: `2048` bytes
- Unknown fields: `reject`

| Field | Presence | Exact constraint |
|---|---|---|
| `version` | Required | integer 1 through 1 |
| `count` | Required | integer 1 through 65535 |
| `sequence` | Required | integer 0 through 9007199254740991 |
| `createdAt` | Required | integer 0 through 9007199254740991 |
| `expiresAt` | Required | integer 0 through 9007199254740991 |
| `replayId` | Required | UTF-8 text, at most 32 encoded bytes |

### 7.6.5 `media_relay_error`

- Protocol ID: `6`
- Protocol version: `1`
- Message type: `5`
- Message version: `1`
- Domain: `GooglePQShare/Protocol/MediaRelayError/v1`
- Maximum body size: `4096` bytes
- Unknown fields: `reject`

| Field | Presence | Exact constraint |
|---|---|---|
| `version` | Required | integer 1 through 1 |
| `message` | Required | UTF-8 text, at most 240 encoded bytes |
| `sequence` | Required | integer 0 through 9007199254740991 |
| `createdAt` | Required | integer 0 through 9007199254740991 |
| `expiresAt` | Required | integer 0 through 9007199254740991 |
| `replayId` | Required | UTF-8 text, at most 32 encoded bytes |

### 7.6.6 `media_frame_metadata`

- Protocol ID: `6`
- Protocol version: `1`
- Message type: `6`
- Message version: `1`
- Domain: `GooglePQShare/Protocol/MediaFrameMetadata/v1`
- Maximum body size: `8192` bytes
- Unknown fields: `reject`

| Field | Presence | Exact constraint |
|---|---|---|
| `version` | Required | integer 1 through 1 |
| `callId` | Required | UTF-8 text, at most 128 encoded bytes |
| `kind` | Required | UTF-8 text, at most 16 encoded bytes |
| `layer` | Required | integer 0 through 2 |
| `streamId` | Required | UTF-8 text, at most 256 encoded bytes |
| `redundantSequence` | Required | integer -1 through 4294967295 |
| `mime` | Optional | UTF-8 text, at most 128 encoded bytes |
| `start` | Optional | Boolean |
| `final` | Optional | Boolean |
| `durationMs` | Optional | integer 0 through 60000 |

### 7.6.7 `media_keyframe_request`

- Protocol ID: `6`
- Protocol version: `1`
- Message type: `7`
- Message version: `1`
- Domain: `GooglePQShare/Protocol/MediaKeyframeRequest/v1`
- Maximum body size: `8192` bytes
- Unknown fields: `reject`

| Field | Presence | Exact constraint |
|---|---|---|
| `version` | Required | integer 1 through 1 |
| `type` | Required | UTF-8 text, at most 64 encoded bytes |
| `targetTag` | Required | UTF-8 text, at most 64 encoded bytes |
| `kind` | Required | UTF-8 text, at most 16 encoded bytes |
| `layer` | Required | integer 0 through 2 |
| `sentAt` | Required | integer 0 through 9007199254740991 |
| `sequence` | Required | integer 0 through 9007199254740991 |
| `expiresAt` | Required | integer 0 through 9007199254740991 |
| `replayId` | Required | UTF-8 text, at most 32 encoded bytes |

### 7.7.1 `onion_rendezvous`

- Protocol ID: `7`
- Protocol version: `1`
- Message type: `1`
- Message version: `1`
- Domain: `GooglePQShare/Protocol/OnionRendezvous/v1`
- Maximum body size: `98304` bytes
- Unknown fields: `reject`

| Field | Presence | Exact constraint |
|---|---|---|
| `version` | Required | integer 2 through 2 |
| `transport` | Required | UTF-8 text, at most 64 encoded bytes |
| `inviteCode` | Required | UTF-8 text, at most 65536 encoded bytes |
| `createdAt` | Required | integer 0 through 9007199254740991 |
| `expiresAt` | Required | integer 0 through 9007199254740991 |
| `authorFingerprint` | Required | UTF-8 text, at most 256 encoded bytes |
| `targetFingerprint` | Required | UTF-8 text, at most 256 encoded bytes |

### 7.7.2 `onion_rendezvous_ciphertext`

- Protocol ID: `7`
- Protocol version: `1`
- Message type: `2`
- Message version: `1`
- Domain: `GooglePQShare/Protocol/OnionRendezvousCiphertext/v1`
- Maximum body size: `131072` bytes
- Unknown fields: `reject`

| Field | Presence | Exact constraint |
|---|---|---|
| `version` | Required | integer 1 through 1 |
| `compression` | Required | UTF-8 text, at most 32 encoded bytes |
| `nonce` | Required | byte string, at most 12 bytes |
| `ciphertext` | Required | byte string, at most 114688 bytes |
| `tag` | Required | byte string, at most 16 bytes |

### 7.8.1 `transparency_checkpoint_core`

- Protocol ID: `8`
- Protocol version: `1`
- Message type: `1`
- Message version: `1`
- Domain: `GooglePQShare/Protocol/TransparencyCheckpoint/v1`
- Maximum body size: `131072` bytes
- Unknown fields: `reject`

| Field | Presence | Exact constraint |
|---|---|---|
| `protocol` | Required | UTF-8 text, at most 64 encoded bytes |
| `identityFingerprint` | Required | UTF-8 text, at most 64 encoded bytes |
| `identityPublicKey` | Required | UTF-8 text, at most 16384 encoded bytes |
| `sequence` | Required | integer 1 through 1000000000 |
| `previousCheckpointHash` | Required | UTF-8 text, at most 64 encoded bytes |
| `identityRecordSequence` | Required | integer 1 through 1000000000 |
| `identityRecordHash` | Required | UTF-8 text, at most 64 encoded bytes |
| `historyRoot` | Required | UTF-8 text, at most 64 encoded bytes |
| `routeCommitment` | Required | UTF-8 text, at most 64 encoded bytes |
| `deviceCommitment` | Required | UTF-8 text, at most 64 encoded bytes |
| `issuedAt` | Required | UTF-8 text, at most 32 encoded bytes |
| `expiresAt` | Required | UTF-8 text, at most 32 encoded bytes |
| `lookup` | Required | deterministic-CBOR map, at most 4096 encoded bytes |

### 7.8.2 `transparency_checkpoint_hash`

- Protocol ID: `8`
- Protocol version: `1`
- Message type: `2`
- Message version: `1`
- Domain: `GooglePQShare/Protocol/TransparencyCheckpointHash/v1`
- Maximum body size: `163840` bytes
- Unknown fields: `reject`

| Field | Presence | Exact constraint |
|---|---|---|
| `core` | Required | deterministic-CBOR map, at most 131072 encoded bytes |
| `signature` | Required | UTF-8 text, at most 16384 encoded bytes |

### 7.8.3 `transparency_witness_core`

- Protocol ID: `8`
- Protocol version: `1`
- Message type: `3`
- Message version: `1`
- Domain: `GooglePQShare/Protocol/TransparencyWitness/v1`
- Maximum body size: `65536` bytes
- Unknown fields: `reject`

| Field | Presence | Exact constraint |
|---|---|---|
| `protocol` | Required | UTF-8 text, at most 64 encoded bytes |
| `checkpointHash` | Required | UTF-8 text, at most 64 encoded bytes |
| `checkpointSequence` | Required | integer 1 through 1000000000 |
| `subjectFingerprint` | Required | UTF-8 text, at most 64 encoded bytes |
| `witnessFingerprint` | Required | UTF-8 text, at most 64 encoded bytes |
| `witnessPublicKey` | Required | UTF-8 text, at most 16384 encoded bytes |
| `algorithm` | Required | UTF-8 text, at most 64 encoded bytes |
| `observedAt` | Required | UTF-8 text, at most 32 encoded bytes |

### 7.8.4 `transparency_witness_hash`

- Protocol ID: `8`
- Protocol version: `1`
- Message type: `4`
- Message version: `1`
- Domain: `GooglePQShare/Protocol/TransparencyWitnessHash/v1`
- Maximum body size: `98304` bytes
- Unknown fields: `reject`

| Field | Presence | Exact constraint |
|---|---|---|
| `core` | Required | deterministic-CBOR map, at most 65536 encoded bytes |
| `signature` | Required | UTF-8 text, at most 16384 encoded bytes |

## 8. Normative test vectors

`protocol/test-vectors-v1.json` contains one vector for every registered message type. Each vector includes the exact body CBOR, envelope CBOR, transcript hash, signature input, authenticated-data input, and complete packet as lowercase hexadecimal. `scripts/generate_protocol_vectors.mjs` deterministically regenerates the file. `scripts/test_formal_protocol_serialization.mjs` rejects a release if any vector changes without an intentional protocol-version change.

The first canonical-CBOR sanity vector is:

```text
value: {"a": 1, "b": 2}
hex:   a2616101616202
```

## 9. Downgrade and legacy rejection

GPQG4 rejects GPQG1, GPQG2, and GPQG3 invitation framing. Mailbox, full-data, media-relay control, encrypted media metadata, and onion-rendezvous paths reject legacy JSON protected payloads. Nostr JSON remains only the standards-required outer relay event. A packet with the wrong serialization version, protocol ID/version, message type/version, transcript hash, field set, canonical representation, or expiration is rejected before application processing.

## 10. Implementation files

- Node/Electron encoder, decoder, schemas, transcripts, and downgrade checks: `electron/protocolSerialization.mjs`
- Browser deterministic encoder used for protected media metadata/control: `ui/src/browserProtocolSerialization.js`
- Normative fixture definitions: `scripts/protocol_fixtures.mjs`
- Vector generator: `scripts/generate_protocol_vectors.mjs`
- Negative and cross-runtime tests: `scripts/test_formal_protocol_serialization.mjs`
