'use strict'

// This file is generated as a single sandbox-compatible preload. Electron's
// sandboxed preload loader intentionally permits require('electron') but does
// not permit arbitrary local CommonJS require() calls.
const { contextBridge, ipcRenderer, webUtils } = require('electron')

const PRELOAD_BINARY_TAG = 'gpq.binary.v1'
const PRELOAD_BIGINT_TAG = 'gpq.bigint.v1'

function preloadDecodeBase64(value) {
  const normalized = String(value || '').replace(/-/g, '+').replace(/_/g, '/').replace(/\s+/g, '')
  if (!/^[A-Za-z0-9+/]*={0,2}$/.test(normalized)) throw new TypeError('Invalid base64 payload')
  const padded = normalized + '='.repeat((4 - (normalized.length % 4)) % 4)
  const output = []
  for (let index = 0; index < padded.length; index += 4) {
    const a = PRELOAD_BASE64_ALPHABET.indexOf(padded[index])
    const b = PRELOAD_BASE64_ALPHABET.indexOf(padded[index + 1])
    const c = padded[index + 2] === '=' ? -1 : PRELOAD_BASE64_ALPHABET.indexOf(padded[index + 2])
    const d = padded[index + 3] === '=' ? -1 : PRELOAD_BASE64_ALPHABET.indexOf(padded[index + 3])
    if (a < 0 || b < 0 || (padded[index + 2] !== '=' && c < 0) || (padded[index + 3] !== '=' && d < 0)) throw new TypeError('Invalid base64 payload')
    output.push((a << 2) | (b >>> 4))
    if (c >= 0) output.push(((b & 15) << 4) | (c >>> 2))
    if (d >= 0) output.push(((c & 3) << 6) | d)
  }
  return Uint8Array.from(output)
}

function preloadEncodePayload(value) {
  return JSON.stringify(value, (_key, item) => {
    if (typeof item === 'bigint') return { $type: PRELOAD_BIGINT_TAG, value: item.toString() }
    if (item?.type === 'Buffer' && Array.isArray(item.data)) {
      return { $type: PRELOAD_BINARY_TAG, value: preloadBytesToBase64(Uint8Array.from(item.data)) }
    }
    if (item instanceof ArrayBuffer) {
      return { $type: PRELOAD_BINARY_TAG, value: preloadBytesToBase64(new Uint8Array(item)) }
    }
    if (ArrayBuffer.isView(item)) {
      return { $type: PRELOAD_BINARY_TAG, value: preloadBytesToBase64(new Uint8Array(item.buffer, item.byteOffset, item.byteLength)) }
    }
    return item
  })
}

function preloadDecodePayload(serialized) {
  return JSON.parse(serialized, (_key, item) => {
    if (!item || typeof item !== 'object') return item
    if (item.$type === PRELOAD_BIGINT_TAG && typeof item.value === 'string' && /^-?\d+$/.test(item.value)) return BigInt(item.value)
    if (item.$type === PRELOAD_BINARY_TAG && typeof item.value === 'string') return preloadDecodeBase64(item.value)
    return item
  })
}

const codec = Object.freeze({ encodePayload: preloadEncodePayload, decodePayload: preloadDecodePayload })

const EVENT_NAME_BY_CHANNEL = Object.freeze({
  "event:backendCrash": "backendCrash",
  "event:backendLog": "backendLog",
  "event:backendRecovered": "backendRecovered",
  "event:backendRecovering": "backendRecovering",
  "event:backendRecoveryFailed": "backendRecoveryFailed",
  "event:chatEvent": "chatEvent",
  "event:groupInviteLink": "groupInviteLink",
  "event:compromiseModeActivated": "compromiseModeActivated",
  "event:compromiseModeUnlocked": "compromiseModeUnlocked",
  "event:connectionCode": "connectionCode",
  "event:diagnostics": "diagnostics",
  "event:disconnected": "disconnected",
  "event:fullDataProgress": "fullDataProgress",
  "event:gatewayError": "gatewayError",
  "event:gatewayListening": "gatewayListening",
  "event:gatewayRouted": "gatewayRouted",
  "event:identityRestored": "identityRestored",
  "event:incomingFile": "incomingFile",
  "event:keyRotationProposal": "keyRotationProposal",
  "event:keyRotationState": "keyRotationState",
  "event:localLinkAudit": "localLinkAudit",
  "event:localLinkOffered": "localLinkOffered",
  "event:localLinkPresenceRequired": "localLinkPresenceRequired",
  "event:localLinkRemoved": "localLinkRemoved",
  "event:localLinkState": "localLinkState",
  "event:log": "log",
  "event:managedOnionStatus": "managedOnionStatus",
  "event:mediaKeyEpoch": "mediaKeyEpoch",
  "event:mediaRelayPacket": "mediaRelayPacket",
  "event:mediaRelayStatus": "mediaRelayStatus",
  "event:mediaSignal": "mediaSignal",
  "event:nativeSessionClosed": "nativeSessionClosed",
  "event:networkModeChanged": "networkModeChanged",
  "event:networkModeChanging": "networkModeChanging",
  "event:networkPrivacyUpdate": "networkPrivacyUpdate",
  "event:onionMediaChunk": "onionMediaChunk",
  "event:panicWiped": "panicWiped",
  "event:peerDeviceIdentity": "peerDeviceIdentity",
  "event:peerIdentity": "peerIdentity",
  "event:peerSafetyVerification": "peerSafetyVerification",
  "event:protocolError": "protocolError",
  "event:ready": "ready",
  "event:recoveryRestored": "recoveryRestored",
  "event:safetyVerification": "safetyVerification",
  "event:secureEstablished": "secureEstablished",
  "event:secureVaultDestroyed": "secureVaultDestroyed",
  "event:secureVaultLocked": "secureVaultLocked",
  "event:secureVaultUnavailable": "secureVaultUnavailable",
  "event:settingsChanged": "settingsChanged",
  "event:status": "status",
  "event:torRuntimeStatus": "torRuntimeStatus",
  "event:transferFinished": "transferFinished",
  "event:transferProgress": "transferProgress",
  "event:transferState": "transferState",
  "event:windowState": "windowState"
})
const AUTHORIZATION_POLICIES = Object.freeze({
  "system:rendererReady": {
    "operation": "system:rendererReady",
    "requiredLocalAuthentication": false,
    "requiredRecentUserGesture": false,
    "allowedNetworkModes": [
      "tor",
      "direct",
      "paused"
    ],
    "requiredVerifiedPeer": "none",
    "requiredScope": {
      "kind": "none",
      "fields": [],
      "allowPrimarySession": false
    },
    "requiredFileCapabilityRight": [],
    "maximumCallsPerMinute": 60,
    "maximumConcurrentOperations": 2,
    "recoveryModeRestriction": "allow-read-only",
    "compromiseModeAvailability": "always",
    "destructiveConfirmationCapability": ""
  },
  "system:updateInfo": {
    "operation": "system:updateInfo",
    "requiredLocalAuthentication": true,
    "requiredRecentUserGesture": false,
    "allowedNetworkModes": [
      "tor",
      "direct",
      "paused"
    ],
    "requiredVerifiedPeer": "none",
    "requiredScope": {
      "kind": "none",
      "fields": [],
      "allowPrimarySession": false
    },
    "requiredFileCapabilityRight": [],
    "maximumCallsPerMinute": 60,
    "maximumConcurrentOperations": 2,
    "recoveryModeRestriction": "deny-read-only",
    "compromiseModeAvailability": "unlocked-only",
    "destructiveConfirmationCapability": ""
  },
  "system:updateStartupCheck": {
    "operation": "system:updateStartupCheck",
    "requiredLocalAuthentication": true,
    "requiredRecentUserGesture": false,
    "allowedNetworkModes": [
      "tor",
      "direct"
    ],
    "requiredVerifiedPeer": "none",
    "requiredScope": {
      "kind": "none",
      "fields": [],
      "allowPrimarySession": false
    },
    "requiredFileCapabilityRight": [],
    "maximumCallsPerMinute": 3,
    "maximumConcurrentOperations": 2,
    "recoveryModeRestriction": "deny-read-only",
    "compromiseModeAvailability": "unlocked-only",
    "destructiveConfirmationCapability": ""
  },
  "system:updateCheck": {
    "operation": "system:updateCheck",
    "requiredLocalAuthentication": true,
    "requiredRecentUserGesture": true,
    "allowedNetworkModes": [
      "tor",
      "direct"
    ],
    "requiredVerifiedPeer": "none",
    "requiredScope": {
      "kind": "none",
      "fields": [],
      "allowPrimarySession": false
    },
    "requiredFileCapabilityRight": [],
    "maximumCallsPerMinute": 6,
    "maximumConcurrentOperations": 2,
    "recoveryModeRestriction": "deny-read-only",
    "compromiseModeAvailability": "unlocked-only",
    "destructiveConfirmationCapability": ""
  },
  "system:updateInstall": {
    "operation": "system:updateInstall",
    "requiredLocalAuthentication": true,
    "requiredRecentUserGesture": true,
    "allowedNetworkModes": [
      "tor",
      "direct"
    ],
    "requiredVerifiedPeer": "none",
    "requiredScope": {
      "kind": "none",
      "fields": [],
      "allowPrimarySession": false
    },
    "requiredFileCapabilityRight": [],
    "maximumCallsPerMinute": 3,
    "maximumConcurrentOperations": 2,
    "recoveryModeRestriction": "deny-read-only",
    "compromiseModeAvailability": "unlocked-only",
    "destructiveConfirmationCapability": ""
  },
  "backend:sessionCreate": {
    "operation": "backend:sessionCreate",
    "requiredLocalAuthentication": true,
    "requiredRecentUserGesture": false,
    "allowedNetworkModes": [
      "tor",
      "direct"
    ],
    "requiredVerifiedPeer": "none",
    "requiredScope": {
      "kind": "none",
      "fields": [],
      "allowPrimarySession": false
    },
    "requiredFileCapabilityRight": [],
    "maximumCallsPerMinute": 60,
    "maximumConcurrentOperations": 2,
    "recoveryModeRestriction": "deny-read-only",
    "compromiseModeAvailability": "unlocked-only",
    "destructiveConfirmationCapability": ""
  },
  "backend:sessionClose": {
    "operation": "backend:sessionClose",
    "requiredLocalAuthentication": false,
    "requiredRecentUserGesture": false,
    "allowedNetworkModes": [
      "tor",
      "direct",
      "paused"
    ],
    "requiredVerifiedPeer": "none",
    "requiredScope": {
      "kind": "none",
      "fields": [],
      "allowPrimarySession": false
    },
    "requiredFileCapabilityRight": [],
    "maximumCallsPerMinute": 60,
    "maximumConcurrentOperations": 2,
    "recoveryModeRestriction": "deny-read-only",
    "compromiseModeAvailability": "always",
    "destructiveConfirmationCapability": ""
  },
  "backend:sessionList": {
    "operation": "backend:sessionList",
    "requiredLocalAuthentication": true,
    "requiredRecentUserGesture": false,
    "allowedNetworkModes": [
      "tor",
      "direct",
      "paused"
    ],
    "requiredVerifiedPeer": "none",
    "requiredScope": {
      "kind": "none",
      "fields": [],
      "allowPrimarySession": false
    },
    "requiredFileCapabilityRight": [],
    "maximumCallsPerMinute": 60,
    "maximumConcurrentOperations": 2,
    "recoveryModeRestriction": "deny-read-only",
    "compromiseModeAvailability": "unlocked-only",
    "destructiveConfirmationCapability": ""
  },
  "backend:restart": {
    "operation": "backend:restart",
    "requiredLocalAuthentication": true,
    "requiredRecentUserGesture": false,
    "allowedNetworkModes": [
      "tor",
      "direct",
      "paused"
    ],
    "requiredVerifiedPeer": "none",
    "requiredScope": {
      "kind": "none",
      "fields": [],
      "allowPrimarySession": false
    },
    "requiredFileCapabilityRight": [],
    "maximumCallsPerMinute": 60,
    "maximumConcurrentOperations": 2,
    "recoveryModeRestriction": "deny-read-only",
    "compromiseModeAvailability": "unlocked-only",
    "destructiveConfirmationCapability": ""
  },
  "diagnostics:summary": {
    "operation": "diagnostics:summary",
    "requiredLocalAuthentication": true,
    "requiredRecentUserGesture": false,
    "allowedNetworkModes": [
      "tor",
      "direct",
      "paused"
    ],
    "requiredVerifiedPeer": "none",
    "requiredScope": {
      "kind": "none",
      "fields": [],
      "allowPrimarySession": false
    },
    "requiredFileCapabilityRight": [],
    "maximumCallsPerMinute": 60,
    "maximumConcurrentOperations": 2,
    "recoveryModeRestriction": "allow-read-only",
    "compromiseModeAvailability": "unlocked-only",
    "destructiveConfirmationCapability": ""
  },
  "diagnostics:export": {
    "operation": "diagnostics:export",
    "requiredLocalAuthentication": true,
    "requiredRecentUserGesture": false,
    "allowedNetworkModes": [
      "tor",
      "direct",
      "paused"
    ],
    "requiredVerifiedPeer": "none",
    "requiredScope": {
      "kind": "none",
      "fields": [],
      "allowPrimarySession": false
    },
    "requiredFileCapabilityRight": [],
    "maximumCallsPerMinute": 60,
    "maximumConcurrentOperations": 2,
    "recoveryModeRestriction": "allow-read-only",
    "compromiseModeAvailability": "unlocked-only",
    "destructiveConfirmationCapability": ""
  },
  "recovery:select": {
    "operation": "recovery:select",
    "requiredLocalAuthentication": true,
    "requiredRecentUserGesture": false,
    "allowedNetworkModes": [
      "tor",
      "direct",
      "paused"
    ],
    "requiredVerifiedPeer": "none",
    "requiredScope": {
      "kind": "none",
      "fields": [],
      "allowPrimarySession": false
    },
    "requiredFileCapabilityRight": [],
    "maximumCallsPerMinute": 60,
    "maximumConcurrentOperations": 2,
    "recoveryModeRestriction": "allow-read-only",
    "compromiseModeAvailability": "unlocked-only",
    "destructiveConfirmationCapability": ""
  },
  "recovery:export": {
    "operation": "recovery:export",
    "requiredLocalAuthentication": true,
    "requiredRecentUserGesture": false,
    "allowedNetworkModes": [
      "tor",
      "direct",
      "paused"
    ],
    "requiredVerifiedPeer": "none",
    "requiredScope": {
      "kind": "none",
      "fields": [],
      "allowPrimarySession": false
    },
    "requiredFileCapabilityRight": [],
    "maximumCallsPerMinute": 60,
    "maximumConcurrentOperations": 2,
    "recoveryModeRestriction": "deny-read-only",
    "compromiseModeAvailability": "unlocked-only",
    "destructiveConfirmationCapability": ""
  },
  "recovery:verify": {
    "operation": "recovery:verify",
    "requiredLocalAuthentication": true,
    "requiredRecentUserGesture": false,
    "allowedNetworkModes": [
      "tor",
      "direct",
      "paused"
    ],
    "requiredVerifiedPeer": "none",
    "requiredScope": {
      "kind": "none",
      "fields": [],
      "allowPrimarySession": false
    },
    "requiredFileCapabilityRight": [
      {
        "field": "path",
        "right": "read",
        "targetKind": "file",
        "maximumUses": 1
      }
    ],
    "maximumCallsPerMinute": 60,
    "maximumConcurrentOperations": 2,
    "recoveryModeRestriction": "allow-read-only",
    "compromiseModeAvailability": "unlocked-only",
    "destructiveConfirmationCapability": ""
  },
  "recovery:import": {
    "operation": "recovery:import",
    "requiredLocalAuthentication": true,
    "requiredRecentUserGesture": true,
    "allowedNetworkModes": [
      "tor",
      "direct",
      "paused"
    ],
    "requiredVerifiedPeer": "none",
    "requiredScope": {
      "kind": "none",
      "fields": [],
      "allowPrimarySession": false
    },
    "requiredFileCapabilityRight": [
      {
        "field": "path",
        "right": "read",
        "targetKind": "file",
        "maximumUses": 1
      }
    ],
    "maximumCallsPerMinute": 3,
    "maximumConcurrentOperations": 1,
    "recoveryModeRestriction": "allow-read-only",
    "compromiseModeAvailability": "unlocked-only",
    "destructiveConfirmationCapability": "recovery-import"
  },
  "recovery:saveCodes": {
    "operation": "recovery:saveCodes",
    "requiredLocalAuthentication": true,
    "requiredRecentUserGesture": false,
    "allowedNetworkModes": [
      "tor",
      "direct",
      "paused"
    ],
    "requiredVerifiedPeer": "none",
    "requiredScope": {
      "kind": "none",
      "fields": [],
      "allowPrimarySession": false
    },
    "requiredFileCapabilityRight": [],
    "maximumCallsPerMinute": 60,
    "maximumConcurrentOperations": 2,
    "recoveryModeRestriction": "deny-read-only",
    "compromiseModeAvailability": "unlocked-only",
    "destructiveConfirmationCapability": ""
  },
  "dialog:selectFile": {
    "operation": "dialog:selectFile",
    "requiredLocalAuthentication": false,
    "requiredRecentUserGesture": false,
    "allowedNetworkModes": [
      "tor",
      "direct",
      "paused"
    ],
    "requiredVerifiedPeer": "none",
    "requiredScope": {
      "kind": "none",
      "fields": [],
      "allowPrimarySession": false
    },
    "requiredFileCapabilityRight": [],
    "maximumCallsPerMinute": 60,
    "maximumConcurrentOperations": 2,
    "recoveryModeRestriction": "allow-read-only",
    "compromiseModeAvailability": "unlocked-only",
    "destructiveConfirmationCapability": ""
  },
  "dialog:selectImage": {
    "operation": "dialog:selectImage",
    "requiredLocalAuthentication": false,
    "requiredRecentUserGesture": false,
    "allowedNetworkModes": [
      "tor",
      "direct",
      "paused"
    ],
    "requiredVerifiedPeer": "none",
    "requiredScope": {
      "kind": "none",
      "fields": [],
      "allowPrimarySession": false
    },
    "requiredFileCapabilityRight": [],
    "maximumCallsPerMinute": 60,
    "maximumConcurrentOperations": 2,
    "recoveryModeRestriction": "deny-read-only",
    "compromiseModeAvailability": "unlocked-only",
    "destructiveConfirmationCapability": ""
  },
  "dialog:selectFolder": {
    "operation": "dialog:selectFolder",
    "requiredLocalAuthentication": false,
    "requiredRecentUserGesture": false,
    "allowedNetworkModes": [
      "tor",
      "direct",
      "paused"
    ],
    "requiredVerifiedPeer": "none",
    "requiredScope": {
      "kind": "none",
      "fields": [],
      "allowPrimarySession": false
    },
    "requiredFileCapabilityRight": [
      {
        "field": "initialPath",
        "right": "read",
        "targetKind": "directory",
        "maximumUses": 8
      }
    ],
    "maximumCallsPerMinute": 60,
    "maximumConcurrentOperations": 2,
    "recoveryModeRestriction": "allow-read-only",
    "compromiseModeAvailability": "unlocked-only",
    "destructiveConfirmationCapability": ""
  },
  "file:registerDropped": {
    "operation": "file:registerDropped",
    "requiredLocalAuthentication": true,
    "requiredRecentUserGesture": false,
    "allowedNetworkModes": [
      "tor",
      "direct",
      "paused"
    ],
    "requiredVerifiedPeer": "none",
    "requiredScope": {
      "kind": "none",
      "fields": [],
      "allowPrimarySession": false
    },
    "requiredFileCapabilityRight": [],
    "maximumCallsPerMinute": 60,
    "maximumConcurrentOperations": 2,
    "recoveryModeRestriction": "deny-read-only",
    "compromiseModeAvailability": "unlocked-only",
    "destructiveConfirmationCapability": ""
  },
  "file:inspect": {
    "operation": "file:inspect",
    "requiredLocalAuthentication": true,
    "requiredRecentUserGesture": false,
    "allowedNetworkModes": [
      "tor",
      "direct",
      "paused"
    ],
    "requiredVerifiedPeer": "none",
    "requiredScope": {
      "kind": "none",
      "fields": [],
      "allowPrimarySession": false
    },
    "requiredFileCapabilityRight": [
      {
        "field": "path",
        "right": "read",
        "targetKind": "file",
        "maximumUses": 32
      }
    ],
    "maximumCallsPerMinute": 60,
    "maximumConcurrentOperations": 2,
    "recoveryModeRestriction": "allow-read-only",
    "compromiseModeAvailability": "unlocked-only",
    "destructiveConfirmationCapability": ""
  },
  "file:createChild": {
    "operation": "file:createChild",
    "requiredLocalAuthentication": true,
    "requiredRecentUserGesture": false,
    "allowedNetworkModes": [
      "tor",
      "direct",
      "paused"
    ],
    "requiredVerifiedPeer": "none",
    "requiredScope": {
      "kind": "none",
      "fields": [],
      "allowPrimarySession": false
    },
    "requiredFileCapabilityRight": [
      {
        "field": "directory",
        "right": "write",
        "targetKind": "directory",
        "maximumUses": 64
      }
    ],
    "maximumCallsPerMinute": 60,
    "maximumConcurrentOperations": 2,
    "recoveryModeRestriction": "deny-read-only",
    "compromiseModeAvailability": "unlocked-only",
    "destructiveConfirmationCapability": ""
  },
  "file:exportCopy": {
    "operation": "file:exportCopy",
    "requiredLocalAuthentication": true,
    "requiredRecentUserGesture": false,
    "allowedNetworkModes": [
      "tor",
      "direct",
      "paused"
    ],
    "requiredVerifiedPeer": "none",
    "requiredScope": {
      "kind": "none",
      "fields": [],
      "allowPrimarySession": false
    },
    "requiredFileCapabilityRight": [
      {
        "field": "source",
        "right": "export",
        "targetKind": "file",
        "maximumUses": 1
      },
      {
        "field": "destination",
        "right": "write",
        "targetKind": "directory",
        "maximumUses": 64
      },
      {
        "field": "destinationFile",
        "right": "write",
        "targetKind": "file",
        "maximumUses": 1
      }
    ],
    "maximumCallsPerMinute": 60,
    "maximumConcurrentOperations": 2,
    "recoveryModeRestriction": "deny-read-only",
    "compromiseModeAvailability": "unlocked-only",
    "destructiveConfirmationCapability": ""
  },
  "transfer-queue:load": {
    "operation": "transfer-queue:load",
    "requiredLocalAuthentication": true,
    "requiredRecentUserGesture": false,
    "allowedNetworkModes": [
      "tor",
      "direct",
      "paused"
    ],
    "requiredVerifiedPeer": "none",
    "requiredScope": {
      "kind": "none",
      "fields": [],
      "allowPrimarySession": false
    },
    "requiredFileCapabilityRight": [],
    "maximumCallsPerMinute": 60,
    "maximumConcurrentOperations": 2,
    "recoveryModeRestriction": "deny-read-only",
    "compromiseModeAvailability": "unlocked-only",
    "destructiveConfirmationCapability": ""
  },
  "transfer-queue:save": {
    "operation": "transfer-queue:save",
    "requiredLocalAuthentication": true,
    "requiredRecentUserGesture": false,
    "allowedNetworkModes": [
      "tor",
      "direct",
      "paused"
    ],
    "requiredVerifiedPeer": "none",
    "requiredScope": {
      "kind": "none",
      "fields": [],
      "allowPrimarySession": false
    },
    "requiredFileCapabilityRight": [
      {
        "field": "**",
        "right": "read",
        "targetKind": "file",
        "maximumUses": 256
      },
      {
        "field": "**",
        "right": "read",
        "targetKind": "directory",
        "maximumUses": 256
      }
    ],
    "maximumCallsPerMinute": 60,
    "maximumConcurrentOperations": 2,
    "recoveryModeRestriction": "deny-read-only",
    "compromiseModeAvailability": "unlocked-only",
    "destructiveConfirmationCapability": ""
  },
  "defender:status": {
    "operation": "defender:status",
    "requiredLocalAuthentication": true,
    "requiredRecentUserGesture": false,
    "allowedNetworkModes": [
      "tor",
      "direct",
      "paused"
    ],
    "requiredVerifiedPeer": "none",
    "requiredScope": {
      "kind": "none",
      "fields": [],
      "allowPrimarySession": false
    },
    "requiredFileCapabilityRight": [],
    "maximumCallsPerMinute": 60,
    "maximumConcurrentOperations": 2,
    "recoveryModeRestriction": "deny-read-only",
    "compromiseModeAvailability": "unlocked-only",
    "destructiveConfirmationCapability": ""
  },
  "defender:scan": {
    "operation": "defender:scan",
    "requiredLocalAuthentication": true,
    "requiredRecentUserGesture": false,
    "allowedNetworkModes": [
      "direct"
    ],
    "requiredVerifiedPeer": "none",
    "requiredScope": {
      "kind": "none",
      "fields": [],
      "allowPrimarySession": false
    },
    "requiredFileCapabilityRight": [
      {
        "field": "path",
        "right": "scan",
        "targetKind": "file",
        "maximumUses": 1
      }
    ],
    "maximumCallsPerMinute": 60,
    "maximumConcurrentOperations": 2,
    "recoveryModeRestriction": "deny-read-only",
    "compromiseModeAvailability": "unlocked-only",
    "destructiveConfirmationCapability": ""
  },
  "image:sanitize": {
    "operation": "image:sanitize",
    "requiredLocalAuthentication": true,
    "requiredRecentUserGesture": false,
    "allowedNetworkModes": [
      "tor",
      "direct",
      "paused"
    ],
    "requiredVerifiedPeer": "none",
    "requiredScope": {
      "kind": "none",
      "fields": [],
      "allowPrimarySession": false
    },
    "requiredFileCapabilityRight": [
      {
        "field": "path",
        "right": "read",
        "targetKind": "file",
        "maximumUses": 1
      }
    ],
    "maximumCallsPerMinute": 60,
    "maximumConcurrentOperations": 2,
    "recoveryModeRestriction": "deny-read-only",
    "compromiseModeAvailability": "unlocked-only",
    "destructiveConfirmationCapability": ""
  },
  "image:loadSafe": {
    "operation": "image:loadSafe",
    "requiredLocalAuthentication": true,
    "requiredRecentUserGesture": false,
    "allowedNetworkModes": [
      "tor",
      "direct",
      "paused"
    ],
    "requiredVerifiedPeer": "none",
    "requiredScope": {
      "kind": "none",
      "fields": [],
      "allowPrimarySession": false
    },
    "requiredFileCapabilityRight": [
      {
        "field": "path",
        "right": "read",
        "targetKind": "file",
        "maximumUses": 8
      }
    ],
    "maximumCallsPerMinute": 60,
    "maximumConcurrentOperations": 2,
    "recoveryModeRestriction": "allow-read-only",
    "compromiseModeAvailability": "unlocked-only",
    "destructiveConfirmationCapability": ""
  },
  "voice:saveClip": {
    "operation": "voice:saveClip",
    "requiredLocalAuthentication": true,
    "requiredRecentUserGesture": false,
    "allowedNetworkModes": [
      "tor",
      "direct",
      "paused"
    ],
    "requiredVerifiedPeer": "none",
    "requiredScope": {
      "kind": "none",
      "fields": [],
      "allowPrimarySession": false
    },
    "requiredFileCapabilityRight": [],
    "maximumCallsPerMinute": 60,
    "maximumConcurrentOperations": 2,
    "recoveryModeRestriction": "deny-read-only",
    "compromiseModeAvailability": "unlocked-only",
    "destructiveConfirmationCapability": ""
  },
  "voice:loadClip": {
    "operation": "voice:loadClip",
    "requiredLocalAuthentication": true,
    "requiredRecentUserGesture": false,
    "allowedNetworkModes": [
      "tor",
      "direct",
      "paused"
    ],
    "requiredVerifiedPeer": "none",
    "requiredScope": {
      "kind": "none",
      "fields": [],
      "allowPrimarySession": false
    },
    "requiredFileCapabilityRight": [
      {
        "field": "path",
        "right": "read",
        "targetKind": "file",
        "maximumUses": 8
      }
    ],
    "maximumCallsPerMinute": 60,
    "maximumConcurrentOperations": 2,
    "recoveryModeRestriction": "deny-read-only",
    "compromiseModeAvailability": "unlocked-only",
    "destructiveConfirmationCapability": ""
  },
  "media:getAccelerationInfo": {
    "operation": "media:getAccelerationInfo",
    "requiredLocalAuthentication": true,
    "requiredRecentUserGesture": false,
    "allowedNetworkModes": [
      "tor",
      "direct",
      "paused"
    ],
    "requiredVerifiedPeer": "none",
    "requiredScope": {
      "kind": "none",
      "fields": [],
      "allowPrimarySession": false
    },
    "requiredFileCapabilityRight": [],
    "maximumCallsPerMinute": 60,
    "maximumConcurrentOperations": 2,
    "recoveryModeRestriction": "deny-read-only",
    "compromiseModeAvailability": "unlocked-only",
    "destructiveConfirmationCapability": ""
  },
  "media:getDesktopSources": {
    "operation": "media:getDesktopSources",
    "requiredLocalAuthentication": true,
    "requiredRecentUserGesture": false,
    "allowedNetworkModes": [
      "tor",
      "direct",
      "paused"
    ],
    "requiredVerifiedPeer": "none",
    "requiredScope": {
      "kind": "none",
      "fields": [],
      "allowPrimarySession": false
    },
    "requiredFileCapabilityRight": [],
    "maximumCallsPerMinute": 60,
    "maximumConcurrentOperations": 2,
    "recoveryModeRestriction": "deny-read-only",
    "compromiseModeAvailability": "unlocked-only",
    "destructiveConfirmationCapability": ""
  },
  "ui-preferences:load": {
    "operation": "ui-preferences:load",
    "requiredLocalAuthentication": true,
    "requiredRecentUserGesture": false,
    "allowedNetworkModes": [
      "tor",
      "direct",
      "paused"
    ],
    "requiredVerifiedPeer": "none",
    "requiredScope": {
      "kind": "none",
      "fields": [],
      "allowPrimarySession": false
    },
    "requiredFileCapabilityRight": [],
    "maximumCallsPerMinute": 60,
    "maximumConcurrentOperations": 2,
    "recoveryModeRestriction": "deny-read-only",
    "compromiseModeAvailability": "unlocked-only",
    "destructiveConfirmationCapability": ""
  },
  "ui-preferences:save": {
    "operation": "ui-preferences:save",
    "requiredLocalAuthentication": true,
    "requiredRecentUserGesture": false,
    "allowedNetworkModes": [
      "tor",
      "direct",
      "paused"
    ],
    "requiredVerifiedPeer": "none",
    "requiredScope": {
      "kind": "none",
      "fields": [],
      "allowPrimarySession": false
    },
    "requiredFileCapabilityRight": [
      {
        "field": "**",
        "right": "read",
        "targetKind": "file",
        "maximumUses": 64
      },
      {
        "field": "**",
        "right": "read",
        "targetKind": "directory",
        "maximumUses": 64
      }
    ],
    "maximumCallsPerMinute": 60,
    "maximumConcurrentOperations": 2,
    "recoveryModeRestriction": "deny-read-only",
    "compromiseModeAvailability": "unlocked-only",
    "destructiveConfirmationCapability": ""
  },
  "network:setMode": {
    "operation": "network:setMode",
    "requiredLocalAuthentication": true,
    "requiredRecentUserGesture": false,
    "allowedNetworkModes": [
      "tor",
      "direct",
      "paused"
    ],
    "requiredVerifiedPeer": "none",
    "requiredScope": {
      "kind": "none",
      "fields": [],
      "allowPrimarySession": false
    },
    "requiredFileCapabilityRight": [],
    "maximumCallsPerMinute": 60,
    "maximumConcurrentOperations": 2,
    "recoveryModeRestriction": "deny-read-only",
    "compromiseModeAvailability": "unlocked-only",
    "destructiveConfirmationCapability": ""
  },
  "network:quiesced": {
    "operation": "network:quiesced",
    "requiredLocalAuthentication": false,
    "requiredRecentUserGesture": false,
    "allowedNetworkModes": [
      "tor",
      "direct",
      "paused"
    ],
    "requiredVerifiedPeer": "none",
    "requiredScope": {
      "kind": "none",
      "fields": [],
      "allowPrimarySession": false
    },
    "requiredFileCapabilityRight": [],
    "maximumCallsPerMinute": 60,
    "maximumConcurrentOperations": 2,
    "recoveryModeRestriction": "deny-read-only",
    "compromiseModeAvailability": "always",
    "destructiveConfirmationCapability": ""
  },
  "network:getMode": {
    "operation": "network:getMode",
    "requiredLocalAuthentication": false,
    "requiredRecentUserGesture": false,
    "allowedNetworkModes": [
      "tor",
      "direct",
      "paused"
    ],
    "requiredVerifiedPeer": "none",
    "requiredScope": {
      "kind": "none",
      "fields": [],
      "allowPrimarySession": false
    },
    "requiredFileCapabilityRight": [],
    "maximumCallsPerMinute": 60,
    "maximumConcurrentOperations": 2,
    "recoveryModeRestriction": "allow-read-only",
    "compromiseModeAvailability": "always",
    "destructiveConfirmationCapability": ""
  },
  "networkPrivacy:state": {
    "operation": "networkPrivacy:state",
    "requiredLocalAuthentication": true,
    "requiredRecentUserGesture": false,
    "allowedNetworkModes": [
      "tor",
      "direct",
      "paused"
    ],
    "requiredVerifiedPeer": "none",
    "requiredScope": {
      "kind": "none",
      "fields": [],
      "allowPrimarySession": false
    },
    "requiredFileCapabilityRight": [],
    "maximumCallsPerMinute": 60,
    "maximumConcurrentOperations": 2,
    "recoveryModeRestriction": "allow-read-only",
    "compromiseModeAvailability": "unlocked-only",
    "destructiveConfirmationCapability": ""
  },
  "networkPrivacy:refresh": {
    "operation": "networkPrivacy:refresh",
    "requiredLocalAuthentication": true,
    "requiredRecentUserGesture": false,
    "allowedNetworkModes": [
      "tor",
      "direct",
      "paused"
    ],
    "requiredVerifiedPeer": "none",
    "requiredScope": {
      "kind": "none",
      "fields": [],
      "allowPrimarySession": false
    },
    "requiredFileCapabilityRight": [],
    "maximumCallsPerMinute": 120,
    "maximumConcurrentOperations": 2,
    "recoveryModeRestriction": "deny-read-only",
    "compromiseModeAvailability": "unlocked-only",
    "destructiveConfirmationCapability": ""
  },
  "networkPrivacy:runLeakTest": {
    "operation": "networkPrivacy:runLeakTest",
    "requiredLocalAuthentication": true,
    "requiredRecentUserGesture": false,
    "allowedNetworkModes": [
      "tor",
      "direct",
      "paused"
    ],
    "requiredVerifiedPeer": "none",
    "requiredScope": {
      "kind": "none",
      "fields": [],
      "allowPrimarySession": false
    },
    "requiredFileCapabilityRight": [],
    "maximumCallsPerMinute": 60,
    "maximumConcurrentOperations": 2,
    "recoveryModeRestriction": "deny-read-only",
    "compromiseModeAvailability": "unlocked-only",
    "destructiveConfirmationCapability": ""
  },
  "networkPrivacy:configure": {
    "operation": "networkPrivacy:configure",
    "requiredLocalAuthentication": true,
    "requiredRecentUserGesture": false,
    "allowedNetworkModes": [
      "tor",
      "direct",
      "paused"
    ],
    "requiredVerifiedPeer": "none",
    "requiredScope": {
      "kind": "none",
      "fields": [],
      "allowPrimarySession": false
    },
    "requiredFileCapabilityRight": [],
    "maximumCallsPerMinute": 60,
    "maximumConcurrentOperations": 2,
    "recoveryModeRestriction": "deny-read-only",
    "compromiseModeAvailability": "unlocked-only",
    "destructiveConfirmationCapability": ""
  },
  "networkPrivacy:reportRoute": {
    "operation": "networkPrivacy:reportRoute",
    "requiredLocalAuthentication": true,
    "requiredRecentUserGesture": false,
    "allowedNetworkModes": [
      "tor",
      "direct",
      "paused"
    ],
    "requiredVerifiedPeer": "none",
    "requiredScope": {
      "kind": "none",
      "fields": [],
      "allowPrimarySession": false
    },
    "requiredFileCapabilityRight": [],
    "maximumCallsPerMinute": 60,
    "maximumConcurrentOperations": 2,
    "recoveryModeRestriction": "deny-read-only",
    "compromiseModeAvailability": "unlocked-only",
    "destructiveConfirmationCapability": ""
  },
  "compromise:status": {
    "operation": "compromise:status",
    "requiredLocalAuthentication": false,
    "requiredRecentUserGesture": false,
    "allowedNetworkModes": [
      "tor",
      "direct",
      "paused"
    ],
    "requiredVerifiedPeer": "none",
    "requiredScope": {
      "kind": "none",
      "fields": [],
      "allowPrimarySession": false
    },
    "requiredFileCapabilityRight": [],
    "maximumCallsPerMinute": 60,
    "maximumConcurrentOperations": 2,
    "recoveryModeRestriction": "allow-read-only",
    "compromiseModeAvailability": "always",
    "destructiveConfirmationCapability": ""
  },
  "compromise:configure": {
    "operation": "compromise:configure",
    "requiredLocalAuthentication": true,
    "requiredRecentUserGesture": false,
    "allowedNetworkModes": [
      "tor",
      "direct",
      "paused"
    ],
    "requiredVerifiedPeer": "none",
    "requiredScope": {
      "kind": "none",
      "fields": [],
      "allowPrimarySession": false
    },
    "requiredFileCapabilityRight": [],
    "maximumCallsPerMinute": 60,
    "maximumConcurrentOperations": 2,
    "recoveryModeRestriction": "deny-read-only",
    "compromiseModeAvailability": "unlocked-only",
    "destructiveConfirmationCapability": ""
  },
  "compromise:activate": {
    "operation": "compromise:activate",
    "requiredLocalAuthentication": false,
    "requiredRecentUserGesture": false,
    "allowedNetworkModes": [
      "tor",
      "direct",
      "paused"
    ],
    "requiredVerifiedPeer": "none",
    "requiredScope": {
      "kind": "none",
      "fields": [],
      "allowPrimarySession": false
    },
    "requiredFileCapabilityRight": [],
    "maximumCallsPerMinute": 60,
    "maximumConcurrentOperations": 2,
    "recoveryModeRestriction": "deny-read-only",
    "compromiseModeAvailability": "always",
    "destructiveConfirmationCapability": ""
  },
  "compromise:unlock": {
    "operation": "compromise:unlock",
    "requiredLocalAuthentication": false,
    "requiredRecentUserGesture": false,
    "allowedNetworkModes": [
      "tor",
      "direct",
      "paused"
    ],
    "requiredVerifiedPeer": "none",
    "requiredScope": {
      "kind": "none",
      "fields": [],
      "allowPrimarySession": false
    },
    "requiredFileCapabilityRight": [],
    "maximumCallsPerMinute": 60,
    "maximumConcurrentOperations": 2,
    "recoveryModeRestriction": "allow-read-only",
    "compromiseModeAvailability": "always",
    "destructiveConfirmationCapability": ""
  },
  "securityPolicy:normalize": {
    "operation": "securityPolicy:normalize",
    "requiredLocalAuthentication": true,
    "requiredRecentUserGesture": false,
    "allowedNetworkModes": [
      "tor",
      "direct",
      "paused"
    ],
    "requiredVerifiedPeer": "none",
    "requiredScope": {
      "kind": "none",
      "fields": [],
      "allowPrimarySession": false
    },
    "requiredFileCapabilityRight": [],
    "maximumCallsPerMinute": 60,
    "maximumConcurrentOperations": 2,
    "recoveryModeRestriction": "deny-read-only",
    "compromiseModeAvailability": "unlocked-only",
    "destructiveConfirmationCapability": ""
  },
  "securityPolicy:effectiveGroup": {
    "operation": "securityPolicy:effectiveGroup",
    "requiredLocalAuthentication": true,
    "requiredRecentUserGesture": false,
    "allowedNetworkModes": [
      "tor",
      "direct",
      "paused"
    ],
    "requiredVerifiedPeer": "none",
    "requiredScope": {
      "kind": "none",
      "fields": [],
      "allowPrimarySession": false
    },
    "requiredFileCapabilityRight": [],
    "maximumCallsPerMinute": 60,
    "maximumConcurrentOperations": 2,
    "recoveryModeRestriction": "deny-read-only",
    "compromiseModeAvailability": "unlocked-only",
    "destructiveConfirmationCapability": ""
  },
  "securityPolicy:evaluate": {
    "operation": "securityPolicy:evaluate",
    "requiredLocalAuthentication": true,
    "requiredRecentUserGesture": false,
    "allowedNetworkModes": [
      "tor",
      "direct",
      "paused"
    ],
    "requiredVerifiedPeer": "none",
    "requiredScope": {
      "kind": "none",
      "fields": [],
      "allowPrimarySession": false
    },
    "requiredFileCapabilityRight": [],
    "maximumCallsPerMinute": 60,
    "maximumConcurrentOperations": 2,
    "recoveryModeRestriction": "deny-read-only",
    "compromiseModeAvailability": "unlocked-only",
    "destructiveConfirmationCapability": ""
  },
  "contacts:load": {
    "operation": "contacts:load",
    "requiredLocalAuthentication": true,
    "requiredRecentUserGesture": false,
    "allowedNetworkModes": [
      "tor",
      "direct",
      "paused"
    ],
    "requiredVerifiedPeer": "none",
    "requiredScope": {
      "kind": "none",
      "fields": [],
      "allowPrimarySession": false
    },
    "requiredFileCapabilityRight": [],
    "maximumCallsPerMinute": 60,
    "maximumConcurrentOperations": 2,
    "recoveryModeRestriction": "deny-read-only",
    "compromiseModeAvailability": "unlocked-only",
    "destructiveConfirmationCapability": ""
  },
  "contacts:save": {
    "operation": "contacts:save",
    "requiredLocalAuthentication": true,
    "requiredRecentUserGesture": false,
    "allowedNetworkModes": [
      "tor",
      "direct",
      "paused"
    ],
    "requiredVerifiedPeer": "none",
    "requiredScope": {
      "kind": "conversation",
      "fields": [
        "id",
        "contactId",
        "fingerprint",
        "value.id",
        "value.contactId",
        "value.fingerprint"
      ],
      "allowPrimarySession": false
    },
    "requiredFileCapabilityRight": [],
    "maximumCallsPerMinute": 60,
    "maximumConcurrentOperations": 2,
    "recoveryModeRestriction": "deny-read-only",
    "compromiseModeAvailability": "unlocked-only",
    "destructiveConfirmationCapability": ""
  },
  "contacts:delete": {
    "operation": "contacts:delete",
    "requiredLocalAuthentication": true,
    "requiredRecentUserGesture": true,
    "allowedNetworkModes": [
      "tor",
      "direct",
      "paused"
    ],
    "requiredVerifiedPeer": "none",
    "requiredScope": {
      "kind": "conversation",
      "fields": [
        "id",
        "contactId",
        "fingerprint",
        "value.id",
        "value.contactId",
        "value.fingerprint"
      ],
      "allowPrimarySession": false
    },
    "requiredFileCapabilityRight": [],
    "maximumCallsPerMinute": 3,
    "maximumConcurrentOperations": 1,
    "recoveryModeRestriction": "deny-read-only",
    "compromiseModeAvailability": "unlocked-only",
    "destructiveConfirmationCapability": "contact-delete"
  },
  "contacts:clearSaved": {
    "operation": "contacts:clearSaved",
    "requiredLocalAuthentication": true,
    "requiredRecentUserGesture": true,
    "allowedNetworkModes": [
      "tor",
      "direct",
      "paused"
    ],
    "requiredVerifiedPeer": "none",
    "requiredScope": {
      "kind": "none",
      "fields": [],
      "allowPrimarySession": false
    },
    "requiredFileCapabilityRight": [],
    "maximumCallsPerMinute": 3,
    "maximumConcurrentOperations": 1,
    "recoveryModeRestriction": "deny-read-only",
    "compromiseModeAvailability": "unlocked-only",
    "destructiveConfirmationCapability": "contacts-clear-saved"
  },
  "contacts:deleteAll": {
    "operation": "contacts:deleteAll",
    "requiredLocalAuthentication": true,
    "requiredRecentUserGesture": true,
    "allowedNetworkModes": [
      "tor",
      "direct",
      "paused"
    ],
    "requiredVerifiedPeer": "none",
    "requiredScope": {
      "kind": "none",
      "fields": [],
      "allowPrimarySession": false
    },
    "requiredFileCapabilityRight": [],
    "maximumCallsPerMinute": 3,
    "maximumConcurrentOperations": 1,
    "recoveryModeRestriction": "deny-read-only",
    "compromiseModeAvailability": "unlocked-only",
    "destructiveConfirmationCapability": "contacts-delete-all"
  },
  "identityTransparency:prepare": {
    "operation": "identityTransparency:prepare",
    "requiredLocalAuthentication": true,
    "requiredRecentUserGesture": false,
    "allowedNetworkModes": [
      "tor",
      "direct",
      "paused"
    ],
    "requiredVerifiedPeer": "none",
    "requiredScope": {
      "kind": "none",
      "fields": [],
      "allowPrimarySession": false
    },
    "requiredFileCapabilityRight": [],
    "maximumCallsPerMinute": 60,
    "maximumConcurrentOperations": 2,
    "recoveryModeRestriction": "deny-read-only",
    "compromiseModeAvailability": "unlocked-only",
    "destructiveConfirmationCapability": ""
  },
  "identityTransparency:ingest": {
    "operation": "identityTransparency:ingest",
    "requiredLocalAuthentication": true,
    "requiredRecentUserGesture": false,
    "allowedNetworkModes": [
      "tor",
      "direct",
      "paused"
    ],
    "requiredVerifiedPeer": "none",
    "requiredScope": {
      "kind": "none",
      "fields": [],
      "allowPrimarySession": false
    },
    "requiredFileCapabilityRight": [],
    "maximumCallsPerMinute": 60,
    "maximumConcurrentOperations": 2,
    "recoveryModeRestriction": "deny-read-only",
    "compromiseModeAvailability": "unlocked-only",
    "destructiveConfirmationCapability": ""
  },
  "identityTransparency:state": {
    "operation": "identityTransparency:state",
    "requiredLocalAuthentication": true,
    "requiredRecentUserGesture": false,
    "allowedNetworkModes": [
      "tor",
      "direct",
      "paused"
    ],
    "requiredVerifiedPeer": "none",
    "requiredScope": {
      "kind": "none",
      "fields": [],
      "allowPrimarySession": false
    },
    "requiredFileCapabilityRight": [],
    "maximumCallsPerMinute": 60,
    "maximumConcurrentOperations": 2,
    "recoveryModeRestriction": "deny-read-only",
    "compromiseModeAvailability": "unlocked-only",
    "destructiveConfirmationCapability": ""
  },
  "identityTransparency:witness": {
    "operation": "identityTransparency:witness",
    "requiredLocalAuthentication": true,
    "requiredRecentUserGesture": false,
    "allowedNetworkModes": [
      "tor",
      "direct",
      "paused"
    ],
    "requiredVerifiedPeer": "none",
    "requiredScope": {
      "kind": "none",
      "fields": [],
      "allowPrimarySession": false
    },
    "requiredFileCapabilityRight": [],
    "maximumCallsPerMinute": 60,
    "maximumConcurrentOperations": 2,
    "recoveryModeRestriction": "deny-read-only",
    "compromiseModeAvailability": "unlocked-only",
    "destructiveConfirmationCapability": ""
  },
  "identityTransparency:attachWitnesses": {
    "operation": "identityTransparency:attachWitnesses",
    "requiredLocalAuthentication": true,
    "requiredRecentUserGesture": false,
    "allowedNetworkModes": [
      "tor",
      "direct",
      "paused"
    ],
    "requiredVerifiedPeer": "none",
    "requiredScope": {
      "kind": "none",
      "fields": [],
      "allowPrimarySession": false
    },
    "requiredFileCapabilityRight": [],
    "maximumCallsPerMinute": 60,
    "maximumConcurrentOperations": 2,
    "recoveryModeRestriction": "deny-read-only",
    "compromiseModeAvailability": "unlocked-only",
    "destructiveConfirmationCapability": ""
  },
  "identityTransparency:publishWitness": {
    "operation": "identityTransparency:publishWitness",
    "requiredLocalAuthentication": true,
    "requiredRecentUserGesture": false,
    "allowedNetworkModes": [
      "tor",
      "direct"
    ],
    "requiredVerifiedPeer": "none",
    "requiredScope": {
      "kind": "none",
      "fields": [],
      "allowPrimarySession": false
    },
    "requiredFileCapabilityRight": [],
    "maximumCallsPerMinute": 60,
    "maximumConcurrentOperations": 2,
    "recoveryModeRestriction": "deny-read-only",
    "compromiseModeAvailability": "unlocked-only",
    "destructiveConfirmationCapability": ""
  },
  "identityTransparency:lookupWitness": {
    "operation": "identityTransparency:lookupWitness",
    "requiredLocalAuthentication": true,
    "requiredRecentUserGesture": false,
    "allowedNetworkModes": [
      "tor",
      "direct"
    ],
    "requiredVerifiedPeer": "none",
    "requiredScope": {
      "kind": "none",
      "fields": [],
      "allowPrimarySession": false
    },
    "requiredFileCapabilityRight": [],
    "maximumCallsPerMinute": 120,
    "maximumConcurrentOperations": 4,
    "recoveryModeRestriction": "deny-read-only",
    "compromiseModeAvailability": "unlocked-only",
    "destructiveConfirmationCapability": ""
  },
  "identityTransparency:forget": {
    "operation": "identityTransparency:forget",
    "requiredLocalAuthentication": true,
    "requiredRecentUserGesture": true,
    "allowedNetworkModes": [
      "tor",
      "direct",
      "paused"
    ],
    "requiredVerifiedPeer": "none",
    "requiredScope": {
      "kind": "none",
      "fields": [],
      "allowPrimarySession": false
    },
    "requiredFileCapabilityRight": [],
    "maximumCallsPerMinute": 3,
    "maximumConcurrentOperations": 1,
    "recoveryModeRestriction": "deny-read-only",
    "compromiseModeAvailability": "unlocked-only",
    "destructiveConfirmationCapability": "identity-history-delete"
  },
  "groups:load": {
    "operation": "groups:load",
    "requiredLocalAuthentication": true,
    "requiredRecentUserGesture": false,
    "allowedNetworkModes": [
      "tor",
      "direct",
      "paused"
    ],
    "requiredVerifiedPeer": "none",
    "requiredScope": {
      "kind": "none",
      "fields": [],
      "allowPrimarySession": false
    },
    "requiredFileCapabilityRight": [],
    "maximumCallsPerMinute": 60,
    "maximumConcurrentOperations": 2,
    "recoveryModeRestriction": "deny-read-only",
    "compromiseModeAvailability": "unlocked-only",
    "destructiveConfirmationCapability": ""
  },
  "groups:save": {
    "operation": "groups:save",
    "requiredLocalAuthentication": true,
    "requiredRecentUserGesture": false,
    "allowedNetworkModes": [
      "tor",
      "direct",
      "paused"
    ],
    "requiredVerifiedPeer": "none",
    "requiredScope": {
      "kind": "group",
      "fields": [
        "id"
      ],
      "allowPrimarySession": false
    },
    "requiredFileCapabilityRight": [],
    "maximumCallsPerMinute": 60,
    "maximumConcurrentOperations": 2,
    "recoveryModeRestriction": "deny-read-only",
    "compromiseModeAvailability": "unlocked-only",
    "destructiveConfirmationCapability": ""
  },
  "groups:delete": {
    "operation": "groups:delete",
    "requiredLocalAuthentication": true,
    "requiredRecentUserGesture": true,
    "allowedNetworkModes": [
      "tor",
      "direct",
      "paused"
    ],
    "requiredVerifiedPeer": "none",
    "requiredScope": {
      "kind": "group",
      "fields": [
        "groupId",
        "group.id",
        "value.groupId",
        "event.groupId",
        "packet.groupId",
        "proposal.groupId",
        "vote.groupId",
        "commit.groupId",
        "manifest.groupId"
      ],
      "allowPrimarySession": false
    },
    "requiredFileCapabilityRight": [],
    "maximumCallsPerMinute": 3,
    "maximumConcurrentOperations": 1,
    "recoveryModeRestriction": "deny-read-only",
    "compromiseModeAvailability": "unlocked-only",
    "destructiveConfirmationCapability": "group-delete"
  },
  "groups:routeAcknowledge": {
    "operation": "groups:routeAcknowledge",
    "requiredLocalAuthentication": true,
    "requiredRecentUserGesture": false,
    "allowedNetworkModes": [
      "tor",
      "direct",
      "paused"
    ],
    "requiredVerifiedPeer": "none",
    "requiredScope": {
      "kind": "group",
      "fields": [
        "groupId",
        "group.id",
        "value.groupId",
        "event.groupId",
        "packet.groupId",
        "proposal.groupId",
        "vote.groupId",
        "commit.groupId",
        "manifest.groupId"
      ],
      "allowPrimarySession": false
    },
    "requiredFileCapabilityRight": [],
    "maximumCallsPerMinute": 60,
    "maximumConcurrentOperations": 2,
    "recoveryModeRestriction": "deny-read-only",
    "compromiseModeAvailability": "unlocked-only",
    "destructiveConfirmationCapability": ""
  },
  "history:load": {
    "operation": "history:load",
    "requiredLocalAuthentication": true,
    "requiredRecentUserGesture": false,
    "allowedNetworkModes": [
      "tor",
      "direct",
      "paused"
    ],
    "requiredVerifiedPeer": "none",
    "requiredScope": {
      "kind": "none",
      "fields": [],
      "allowPrimarySession": false
    },
    "requiredFileCapabilityRight": [],
    "maximumCallsPerMinute": 60,
    "maximumConcurrentOperations": 2,
    "recoveryModeRestriction": "deny-read-only",
    "compromiseModeAvailability": "unlocked-only",
    "destructiveConfirmationCapability": ""
  },
  "history:replace": {
    "operation": "history:replace",
    "requiredLocalAuthentication": true,
    "requiredRecentUserGesture": false,
    "allowedNetworkModes": [
      "tor",
      "direct",
      "paused"
    ],
    "requiredVerifiedPeer": "none",
    "requiredScope": {
      "kind": "none",
      "fields": [],
      "allowPrimarySession": false
    },
    "requiredFileCapabilityRight": [
      {
        "field": "**",
        "right": "read",
        "targetKind": "file",
        "maximumUses": 256
      },
      {
        "field": "**",
        "right": "read",
        "targetKind": "directory",
        "maximumUses": 256
      }
    ],
    "maximumCallsPerMinute": 60,
    "maximumConcurrentOperations": 2,
    "recoveryModeRestriction": "deny-read-only",
    "compromiseModeAvailability": "unlocked-only",
    "destructiveConfirmationCapability": ""
  },
  "history:delete": {
    "operation": "history:delete",
    "requiredLocalAuthentication": true,
    "requiredRecentUserGesture": false,
    "allowedNetworkModes": [
      "tor",
      "direct",
      "paused"
    ],
    "requiredVerifiedPeer": "none",
    "requiredScope": {
      "kind": "none",
      "fields": [],
      "allowPrimarySession": false
    },
    "requiredFileCapabilityRight": [],
    "maximumCallsPerMinute": 60,
    "maximumConcurrentOperations": 2,
    "recoveryModeRestriction": "deny-read-only",
    "compromiseModeAvailability": "unlocked-only",
    "destructiveConfirmationCapability": ""
  },
  "history:clear": {
    "operation": "history:clear",
    "requiredLocalAuthentication": true,
    "requiredRecentUserGesture": false,
    "allowedNetworkModes": [
      "tor",
      "direct",
      "paused"
    ],
    "requiredVerifiedPeer": "none",
    "requiredScope": {
      "kind": "none",
      "fields": [],
      "allowPrimarySession": false
    },
    "requiredFileCapabilityRight": [],
    "maximumCallsPerMinute": 60,
    "maximumConcurrentOperations": 2,
    "recoveryModeRestriction": "deny-read-only",
    "compromiseModeAvailability": "unlocked-only",
    "destructiveConfirmationCapability": ""
  },
  "history:stats": {
    "operation": "history:stats",
    "requiredLocalAuthentication": true,
    "requiredRecentUserGesture": false,
    "allowedNetworkModes": [
      "tor",
      "direct",
      "paused"
    ],
    "requiredVerifiedPeer": "none",
    "requiredScope": {
      "kind": "none",
      "fields": [],
      "allowPrimarySession": false
    },
    "requiredFileCapabilityRight": [],
    "maximumCallsPerMinute": 60,
    "maximumConcurrentOperations": 2,
    "recoveryModeRestriction": "deny-read-only",
    "compromiseModeAvailability": "unlocked-only",
    "destructiveConfirmationCapability": ""
  },
  "deletions:queue": {
    "operation": "deletions:queue",
    "requiredLocalAuthentication": true,
    "requiredRecentUserGesture": true,
    "allowedNetworkModes": [
      "tor",
      "direct",
      "paused"
    ],
    "requiredVerifiedPeer": "none",
    "requiredScope": {
      "kind": "none",
      "fields": [],
      "allowPrimarySession": false
    },
    "requiredFileCapabilityRight": [
      {
        "field": "**",
        "right": "delete",
        "targetKind": "file",
        "maximumUses": 1
      }
    ],
    "maximumCallsPerMinute": 3,
    "maximumConcurrentOperations": 1,
    "recoveryModeRestriction": "deny-read-only",
    "compromiseModeAvailability": "unlocked-only",
    "destructiveConfirmationCapability": "remote-deletion-queue"
  },
  "deletions:pending": {
    "operation": "deletions:pending",
    "requiredLocalAuthentication": true,
    "requiredRecentUserGesture": false,
    "allowedNetworkModes": [
      "tor",
      "direct",
      "paused"
    ],
    "requiredVerifiedPeer": "none",
    "requiredScope": {
      "kind": "none",
      "fields": [],
      "allowPrimarySession": false
    },
    "requiredFileCapabilityRight": [],
    "maximumCallsPerMinute": 60,
    "maximumConcurrentOperations": 2,
    "recoveryModeRestriction": "deny-read-only",
    "compromiseModeAvailability": "unlocked-only",
    "destructiveConfirmationCapability": ""
  },
  "deletions:markSent": {
    "operation": "deletions:markSent",
    "requiredLocalAuthentication": true,
    "requiredRecentUserGesture": false,
    "allowedNetworkModes": [
      "tor",
      "direct",
      "paused"
    ],
    "requiredVerifiedPeer": "none",
    "requiredScope": {
      "kind": "none",
      "fields": [],
      "allowPrimarySession": false
    },
    "requiredFileCapabilityRight": [],
    "maximumCallsPerMinute": 60,
    "maximumConcurrentOperations": 2,
    "recoveryModeRestriction": "deny-read-only",
    "compromiseModeAvailability": "unlocked-only",
    "destructiveConfirmationCapability": ""
  },
  "deletions:acknowledge": {
    "operation": "deletions:acknowledge",
    "requiredLocalAuthentication": true,
    "requiredRecentUserGesture": false,
    "allowedNetworkModes": [
      "tor",
      "direct",
      "paused"
    ],
    "requiredVerifiedPeer": "none",
    "requiredScope": {
      "kind": "none",
      "fields": [],
      "allowPrimarySession": false
    },
    "requiredFileCapabilityRight": [],
    "maximumCallsPerMinute": 60,
    "maximumConcurrentOperations": 2,
    "recoveryModeRestriction": "deny-read-only",
    "compromiseModeAvailability": "unlocked-only",
    "destructiveConfirmationCapability": ""
  },
  "deletions:stats": {
    "operation": "deletions:stats",
    "requiredLocalAuthentication": true,
    "requiredRecentUserGesture": false,
    "allowedNetworkModes": [
      "tor",
      "direct",
      "paused"
    ],
    "requiredVerifiedPeer": "none",
    "requiredScope": {
      "kind": "none",
      "fields": [],
      "allowPrimarySession": false
    },
    "requiredFileCapabilityRight": [],
    "maximumCallsPerMinute": 60,
    "maximumConcurrentOperations": 2,
    "recoveryModeRestriction": "deny-read-only",
    "compromiseModeAvailability": "unlocked-only",
    "destructiveConfirmationCapability": ""
  },
  "rendezvous:testNostr": {
    "operation": "rendezvous:testNostr",
    "requiredLocalAuthentication": true,
    "requiredRecentUserGesture": false,
    "allowedNetworkModes": [
      "tor",
      "direct"
    ],
    "requiredVerifiedPeer": "none",
    "requiredScope": {
      "kind": "none",
      "fields": [],
      "allowPrimarySession": false
    },
    "requiredFileCapabilityRight": [],
    "maximumCallsPerMinute": 60,
    "maximumConcurrentOperations": 2,
    "recoveryModeRestriction": "deny-read-only",
    "compromiseModeAvailability": "unlocked-only",
    "destructiveConfirmationCapability": ""
  },
  "rendezvous:testDht": {
    "operation": "rendezvous:testDht",
    "requiredLocalAuthentication": true,
    "requiredRecentUserGesture": false,
    "allowedNetworkModes": [
      "tor",
      "direct"
    ],
    "requiredVerifiedPeer": "none",
    "requiredScope": {
      "kind": "none",
      "fields": [],
      "allowPrimarySession": false
    },
    "requiredFileCapabilityRight": [],
    "maximumCallsPerMinute": 60,
    "maximumConcurrentOperations": 2,
    "recoveryModeRestriction": "deny-read-only",
    "compromiseModeAvailability": "unlocked-only",
    "destructiveConfirmationCapability": ""
  },
  "rendezvous:generateMagnet": {
    "operation": "rendezvous:generateMagnet",
    "requiredLocalAuthentication": true,
    "requiredRecentUserGesture": false,
    "allowedNetworkModes": [
      "tor",
      "direct"
    ],
    "requiredVerifiedPeer": "none",
    "requiredScope": {
      "kind": "none",
      "fields": [],
      "allowPrimarySession": false
    },
    "requiredFileCapabilityRight": [],
    "maximumCallsPerMinute": 60,
    "maximumConcurrentOperations": 2,
    "recoveryModeRestriction": "deny-read-only",
    "compromiseModeAvailability": "unlocked-only",
    "destructiveConfirmationCapability": ""
  },
  "rendezvous:getIdentity": {
    "operation": "rendezvous:getIdentity",
    "requiredLocalAuthentication": true,
    "requiredRecentUserGesture": false,
    "allowedNetworkModes": [
      "tor",
      "direct",
      "paused"
    ],
    "requiredVerifiedPeer": "none",
    "requiredScope": {
      "kind": "none",
      "fields": [],
      "allowPrimarySession": false
    },
    "requiredFileCapabilityRight": [],
    "maximumCallsPerMinute": 60,
    "maximumConcurrentOperations": 2,
    "recoveryModeRestriction": "deny-read-only",
    "compromiseModeAvailability": "unlocked-only",
    "destructiveConfirmationCapability": ""
  },
  "rendezvous:publishNostr": {
    "operation": "rendezvous:publishNostr",
    "requiredLocalAuthentication": true,
    "requiredRecentUserGesture": false,
    "allowedNetworkModes": [
      "tor",
      "direct"
    ],
    "requiredVerifiedPeer": "none",
    "requiredScope": {
      "kind": "none",
      "fields": [],
      "allowPrimarySession": false
    },
    "requiredFileCapabilityRight": [],
    "maximumCallsPerMinute": 60,
    "maximumConcurrentOperations": 2,
    "recoveryModeRestriction": "deny-read-only",
    "compromiseModeAvailability": "unlocked-only",
    "destructiveConfirmationCapability": ""
  },
  "rendezvous:lookupNostr": {
    "operation": "rendezvous:lookupNostr",
    "requiredLocalAuthentication": true,
    "requiredRecentUserGesture": false,
    "allowedNetworkModes": [
      "tor",
      "direct"
    ],
    "requiredVerifiedPeer": "none",
    "requiredScope": {
      "kind": "none",
      "fields": [],
      "allowPrimarySession": false
    },
    "requiredFileCapabilityRight": [],
    "maximumCallsPerMinute": 120,
    "maximumConcurrentOperations": 4,
    "recoveryModeRestriction": "deny-read-only",
    "compromiseModeAvailability": "unlocked-only",
    "destructiveConfirmationCapability": ""
  },
  "rendezvous:publishDht": {
    "operation": "rendezvous:publishDht",
    "requiredLocalAuthentication": true,
    "requiredRecentUserGesture": false,
    "allowedNetworkModes": [
      "direct"
    ],
    "requiredVerifiedPeer": "none",
    "requiredScope": {
      "kind": "none",
      "fields": [],
      "allowPrimarySession": false
    },
    "requiredFileCapabilityRight": [],
    "maximumCallsPerMinute": 60,
    "maximumConcurrentOperations": 2,
    "recoveryModeRestriction": "deny-read-only",
    "compromiseModeAvailability": "unlocked-only",
    "destructiveConfirmationCapability": ""
  },
  "rendezvous:lookupDht": {
    "operation": "rendezvous:lookupDht",
    "requiredLocalAuthentication": true,
    "requiredRecentUserGesture": false,
    "allowedNetworkModes": [
      "direct"
    ],
    "requiredVerifiedPeer": "none",
    "requiredScope": {
      "kind": "none",
      "fields": [],
      "allowPrimarySession": false
    },
    "requiredFileCapabilityRight": [],
    "maximumCallsPerMinute": 120,
    "maximumConcurrentOperations": 4,
    "recoveryModeRestriction": "deny-read-only",
    "compromiseModeAvailability": "unlocked-only",
    "destructiveConfirmationCapability": ""
  },
  "offlineDelivery:createKey": {
    "operation": "offlineDelivery:createKey",
    "requiredLocalAuthentication": true,
    "requiredRecentUserGesture": false,
    "allowedNetworkModes": [
      "tor",
      "direct"
    ],
    "requiredVerifiedPeer": "none",
    "requiredScope": {
      "kind": "none",
      "fields": [],
      "allowPrimarySession": false
    },
    "requiredFileCapabilityRight": [],
    "maximumCallsPerMinute": 60,
    "maximumConcurrentOperations": 2,
    "recoveryModeRestriction": "deny-read-only",
    "compromiseModeAvailability": "unlocked-only",
    "destructiveConfirmationCapability": ""
  },
  "offlineDelivery:seal": {
    "operation": "offlineDelivery:seal",
    "requiredLocalAuthentication": true,
    "requiredRecentUserGesture": false,
    "allowedNetworkModes": [
      "tor",
      "direct"
    ],
    "requiredVerifiedPeer": "none",
    "requiredScope": {
      "kind": "none",
      "fields": [],
      "allowPrimarySession": false
    },
    "requiredFileCapabilityRight": [],
    "maximumCallsPerMinute": 60,
    "maximumConcurrentOperations": 2,
    "recoveryModeRestriction": "deny-read-only",
    "compromiseModeAvailability": "unlocked-only",
    "destructiveConfirmationCapability": ""
  },
  "offlineDelivery:open": {
    "operation": "offlineDelivery:open",
    "requiredLocalAuthentication": true,
    "requiredRecentUserGesture": false,
    "allowedNetworkModes": [
      "tor",
      "direct"
    ],
    "requiredVerifiedPeer": "none",
    "requiredScope": {
      "kind": "none",
      "fields": [],
      "allowPrimarySession": false
    },
    "requiredFileCapabilityRight": [],
    "maximumCallsPerMinute": 60,
    "maximumConcurrentOperations": 2,
    "recoveryModeRestriction": "deny-read-only",
    "compromiseModeAvailability": "unlocked-only",
    "destructiveConfirmationCapability": ""
  },
  "offlineDelivery:ack": {
    "operation": "offlineDelivery:ack",
    "requiredLocalAuthentication": true,
    "requiredRecentUserGesture": false,
    "allowedNetworkModes": [
      "tor",
      "direct"
    ],
    "requiredVerifiedPeer": "none",
    "requiredScope": {
      "kind": "none",
      "fields": [],
      "allowPrimarySession": false
    },
    "requiredFileCapabilityRight": [],
    "maximumCallsPerMinute": 60,
    "maximumConcurrentOperations": 2,
    "recoveryModeRestriction": "deny-read-only",
    "compromiseModeAvailability": "unlocked-only",
    "destructiveConfirmationCapability": ""
  },
  "offlineDelivery:acceptAck": {
    "operation": "offlineDelivery:acceptAck",
    "requiredLocalAuthentication": true,
    "requiredRecentUserGesture": false,
    "allowedNetworkModes": [
      "tor",
      "direct"
    ],
    "requiredVerifiedPeer": "none",
    "requiredScope": {
      "kind": "none",
      "fields": [],
      "allowPrimarySession": false
    },
    "requiredFileCapabilityRight": [],
    "maximumCallsPerMinute": 60,
    "maximumConcurrentOperations": 2,
    "recoveryModeRestriction": "deny-read-only",
    "compromiseModeAvailability": "unlocked-only",
    "destructiveConfirmationCapability": ""
  },
  "offlineDelivery:revoke": {
    "operation": "offlineDelivery:revoke",
    "requiredLocalAuthentication": true,
    "requiredRecentUserGesture": false,
    "allowedNetworkModes": [
      "tor",
      "direct"
    ],
    "requiredVerifiedPeer": "none",
    "requiredScope": {
      "kind": "none",
      "fields": [],
      "allowPrimarySession": false
    },
    "requiredFileCapabilityRight": [],
    "maximumCallsPerMinute": 60,
    "maximumConcurrentOperations": 2,
    "recoveryModeRestriction": "deny-read-only",
    "compromiseModeAvailability": "unlocked-only",
    "destructiveConfirmationCapability": ""
  },
  "offlineDelivery:pending": {
    "operation": "offlineDelivery:pending",
    "requiredLocalAuthentication": true,
    "requiredRecentUserGesture": false,
    "allowedNetworkModes": [
      "tor",
      "direct"
    ],
    "requiredVerifiedPeer": "none",
    "requiredScope": {
      "kind": "none",
      "fields": [],
      "allowPrimarySession": false
    },
    "requiredFileCapabilityRight": [],
    "maximumCallsPerMinute": 60,
    "maximumConcurrentOperations": 2,
    "recoveryModeRestriction": "deny-read-only",
    "compromiseModeAvailability": "unlocked-only",
    "destructiveConfirmationCapability": ""
  },
  "bondedTransfer:createKey": {
    "operation": "bondedTransfer:createKey",
    "requiredLocalAuthentication": true,
    "requiredRecentUserGesture": false,
    "allowedNetworkModes": [
      "tor",
      "direct",
      "paused"
    ],
    "requiredVerifiedPeer": "none",
    "requiredScope": {
      "kind": "none",
      "fields": [],
      "allowPrimarySession": false
    },
    "requiredFileCapabilityRight": [],
    "maximumCallsPerMinute": 60,
    "maximumConcurrentOperations": 8,
    "recoveryModeRestriction": "deny-read-only",
    "compromiseModeAvailability": "unlocked-only",
    "destructiveConfirmationCapability": ""
  },
  "bondedTransfer:create": {
    "operation": "bondedTransfer:create",
    "requiredLocalAuthentication": true,
    "requiredRecentUserGesture": false,
    "allowedNetworkModes": [
      "tor",
      "direct",
      "paused"
    ],
    "requiredVerifiedPeer": "none",
    "requiredScope": {
      "kind": "none",
      "fields": [],
      "allowPrimarySession": false
    },
    "requiredFileCapabilityRight": [
      {
        "field": "sourceHandle",
        "right": "read",
        "targetKind": "file",
        "maximumUses": 1
      }
    ],
    "maximumCallsPerMinute": 60,
    "maximumConcurrentOperations": 8,
    "recoveryModeRestriction": "deny-read-only",
    "compromiseModeAvailability": "unlocked-only",
    "destructiveConfirmationCapability": ""
  },
  "bondedTransfer:nextPiece": {
    "operation": "bondedTransfer:nextPiece",
    "requiredLocalAuthentication": true,
    "requiredRecentUserGesture": false,
    "allowedNetworkModes": [
      "tor",
      "direct",
      "paused"
    ],
    "requiredVerifiedPeer": "none",
    "requiredScope": {
      "kind": "none",
      "fields": [],
      "allowPrimarySession": false
    },
    "requiredFileCapabilityRight": [],
    "maximumCallsPerMinute": 60,
    "maximumConcurrentOperations": 8,
    "recoveryModeRestriction": "deny-read-only",
    "compromiseModeAvailability": "unlocked-only",
    "destructiveConfirmationCapability": ""
  },
  "bondedTransfer:pieceResult": {
    "operation": "bondedTransfer:pieceResult",
    "requiredLocalAuthentication": true,
    "requiredRecentUserGesture": false,
    "allowedNetworkModes": [
      "tor",
      "direct",
      "paused"
    ],
    "requiredVerifiedPeer": "none",
    "requiredScope": {
      "kind": "none",
      "fields": [],
      "allowPrimarySession": false
    },
    "requiredFileCapabilityRight": [],
    "maximumCallsPerMinute": 60,
    "maximumConcurrentOperations": 8,
    "recoveryModeRestriction": "deny-read-only",
    "compromiseModeAvailability": "unlocked-only",
    "destructiveConfirmationCapability": ""
  },
  "bondedTransfer:beginReceive": {
    "operation": "bondedTransfer:beginReceive",
    "requiredLocalAuthentication": true,
    "requiredRecentUserGesture": false,
    "allowedNetworkModes": [
      "tor",
      "direct",
      "paused"
    ],
    "requiredVerifiedPeer": "none",
    "requiredScope": {
      "kind": "none",
      "fields": [],
      "allowPrimarySession": false
    },
    "requiredFileCapabilityRight": [
      {
        "field": "outputHandle",
        "right": "write",
        "targetKind": "file",
        "maximumUses": 1
      },
      {
        "field": "manifest.sourcePath",
        "right": "read",
        "targetKind": "file",
        "maximumUses": 1
      }
    ],
    "maximumCallsPerMinute": 60,
    "maximumConcurrentOperations": 8,
    "recoveryModeRestriction": "deny-read-only",
    "compromiseModeAvailability": "unlocked-only",
    "destructiveConfirmationCapability": ""
  },
  "bondedTransfer:acceptPiece": {
    "operation": "bondedTransfer:acceptPiece",
    "requiredLocalAuthentication": true,
    "requiredRecentUserGesture": false,
    "allowedNetworkModes": [
      "tor",
      "direct",
      "paused"
    ],
    "requiredVerifiedPeer": "none",
    "requiredScope": {
      "kind": "none",
      "fields": [],
      "allowPrimarySession": false
    },
    "requiredFileCapabilityRight": [],
    "maximumCallsPerMinute": 60,
    "maximumConcurrentOperations": 8,
    "recoveryModeRestriction": "deny-read-only",
    "compromiseModeAvailability": "unlocked-only",
    "destructiveConfirmationCapability": ""
  },
  "bondedTransfer:finalize": {
    "operation": "bondedTransfer:finalize",
    "requiredLocalAuthentication": true,
    "requiredRecentUserGesture": false,
    "allowedNetworkModes": [
      "tor",
      "direct",
      "paused"
    ],
    "requiredVerifiedPeer": "none",
    "requiredScope": {
      "kind": "none",
      "fields": [],
      "allowPrimarySession": false
    },
    "requiredFileCapabilityRight": [],
    "maximumCallsPerMinute": 60,
    "maximumConcurrentOperations": 8,
    "recoveryModeRestriction": "deny-read-only",
    "compromiseModeAvailability": "unlocked-only",
    "destructiveConfirmationCapability": ""
  },
  "mailbox:createGroupIdentity": {
    "operation": "mailbox:createGroupIdentity",
    "requiredLocalAuthentication": true,
    "requiredRecentUserGesture": false,
    "allowedNetworkModes": [
      "tor",
      "direct",
      "paused"
    ],
    "requiredVerifiedPeer": "none",
    "requiredScope": {
      "kind": "group",
      "fields": [
        "groupId",
        "group.id",
        "value.groupId",
        "event.groupId",
        "packet.groupId",
        "proposal.groupId",
        "vote.groupId",
        "commit.groupId",
        "manifest.groupId"
      ],
      "allowPrimarySession": false
    },
    "requiredFileCapabilityRight": [],
    "maximumCallsPerMinute": 60,
    "maximumConcurrentOperations": 2,
    "recoveryModeRestriction": "deny-read-only",
    "compromiseModeAvailability": "unlocked-only",
    "destructiveConfirmationCapability": ""
  },
  "groups:deriveMediaMaterial": {
    "operation": "groups:deriveMediaMaterial",
    "requiredLocalAuthentication": true,
    "requiredRecentUserGesture": false,
    "allowedNetworkModes": [
      "tor",
      "direct",
      "paused"
    ],
    "requiredVerifiedPeer": "none",
    "requiredScope": {
      "kind": "group",
      "fields": [
        "groupId",
        "group.id",
        "value.groupId",
        "event.groupId",
        "packet.groupId",
        "proposal.groupId",
        "vote.groupId",
        "commit.groupId",
        "manifest.groupId"
      ],
      "allowPrimarySession": false
    },
    "requiredFileCapabilityRight": [],
    "maximumCallsPerMinute": 60,
    "maximumConcurrentOperations": 2,
    "recoveryModeRestriction": "deny-read-only",
    "compromiseModeAvailability": "unlocked-only",
    "destructiveConfirmationCapability": ""
  },
  "mailbox:publishDirect": {
    "operation": "mailbox:publishDirect",
    "requiredLocalAuthentication": true,
    "requiredRecentUserGesture": false,
    "allowedNetworkModes": [
      "tor",
      "direct"
    ],
    "requiredVerifiedPeer": "none",
    "requiredScope": {
      "kind": "none",
      "fields": [],
      "allowPrimarySession": false
    },
    "requiredFileCapabilityRight": [
      {
        "field": "event.filePath",
        "right": "read",
        "targetKind": "file",
        "maximumUses": 1
      }
    ],
    "maximumCallsPerMinute": 60,
    "maximumConcurrentOperations": 2,
    "recoveryModeRestriction": "deny-read-only",
    "compromiseModeAvailability": "unlocked-only",
    "destructiveConfirmationCapability": ""
  },
  "mailbox:syncDirect": {
    "operation": "mailbox:syncDirect",
    "requiredLocalAuthentication": true,
    "requiredRecentUserGesture": false,
    "allowedNetworkModes": [
      "tor",
      "direct"
    ],
    "requiredVerifiedPeer": "none",
    "requiredScope": {
      "kind": "none",
      "fields": [],
      "allowPrimarySession": false
    },
    "requiredFileCapabilityRight": [],
    "maximumCallsPerMinute": 120,
    "maximumConcurrentOperations": 4,
    "recoveryModeRestriction": "deny-read-only",
    "compromiseModeAvailability": "unlocked-only",
    "destructiveConfirmationCapability": ""
  },
  "mailbox:publishGroup": {
    "operation": "mailbox:publishGroup",
    "requiredLocalAuthentication": true,
    "requiredRecentUserGesture": false,
    "allowedNetworkModes": [
      "tor",
      "direct"
    ],
    "requiredVerifiedPeer": "none",
    "requiredScope": {
      "kind": "group",
      "fields": [
        "groupId",
        "group.id",
        "value.groupId",
        "event.groupId",
        "packet.groupId",
        "proposal.groupId",
        "vote.groupId",
        "commit.groupId",
        "manifest.groupId"
      ],
      "allowPrimarySession": false
    },
    "requiredFileCapabilityRight": [
      {
        "field": "event.filePath",
        "right": "read",
        "targetKind": "file",
        "maximumUses": 1
      }
    ],
    "maximumCallsPerMinute": 60,
    "maximumConcurrentOperations": 2,
    "recoveryModeRestriction": "deny-read-only",
    "compromiseModeAvailability": "unlocked-only",
    "destructiveConfirmationCapability": ""
  },
  "mailbox:syncGroup": {
    "operation": "mailbox:syncGroup",
    "requiredLocalAuthentication": true,
    "requiredRecentUserGesture": false,
    "allowedNetworkModes": [
      "tor",
      "direct"
    ],
    "requiredVerifiedPeer": "none",
    "requiredScope": {
      "kind": "group",
      "fields": [
        "groupId",
        "group.id",
        "value.groupId",
        "event.groupId",
        "packet.groupId",
        "proposal.groupId",
        "vote.groupId",
        "commit.groupId",
        "manifest.groupId"
      ],
      "allowPrimarySession": false
    },
    "requiredFileCapabilityRight": [],
    "maximumCallsPerMinute": 120,
    "maximumConcurrentOperations": 4,
    "recoveryModeRestriction": "deny-read-only",
    "compromiseModeAvailability": "unlocked-only",
    "destructiveConfirmationCapability": ""
  },
  "dataTransport:publishDirectFrame": {
    "operation": "dataTransport:publishDirectFrame",
    "requiredLocalAuthentication": true,
    "requiredRecentUserGesture": false,
    "allowedNetworkModes": [
      "tor",
      "direct"
    ],
    "requiredVerifiedPeer": "none",
    "requiredScope": {
      "kind": "none",
      "fields": [],
      "allowPrimarySession": false
    },
    "requiredFileCapabilityRight": [
      {
        "field": "**",
        "right": "read",
        "targetKind": "file",
        "maximumUses": 64
      }
    ],
    "maximumCallsPerMinute": 600,
    "maximumConcurrentOperations": 2,
    "recoveryModeRestriction": "deny-read-only",
    "compromiseModeAvailability": "unlocked-only",
    "destructiveConfirmationCapability": ""
  },
  "dataTransport:syncDirectFrames": {
    "operation": "dataTransport:syncDirectFrames",
    "requiredLocalAuthentication": true,
    "requiredRecentUserGesture": false,
    "allowedNetworkModes": [
      "tor",
      "direct"
    ],
    "requiredVerifiedPeer": "none",
    "requiredScope": {
      "kind": "none",
      "fields": [],
      "allowPrimarySession": false
    },
    "requiredFileCapabilityRight": [],
    "maximumCallsPerMinute": 120,
    "maximumConcurrentOperations": 4,
    "recoveryModeRestriction": "deny-read-only",
    "compromiseModeAvailability": "unlocked-only",
    "destructiveConfirmationCapability": ""
  },
  "dataTransport:publishGroupFrame": {
    "operation": "dataTransport:publishGroupFrame",
    "requiredLocalAuthentication": true,
    "requiredRecentUserGesture": false,
    "allowedNetworkModes": [
      "tor",
      "direct"
    ],
    "requiredVerifiedPeer": "none",
    "requiredScope": {
      "kind": "group",
      "fields": [
        "groupId",
        "group.id",
        "value.groupId",
        "event.groupId",
        "packet.groupId",
        "proposal.groupId",
        "vote.groupId",
        "commit.groupId",
        "manifest.groupId"
      ],
      "allowPrimarySession": false
    },
    "requiredFileCapabilityRight": [
      {
        "field": "**",
        "right": "read",
        "targetKind": "file",
        "maximumUses": 64
      }
    ],
    "maximumCallsPerMinute": 600,
    "maximumConcurrentOperations": 2,
    "recoveryModeRestriction": "deny-read-only",
    "compromiseModeAvailability": "unlocked-only",
    "destructiveConfirmationCapability": ""
  },
  "dataTransport:syncGroupFrames": {
    "operation": "dataTransport:syncGroupFrames",
    "requiredLocalAuthentication": true,
    "requiredRecentUserGesture": false,
    "allowedNetworkModes": [
      "tor",
      "direct"
    ],
    "requiredVerifiedPeer": "none",
    "requiredScope": {
      "kind": "group",
      "fields": [
        "groupId",
        "group.id",
        "value.groupId",
        "event.groupId",
        "packet.groupId",
        "proposal.groupId",
        "vote.groupId",
        "commit.groupId",
        "manifest.groupId"
      ],
      "allowPrimarySession": false
    },
    "requiredFileCapabilityRight": [],
    "maximumCallsPerMinute": 120,
    "maximumConcurrentOperations": 4,
    "recoveryModeRestriction": "deny-read-only",
    "compromiseModeAvailability": "unlocked-only",
    "destructiveConfirmationCapability": ""
  },
  "groups:governanceCreateProposal": {
    "operation": "groups:governanceCreateProposal",
    "requiredLocalAuthentication": true,
    "requiredRecentUserGesture": false,
    "allowedNetworkModes": [
      "tor",
      "direct",
      "paused"
    ],
    "requiredVerifiedPeer": "none",
    "requiredScope": {
      "kind": "group",
      "fields": [
        "groupId",
        "group.id",
        "value.groupId",
        "event.groupId",
        "packet.groupId",
        "proposal.groupId",
        "vote.groupId",
        "commit.groupId",
        "manifest.groupId"
      ],
      "allowPrimarySession": false
    },
    "requiredFileCapabilityRight": [],
    "maximumCallsPerMinute": 60,
    "maximumConcurrentOperations": 2,
    "recoveryModeRestriction": "deny-read-only",
    "compromiseModeAvailability": "unlocked-only",
    "destructiveConfirmationCapability": ""
  },
  "groups:governanceCreateVote": {
    "operation": "groups:governanceCreateVote",
    "requiredLocalAuthentication": true,
    "requiredRecentUserGesture": false,
    "allowedNetworkModes": [
      "tor",
      "direct",
      "paused"
    ],
    "requiredVerifiedPeer": "none",
    "requiredScope": {
      "kind": "group",
      "fields": [
        "groupId",
        "group.id",
        "value.groupId",
        "event.groupId",
        "packet.groupId",
        "proposal.groupId",
        "vote.groupId",
        "commit.groupId",
        "manifest.groupId"
      ],
      "allowPrimarySession": false
    },
    "requiredFileCapabilityRight": [],
    "maximumCallsPerMinute": 60,
    "maximumConcurrentOperations": 2,
    "recoveryModeRestriction": "deny-read-only",
    "compromiseModeAvailability": "unlocked-only",
    "destructiveConfirmationCapability": ""
  },
  "groups:governanceFinalize": {
    "operation": "groups:governanceFinalize",
    "requiredLocalAuthentication": true,
    "requiredRecentUserGesture": false,
    "allowedNetworkModes": [
      "tor",
      "direct",
      "paused"
    ],
    "requiredVerifiedPeer": "none",
    "requiredScope": {
      "kind": "group",
      "fields": [
        "groupId",
        "group.id",
        "value.groupId",
        "event.groupId",
        "packet.groupId",
        "proposal.groupId",
        "vote.groupId",
        "commit.groupId",
        "manifest.groupId"
      ],
      "allowPrimarySession": false
    },
    "requiredFileCapabilityRight": [],
    "maximumCallsPerMinute": 60,
    "maximumConcurrentOperations": 2,
    "recoveryModeRestriction": "deny-read-only",
    "compromiseModeAvailability": "unlocked-only",
    "destructiveConfirmationCapability": ""
  },
  "groups:governanceApply": {
    "operation": "groups:governanceApply",
    "requiredLocalAuthentication": true,
    "requiredRecentUserGesture": false,
    "allowedNetworkModes": [
      "tor",
      "direct",
      "paused"
    ],
    "requiredVerifiedPeer": "none",
    "requiredScope": {
      "kind": "group",
      "fields": [
        "groupId",
        "group.id",
        "value.groupId",
        "event.groupId",
        "packet.groupId",
        "proposal.groupId",
        "vote.groupId",
        "commit.groupId",
        "manifest.groupId"
      ],
      "allowPrimarySession": false
    },
    "requiredFileCapabilityRight": [],
    "maximumCallsPerMinute": 60,
    "maximumConcurrentOperations": 2,
    "recoveryModeRestriction": "deny-read-only",
    "compromiseModeAvailability": "unlocked-only",
    "destructiveConfirmationCapability": ""
  },
  "groups:governanceVerify": {
    "operation": "groups:governanceVerify",
    "requiredLocalAuthentication": true,
    "requiredRecentUserGesture": false,
    "allowedNetworkModes": [
      "tor",
      "direct",
      "paused"
    ],
    "requiredVerifiedPeer": "none",
    "requiredScope": {
      "kind": "group",
      "fields": [
        "groupId",
        "group.id",
        "value.groupId",
        "event.groupId",
        "packet.groupId",
        "proposal.groupId",
        "vote.groupId",
        "commit.groupId",
        "manifest.groupId"
      ],
      "allowPrimarySession": false
    },
    "requiredFileCapabilityRight": [],
    "maximumCallsPerMinute": 60,
    "maximumConcurrentOperations": 2,
    "recoveryModeRestriction": "deny-read-only",
    "compromiseModeAvailability": "unlocked-only",
    "destructiveConfirmationCapability": ""
  },
  "groups:multicastTopology": {
    "operation": "groups:multicastTopology",
    "requiredLocalAuthentication": true,
    "requiredRecentUserGesture": false,
    "allowedNetworkModes": [
      "tor",
      "direct",
      "paused"
    ],
    "requiredVerifiedPeer": "none",
    "requiredScope": {
      "kind": "group",
      "fields": [
        "groupId",
        "group.id",
        "value.groupId",
        "event.groupId",
        "packet.groupId",
        "proposal.groupId",
        "vote.groupId",
        "commit.groupId",
        "manifest.groupId"
      ],
      "allowPrimarySession": false
    },
    "requiredFileCapabilityRight": [],
    "maximumCallsPerMinute": 60,
    "maximumConcurrentOperations": 2,
    "recoveryModeRestriction": "deny-read-only",
    "compromiseModeAvailability": "unlocked-only",
    "destructiveConfirmationCapability": ""
  },
  "mediaRelay:connect": {
    "operation": "mediaRelay:connect",
    "requiredLocalAuthentication": true,
    "requiredRecentUserGesture": false,
    "allowedNetworkModes": [
      "tor",
      "direct"
    ],
    "requiredVerifiedPeer": "none",
    "requiredScope": {
      "kind": "none",
      "fields": [],
      "allowPrimarySession": false
    },
    "requiredFileCapabilityRight": [],
    "maximumCallsPerMinute": 60,
    "maximumConcurrentOperations": 2,
    "recoveryModeRestriction": "deny-read-only",
    "compromiseModeAvailability": "unlocked-only",
    "destructiveConfirmationCapability": ""
  },
  "mediaRelay:send": {
    "operation": "mediaRelay:send",
    "requiredLocalAuthentication": true,
    "requiredRecentUserGesture": false,
    "allowedNetworkModes": [
      "tor",
      "direct"
    ],
    "requiredVerifiedPeer": "none",
    "requiredScope": {
      "kind": "none",
      "fields": [],
      "allowPrimarySession": false
    },
    "requiredFileCapabilityRight": [],
    "maximumCallsPerMinute": 6000,
    "maximumConcurrentOperations": 32,
    "recoveryModeRestriction": "deny-read-only",
    "compromiseModeAvailability": "unlocked-only",
    "destructiveConfirmationCapability": ""
  },
  "mediaRelay:setMaximumLayer": {
    "operation": "mediaRelay:setMaximumLayer",
    "requiredLocalAuthentication": true,
    "requiredRecentUserGesture": false,
    "allowedNetworkModes": [
      "tor",
      "direct"
    ],
    "requiredVerifiedPeer": "none",
    "requiredScope": {
      "kind": "none",
      "fields": [],
      "allowPrimarySession": false
    },
    "requiredFileCapabilityRight": [],
    "maximumCallsPerMinute": 60,
    "maximumConcurrentOperations": 2,
    "recoveryModeRestriction": "deny-read-only",
    "compromiseModeAvailability": "unlocked-only",
    "destructiveConfirmationCapability": ""
  },
  "mediaRelay:stats": {
    "operation": "mediaRelay:stats",
    "requiredLocalAuthentication": true,
    "requiredRecentUserGesture": false,
    "allowedNetworkModes": [
      "tor",
      "direct",
      "paused"
    ],
    "requiredVerifiedPeer": "none",
    "requiredScope": {
      "kind": "none",
      "fields": [],
      "allowPrimarySession": false
    },
    "requiredFileCapabilityRight": [],
    "maximumCallsPerMinute": 60,
    "maximumConcurrentOperations": 2,
    "recoveryModeRestriction": "deny-read-only",
    "compromiseModeAvailability": "unlocked-only",
    "destructiveConfirmationCapability": ""
  },
  "mediaRelay:disconnect": {
    "operation": "mediaRelay:disconnect",
    "requiredLocalAuthentication": true,
    "requiredRecentUserGesture": false,
    "allowedNetworkModes": [
      "tor",
      "direct",
      "paused"
    ],
    "requiredVerifiedPeer": "none",
    "requiredScope": {
      "kind": "none",
      "fields": [],
      "allowPrimarySession": false
    },
    "requiredFileCapabilityRight": [],
    "maximumCallsPerMinute": 60,
    "maximumConcurrentOperations": 2,
    "recoveryModeRestriction": "deny-read-only",
    "compromiseModeAvailability": "unlocked-only",
    "destructiveConfirmationCapability": ""
  },
  "groups:bootstrapCreateInvite": {
    "operation": "groups:bootstrapCreateInvite",
    "requiredLocalAuthentication": true,
    "requiredRecentUserGesture": false,
    "allowedNetworkModes": [
      "tor",
      "direct"
    ],
    "requiredVerifiedPeer": "none",
    "requiredScope": {
      "kind": "group",
      "fields": [
        "groupId",
        "group.id",
        "value.groupId",
        "event.groupId",
        "packet.groupId",
        "proposal.groupId",
        "vote.groupId",
        "commit.groupId",
        "manifest.groupId"
      ],
      "allowPrimarySession": false
    },
    "requiredFileCapabilityRight": [],
    "maximumCallsPerMinute": 60,
    "maximumConcurrentOperations": 2,
    "recoveryModeRestriction": "deny-read-only",
    "compromiseModeAvailability": "unlocked-only",
    "destructiveConfirmationCapability": ""
  },
  "groups:bootstrapPublishJoin": {
    "operation": "groups:bootstrapPublishJoin",
    "requiredLocalAuthentication": true,
    "requiredRecentUserGesture": false,
    "allowedNetworkModes": [
      "tor",
      "direct"
    ],
    "requiredVerifiedPeer": "none",
    "requiredScope": {
      "kind": "group",
      "fields": [
        "groupId",
        "group.id",
        "value.groupId",
        "event.groupId",
        "packet.groupId",
        "proposal.groupId",
        "vote.groupId",
        "commit.groupId",
        "manifest.groupId"
      ],
      "allowPrimarySession": false
    },
    "requiredFileCapabilityRight": [],
    "maximumCallsPerMinute": 60,
    "maximumConcurrentOperations": 2,
    "recoveryModeRestriction": "deny-read-only",
    "compromiseModeAvailability": "unlocked-only",
    "destructiveConfirmationCapability": ""
  },
  "groups:bootstrapSyncRequests": {
    "operation": "groups:bootstrapSyncRequests",
    "requiredLocalAuthentication": true,
    "requiredRecentUserGesture": false,
    "allowedNetworkModes": [
      "tor",
      "direct"
    ],
    "requiredVerifiedPeer": "none",
    "requiredScope": {
      "kind": "group",
      "fields": [
        "groupId",
        "group.id",
        "value.groupId",
        "event.groupId",
        "packet.groupId",
        "proposal.groupId",
        "vote.groupId",
        "commit.groupId",
        "manifest.groupId"
      ],
      "allowPrimarySession": false
    },
    "requiredFileCapabilityRight": [],
    "maximumCallsPerMinute": 60,
    "maximumConcurrentOperations": 2,
    "recoveryModeRestriction": "deny-read-only",
    "compromiseModeAvailability": "unlocked-only",
    "destructiveConfirmationCapability": ""
  },
  "groups:bootstrapPublishAdmission": {
    "operation": "groups:bootstrapPublishAdmission",
    "requiredLocalAuthentication": true,
    "requiredRecentUserGesture": false,
    "allowedNetworkModes": [
      "tor",
      "direct"
    ],
    "requiredVerifiedPeer": "none",
    "requiredScope": {
      "kind": "group",
      "fields": [
        "groupId",
        "group.id",
        "value.groupId",
        "event.groupId",
        "packet.groupId",
        "proposal.groupId",
        "vote.groupId",
        "commit.groupId",
        "manifest.groupId"
      ],
      "allowPrimarySession": false
    },
    "requiredFileCapabilityRight": [],
    "maximumCallsPerMinute": 60,
    "maximumConcurrentOperations": 2,
    "recoveryModeRestriction": "deny-read-only",
    "compromiseModeAvailability": "unlocked-only",
    "destructiveConfirmationCapability": ""
  },
  "groups:bootstrapSyncAdmissions": {
    "operation": "groups:bootstrapSyncAdmissions",
    "requiredLocalAuthentication": true,
    "requiredRecentUserGesture": false,
    "allowedNetworkModes": [
      "tor",
      "direct"
    ],
    "requiredVerifiedPeer": "none",
    "requiredScope": {
      "kind": "group",
      "fields": [
        "groupId",
        "group.id",
        "value.groupId",
        "event.groupId",
        "packet.groupId",
        "proposal.groupId",
        "vote.groupId",
        "commit.groupId",
        "manifest.groupId"
      ],
      "allowPrimarySession": false
    },
    "requiredFileCapabilityRight": [],
    "maximumCallsPerMinute": 60,
    "maximumConcurrentOperations": 2,
    "recoveryModeRestriction": "deny-read-only",
    "compromiseModeAvailability": "unlocked-only",
    "destructiveConfirmationCapability": ""
  },
  "groups:bootstrapAbuseStats": {
    "operation": "groups:bootstrapAbuseStats",
    "requiredLocalAuthentication": true,
    "requiredRecentUserGesture": false,
    "allowedNetworkModes": [
      "tor",
      "direct",
      "paused"
    ],
    "requiredVerifiedPeer": "none",
    "requiredScope": {
      "kind": "group",
      "fields": [
        "groupId",
        "group.id",
        "value.groupId",
        "event.groupId",
        "packet.groupId",
        "proposal.groupId",
        "vote.groupId",
        "commit.groupId",
        "manifest.groupId"
      ],
      "allowPrimarySession": false
    },
    "requiredFileCapabilityRight": [],
    "maximumCallsPerMinute": 60,
    "maximumConcurrentOperations": 2,
    "recoveryModeRestriction": "deny-read-only",
    "compromiseModeAvailability": "unlocked-only",
    "destructiveConfirmationCapability": ""
  },
  "privacy:deleteManagedFiles": {
    "operation": "privacy:deleteManagedFiles",
    "requiredLocalAuthentication": true,
    "requiredRecentUserGesture": true,
    "allowedNetworkModes": [
      "tor",
      "direct",
      "paused"
    ],
    "requiredVerifiedPeer": "none",
    "requiredScope": {
      "kind": "none",
      "fields": [],
      "allowPrimarySession": false
    },
    "requiredFileCapabilityRight": [
      {
        "field": "paths[]",
        "right": "delete",
        "targetKind": "file",
        "maximumUses": 1
      }
    ],
    "maximumCallsPerMinute": 3,
    "maximumConcurrentOperations": 1,
    "recoveryModeRestriction": "deny-read-only",
    "compromiseModeAvailability": "unlocked-only",
    "destructiveConfirmationCapability": "managed-file-delete"
  },
  "privacy:setContentProtection": {
    "operation": "privacy:setContentProtection",
    "requiredLocalAuthentication": false,
    "requiredRecentUserGesture": false,
    "allowedNetworkModes": [
      "tor",
      "direct",
      "paused"
    ],
    "requiredVerifiedPeer": "none",
    "requiredScope": {
      "kind": "none",
      "fields": [],
      "allowPrimarySession": false
    },
    "requiredFileCapabilityRight": [],
    "maximumCallsPerMinute": 60,
    "maximumConcurrentOperations": 2,
    "recoveryModeRestriction": "deny-read-only",
    "compromiseModeAvailability": "always",
    "destructiveConfirmationCapability": ""
  },
  "privacy:getContentProtectionStatus": {
    "operation": "privacy:getContentProtectionStatus",
    "requiredLocalAuthentication": false,
    "requiredRecentUserGesture": false,
    "allowedNetworkModes": [
      "tor",
      "direct",
      "paused"
    ],
    "requiredVerifiedPeer": "none",
    "requiredScope": {
      "kind": "none",
      "fields": [],
      "allowPrimarySession": false
    },
    "requiredFileCapabilityRight": [],
    "maximumCallsPerMinute": 60,
    "maximumConcurrentOperations": 2,
    "recoveryModeRestriction": "deny-read-only",
    "compromiseModeAvailability": "always",
    "destructiveConfirmationCapability": ""
  },
  "privacy:clear": {
    "operation": "privacy:clear",
    "requiredLocalAuthentication": true,
    "requiredRecentUserGesture": true,
    "allowedNetworkModes": [
      "tor",
      "direct",
      "paused"
    ],
    "requiredVerifiedPeer": "none",
    "requiredScope": {
      "kind": "none",
      "fields": [],
      "allowPrimarySession": false
    },
    "requiredFileCapabilityRight": [],
    "maximumCallsPerMinute": 3,
    "maximumConcurrentOperations": 1,
    "recoveryModeRestriction": "deny-read-only",
    "compromiseModeAvailability": "unlocked-only",
    "destructiveConfirmationCapability": "privacy-clear"
  },
  "tor:test": {
    "operation": "tor:test",
    "requiredLocalAuthentication": true,
    "requiredRecentUserGesture": false,
    "allowedNetworkModes": [
      "tor",
      "direct",
      "paused"
    ],
    "requiredVerifiedPeer": "none",
    "requiredScope": {
      "kind": "none",
      "fields": [],
      "allowPrimarySession": false
    },
    "requiredFileCapabilityRight": [],
    "maximumCallsPerMinute": 60,
    "maximumConcurrentOperations": 2,
    "recoveryModeRestriction": "deny-read-only",
    "compromiseModeAvailability": "unlocked-only",
    "destructiveConfirmationCapability": ""
  },
  "tor:controlTest": {
    "operation": "tor:controlTest",
    "requiredLocalAuthentication": true,
    "requiredRecentUserGesture": false,
    "allowedNetworkModes": [
      "tor",
      "direct",
      "paused"
    ],
    "requiredVerifiedPeer": "none",
    "requiredScope": {
      "kind": "none",
      "fields": [],
      "allowPrimarySession": false
    },
    "requiredFileCapabilityRight": [
      {
        "field": "cookiePath",
        "right": "read",
        "targetKind": "file",
        "maximumUses": 8
      }
    ],
    "maximumCallsPerMinute": 60,
    "maximumConcurrentOperations": 2,
    "recoveryModeRestriction": "deny-read-only",
    "compromiseModeAvailability": "unlocked-only",
    "destructiveConfirmationCapability": ""
  },
  "tor:onionStatus": {
    "operation": "tor:onionStatus",
    "requiredLocalAuthentication": true,
    "requiredRecentUserGesture": false,
    "allowedNetworkModes": [
      "tor",
      "direct",
      "paused"
    ],
    "requiredVerifiedPeer": "none",
    "requiredScope": {
      "kind": "none",
      "fields": [],
      "allowPrimarySession": false
    },
    "requiredFileCapabilityRight": [
      {
        "field": "cookiePath",
        "right": "read",
        "targetKind": "file",
        "maximumUses": 8
      }
    ],
    "maximumCallsPerMinute": 60,
    "maximumConcurrentOperations": 2,
    "recoveryModeRestriction": "deny-read-only",
    "compromiseModeAvailability": "unlocked-only",
    "destructiveConfirmationCapability": ""
  },
  "tor:createOnion": {
    "operation": "tor:createOnion",
    "requiredLocalAuthentication": true,
    "requiredRecentUserGesture": false,
    "allowedNetworkModes": [
      "tor",
      "direct"
    ],
    "requiredVerifiedPeer": "none",
    "requiredScope": {
      "kind": "none",
      "fields": [],
      "allowPrimarySession": false
    },
    "requiredFileCapabilityRight": [
      {
        "field": "cookiePath",
        "right": "read",
        "targetKind": "file",
        "maximumUses": 8
      }
    ],
    "maximumCallsPerMinute": 60,
    "maximumConcurrentOperations": 2,
    "recoveryModeRestriction": "deny-read-only",
    "compromiseModeAvailability": "unlocked-only",
    "destructiveConfirmationCapability": ""
  },
  "tor:stopOnion": {
    "operation": "tor:stopOnion",
    "requiredLocalAuthentication": true,
    "requiredRecentUserGesture": false,
    "allowedNetworkModes": [
      "tor",
      "direct",
      "paused"
    ],
    "requiredVerifiedPeer": "none",
    "requiredScope": {
      "kind": "none",
      "fields": [],
      "allowPrimarySession": false
    },
    "requiredFileCapabilityRight": [
      {
        "field": "cookiePath",
        "right": "read",
        "targetKind": "file",
        "maximumUses": 8
      }
    ],
    "maximumCallsPerMinute": 60,
    "maximumConcurrentOperations": 2,
    "recoveryModeRestriction": "deny-read-only",
    "compromiseModeAvailability": "unlocked-only",
    "destructiveConfirmationCapability": ""
  },
  "tor:destroyOnion": {
    "operation": "tor:destroyOnion",
    "requiredLocalAuthentication": true,
    "requiredRecentUserGesture": true,
    "allowedNetworkModes": [
      "tor",
      "direct",
      "paused"
    ],
    "requiredVerifiedPeer": "none",
    "requiredScope": {
      "kind": "none",
      "fields": [],
      "allowPrimarySession": false
    },
    "requiredFileCapabilityRight": [
      {
        "field": "cookiePath",
        "right": "read",
        "targetKind": "file",
        "maximumUses": 8
      }
    ],
    "maximumCallsPerMinute": 3,
    "maximumConcurrentOperations": 1,
    "recoveryModeRestriction": "deny-read-only",
    "compromiseModeAvailability": "unlocked-only",
    "destructiveConfirmationCapability": "onion-destroy"
  },
  "tor:runtimeStatus": {
    "operation": "tor:runtimeStatus",
    "requiredLocalAuthentication": true,
    "requiredRecentUserGesture": false,
    "allowedNetworkModes": [
      "tor",
      "direct",
      "paused"
    ],
    "requiredVerifiedPeer": "none",
    "requiredScope": {
      "kind": "none",
      "fields": [],
      "allowPrimarySession": false
    },
    "requiredFileCapabilityRight": [],
    "maximumCallsPerMinute": 60,
    "maximumConcurrentOperations": 2,
    "recoveryModeRestriction": "allow-read-only",
    "compromiseModeAvailability": "unlocked-only",
    "destructiveConfirmationCapability": ""
  },
  "tor:discover": {
    "operation": "tor:discover",
    "requiredLocalAuthentication": true,
    "requiredRecentUserGesture": false,
    "allowedNetworkModes": [
      "tor",
      "direct",
      "paused"
    ],
    "requiredVerifiedPeer": "none",
    "requiredScope": {
      "kind": "none",
      "fields": [],
      "allowPrimarySession": false
    },
    "requiredFileCapabilityRight": [],
    "maximumCallsPerMinute": 60,
    "maximumConcurrentOperations": 2,
    "recoveryModeRestriction": "allow-read-only",
    "compromiseModeAvailability": "unlocked-only",
    "destructiveConfirmationCapability": ""
  },
  "tor:install": {
    "operation": "tor:install",
    "requiredLocalAuthentication": true,
    "requiredRecentUserGesture": false,
    "allowedNetworkModes": [
      "tor",
      "direct",
      "paused"
    ],
    "requiredVerifiedPeer": "none",
    "requiredScope": {
      "kind": "none",
      "fields": [],
      "allowPrimarySession": false
    },
    "requiredFileCapabilityRight": [],
    "maximumCallsPerMinute": 60,
    "maximumConcurrentOperations": 2,
    "recoveryModeRestriction": "deny-read-only",
    "compromiseModeAvailability": "unlocked-only",
    "destructiveConfirmationCapability": ""
  },
  "tor:repair": {
    "operation": "tor:repair",
    "requiredLocalAuthentication": true,
    "requiredRecentUserGesture": false,
    "allowedNetworkModes": [
      "tor",
      "direct",
      "paused"
    ],
    "requiredVerifiedPeer": "none",
    "requiredScope": {
      "kind": "none",
      "fields": [],
      "allowPrimarySession": false
    },
    "requiredFileCapabilityRight": [],
    "maximumCallsPerMinute": 60,
    "maximumConcurrentOperations": 2,
    "recoveryModeRestriction": "deny-read-only",
    "compromiseModeAvailability": "unlocked-only",
    "destructiveConfirmationCapability": ""
  },
  "tor:startRuntime": {
    "operation": "tor:startRuntime",
    "requiredLocalAuthentication": true,
    "requiredRecentUserGesture": false,
    "allowedNetworkModes": [
      "tor",
      "direct",
      "paused"
    ],
    "requiredVerifiedPeer": "none",
    "requiredScope": {
      "kind": "none",
      "fields": [],
      "allowPrimarySession": false
    },
    "requiredFileCapabilityRight": [],
    "maximumCallsPerMinute": 60,
    "maximumConcurrentOperations": 2,
    "recoveryModeRestriction": "deny-read-only",
    "compromiseModeAvailability": "unlocked-only",
    "destructiveConfirmationCapability": ""
  },
  "tor:stopRuntime": {
    "operation": "tor:stopRuntime",
    "requiredLocalAuthentication": true,
    "requiredRecentUserGesture": false,
    "allowedNetworkModes": [
      "tor",
      "direct",
      "paused"
    ],
    "requiredVerifiedPeer": "none",
    "requiredScope": {
      "kind": "none",
      "fields": [],
      "allowPrimarySession": false
    },
    "requiredFileCapabilityRight": [],
    "maximumCallsPerMinute": 60,
    "maximumConcurrentOperations": 2,
    "recoveryModeRestriction": "deny-read-only",
    "compromiseModeAvailability": "unlocked-only",
    "destructiveConfirmationCapability": ""
  },
  "clipboard:write": {
    "operation": "clipboard:write",
    "requiredLocalAuthentication": false,
    "requiredRecentUserGesture": false,
    "allowedNetworkModes": [
      "tor",
      "direct",
      "paused"
    ],
    "requiredVerifiedPeer": "none",
    "requiredScope": {
      "kind": "none",
      "fields": [],
      "allowPrimarySession": false
    },
    "requiredFileCapabilityRight": [],
    "maximumCallsPerMinute": 240,
    "maximumConcurrentOperations": 2,
    "recoveryModeRestriction": "allow-read-only",
    "compromiseModeAvailability": "unlocked-only",
    "destructiveConfirmationCapability": ""
  },
  "clipboard:read": {
    "operation": "clipboard:read",
    "requiredLocalAuthentication": false,
    "requiredRecentUserGesture": false,
    "allowedNetworkModes": [
      "tor",
      "direct",
      "paused"
    ],
    "requiredVerifiedPeer": "none",
    "requiredScope": {
      "kind": "none",
      "fields": [],
      "allowPrimarySession": false
    },
    "requiredFileCapabilityRight": [],
    "maximumCallsPerMinute": 240,
    "maximumConcurrentOperations": 2,
    "recoveryModeRestriction": "allow-read-only",
    "compromiseModeAvailability": "unlocked-only",
    "destructiveConfirmationCapability": ""
  },
  "shell:openPath": {
    "operation": "shell:openPath",
    "requiredLocalAuthentication": true,
    "requiredRecentUserGesture": false,
    "allowedNetworkModes": [
      "tor",
      "direct",
      "paused"
    ],
    "requiredVerifiedPeer": "none",
    "requiredScope": {
      "kind": "none",
      "fields": [],
      "allowPrimarySession": false
    },
    "requiredFileCapabilityRight": [
      {
        "field": "target",
        "right": "open",
        "targetKind": "file",
        "maximumUses": 1
      }
    ],
    "maximumCallsPerMinute": 60,
    "maximumConcurrentOperations": 2,
    "recoveryModeRestriction": "deny-read-only",
    "compromiseModeAvailability": "unlocked-only",
    "destructiveConfirmationCapability": ""
  },
  "shell:showItem": {
    "operation": "shell:showItem",
    "requiredLocalAuthentication": true,
    "requiredRecentUserGesture": false,
    "allowedNetworkModes": [
      "tor",
      "direct",
      "paused"
    ],
    "requiredVerifiedPeer": "none",
    "requiredScope": {
      "kind": "none",
      "fields": [],
      "allowPrimarySession": false
    },
    "requiredFileCapabilityRight": [
      {
        "field": "target",
        "right": "reveal",
        "targetKind": "file",
        "maximumUses": 1
      }
    ],
    "maximumCallsPerMinute": 60,
    "maximumConcurrentOperations": 2,
    "recoveryModeRestriction": "deny-read-only",
    "compromiseModeAvailability": "unlocked-only",
    "destructiveConfirmationCapability": ""
  },
  "shell:openLocalUrl": {
    "operation": "shell:openLocalUrl",
    "requiredLocalAuthentication": true,
    "requiredRecentUserGesture": false,
    "allowedNetworkModes": [
      "tor",
      "direct",
      "paused"
    ],
    "requiredVerifiedPeer": "none",
    "requiredScope": {
      "kind": "none",
      "fields": [],
      "allowPrimarySession": false
    },
    "requiredFileCapabilityRight": [],
    "maximumCallsPerMinute": 60,
    "maximumConcurrentOperations": 2,
    "recoveryModeRestriction": "deny-read-only",
    "compromiseModeAvailability": "unlocked-only",
    "destructiveConfirmationCapability": ""
  },
  "window:minimize": {
    "operation": "window:minimize",
    "requiredLocalAuthentication": false,
    "requiredRecentUserGesture": false,
    "allowedNetworkModes": [
      "tor",
      "direct",
      "paused"
    ],
    "requiredVerifiedPeer": "none",
    "requiredScope": {
      "kind": "none",
      "fields": [],
      "allowPrimarySession": false
    },
    "requiredFileCapabilityRight": [],
    "maximumCallsPerMinute": 240,
    "maximumConcurrentOperations": 2,
    "recoveryModeRestriction": "allow-read-only",
    "compromiseModeAvailability": "always",
    "destructiveConfirmationCapability": ""
  },
  "window:maximize": {
    "operation": "window:maximize",
    "requiredLocalAuthentication": false,
    "requiredRecentUserGesture": false,
    "allowedNetworkModes": [
      "tor",
      "direct",
      "paused"
    ],
    "requiredVerifiedPeer": "none",
    "requiredScope": {
      "kind": "none",
      "fields": [],
      "allowPrimarySession": false
    },
    "requiredFileCapabilityRight": [],
    "maximumCallsPerMinute": 240,
    "maximumConcurrentOperations": 2,
    "recoveryModeRestriction": "allow-read-only",
    "compromiseModeAvailability": "always",
    "destructiveConfirmationCapability": ""
  },
  "window:close": {
    "operation": "window:close",
    "requiredLocalAuthentication": false,
    "requiredRecentUserGesture": false,
    "allowedNetworkModes": [
      "tor",
      "direct",
      "paused"
    ],
    "requiredVerifiedPeer": "none",
    "requiredScope": {
      "kind": "none",
      "fields": [],
      "allowPrimarySession": false
    },
    "requiredFileCapabilityRight": [],
    "maximumCallsPerMinute": 240,
    "maximumConcurrentOperations": 2,
    "recoveryModeRestriction": "allow-read-only",
    "compromiseModeAvailability": "always",
    "destructiveConfirmationCapability": ""
  },
  "native:getState": {
    "operation": "native:getState",
    "requiredLocalAuthentication": true,
    "requiredRecentUserGesture": false,
    "allowedNetworkModes": [
      "tor",
      "direct",
      "paused"
    ],
    "requiredVerifiedPeer": "none",
    "requiredScope": {
      "kind": "none",
      "fields": [],
      "allowPrimarySession": false
    },
    "requiredFileCapabilityRight": [],
    "maximumCallsPerMinute": 60,
    "maximumConcurrentOperations": 2,
    "recoveryModeRestriction": "deny-read-only",
    "compromiseModeAvailability": "unlocked-only",
    "destructiveConfirmationCapability": ""
  },
  "native:saveSettings": {
    "operation": "native:saveSettings",
    "requiredLocalAuthentication": true,
    "requiredRecentUserGesture": false,
    "allowedNetworkModes": [
      "tor",
      "direct",
      "paused"
    ],
    "requiredVerifiedPeer": "none",
    "requiredScope": {
      "kind": "none",
      "fields": [],
      "allowPrimarySession": false
    },
    "requiredFileCapabilityRight": [
      {
        "field": "receiveDirectory",
        "right": "read",
        "targetKind": "directory",
        "maximumUses": 64
      }
    ],
    "maximumCallsPerMinute": 60,
    "maximumConcurrentOperations": 2,
    "recoveryModeRestriction": "deny-read-only",
    "compromiseModeAvailability": "unlocked-only",
    "destructiveConfirmationCapability": ""
  },
  "native:createOffer": {
    "operation": "native:createOffer",
    "requiredLocalAuthentication": true,
    "requiredRecentUserGesture": false,
    "allowedNetworkModes": [
      "direct"
    ],
    "requiredVerifiedPeer": "none",
    "requiredScope": {
      "kind": "conversation",
      "fields": [
        "nativeSessionId",
        "securityContext.contactId",
        "securityContext.fingerprint"
      ],
      "allowPrimarySession": true
    },
    "requiredFileCapabilityRight": [],
    "maximumCallsPerMinute": 60,
    "maximumConcurrentOperations": 2,
    "recoveryModeRestriction": "deny-read-only",
    "compromiseModeAvailability": "unlocked-only",
    "destructiveConfirmationCapability": ""
  },
  "native:createOnionOffer": {
    "operation": "native:createOnionOffer",
    "requiredLocalAuthentication": true,
    "requiredRecentUserGesture": false,
    "allowedNetworkModes": [
      "tor",
      "direct"
    ],
    "requiredVerifiedPeer": "none",
    "requiredScope": {
      "kind": "conversation",
      "fields": [
        "nativeSessionId",
        "securityContext.contactId",
        "securityContext.fingerprint"
      ],
      "allowPrimarySession": true
    },
    "requiredFileCapabilityRight": [],
    "maximumCallsPerMinute": 60,
    "maximumConcurrentOperations": 2,
    "recoveryModeRestriction": "deny-read-only",
    "compromiseModeAvailability": "unlocked-only",
    "destructiveConfirmationCapability": ""
  },
  "native:joinOnion": {
    "operation": "native:joinOnion",
    "requiredLocalAuthentication": true,
    "requiredRecentUserGesture": false,
    "allowedNetworkModes": [
      "tor",
      "direct"
    ],
    "requiredVerifiedPeer": "none",
    "requiredScope": {
      "kind": "conversation",
      "fields": [
        "nativeSessionId",
        "securityContext.contactId",
        "securityContext.fingerprint"
      ],
      "allowPrimarySession": true
    },
    "requiredFileCapabilityRight": [],
    "maximumCallsPerMinute": 60,
    "maximumConcurrentOperations": 2,
    "recoveryModeRestriction": "deny-read-only",
    "compromiseModeAvailability": "unlocked-only",
    "destructiveConfirmationCapability": ""
  },
  "native:createAnswer": {
    "operation": "native:createAnswer",
    "requiredLocalAuthentication": true,
    "requiredRecentUserGesture": false,
    "allowedNetworkModes": [
      "direct"
    ],
    "requiredVerifiedPeer": "none",
    "requiredScope": {
      "kind": "conversation",
      "fields": [
        "nativeSessionId",
        "securityContext.contactId",
        "securityContext.fingerprint"
      ],
      "allowPrimarySession": true
    },
    "requiredFileCapabilityRight": [],
    "maximumCallsPerMinute": 60,
    "maximumConcurrentOperations": 2,
    "recoveryModeRestriction": "deny-read-only",
    "compromiseModeAvailability": "unlocked-only",
    "destructiveConfirmationCapability": ""
  },
  "native:applyAnswer": {
    "operation": "native:applyAnswer",
    "requiredLocalAuthentication": true,
    "requiredRecentUserGesture": false,
    "allowedNetworkModes": [
      "direct"
    ],
    "requiredVerifiedPeer": "none",
    "requiredScope": {
      "kind": "conversation",
      "fields": [
        "nativeSessionId",
        "securityContext.contactId",
        "securityContext.fingerprint"
      ],
      "allowPrimarySession": true
    },
    "requiredFileCapabilityRight": [],
    "maximumCallsPerMinute": 60,
    "maximumConcurrentOperations": 2,
    "recoveryModeRestriction": "deny-read-only",
    "compromiseModeAvailability": "unlocked-only",
    "destructiveConfirmationCapability": ""
  },
  "native:disconnect": {
    "operation": "native:disconnect",
    "requiredLocalAuthentication": false,
    "requiredRecentUserGesture": false,
    "allowedNetworkModes": [
      "tor",
      "direct",
      "paused"
    ],
    "requiredVerifiedPeer": "none",
    "requiredScope": {
      "kind": "conversation",
      "fields": [
        "nativeSessionId",
        "securityContext.contactId",
        "securityContext.fingerprint"
      ],
      "allowPrimarySession": true
    },
    "requiredFileCapabilityRight": [],
    "maximumCallsPerMinute": 60,
    "maximumConcurrentOperations": 2,
    "recoveryModeRestriction": "deny-read-only",
    "compromiseModeAvailability": "always",
    "destructiveConfirmationCapability": ""
  },
  "native:panicWipe": {
    "operation": "native:panicWipe",
    "requiredLocalAuthentication": true,
    "requiredRecentUserGesture": true,
    "allowedNetworkModes": [
      "tor",
      "direct",
      "paused"
    ],
    "requiredVerifiedPeer": "none",
    "requiredScope": {
      "kind": "none",
      "fields": [],
      "allowPrimarySession": false
    },
    "requiredFileCapabilityRight": [],
    "maximumCallsPerMinute": 3,
    "maximumConcurrentOperations": 1,
    "recoveryModeRestriction": "deny-read-only",
    "compromiseModeAvailability": "always",
    "destructiveConfirmationCapability": "vault-destroy"
  },
  "native:verifySafety": {
    "operation": "native:verifySafety",
    "requiredLocalAuthentication": true,
    "requiredRecentUserGesture": false,
    "allowedNetworkModes": [
      "tor",
      "direct",
      "paused"
    ],
    "requiredVerifiedPeer": "none",
    "requiredScope": {
      "kind": "conversation",
      "fields": [
        "nativeSessionId",
        "securityContext.contactId",
        "securityContext.fingerprint"
      ],
      "allowPrimarySession": true
    },
    "requiredFileCapabilityRight": [],
    "maximumCallsPerMinute": 60,
    "maximumConcurrentOperations": 2,
    "recoveryModeRestriction": "deny-read-only",
    "compromiseModeAvailability": "unlocked-only",
    "destructiveConfirmationCapability": ""
  },
  "native:getMediaKeys": {
    "operation": "native:getMediaKeys",
    "requiredLocalAuthentication": true,
    "requiredRecentUserGesture": false,
    "allowedNetworkModes": [
      "tor",
      "direct",
      "paused"
    ],
    "requiredVerifiedPeer": "session",
    "requiredScope": {
      "kind": "conversation",
      "fields": [
        "nativeSessionId",
        "securityContext.contactId",
        "securityContext.fingerprint"
      ],
      "allowPrimarySession": true
    },
    "requiredFileCapabilityRight": [],
    "maximumCallsPerMinute": 60,
    "maximumConcurrentOperations": 2,
    "recoveryModeRestriction": "deny-read-only",
    "compromiseModeAvailability": "unlocked-only",
    "destructiveConfirmationCapability": ""
  },
  "native:sendChat": {
    "operation": "native:sendChat",
    "requiredLocalAuthentication": true,
    "requiredRecentUserGesture": false,
    "allowedNetworkModes": [
      "tor",
      "direct"
    ],
    "requiredVerifiedPeer": "none",
    "requiredScope": {
      "kind": "conversation",
      "fields": [
        "nativeSessionId",
        "securityContext.contactId",
        "securityContext.fingerprint"
      ],
      "allowPrimarySession": true
    },
    "requiredFileCapabilityRight": [],
    "maximumCallsPerMinute": 600,
    "maximumConcurrentOperations": 2,
    "recoveryModeRestriction": "deny-read-only",
    "compromiseModeAvailability": "unlocked-only",
    "destructiveConfirmationCapability": ""
  },
  "native:editMessage": {
    "operation": "native:editMessage",
    "requiredLocalAuthentication": true,
    "requiredRecentUserGesture": false,
    "allowedNetworkModes": [
      "tor",
      "direct"
    ],
    "requiredVerifiedPeer": "none",
    "requiredScope": {
      "kind": "conversation",
      "fields": [
        "nativeSessionId",
        "securityContext.contactId",
        "securityContext.fingerprint"
      ],
      "allowPrimarySession": true
    },
    "requiredFileCapabilityRight": [],
    "maximumCallsPerMinute": 60,
    "maximumConcurrentOperations": 2,
    "recoveryModeRestriction": "deny-read-only",
    "compromiseModeAvailability": "unlocked-only",
    "destructiveConfirmationCapability": ""
  },
  "native:reactMessage": {
    "operation": "native:reactMessage",
    "requiredLocalAuthentication": true,
    "requiredRecentUserGesture": false,
    "allowedNetworkModes": [
      "tor",
      "direct"
    ],
    "requiredVerifiedPeer": "none",
    "requiredScope": {
      "kind": "conversation",
      "fields": [
        "nativeSessionId",
        "securityContext.contactId",
        "securityContext.fingerprint"
      ],
      "allowPrimarySession": true
    },
    "requiredFileCapabilityRight": [],
    "maximumCallsPerMinute": 60,
    "maximumConcurrentOperations": 2,
    "recoveryModeRestriction": "deny-read-only",
    "compromiseModeAvailability": "unlocked-only",
    "destructiveConfirmationCapability": ""
  },
  "native:typing": {
    "operation": "native:typing",
    "requiredLocalAuthentication": true,
    "requiredRecentUserGesture": false,
    "allowedNetworkModes": [
      "tor",
      "direct"
    ],
    "requiredVerifiedPeer": "none",
    "requiredScope": {
      "kind": "conversation",
      "fields": [
        "nativeSessionId",
        "securityContext.contactId",
        "securityContext.fingerprint"
      ],
      "allowPrimarySession": true
    },
    "requiredFileCapabilityRight": [],
    "maximumCallsPerMinute": 6000,
    "maximumConcurrentOperations": 2,
    "recoveryModeRestriction": "deny-read-only",
    "compromiseModeAvailability": "unlocked-only",
    "destructiveConfirmationCapability": ""
  },
  "native:markRead": {
    "operation": "native:markRead",
    "requiredLocalAuthentication": true,
    "requiredRecentUserGesture": false,
    "allowedNetworkModes": [
      "tor",
      "direct"
    ],
    "requiredVerifiedPeer": "none",
    "requiredScope": {
      "kind": "conversation",
      "fields": [
        "nativeSessionId",
        "securityContext.contactId",
        "securityContext.fingerprint"
      ],
      "allowPrimarySession": true
    },
    "requiredFileCapabilityRight": [],
    "maximumCallsPerMinute": 60,
    "maximumConcurrentOperations": 2,
    "recoveryModeRestriction": "deny-read-only",
    "compromiseModeAvailability": "unlocked-only",
    "destructiveConfirmationCapability": ""
  },
  "native:sendCollaborationEvent": {
    "operation": "native:sendCollaborationEvent",
    "requiredLocalAuthentication": true,
    "requiredRecentUserGesture": false,
    "allowedNetworkModes": [
      "tor",
      "direct"
    ],
    "requiredVerifiedPeer": "none",
    "requiredScope": {
      "kind": "conversation",
      "fields": [
        "nativeSessionId",
        "securityContext.contactId",
        "securityContext.fingerprint"
      ],
      "allowPrimarySession": true
    },
    "requiredFileCapabilityRight": [],
    "maximumCallsPerMinute": 600,
    "maximumConcurrentOperations": 2,
    "recoveryModeRestriction": "deny-read-only",
    "compromiseModeAvailability": "unlocked-only",
    "destructiveConfirmationCapability": ""
  },
  "native:sendFile": {
    "operation": "native:sendFile",
    "requiredLocalAuthentication": true,
    "requiredRecentUserGesture": false,
    "allowedNetworkModes": [
      "tor",
      "direct"
    ],
    "requiredVerifiedPeer": "none",
    "requiredScope": {
      "kind": "conversation",
      "fields": [
        "nativeSessionId",
        "securityContext.contactId",
        "securityContext.fingerprint"
      ],
      "allowPrimarySession": true
    },
    "requiredFileCapabilityRight": [
      {
        "field": "path",
        "right": "read",
        "targetKind": "file",
        "maximumUses": 1
      }
    ],
    "maximumCallsPerMinute": 600,
    "maximumConcurrentOperations": 2,
    "recoveryModeRestriction": "deny-read-only",
    "compromiseModeAvailability": "unlocked-only",
    "destructiveConfirmationCapability": ""
  },
  "native:acceptIncoming": {
    "operation": "native:acceptIncoming",
    "requiredLocalAuthentication": true,
    "requiredRecentUserGesture": false,
    "allowedNetworkModes": [
      "tor",
      "direct"
    ],
    "requiredVerifiedPeer": "none",
    "requiredScope": {
      "kind": "conversation",
      "fields": [
        "nativeSessionId",
        "securityContext.contactId",
        "securityContext.fingerprint"
      ],
      "allowPrimarySession": true
    },
    "requiredFileCapabilityRight": [
      {
        "field": "path",
        "right": "write",
        "targetKind": "file",
        "maximumUses": 1
      },
      {
        "field": "outputHandle",
        "right": "write",
        "targetKind": "file",
        "maximumUses": 1
      }
    ],
    "maximumCallsPerMinute": 60,
    "maximumConcurrentOperations": 2,
    "recoveryModeRestriction": "deny-read-only",
    "compromiseModeAvailability": "unlocked-only",
    "destructiveConfirmationCapability": ""
  },
  "native:rejectIncoming": {
    "operation": "native:rejectIncoming",
    "requiredLocalAuthentication": true,
    "requiredRecentUserGesture": false,
    "allowedNetworkModes": [
      "tor",
      "direct"
    ],
    "requiredVerifiedPeer": "none",
    "requiredScope": {
      "kind": "conversation",
      "fields": [
        "nativeSessionId",
        "securityContext.contactId",
        "securityContext.fingerprint"
      ],
      "allowPrimarySession": true
    },
    "requiredFileCapabilityRight": [],
    "maximumCallsPerMinute": 60,
    "maximumConcurrentOperations": 2,
    "recoveryModeRestriction": "deny-read-only",
    "compromiseModeAvailability": "unlocked-only",
    "destructiveConfirmationCapability": ""
  },
  "native:setTransferPaused": {
    "operation": "native:setTransferPaused",
    "requiredLocalAuthentication": true,
    "requiredRecentUserGesture": false,
    "allowedNetworkModes": [
      "tor",
      "direct"
    ],
    "requiredVerifiedPeer": "none",
    "requiredScope": {
      "kind": "conversation",
      "fields": [
        "nativeSessionId",
        "securityContext.contactId",
        "securityContext.fingerprint"
      ],
      "allowPrimarySession": true
    },
    "requiredFileCapabilityRight": [],
    "maximumCallsPerMinute": 60,
    "maximumConcurrentOperations": 8,
    "recoveryModeRestriction": "deny-read-only",
    "compromiseModeAvailability": "unlocked-only",
    "destructiveConfirmationCapability": ""
  },
  "native:sendMediaSignal": {
    "operation": "native:sendMediaSignal",
    "requiredLocalAuthentication": true,
    "requiredRecentUserGesture": false,
    "allowedNetworkModes": [
      "tor",
      "direct"
    ],
    "requiredVerifiedPeer": "none",
    "requiredScope": {
      "kind": "conversation",
      "fields": [
        "nativeSessionId",
        "securityContext.contactId",
        "securityContext.fingerprint"
      ],
      "allowPrimarySession": true
    },
    "requiredFileCapabilityRight": [],
    "maximumCallsPerMinute": 6000,
    "maximumConcurrentOperations": 2,
    "recoveryModeRestriction": "deny-read-only",
    "compromiseModeAvailability": "unlocked-only",
    "destructiveConfirmationCapability": ""
  },
  "native:sendOnionMediaChunk": {
    "operation": "native:sendOnionMediaChunk",
    "requiredLocalAuthentication": true,
    "requiredRecentUserGesture": false,
    "allowedNetworkModes": [
      "tor",
      "direct"
    ],
    "requiredVerifiedPeer": "none",
    "requiredScope": {
      "kind": "conversation",
      "fields": [
        "nativeSessionId",
        "securityContext.contactId",
        "securityContext.fingerprint"
      ],
      "allowPrimarySession": true
    },
    "requiredFileCapabilityRight": [],
    "maximumCallsPerMinute": 6000,
    "maximumConcurrentOperations": 32,
    "recoveryModeRestriction": "deny-read-only",
    "compromiseModeAvailability": "unlocked-only",
    "destructiveConfirmationCapability": ""
  },
  "native:setCallActive": {
    "operation": "native:setCallActive",
    "requiredLocalAuthentication": true,
    "requiredRecentUserGesture": false,
    "allowedNetworkModes": [
      "tor",
      "direct"
    ],
    "requiredVerifiedPeer": "none",
    "requiredScope": {
      "kind": "conversation",
      "fields": [
        "nativeSessionId",
        "securityContext.contactId",
        "securityContext.fingerprint"
      ],
      "allowPrimarySession": true
    },
    "requiredFileCapabilityRight": [],
    "maximumCallsPerMinute": 60,
    "maximumConcurrentOperations": 2,
    "recoveryModeRestriction": "deny-read-only",
    "compromiseModeAvailability": "unlocked-only",
    "destructiveConfirmationCapability": ""
  },
  "native:shareLocalPort": {
    "operation": "native:shareLocalPort",
    "requiredLocalAuthentication": true,
    "requiredRecentUserGesture": false,
    "allowedNetworkModes": [
      "tor",
      "direct"
    ],
    "requiredVerifiedPeer": "session",
    "requiredScope": {
      "kind": "conversation",
      "fields": [
        "nativeSessionId",
        "securityContext.contactId",
        "securityContext.fingerprint"
      ],
      "allowPrimarySession": true
    },
    "requiredFileCapabilityRight": [],
    "maximumCallsPerMinute": 60,
    "maximumConcurrentOperations": 2,
    "recoveryModeRestriction": "deny-read-only",
    "compromiseModeAvailability": "unlocked-only",
    "destructiveConfirmationCapability": ""
  },
  "native:acceptLocalLink": {
    "operation": "native:acceptLocalLink",
    "requiredLocalAuthentication": true,
    "requiredRecentUserGesture": false,
    "allowedNetworkModes": [
      "tor",
      "direct"
    ],
    "requiredVerifiedPeer": "session",
    "requiredScope": {
      "kind": "conversation",
      "fields": [
        "nativeSessionId",
        "securityContext.contactId",
        "securityContext.fingerprint"
      ],
      "allowPrimarySession": true
    },
    "requiredFileCapabilityRight": [],
    "maximumCallsPerMinute": 60,
    "maximumConcurrentOperations": 2,
    "recoveryModeRestriction": "deny-read-only",
    "compromiseModeAvailability": "unlocked-only",
    "destructiveConfirmationCapability": ""
  },
  "native:rejectLocalLink": {
    "operation": "native:rejectLocalLink",
    "requiredLocalAuthentication": true,
    "requiredRecentUserGesture": false,
    "allowedNetworkModes": [
      "tor",
      "direct"
    ],
    "requiredVerifiedPeer": "none",
    "requiredScope": {
      "kind": "conversation",
      "fields": [
        "nativeSessionId",
        "securityContext.contactId",
        "securityContext.fingerprint"
      ],
      "allowPrimarySession": true
    },
    "requiredFileCapabilityRight": [],
    "maximumCallsPerMinute": 60,
    "maximumConcurrentOperations": 2,
    "recoveryModeRestriction": "deny-read-only",
    "compromiseModeAvailability": "unlocked-only",
    "destructiveConfirmationCapability": ""
  },
  "native:revokeLocalLink": {
    "operation": "native:revokeLocalLink",
    "requiredLocalAuthentication": true,
    "requiredRecentUserGesture": false,
    "allowedNetworkModes": [
      "tor",
      "direct"
    ],
    "requiredVerifiedPeer": "none",
    "requiredScope": {
      "kind": "conversation",
      "fields": [
        "nativeSessionId",
        "securityContext.contactId",
        "securityContext.fingerprint"
      ],
      "allowPrimarySession": true
    },
    "requiredFileCapabilityRight": [],
    "maximumCallsPerMinute": 60,
    "maximumConcurrentOperations": 2,
    "recoveryModeRestriction": "deny-read-only",
    "compromiseModeAvailability": "unlocked-only",
    "destructiveConfirmationCapability": ""
  },
  "native:approveLocalLinkConnection": {
    "operation": "native:approveLocalLinkConnection",
    "requiredLocalAuthentication": true,
    "requiredRecentUserGesture": false,
    "allowedNetworkModes": [
      "tor",
      "direct"
    ],
    "requiredVerifiedPeer": "session",
    "requiredScope": {
      "kind": "conversation",
      "fields": [
        "nativeSessionId",
        "securityContext.contactId",
        "securityContext.fingerprint"
      ],
      "allowPrimarySession": true
    },
    "requiredFileCapabilityRight": [],
    "maximumCallsPerMinute": 60,
    "maximumConcurrentOperations": 2,
    "recoveryModeRestriction": "deny-read-only",
    "compromiseModeAvailability": "unlocked-only",
    "destructiveConfirmationCapability": ""
  },
  "native:denyLocalLinkConnection": {
    "operation": "native:denyLocalLinkConnection",
    "requiredLocalAuthentication": true,
    "requiredRecentUserGesture": false,
    "allowedNetworkModes": [
      "tor",
      "direct"
    ],
    "requiredVerifiedPeer": "none",
    "requiredScope": {
      "kind": "conversation",
      "fields": [
        "nativeSessionId",
        "securityContext.contactId",
        "securityContext.fingerprint"
      ],
      "allowPrimarySession": true
    },
    "requiredFileCapabilityRight": [],
    "maximumCallsPerMinute": 60,
    "maximumConcurrentOperations": 2,
    "recoveryModeRestriction": "deny-read-only",
    "compromiseModeAvailability": "unlocked-only",
    "destructiveConfirmationCapability": ""
  },
  "native:trustCurrentPeer": {
    "operation": "native:trustCurrentPeer",
    "requiredLocalAuthentication": true,
    "requiredRecentUserGesture": false,
    "allowedNetworkModes": [
      "tor",
      "direct"
    ],
    "requiredVerifiedPeer": "none",
    "requiredScope": {
      "kind": "conversation",
      "fields": [
        "nativeSessionId",
        "securityContext.contactId",
        "securityContext.fingerprint"
      ],
      "allowPrimarySession": true
    },
    "requiredFileCapabilityRight": [],
    "maximumCallsPerMinute": 60,
    "maximumConcurrentOperations": 2,
    "recoveryModeRestriction": "deny-read-only",
    "compromiseModeAvailability": "unlocked-only",
    "destructiveConfirmationCapability": ""
  },
  "native:removeTrustedPeer": {
    "operation": "native:removeTrustedPeer",
    "requiredLocalAuthentication": true,
    "requiredRecentUserGesture": true,
    "allowedNetworkModes": [
      "tor",
      "direct"
    ],
    "requiredVerifiedPeer": "none",
    "requiredScope": {
      "kind": "conversation",
      "fields": [
        "nativeSessionId",
        "securityContext.contactId",
        "securityContext.fingerprint"
      ],
      "allowPrimarySession": true
    },
    "requiredFileCapabilityRight": [],
    "maximumCallsPerMinute": 3,
    "maximumConcurrentOperations": 1,
    "recoveryModeRestriction": "deny-read-only",
    "compromiseModeAvailability": "unlocked-only",
    "destructiveConfirmationCapability": "trusted-peer-remove"
  },
  "native:regenerateDeviceIdentity": {
    "operation": "native:regenerateDeviceIdentity",
    "requiredLocalAuthentication": true,
    "requiredRecentUserGesture": true,
    "allowedNetworkModes": [
      "tor",
      "direct"
    ],
    "requiredVerifiedPeer": "none",
    "requiredScope": {
      "kind": "none",
      "fields": [],
      "allowPrimarySession": false
    },
    "requiredFileCapabilityRight": [],
    "maximumCallsPerMinute": 3,
    "maximumConcurrentOperations": 1,
    "recoveryModeRestriction": "deny-read-only",
    "compromiseModeAvailability": "unlocked-only",
    "destructiveConfirmationCapability": "identity-regenerate"
  },
  "native:proposeKeyRotation": {
    "operation": "native:proposeKeyRotation",
    "requiredLocalAuthentication": true,
    "requiredRecentUserGesture": false,
    "allowedNetworkModes": [
      "tor",
      "direct"
    ],
    "requiredVerifiedPeer": "session",
    "requiredScope": {
      "kind": "conversation",
      "fields": [
        "nativeSessionId",
        "securityContext.contactId",
        "securityContext.fingerprint"
      ],
      "allowPrimarySession": true
    },
    "requiredFileCapabilityRight": [],
    "maximumCallsPerMinute": 60,
    "maximumConcurrentOperations": 2,
    "recoveryModeRestriction": "deny-read-only",
    "compromiseModeAvailability": "unlocked-only",
    "destructiveConfirmationCapability": ""
  },
  "native:voteKeyRotation": {
    "operation": "native:voteKeyRotation",
    "requiredLocalAuthentication": true,
    "requiredRecentUserGesture": false,
    "allowedNetworkModes": [
      "tor",
      "direct"
    ],
    "requiredVerifiedPeer": "session",
    "requiredScope": {
      "kind": "conversation",
      "fields": [
        "nativeSessionId",
        "securityContext.contactId",
        "securityContext.fingerprint"
      ],
      "allowPrimarySession": true
    },
    "requiredFileCapabilityRight": [],
    "maximumCallsPerMinute": 60,
    "maximumConcurrentOperations": 2,
    "recoveryModeRestriction": "deny-read-only",
    "compromiseModeAvailability": "unlocked-only",
    "destructiveConfirmationCapability": ""
  },
  "native:connectionTest": {
    "operation": "native:connectionTest",
    "requiredLocalAuthentication": true,
    "requiredRecentUserGesture": false,
    "allowedNetworkModes": [
      "tor",
      "direct"
    ],
    "requiredVerifiedPeer": "none",
    "requiredScope": {
      "kind": "conversation",
      "fields": [
        "nativeSessionId",
        "securityContext.contactId",
        "securityContext.fingerprint"
      ],
      "allowPrimarySession": true
    },
    "requiredFileCapabilityRight": [],
    "maximumCallsPerMinute": 60,
    "maximumConcurrentOperations": 2,
    "recoveryModeRestriction": "deny-read-only",
    "compromiseModeAvailability": "unlocked-only",
    "destructiveConfirmationCapability": ""
  },
  "native:getDiagnostics": {
    "operation": "native:getDiagnostics",
    "requiredLocalAuthentication": true,
    "requiredRecentUserGesture": false,
    "allowedNetworkModes": [
      "tor",
      "direct",
      "paused"
    ],
    "requiredVerifiedPeer": "none",
    "requiredScope": {
      "kind": "none",
      "fields": [],
      "allowPrimarySession": false
    },
    "requiredFileCapabilityRight": [],
    "maximumCallsPerMinute": 60,
    "maximumConcurrentOperations": 2,
    "recoveryModeRestriction": "deny-read-only",
    "compromiseModeAvailability": "unlocked-only",
    "destructiveConfirmationCapability": ""
  },
  "native:shutdown": {
    "operation": "native:shutdown",
    "requiredLocalAuthentication": false,
    "requiredRecentUserGesture": false,
    "allowedNetworkModes": [
      "tor",
      "direct",
      "paused"
    ],
    "requiredVerifiedPeer": "none",
    "requiredScope": {
      "kind": "none",
      "fields": [],
      "allowPrimarySession": false
    },
    "requiredFileCapabilityRight": [],
    "maximumCallsPerMinute": 60,
    "maximumConcurrentOperations": 2,
    "recoveryModeRestriction": "deny-read-only",
    "compromiseModeAvailability": "always",
    "destructiveConfirmationCapability": ""
  }
})

const PRELOAD_BASE64_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/'
function preloadBytesToBase64(value) {
  const bytes = value instanceof Uint8Array ? value : new Uint8Array(value)
  let output = ''
  for (let index = 0; index < bytes.length; index += 3) {
    const first = bytes[index]
    const second = index + 1 < bytes.length ? bytes[index + 1] : 0
    const third = index + 2 < bytes.length ? bytes[index + 2] : 0
    const packed = (first << 16) | (second << 8) | third
    output += PRELOAD_BASE64_ALPHABET[(packed >>> 18) & 63]
    output += PRELOAD_BASE64_ALPHABET[(packed >>> 12) & 63]
    output += index + 1 < bytes.length ? PRELOAD_BASE64_ALPHABET[(packed >>> 6) & 63] : '='
    output += index + 2 < bytes.length ? PRELOAD_BASE64_ALPHABET[packed & 63] : '='
  }
  return output
}
function preloadBase64url(value) {
  return preloadBytesToBase64(value).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '')
}

function createPreloadBindings({ ipcRenderer, webUtils, trustedEventTarget = globalThis }) {
  const currentCryptoProvider = () => trustedEventTarget?.crypto || globalThis.crypto
  const randomValue = (cryptoProvider, length) => {
    const value = new Uint8Array(length)
    cryptoProvider.getRandomValues(value)
    return value
  }
  const hex = value => Array.from(value, byte => byte.toString(16).padStart(2, '0')).join('')
  const base64url = preloadBase64url
  let presenceSessionPromise = null
  let latestGestureProof = Promise.resolve()
  const ensurePresenceSession = async () => {
    if (presenceSessionPromise) return await presenceSessionPromise
    presenceSessionPromise = (async () => {
      const cryptoProvider = currentCryptoProvider()
      if (!cryptoProvider?.getRandomValues || !cryptoProvider?.subtle) throw new Error('Web Crypto is required for trusted user-presence proofs')
      const presenceSessionId = hex(randomValue(cryptoProvider, 16))
      const presenceSecretBytes = randomValue(cryptoProvider, 32)
      const presenceSecret = base64url(presenceSecretBytes)
      const presenceKey = await cryptoProvider.subtle.importKey('raw', presenceSecretBytes, { name: 'HMAC', hash: 'SHA-256' }, false, ['sign'])
      presenceSecretBytes.fill(0)
      const state = { cryptoProvider, presenceSessionId, presenceKey, gestureSequence: 0 }
      ipcRenderer.send('gpq:presence:register:v1', { sessionId: presenceSessionId, secret: presenceSecret })
      return state
    })().catch(error => {
      presenceSessionPromise = null
      throw error
    })
    return await presenceSessionPromise
  }
  const recordTrustedGesture = event => {
    if (!event || event.isTrusted !== true) return
    latestGestureProof = latestGestureProof.then(async () => {
      const state = await ensurePresenceSession()
      const sequence = ++state.gestureSequence
      const timestamp = Date.now()
      const nonce = hex(randomValue(state.cryptoProvider, 16))
      const message = new TextEncoder().encode([state.presenceSessionId, sequence, timestamp, nonce].join('\0'))
      const mac = base64url(new Uint8Array(await state.cryptoProvider.subtle.sign('HMAC', state.presenceKey, message)))
      message.fill(0)
      ipcRenderer.send('gpq:presence:gesture:v1', { sessionId: state.presenceSessionId, sequence, timestamp, nonce, mac })
    }).catch(() => {})
  }
  if (trustedEventTarget && typeof trustedEventTarget.addEventListener === 'function') {
    for (const name of ['pointerdown', 'keydown', 'touchstart']) trustedEventTarget.addEventListener(name, recordTrustedGesture, { capture: true, passive: true })
  }
  // Presence crypto is best-effort at preload startup. The bridge must still be
  // exposed when Web Crypto is unavailable, while presence-protected operations
  // continue to fail closed until a trusted proof can be created.
  void ensurePresenceSession().catch(() => {})
  let contactWriteTail = Promise.resolve()
  let pendingContactWrites = 0
  const invoke = async (channel, request) => {
    const serializedRequest = codec.encodePayload(request)
    if (channel === 'contacts:save') {
      if (pendingContactWrites >= 32) throw new Error('Too many pending contact updates')
      pendingContactWrites++
      const operation = contactWriteTail.then(() => dispatch(channel, serializedRequest))
      contactWriteTail = operation.catch(() => {})
      try { return await operation } finally { pendingContactWrites-- }
    }
    return dispatch(channel, serializedRequest)
  }
  const dispatch = async (channel, serializedRequest) => {
    const policy = AUTHORIZATION_POLICIES[channel]
    const authorizationContext = {}
    if (policy?.requiredRecentUserGesture || policy?.destructiveConfirmationCapability) {
      await ensurePresenceSession()
      await latestGestureProof
      authorizationContext.presenceCapability = await ipcRenderer.invoke('gpq:presence:mint:v1', channel)
    }
    const serializedResponse = await ipcRenderer.invoke('gpq:invoke:v1', channel, serializedRequest, authorizationContext)
    return codec.decodePayload(serializedResponse)
  }
  const bindings = {
  ready: () => invoke("system:rendererReady", {}),
  updateInfo: () => invoke("system:updateInfo", {}),
  checkForStartupUpdate: () => invoke("system:updateStartupCheck", {}),
  checkForUpdates: () => invoke("system:updateCheck", {}),
  installUpdate: () => invoke("system:updateInstall", {}),
  createNativeSession: (value = {}) => invoke("backend:sessionCreate", value || {}),
  closeNativeSession: (nativeSessionId) => invoke("backend:sessionClose", { nativeSessionId }),
  listNativeSessions: () => invoke("backend:sessionList", {}),
  restartBackend: () => invoke("backend:restart", {}),
  diagnosticsSummary: () => invoke("diagnostics:summary", {}),
  exportDiagnostics: () => invoke("diagnostics:export", {}),
  selectRecoveryKit: () => invoke("recovery:select", {}),
  exportRecoveryKit: (value) => invoke("recovery:export", value || {}),
  verifyRecoveryKit: (value) => invoke("recovery:verify", value || {}),
  importRecoveryKit: (value = {}) => invoke("recovery:import", value || {}),
  saveRecoveryCodes: (value) => invoke("recovery:saveCodes", value || {}),
  selectFile: () => invoke("dialog:selectFile", {}),
  selectImage: () => invoke("dialog:selectImage", {}),
  selectFolder: (initialPath) => invoke("dialog:selectFolder", { initialPath }),
  inspectFile: (path) => invoke("file:inspect", { path }),
  createFileChild: (directory, name) => invoke("file:createChild", { directory, name }),
  exportFileCopy: (source, destination, name) => invoke("file:exportCopy", { source, destination, name }),
  loadTransferQueue: () => invoke("transfer-queue:load", {}),
  saveTransferQueue: (value) => invoke("transfer-queue:save", { value }),
  defenderStatus: () => invoke("defender:status", {}),
  defenderScan: (path) => invoke("defender:scan", { path }),
  sanitizeImage: (path) => invoke("image:sanitize", { path }),
  loadSafeImage: (path) => invoke("image:loadSafe", { path }),
  saveVoiceClip: (data, mime, durationMs) => invoke("voice:saveClip", { data, mime, durationMs }),
  loadVoiceClip: (path) => invoke("voice:loadClip", { path }),
  getAccelerationInfo: () => invoke("media:getAccelerationInfo", {}),
  getDesktopSources: () => invoke("media:getDesktopSources", {}),
  loadUiPreferences: () => invoke("ui-preferences:load", {}),
  saveUiPreferences: (value = {}) => invoke("ui-preferences:save", value || {}),
  setNetworkMode: (mode) => invoke("network:setMode", { mode }),
  acknowledgeNetworkQuiescence: (token) => invoke("network:quiesced", { token }),
  getNetworkMode: () => invoke("network:getMode", {}),
  getNetworkPrivacyState: () => invoke("networkPrivacy:state", {}),
  refreshNetworkPrivacy: () => invoke("networkPrivacy:refresh", {}),
  runNetworkLeakTest: () => invoke("networkPrivacy:runLeakTest", {}),
  configureNetworkPrivacy: (value = {}) => invoke("networkPrivacy:configure", value || {}),
  reportNetworkRoute: (value = {}) => invoke("networkPrivacy:reportRoute", value || {}),
  getCompromiseModeStatus: () => invoke("compromise:status", {}),
  configureCompromiseMode: (value = {}) => invoke("compromise:configure", value || {}),
  activateCompromiseMode: () => invoke("compromise:activate", {}),
  unlockCompromiseMode: (value) => invoke("compromise:unlock", value || {}),
  normalizeConversationPolicy: (value = {}) => invoke("securityPolicy:normalize", value || {}),
  effectiveGroupPolicy: (value) => invoke("securityPolicy:effectiveGroup", value || {}),
  evaluateConversationPolicy: (value) => invoke("securityPolicy:evaluate", value || {}),
  loadContacts: () => invoke("contacts:load", {}),
  saveContact: (value = {}) => invoke("contacts:save", value || {}),
  deleteContact: (id) => invoke("contacts:delete", { id }),
  clearSavedConnections: () => invoke("contacts:clearSaved", {}),
  deleteAllContacts: () => invoke("contacts:deleteAll", {}),
  prepareIdentityTransparency: (value = {}) => invoke("identityTransparency:prepare", value || {}),
  ingestIdentityTransparency: (value) => invoke("identityTransparency:ingest", value || {}),
  getIdentityTransparencyState: () => invoke("identityTransparency:state", {}),
  witnessIdentityTransparencyCheckpoint: (value = {}) => invoke("identityTransparency:witness", value || {}),
  attachIdentityTransparencyWitnesses: (value = {}) => invoke("identityTransparency:attachWitnesses", value || {}),
  publishIdentityTransparencyWitness: (value = {}) => invoke("identityTransparency:publishWitness", value || {}),
  lookupIdentityTransparencyWitness: (value = {}) => invoke("identityTransparency:lookupWitness", value || {}),
  forgetIdentityTransparency: (fingerprint) => invoke("identityTransparency:forget", { fingerprint }),
  loadGroups: () => invoke("groups:load", {}),
  saveGroup: (value = {}) => invoke("groups:save", value || {}),
  deleteGroup: (id) => invoke("groups:delete", { id }),
  acknowledgeGroupRoute: (value) => invoke("groups:routeAcknowledge", value || {}),
  loadVolatileHistory: (fingerprint) => invoke("history:load", { fingerprint }),
  replaceVolatileHistory: (fingerprint, items) => invoke("history:replace", { fingerprint, items }),
  deleteVolatileHistoryItem: (fingerprint, itemId) => invoke("history:delete", { fingerprint, itemId }),
  clearVolatileHistory: (fingerprint, category) => invoke("history:clear", { fingerprint, category }),
  volatileHistoryStats: () => invoke("history:stats", {}),
  queueDeletion: (value = {}) => invoke("deletions:queue", value || {}),
  pendingDeletions: (fingerprint) => invoke("deletions:pending", { fingerprint }),
  markDeletionsSent: (fingerprint, ids) => invoke("deletions:markSent", { fingerprint, ids }),
  acknowledgeDeletions: (fingerprint, ids) => invoke("deletions:acknowledge", { fingerprint, ids }),
  deletionStats: () => invoke("deletions:stats", {}),
  testNostrRelay: (url) => invoke("rendezvous:testNostr", { url }),
  testDht: (magnet) => invoke("rendezvous:testDht", { magnet }),
  generateMagnet: (value = {}) => invoke("rendezvous:generateMagnet", value || {}),
  getRendezvousIdentity: (value = {}) => invoke("rendezvous:getIdentity", value || {}),
  publishNostrRendezvous: (value = {}) => invoke("rendezvous:publishNostr", value || {}),
  lookupNostrRendezvous: (value = {}) => invoke("rendezvous:lookupNostr", value || {}),
  publishDhtRendezvous: (value = {}) => invoke("rendezvous:publishDht", value || {}),
  lookupDhtRendezvous: (value = {}) => invoke("rendezvous:lookupDht", value || {}),
  createOfflineDeliveryKey: () => invoke("offlineDelivery:createKey", {}),
  sealOfflineDelivery: (value = {}) => invoke("offlineDelivery:seal", value || {}),
  openOfflineDelivery: (value = {}) => invoke("offlineDelivery:open", value || {}),
  acknowledgeOfflineDelivery: (value = {}) => invoke("offlineDelivery:ack", value || {}),
  acceptOfflineAcknowledgement: (value = {}) => invoke("offlineDelivery:acceptAck", value || {}),
  revokeOfflineDelivery: (value = {}) => invoke("offlineDelivery:revoke", value || {}),
  pendingOfflineDeliveries: () => invoke("offlineDelivery:pending", {}),
  createBondedTransferKey: () => invoke("bondedTransfer:createKey", {}),
  createBondedTransfer: (value) => invoke("bondedTransfer:create", value || {}),
  nextBondedTransferPiece: (value) => invoke("bondedTransfer:nextPiece", value || {}),
  reportBondedTransferPiece: (value) => invoke("bondedTransfer:pieceResult", value || {}),
  beginBondedReceive: (value) => invoke("bondedTransfer:beginReceive", value || {}),
  acceptBondedPiece: (value) => invoke("bondedTransfer:acceptPiece", value || {}),
  finalizeBondedReceive: (value) => invoke("bondedTransfer:finalize", value || {}),
  createGroupMailboxIdentity: (value) => invoke("mailbox:createGroupIdentity", value || {}),
  deriveGroupMediaMaterial: (value) => invoke("groups:deriveMediaMaterial", value || {}),
  publishDirectMailbox: (value) => invoke("mailbox:publishDirect", value || {}),
  syncDirectMailbox: (value) => invoke("mailbox:syncDirect", value || {}),
  publishGroupMailbox: (value) => invoke("mailbox:publishGroup", value || {}),
  syncGroupMailbox: (value) => invoke("mailbox:syncGroup", value || {}),
  publishDirectDataFrame: (value) => invoke("dataTransport:publishDirectFrame", value || {}),
  syncDirectDataFrames: (value) => invoke("dataTransport:syncDirectFrames", value || {}),
  publishGroupDataFrame: (value) => invoke("dataTransport:publishGroupFrame", value || {}),
  syncGroupDataFrames: (value) => invoke("dataTransport:syncGroupFrames", value || {}),
  createGroupGovernanceProposal: (value) => invoke("groups:governanceCreateProposal", value || {}),
  createGroupGovernanceVote: (value) => invoke("groups:governanceCreateVote", value || {}),
  finalizeGroupGovernance: (value) => invoke("groups:governanceFinalize", value || {}),
  applyGroupGovernance: (value) => invoke("groups:governanceApply", value || {}),
  verifyGroupGovernance: (value) => invoke("groups:governanceVerify", value || {}),
  groupMulticastTopology: (value) => invoke("groups:multicastTopology", value || {}),
  connectMediaRelay: (value) => invoke("mediaRelay:connect", value || {}),
  sendMediaRelayFrame: (packet) => invoke("mediaRelay:send", { packet }),
  setMediaRelayMaximumLayer: (value) => invoke("mediaRelay:setMaximumLayer", { value }),
  mediaRelayStats: () => invoke("mediaRelay:stats", {}),
  disconnectMediaRelay: () => invoke("mediaRelay:disconnect", {}),
  createGroupBootstrapInvite: (value) => invoke("groups:bootstrapCreateInvite", value || {}),
  publishGroupBootstrapJoin: (value) => invoke("groups:bootstrapPublishJoin", value || {}),
  syncGroupBootstrapRequests: (value) => invoke("groups:bootstrapSyncRequests", value || {}),
  publishGroupBootstrapAdmission: (value) => invoke("groups:bootstrapPublishAdmission", value || {}),
  syncGroupBootstrapAdmissions: (value) => invoke("groups:bootstrapSyncAdmissions", value || {}),
  getGroupBootstrapAbuseStats: (groupId) => invoke("groups:bootstrapAbuseStats", { groupId }),
  deleteManagedFiles: (paths) => invoke("privacy:deleteManagedFiles", { paths }),
  setContentProtection: (enabled) => invoke("privacy:setContentProtection", { enabled }),
  getContentProtectionStatus: () => invoke("privacy:getContentProtectionStatus", {}),
  clearPrivateData: () => invoke("privacy:clear", {}),
  testTor: (host, port) => invoke("tor:test", { host, port }),
  testTorControl: (value = {}) => invoke("tor:controlTest", value || {}),
  getManagedOnionStatus: (value = {}) => invoke("tor:onionStatus", value || {}),
  createManagedOnion: (value = {}) => invoke("tor:createOnion", value || {}),
  stopManagedOnion: (value = {}) => invoke("tor:stopOnion", value || {}),
  destroyManagedOnion: (value = {}) => invoke("tor:destroyOnion", value || {}),
  getTorRuntimeStatus: (refresh) => invoke("tor:runtimeStatus", { refresh: Boolean(refresh) }),
  discoverTor: () => invoke("tor:discover", {}),
  installTor: (value = {}) => invoke("tor:install", value || {}),
  repairTor: () => invoke("tor:repair", {}),
  startTorRuntime: () => invoke("tor:startRuntime", {}),
  stopTorRuntime: () => invoke("tor:stopRuntime", {}),
  copyText: (text) => invoke("clipboard:write", { text }),
  readText: () => invoke("clipboard:read", {}),
  openPath: (target) => invoke("shell:openPath", { target }),
  showItem: (target) => invoke("shell:showItem", { target }),
  openLocalUrl: (value) => invoke("shell:openLocalUrl", { value }),
  minimize: () => invoke("window:minimize", {}),
  maximize: () => invoke("window:maximize", {}),
  close: () => invoke("window:close", {}),
  nativeGetState: (value = {}) => invoke("native:getState", value || {}),
  nativeSaveSettings: (value = {}) => invoke("native:saveSettings", value || {}),
  nativeCreateOffer: (value = {}) => invoke("native:createOffer", value || {}),
  nativeCreateOnionOffer: (value = {}) => invoke("native:createOnionOffer", value || {}),
  nativeJoinOnion: (value) => invoke("native:joinOnion", value || {}),
  nativeCreateAnswer: (value) => invoke("native:createAnswer", value || {}),
  nativeApplyAnswer: (value) => invoke("native:applyAnswer", value || {}),
  nativeDisconnect: (value = {}) => invoke("native:disconnect", value || {}),
  nativePanicWipe: (value = {}) => invoke("native:panicWipe", value || {}),
  nativeVerifySafety: (value) => invoke("native:verifySafety", value || {}),
  nativeGetMediaKeys: (value) => invoke("native:getMediaKeys", value || {}),
  nativeSendChat: (value) => invoke("native:sendChat", value || {}),
  nativeEditMessage: (value) => invoke("native:editMessage", value || {}),
  nativeReactMessage: (value) => invoke("native:reactMessage", value || {}),
  nativeTyping: (value) => invoke("native:typing", value || {}),
  nativeMarkRead: (value) => invoke("native:markRead", value || {}),
  nativeSendCollaborationEvent: (value) => invoke("native:sendCollaborationEvent", value || {}),
  nativeSendFile: (value) => invoke("native:sendFile", value || {}),
  nativeAcceptIncoming: (value) => invoke("native:acceptIncoming", value || {}),
  nativeRejectIncoming: (value) => invoke("native:rejectIncoming", value || {}),
  nativeSetTransferPaused: (value) => invoke("native:setTransferPaused", value || {}),
  nativeSendMediaSignal: (value) => invoke("native:sendMediaSignal", value || {}),
  nativeSendOnionMediaChunk: (value) => invoke("native:sendOnionMediaChunk", value || {}),
  nativeSetCallActive: (value) => invoke("native:setCallActive", value || {}),
  nativeShareLocalPort: (value) => invoke("native:shareLocalPort", value || {}),
  nativeAcceptLocalLink: (value) => invoke("native:acceptLocalLink", value || {}),
  nativeRejectLocalLink: (value) => invoke("native:rejectLocalLink", value || {}),
  nativeRevokeLocalLink: (value) => invoke("native:revokeLocalLink", value || {}),
  nativeApproveLocalLinkConnection: (value) => invoke("native:approveLocalLinkConnection", value || {}),
  nativeDenyLocalLinkConnection: (value) => invoke("native:denyLocalLinkConnection", value || {}),
  nativeTrustCurrentPeer: (value = {}) => invoke("native:trustCurrentPeer", value || {}),
  nativeRemoveTrustedPeer: (value) => invoke("native:removeTrustedPeer", value || {}),
  nativeRegenerateDeviceIdentity: (value = {}) => invoke("native:regenerateDeviceIdentity", value || {}),
  nativeProposeKeyRotation: (value) => invoke("native:proposeKeyRotation", value || {}),
  nativeVoteKeyRotation: (value) => invoke("native:voteKeyRotation", value || {}),
  nativeConnectionTest: (value = {}) => invoke("native:connectionTest", value || {}),
  nativeGetDiagnostics: (value = {}) => invoke("native:getDiagnostics", value || {}),
  nativeShutdown: (value = {}) => invoke("native:shutdown", value || {}),
  }
  const onEvent = callback => {
    if (typeof callback !== 'function') throw new TypeError('An event callback is required')
    const handler = (_event, serialized) => {
      const envelope = codec.decodePayload(serialized)
      const eventName = EVENT_NAME_BY_CHANNEL[envelope?.channel]
      if (eventName) callback({ event: eventName, payload: envelope.payload })
    }
    ipcRenderer.on('gpq:event:v1', handler)
    return () => ipcRenderer.removeListener('gpq:event:v1', handler)
  }
  return Object.freeze({
    ...bindings,
    onEvent,
    onNetworkPrivacyUpdate: callback => onEvent(message => {
      if (message?.event === 'networkPrivacyUpdate') callback(message.payload || {})
    }),
    onMediaRelayPacket: callback => onEvent(message => {
      if (message?.event === 'mediaRelayPacket') callback(message.payload?.packet)
    }),
    onMediaRelayStatus: callback => onEvent(message => {
      if (message?.event === 'mediaRelayStatus') callback(message.payload || {})
    }),
    getPathForFile: async file => {
      const resolved = webUtils.getPathForFile(file)
      if (!resolved) return null
      return await invoke('file:registerDropped', { path: resolved })
    }
  })
}

contextBridge.exposeInMainWorld('gpq', createPreloadBindings({ ipcRenderer, webUtils }))
