export const IPC_CHANNELS = Object.freeze({
  SYSTEM_RENDERER_READY: "system:rendererReady",
  SYSTEM_UPDATE_INFO: "system:updateInfo",
  SYSTEM_UPDATE_STARTUP_CHECK: "system:updateStartupCheck",
  SYSTEM_UPDATE_CHECK: "system:updateCheck",
  SYSTEM_UPDATE_INSTALL: "system:updateInstall",
  BACKEND_SESSION_CREATE: "backend:sessionCreate",
  BACKEND_SESSION_CLOSE: "backend:sessionClose",
  BACKEND_SESSION_LIST: "backend:sessionList",
  BACKEND_RESTART: "backend:restart",
  DIAGNOSTICS_SUMMARY: "diagnostics:summary",
  DIAGNOSTICS_EXPORT: "diagnostics:export",
  RECOVERY_SELECT: "recovery:select",
  RECOVERY_EXPORT: "recovery:export",
  RECOVERY_VERIFY: "recovery:verify",
  RECOVERY_IMPORT: "recovery:import",
  RECOVERY_SAVE_CODES: "recovery:saveCodes",
  DIALOG_SELECT_FILE: "dialog:selectFile",
  DIALOG_SELECT_IMAGE: "dialog:selectImage",
  DIALOG_SELECT_FOLDER: "dialog:selectFolder",
  FILE_REGISTER_DROPPED: "file:registerDropped",
  FILE_INSPECT: "file:inspect",
  FILE_CREATE_CHILD: "file:createChild",
  FILE_EXPORT_COPY: "file:exportCopy",
  TRANSFER_QUEUE_LOAD: "transfer-queue:load",
  TRANSFER_QUEUE_SAVE: "transfer-queue:save",
  DEFENDER_STATUS: "defender:status",
  DEFENDER_SCAN: "defender:scan",
  IMAGE_SANITIZE: "image:sanitize",
  IMAGE_LOAD_SAFE: "image:loadSafe",
  VOICE_SAVE_CLIP: "voice:saveClip",
  VOICE_LOAD_CLIP: "voice:loadClip",
  MEDIA_GET_ACCELERATION_INFO: "media:getAccelerationInfo",
  MEDIA_GET_DESKTOP_SOURCES: "media:getDesktopSources",
  UI_PREFERENCES_LOAD: "ui-preferences:load",
  UI_PREFERENCES_SAVE: "ui-preferences:save",
  NETWORK_SET_MODE: "network:setMode",
  NETWORK_QUIESCED: "network:quiesced",
  NETWORK_GET_MODE: "network:getMode",
  NETWORK_PRIVACY_STATE: "networkPrivacy:state",
  NETWORK_PRIVACY_REFRESH: "networkPrivacy:refresh",
  NETWORK_PRIVACY_RUN_LEAK_TEST: "networkPrivacy:runLeakTest",
  NETWORK_PRIVACY_CONFIGURE: "networkPrivacy:configure",
  NETWORK_PRIVACY_REPORT_ROUTE: "networkPrivacy:reportRoute",
  COMPROMISE_STATUS: "compromise:status",
  COMPROMISE_CONFIGURE: "compromise:configure",
  COMPROMISE_ACTIVATE: "compromise:activate",
  COMPROMISE_UNLOCK: "compromise:unlock",
  SECURITY_POLICY_NORMALIZE: "securityPolicy:normalize",
  SECURITY_POLICY_EFFECTIVE_GROUP: "securityPolicy:effectiveGroup",
  SECURITY_POLICY_EVALUATE: "securityPolicy:evaluate",
  CONTACTS_LOAD: "contacts:load",
  CONTACTS_SAVE: "contacts:save",
  CONTACTS_DELETE: "contacts:delete",
  CONTACTS_CLEAR_SAVED: "contacts:clearSaved",
  CONTACTS_DELETE_ALL: "contacts:deleteAll",
  IDENTITY_TRANSPARENCY_PREPARE: "identityTransparency:prepare",
  IDENTITY_TRANSPARENCY_INGEST: "identityTransparency:ingest",
  IDENTITY_TRANSPARENCY_STATE: "identityTransparency:state",
  IDENTITY_TRANSPARENCY_WITNESS: "identityTransparency:witness",
  IDENTITY_TRANSPARENCY_ATTACH_WITNESSES: "identityTransparency:attachWitnesses",
  IDENTITY_TRANSPARENCY_PUBLISH_WITNESS: "identityTransparency:publishWitness",
  IDENTITY_TRANSPARENCY_LOOKUP_WITNESS: "identityTransparency:lookupWitness",
  IDENTITY_TRANSPARENCY_FORGET: "identityTransparency:forget",
  GROUPS_LOAD: "groups:load",
  GROUPS_SAVE: "groups:save",
  GROUPS_DELETE: "groups:delete",
  GROUPS_ROUTE_ACKNOWLEDGE: "groups:routeAcknowledge",
  HISTORY_LOAD: "history:load",
  HISTORY_REPLACE: "history:replace",
  HISTORY_DELETE: "history:delete",
  HISTORY_CLEAR: "history:clear",
  HISTORY_STATS: "history:stats",
  DELETIONS_QUEUE: "deletions:queue",
  DELETIONS_PENDING: "deletions:pending",
  DELETIONS_MARK_SENT: "deletions:markSent",
  DELETIONS_ACKNOWLEDGE: "deletions:acknowledge",
  DELETIONS_STATS: "deletions:stats",
  RENDEZVOUS_TEST_NOSTR: "rendezvous:testNostr",
  RENDEZVOUS_TEST_DHT: "rendezvous:testDht",
  RENDEZVOUS_GENERATE_MAGNET: "rendezvous:generateMagnet",
  RENDEZVOUS_GET_IDENTITY: "rendezvous:getIdentity",
  RENDEZVOUS_PUBLISH_NOSTR: "rendezvous:publishNostr",
  RENDEZVOUS_LOOKUP_NOSTR: "rendezvous:lookupNostr",
  RENDEZVOUS_PUBLISH_DHT: "rendezvous:publishDht",
  RENDEZVOUS_LOOKUP_DHT: "rendezvous:lookupDht",
  OFFLINE_DELIVERY_CREATE_KEY: "offlineDelivery:createKey",
  OFFLINE_DELIVERY_SEAL: "offlineDelivery:seal",
  OFFLINE_DELIVERY_OPEN: "offlineDelivery:open",
  OFFLINE_DELIVERY_ACK: "offlineDelivery:ack",
  OFFLINE_DELIVERY_ACCEPT_ACK: "offlineDelivery:acceptAck",
  OFFLINE_DELIVERY_REVOKE: "offlineDelivery:revoke",
  OFFLINE_DELIVERY_PENDING: "offlineDelivery:pending",
  BONDED_TRANSFER_CREATE_KEY: "bondedTransfer:createKey",
  BONDED_TRANSFER_CREATE: "bondedTransfer:create",
  BONDED_TRANSFER_NEXT_PIECE: "bondedTransfer:nextPiece",
  BONDED_TRANSFER_PIECE_RESULT: "bondedTransfer:pieceResult",
  BONDED_TRANSFER_BEGIN_RECEIVE: "bondedTransfer:beginReceive",
  BONDED_TRANSFER_ACCEPT_PIECE: "bondedTransfer:acceptPiece",
  BONDED_TRANSFER_FINALIZE: "bondedTransfer:finalize",
  MAILBOX_CREATE_GROUP_IDENTITY: "mailbox:createGroupIdentity",
  GROUPS_DERIVE_MEDIA_MATERIAL: "groups:deriveMediaMaterial",
  MAILBOX_PUBLISH_DIRECT: "mailbox:publishDirect",
  MAILBOX_SYNC_DIRECT: "mailbox:syncDirect",
  MAILBOX_PUBLISH_GROUP: "mailbox:publishGroup",
  MAILBOX_SYNC_GROUP: "mailbox:syncGroup",
  DATA_TRANSPORT_PUBLISH_DIRECT_FRAME: "dataTransport:publishDirectFrame",
  DATA_TRANSPORT_SYNC_DIRECT_FRAMES: "dataTransport:syncDirectFrames",
  DATA_TRANSPORT_PUBLISH_GROUP_FRAME: "dataTransport:publishGroupFrame",
  DATA_TRANSPORT_SYNC_GROUP_FRAMES: "dataTransport:syncGroupFrames",
  GROUPS_GOVERNANCE_CREATE_PROPOSAL: "groups:governanceCreateProposal",
  GROUPS_GOVERNANCE_CREATE_VOTE: "groups:governanceCreateVote",
  GROUPS_GOVERNANCE_FINALIZE: "groups:governanceFinalize",
  GROUPS_GOVERNANCE_APPLY: "groups:governanceApply",
  GROUPS_GOVERNANCE_VERIFY: "groups:governanceVerify",
  GROUPS_MULTICAST_TOPOLOGY: "groups:multicastTopology",
  MEDIA_RELAY_CONNECT: "mediaRelay:connect",
  MEDIA_RELAY_SEND: "mediaRelay:send",
  MEDIA_RELAY_SET_MAXIMUM_LAYER: "mediaRelay:setMaximumLayer",
  MEDIA_RELAY_STATS: "mediaRelay:stats",
  MEDIA_RELAY_DISCONNECT: "mediaRelay:disconnect",
  GROUPS_BOOTSTRAP_CREATE_INVITE: "groups:bootstrapCreateInvite",
  GROUPS_BOOTSTRAP_PUBLISH_JOIN: "groups:bootstrapPublishJoin",
  GROUPS_BOOTSTRAP_SYNC_REQUESTS: "groups:bootstrapSyncRequests",
  GROUPS_BOOTSTRAP_PUBLISH_ADMISSION: "groups:bootstrapPublishAdmission",
  GROUPS_BOOTSTRAP_SYNC_ADMISSIONS: "groups:bootstrapSyncAdmissions",
  GROUPS_BOOTSTRAP_ABUSE_STATS: "groups:bootstrapAbuseStats",
  PRIVACY_DELETE_MANAGED_FILES: "privacy:deleteManagedFiles",
  PRIVACY_SET_CONTENT_PROTECTION: "privacy:setContentProtection",
  PRIVACY_GET_CONTENT_PROTECTION_STATUS: "privacy:getContentProtectionStatus",
  PRIVACY_CLEAR: "privacy:clear",
  TOR_TEST: "tor:test",
  TOR_CONTROL_TEST: "tor:controlTest",
  TOR_ONION_STATUS: "tor:onionStatus",
  TOR_CREATE_ONION: "tor:createOnion",
  TOR_STOP_ONION: "tor:stopOnion",
  TOR_DESTROY_ONION: "tor:destroyOnion",
  TOR_RUNTIME_STATUS: "tor:runtimeStatus",
  TOR_DISCOVER: "tor:discover",
  TOR_INSTALL: "tor:install",
  TOR_REPAIR: "tor:repair",
  TOR_START_RUNTIME: "tor:startRuntime",
  TOR_STOP_RUNTIME: "tor:stopRuntime",
  CLIPBOARD_WRITE: "clipboard:write",
  CLIPBOARD_READ: "clipboard:read",
  SHELL_OPEN_PATH: "shell:openPath",
  SHELL_SHOW_ITEM: "shell:showItem",
  SHELL_OPEN_LOCAL_URL: "shell:openLocalUrl",
  WINDOW_MINIMIZE: "window:minimize",
  WINDOW_MAXIMIZE: "window:maximize",
  WINDOW_CLOSE: "window:close",
  NATIVE_GET_STATE: "native:getState",
  NATIVE_SAVE_SETTINGS: "native:saveSettings",
  NATIVE_CREATE_OFFER: "native:createOffer",
  NATIVE_CREATE_ONION_OFFER: "native:createOnionOffer",
  NATIVE_JOIN_ONION: "native:joinOnion",
  NATIVE_CREATE_ANSWER: "native:createAnswer",
  NATIVE_APPLY_ANSWER: "native:applyAnswer",
  NATIVE_DISCONNECT: "native:disconnect",
  NATIVE_PANIC_WIPE: "native:panicWipe",
  NATIVE_VERIFY_SAFETY: "native:verifySafety",
  NATIVE_GET_MEDIA_KEYS: "native:getMediaKeys",
  NATIVE_SEND_CHAT: "native:sendChat",
  NATIVE_EDIT_MESSAGE: "native:editMessage",
  NATIVE_REACT_MESSAGE: "native:reactMessage",
  NATIVE_TYPING: "native:typing",
  NATIVE_MARK_READ: "native:markRead",
  NATIVE_SEND_COLLABORATION_EVENT: "native:sendCollaborationEvent",
  NATIVE_SEND_FILE: "native:sendFile",
  NATIVE_ACCEPT_INCOMING: "native:acceptIncoming",
  NATIVE_REJECT_INCOMING: "native:rejectIncoming",
  NATIVE_SET_TRANSFER_PAUSED: "native:setTransferPaused",
  NATIVE_SEND_MEDIA_SIGNAL: "native:sendMediaSignal",
  NATIVE_SEND_ONION_MEDIA_CHUNK: "native:sendOnionMediaChunk",
  NATIVE_SET_CALL_ACTIVE: "native:setCallActive",
  NATIVE_SHARE_LOCAL_PORT: "native:shareLocalPort",
  NATIVE_ACCEPT_LOCAL_LINK: "native:acceptLocalLink",
  NATIVE_REJECT_LOCAL_LINK: "native:rejectLocalLink",
  NATIVE_REVOKE_LOCAL_LINK: "native:revokeLocalLink",
  NATIVE_APPROVE_LOCAL_LINK_CONNECTION: "native:approveLocalLinkConnection",
  NATIVE_DENY_LOCAL_LINK_CONNECTION: "native:denyLocalLinkConnection",
  NATIVE_TRUST_CURRENT_PEER: "native:trustCurrentPeer",
  NATIVE_REMOVE_TRUSTED_PEER: "native:removeTrustedPeer",
  NATIVE_REGENERATE_DEVICE_IDENTITY: "native:regenerateDeviceIdentity",
  NATIVE_PROPOSE_KEY_ROTATION: "native:proposeKeyRotation",
  NATIVE_VOTE_KEY_ROTATION: "native:voteKeyRotation",
  NATIVE_CONNECTION_TEST: "native:connectionTest",
  NATIVE_GET_DIAGNOSTICS: "native:getDiagnostics",
  NATIVE_SHUTDOWN: "native:shutdown"
})

export const IPC_EVENT_CHANNELS = Object.freeze({
  BACKEND_CRASH: "event:backendCrash",
  BACKEND_LOG: "event:backendLog",
  BACKEND_RECOVERED: "event:backendRecovered",
  BACKEND_RECOVERING: "event:backendRecovering",
  BACKEND_RECOVERY_FAILED: "event:backendRecoveryFailed",
  CHAT_EVENT: "event:chatEvent",
  GROUP_INVITE_LINK: "event:groupInviteLink",
  COMPROMISE_MODE_ACTIVATED: "event:compromiseModeActivated",
  COMPROMISE_MODE_UNLOCKED: "event:compromiseModeUnlocked",
  CONNECTION_CODE: "event:connectionCode",
  DIAGNOSTICS: "event:diagnostics",
  DISCONNECTED: "event:disconnected",
  FULL_DATA_PROGRESS: "event:fullDataProgress",
  GATEWAY_ERROR: "event:gatewayError",
  GATEWAY_LISTENING: "event:gatewayListening",
  GATEWAY_ROUTED: "event:gatewayRouted",
  IDENTITY_RESTORED: "event:identityRestored",
  INCOMING_FILE: "event:incomingFile",
  KEY_ROTATION_PROPOSAL: "event:keyRotationProposal",
  KEY_ROTATION_STATE: "event:keyRotationState",
  LOCAL_LINK_AUDIT: "event:localLinkAudit",
  LOCAL_LINK_OFFERED: "event:localLinkOffered",
  LOCAL_LINK_PRESENCE_REQUIRED: "event:localLinkPresenceRequired",
  LOCAL_LINK_REMOVED: "event:localLinkRemoved",
  LOCAL_LINK_STATE: "event:localLinkState",
  LOG: "event:log",
  MANAGED_ONION_STATUS: "event:managedOnionStatus",
  MEDIA_KEY_EPOCH: "event:mediaKeyEpoch",
  MEDIA_RELAY_PACKET: "event:mediaRelayPacket",
  MEDIA_RELAY_STATUS: "event:mediaRelayStatus",
  MEDIA_SIGNAL: "event:mediaSignal",
  NATIVE_SESSION_CLOSED: "event:nativeSessionClosed",
  NETWORK_MODE_CHANGED: "event:networkModeChanged",
  NETWORK_MODE_CHANGING: "event:networkModeChanging",
  NETWORK_PRIVACY_UPDATE: "event:networkPrivacyUpdate",
  ONION_MEDIA_CHUNK: "event:onionMediaChunk",
  PANIC_WIPED: "event:panicWiped",
  PEER_DEVICE_IDENTITY: "event:peerDeviceIdentity",
  PEER_IDENTITY: "event:peerIdentity",
  PEER_SAFETY_VERIFICATION: "event:peerSafetyVerification",
  PROTOCOL_ERROR: "event:protocolError",
  READY: "event:ready",
  RECOVERY_RESTORED: "event:recoveryRestored",
  SAFETY_VERIFICATION: "event:safetyVerification",
  SECURE_ESTABLISHED: "event:secureEstablished",
  SECURE_VAULT_DESTROYED: "event:secureVaultDestroyed",
  SECURE_VAULT_LOCKED: "event:secureVaultLocked",
  SECURE_VAULT_UNAVAILABLE: "event:secureVaultUnavailable",
  SETTINGS_CHANGED: "event:settingsChanged",
  STATUS: "event:status",
  TOR_RUNTIME_STATUS: "event:torRuntimeStatus",
  TRANSFER_FINISHED: "event:transferFinished",
  TRANSFER_PROGRESS: "event:transferProgress",
  TRANSFER_STATE: "event:transferState",
  WINDOW_STATE: "event:windowState"
})

export const GENERATED_IPC_AUTHORIZATION_POLICIES = Object.freeze({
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
export const GENERATED_IPC_CONTROLLERS = Object.freeze({
  "system:rendererReady": "lifecycle",
  "system:updateInfo": "lifecycle",
  "system:updateStartupCheck": "lifecycle",
  "system:updateCheck": "lifecycle",
  "system:updateInstall": "lifecycle",
  "backend:sessionCreate": "backend",
  "backend:sessionClose": "backend",
  "backend:sessionList": "backend",
  "backend:restart": "backend",
  "diagnostics:summary": "local-data",
  "diagnostics:export": "local-data",
  "recovery:select": "local-data",
  "recovery:export": "local-data",
  "recovery:verify": "local-data",
  "recovery:import": "local-data",
  "recovery:saveCodes": "local-data",
  "dialog:selectFile": "local-data",
  "dialog:selectImage": "local-data",
  "dialog:selectFolder": "local-data",
  "file:registerDropped": "lifecycle",
  "file:inspect": "local-data",
  "file:createChild": "local-data",
  "file:exportCopy": "local-data",
  "transfer-queue:load": "local-data",
  "transfer-queue:save": "local-data",
  "defender:status": "local-data",
  "defender:scan": "local-data",
  "image:sanitize": "local-data",
  "image:loadSafe": "local-data",
  "voice:saveClip": "local-data",
  "voice:loadClip": "local-data",
  "media:getAccelerationInfo": "local-data",
  "media:getDesktopSources": "local-data",
  "ui-preferences:load": "local-data",
  "ui-preferences:save": "local-data",
  "network:setMode": "network-security",
  "network:quiesced": "network-security",
  "network:getMode": "network-security",
  "networkPrivacy:state": "network-security",
  "networkPrivacy:refresh": "network-security",
  "networkPrivacy:runLeakTest": "network-security",
  "networkPrivacy:configure": "network-security",
  "networkPrivacy:reportRoute": "network-security",
  "compromise:status": "network-security",
  "compromise:configure": "network-security",
  "compromise:activate": "network-security",
  "compromise:unlock": "network-security",
  "securityPolicy:normalize": "network-security",
  "securityPolicy:effectiveGroup": "network-security",
  "securityPolicy:evaluate": "network-security",
  "contacts:load": "identity",
  "contacts:save": "identity",
  "contacts:delete": "identity",
  "contacts:clearSaved": "identity",
  "contacts:deleteAll": "identity",
  "identityTransparency:prepare": "identity",
  "identityTransparency:ingest": "identity",
  "identityTransparency:state": "identity",
  "identityTransparency:witness": "identity",
  "identityTransparency:attachWitnesses": "identity",
  "identityTransparency:publishWitness": "identity",
  "identityTransparency:lookupWitness": "identity",
  "identityTransparency:forget": "identity",
  "groups:load": "identity",
  "groups:save": "identity",
  "groups:delete": "identity",
  "groups:routeAcknowledge": "identity",
  "history:load": "history-and-deletion",
  "history:replace": "history-and-deletion",
  "history:delete": "history-and-deletion",
  "history:clear": "history-and-deletion",
  "history:stats": "history-and-deletion",
  "deletions:queue": "history-and-deletion",
  "deletions:pending": "history-and-deletion",
  "deletions:markSent": "history-and-deletion",
  "deletions:acknowledge": "history-and-deletion",
  "deletions:stats": "history-and-deletion",
  "rendezvous:testNostr": "rendezvous-and-transfer",
  "rendezvous:testDht": "rendezvous-and-transfer",
  "rendezvous:generateMagnet": "rendezvous-and-transfer",
  "rendezvous:getIdentity": "rendezvous-and-transfer",
  "rendezvous:publishNostr": "rendezvous-and-transfer",
  "rendezvous:lookupNostr": "rendezvous-and-transfer",
  "rendezvous:publishDht": "rendezvous-and-transfer",
  "rendezvous:lookupDht": "rendezvous-and-transfer",
  "offlineDelivery:createKey": "rendezvous-and-transfer",
  "offlineDelivery:seal": "rendezvous-and-transfer",
  "offlineDelivery:open": "rendezvous-and-transfer",
  "offlineDelivery:ack": "rendezvous-and-transfer",
  "offlineDelivery:acceptAck": "rendezvous-and-transfer",
  "offlineDelivery:revoke": "rendezvous-and-transfer",
  "offlineDelivery:pending": "rendezvous-and-transfer",
  "bondedTransfer:createKey": "rendezvous-and-transfer",
  "bondedTransfer:create": "rendezvous-and-transfer",
  "bondedTransfer:nextPiece": "rendezvous-and-transfer",
  "bondedTransfer:pieceResult": "rendezvous-and-transfer",
  "bondedTransfer:beginReceive": "rendezvous-and-transfer",
  "bondedTransfer:acceptPiece": "rendezvous-and-transfer",
  "bondedTransfer:finalize": "rendezvous-and-transfer",
  "mailbox:createGroupIdentity": "messaging-and-groups",
  "groups:deriveMediaMaterial": "messaging-and-groups",
  "mailbox:publishDirect": "messaging-and-groups",
  "mailbox:syncDirect": "messaging-and-groups",
  "mailbox:publishGroup": "messaging-and-groups",
  "mailbox:syncGroup": "messaging-and-groups",
  "dataTransport:publishDirectFrame": "messaging-and-groups",
  "dataTransport:syncDirectFrames": "messaging-and-groups",
  "dataTransport:publishGroupFrame": "messaging-and-groups",
  "dataTransport:syncGroupFrames": "messaging-and-groups",
  "groups:governanceCreateProposal": "messaging-and-groups",
  "groups:governanceCreateVote": "messaging-and-groups",
  "groups:governanceFinalize": "messaging-and-groups",
  "groups:governanceApply": "messaging-and-groups",
  "groups:governanceVerify": "messaging-and-groups",
  "groups:multicastTopology": "messaging-and-groups",
  "mediaRelay:connect": "messaging-and-groups",
  "mediaRelay:send": "messaging-and-groups",
  "mediaRelay:setMaximumLayer": "messaging-and-groups",
  "mediaRelay:stats": "messaging-and-groups",
  "mediaRelay:disconnect": "messaging-and-groups",
  "groups:bootstrapCreateInvite": "messaging-and-groups",
  "groups:bootstrapPublishJoin": "messaging-and-groups",
  "groups:bootstrapSyncRequests": "messaging-and-groups",
  "groups:bootstrapPublishAdmission": "messaging-and-groups",
  "groups:bootstrapSyncAdmissions": "messaging-and-groups",
  "groups:bootstrapAbuseStats": "messaging-and-groups",
  "privacy:deleteManagedFiles": "messaging-and-groups",
  "privacy:setContentProtection": "lifecycle",
  "privacy:getContentProtectionStatus": "lifecycle",
  "privacy:clear": "lifecycle",
  "tor:test": "tor-runtime",
  "tor:controlTest": "tor-runtime",
  "tor:onionStatus": "tor-runtime",
  "tor:createOnion": "tor-runtime",
  "tor:stopOnion": "tor-runtime",
  "tor:destroyOnion": "tor-runtime",
  "tor:runtimeStatus": "tor-runtime",
  "tor:discover": "tor-runtime",
  "tor:install": "tor-runtime",
  "tor:repair": "tor-runtime",
  "tor:startRuntime": "tor-runtime",
  "tor:stopRuntime": "tor-runtime",
  "clipboard:write": "lifecycle",
  "clipboard:read": "lifecycle",
  "shell:openPath": "lifecycle",
  "shell:showItem": "lifecycle",
  "shell:openLocalUrl": "lifecycle",
  "window:minimize": "lifecycle",
  "window:maximize": "lifecycle",
  "window:close": "lifecycle",
  "native:getState": "backend",
  "native:saveSettings": "backend",
  "native:createOffer": "backend",
  "native:createOnionOffer": "backend",
  "native:joinOnion": "backend",
  "native:createAnswer": "backend",
  "native:applyAnswer": "backend",
  "native:disconnect": "backend",
  "native:panicWipe": "backend",
  "native:verifySafety": "backend",
  "native:getMediaKeys": "backend",
  "native:sendChat": "backend",
  "native:editMessage": "backend",
  "native:reactMessage": "backend",
  "native:typing": "backend",
  "native:markRead": "backend",
  "native:sendCollaborationEvent": "backend",
  "native:sendFile": "backend",
  "native:acceptIncoming": "backend",
  "native:rejectIncoming": "backend",
  "native:setTransferPaused": "backend",
  "native:sendMediaSignal": "backend",
  "native:sendOnionMediaChunk": "backend",
  "native:setCallActive": "backend",
  "native:shareLocalPort": "backend",
  "native:acceptLocalLink": "backend",
  "native:rejectLocalLink": "backend",
  "native:revokeLocalLink": "backend",
  "native:approveLocalLinkConnection": "backend",
  "native:denyLocalLinkConnection": "backend",
  "native:trustCurrentPeer": "backend",
  "native:removeTrustedPeer": "backend",
  "native:regenerateDeviceIdentity": "backend",
  "native:proposeKeyRotation": "backend",
  "native:voteKeyRotation": "backend",
  "native:connectionTest": "backend",
  "native:getDiagnostics": "backend",
  "native:shutdown": "backend"
})
export const GENERATED_FILE_ACCESS = Object.freeze({
  "system:rendererReady": {
    "request": []
  },
  "system:updateInfo": {
    "request": []
  },
  "system:updateStartupCheck": {
    "request": []
  },
  "system:updateCheck": {
    "request": []
  },
  "system:updateInstall": {
    "request": []
  },
  "backend:sessionCreate": {
    "request": []
  },
  "backend:sessionClose": {
    "request": []
  },
  "backend:sessionList": {
    "request": []
  },
  "backend:restart": {
    "request": []
  },
  "diagnostics:summary": {
    "request": []
  },
  "diagnostics:export": {
    "request": []
  },
  "recovery:select": {
    "request": []
  },
  "recovery:export": {
    "request": []
  },
  "recovery:verify": {
    "request": [
      {
        "field": "path",
        "right": "read",
        "kind": "file",
        "maximumUses": 1
      }
    ]
  },
  "recovery:import": {
    "request": [
      {
        "field": "path",
        "right": "read",
        "kind": "file",
        "maximumUses": 1
      }
    ]
  },
  "recovery:saveCodes": {
    "request": []
  },
  "dialog:selectFile": {
    "request": []
  },
  "dialog:selectImage": {
    "request": []
  },
  "dialog:selectFolder": {
    "request": [
      {
        "field": "initialPath",
        "right": "read",
        "kind": "directory",
        "maximumUses": 8
      }
    ]
  },
  "file:registerDropped": {
    "request": []
  },
  "file:inspect": {
    "request": [
      {
        "field": "path",
        "right": "read",
        "kind": "file",
        "maximumUses": 32
      }
    ]
  },
  "file:createChild": {
    "request": [
      {
        "field": "directory",
        "right": "write",
        "kind": "directory",
        "maximumUses": 64
      }
    ]
  },
  "file:exportCopy": {
    "request": [
      {
        "field": "source",
        "right": "export",
        "kind": "file",
        "maximumUses": 1
      },
      {
        "field": "destination",
        "right": "write",
        "kind": "directory",
        "maximumUses": 64
      },
      {
        "field": "destinationFile",
        "right": "write",
        "kind": "file",
        "maximumUses": 1
      }
    ]
  },
  "transfer-queue:load": {
    "request": []
  },
  "transfer-queue:save": {
    "request": [
      {
        "field": "**",
        "right": "read",
        "kind": "file",
        "maximumUses": 256
      },
      {
        "field": "**",
        "right": "read",
        "kind": "directory",
        "maximumUses": 256
      }
    ]
  },
  "defender:status": {
    "request": []
  },
  "defender:scan": {
    "request": [
      {
        "field": "path",
        "right": "scan",
        "kind": "file",
        "maximumUses": 1
      }
    ]
  },
  "image:sanitize": {
    "request": [
      {
        "field": "path",
        "right": "read",
        "kind": "file",
        "maximumUses": 1
      }
    ]
  },
  "image:loadSafe": {
    "request": [
      {
        "field": "path",
        "right": "read",
        "kind": "file",
        "maximumUses": 8
      }
    ]
  },
  "voice:saveClip": {
    "request": []
  },
  "voice:loadClip": {
    "request": [
      {
        "field": "path",
        "right": "read",
        "kind": "file",
        "maximumUses": 8
      }
    ]
  },
  "media:getAccelerationInfo": {
    "request": []
  },
  "media:getDesktopSources": {
    "request": []
  },
  "ui-preferences:load": {
    "request": []
  },
  "ui-preferences:save": {
    "request": [
      {
        "field": "**",
        "right": "read",
        "kind": "file",
        "maximumUses": 64
      },
      {
        "field": "**",
        "right": "read",
        "kind": "directory",
        "maximumUses": 64
      }
    ]
  },
  "network:setMode": {
    "request": []
  },
  "network:quiesced": {
    "request": []
  },
  "network:getMode": {
    "request": []
  },
  "networkPrivacy:state": {
    "request": []
  },
  "networkPrivacy:refresh": {
    "request": []
  },
  "networkPrivacy:runLeakTest": {
    "request": []
  },
  "networkPrivacy:configure": {
    "request": []
  },
  "networkPrivacy:reportRoute": {
    "request": []
  },
  "compromise:status": {
    "request": []
  },
  "compromise:configure": {
    "request": []
  },
  "compromise:activate": {
    "request": []
  },
  "compromise:unlock": {
    "request": []
  },
  "securityPolicy:normalize": {
    "request": []
  },
  "securityPolicy:effectiveGroup": {
    "request": []
  },
  "securityPolicy:evaluate": {
    "request": []
  },
  "contacts:load": {
    "request": []
  },
  "contacts:save": {
    "request": []
  },
  "contacts:delete": {
    "request": []
  },
  "contacts:clearSaved": {
    "request": []
  },
  "contacts:deleteAll": {
    "request": []
  },
  "identityTransparency:prepare": {
    "request": []
  },
  "identityTransparency:ingest": {
    "request": []
  },
  "identityTransparency:state": {
    "request": []
  },
  "identityTransparency:witness": {
    "request": []
  },
  "identityTransparency:attachWitnesses": {
    "request": []
  },
  "identityTransparency:publishWitness": {
    "request": []
  },
  "identityTransparency:lookupWitness": {
    "request": []
  },
  "identityTransparency:forget": {
    "request": []
  },
  "groups:load": {
    "request": []
  },
  "groups:save": {
    "request": []
  },
  "groups:delete": {
    "request": []
  },
  "groups:routeAcknowledge": {
    "request": []
  },
  "history:load": {
    "request": []
  },
  "history:replace": {
    "request": [
      {
        "field": "**",
        "right": "read",
        "kind": "file",
        "maximumUses": 256
      },
      {
        "field": "**",
        "right": "read",
        "kind": "directory",
        "maximumUses": 256
      }
    ]
  },
  "history:delete": {
    "request": []
  },
  "history:clear": {
    "request": []
  },
  "history:stats": {
    "request": []
  },
  "deletions:queue": {
    "request": [
      {
        "field": "**",
        "right": "delete",
        "kind": "file",
        "maximumUses": 1
      }
    ]
  },
  "deletions:pending": {
    "request": []
  },
  "deletions:markSent": {
    "request": []
  },
  "deletions:acknowledge": {
    "request": []
  },
  "deletions:stats": {
    "request": []
  },
  "rendezvous:testNostr": {
    "request": []
  },
  "rendezvous:testDht": {
    "request": []
  },
  "rendezvous:generateMagnet": {
    "request": []
  },
  "rendezvous:getIdentity": {
    "request": []
  },
  "rendezvous:publishNostr": {
    "request": []
  },
  "rendezvous:lookupNostr": {
    "request": []
  },
  "rendezvous:publishDht": {
    "request": []
  },
  "rendezvous:lookupDht": {
    "request": []
  },
  "offlineDelivery:createKey": {
    "request": []
  },
  "offlineDelivery:seal": {
    "request": []
  },
  "offlineDelivery:open": {
    "request": []
  },
  "offlineDelivery:ack": {
    "request": []
  },
  "offlineDelivery:acceptAck": {
    "request": []
  },
  "offlineDelivery:revoke": {
    "request": []
  },
  "offlineDelivery:pending": {
    "request": []
  },
  "bondedTransfer:createKey": {
    "request": []
  },
  "bondedTransfer:create": {
    "request": [
      {
        "field": "sourceHandle",
        "right": "read",
        "kind": "file",
        "maximumUses": 1
      }
    ]
  },
  "bondedTransfer:nextPiece": {
    "request": []
  },
  "bondedTransfer:pieceResult": {
    "request": []
  },
  "bondedTransfer:beginReceive": {
    "request": [
      {
        "field": "outputHandle",
        "right": "write",
        "kind": "file",
        "maximumUses": 1
      },
      {
        "field": "manifest.sourcePath",
        "right": "read",
        "kind": "file",
        "maximumUses": 1
      }
    ]
  },
  "bondedTransfer:acceptPiece": {
    "request": []
  },
  "bondedTransfer:finalize": {
    "request": []
  },
  "mailbox:createGroupIdentity": {
    "request": []
  },
  "groups:deriveMediaMaterial": {
    "request": []
  },
  "mailbox:publishDirect": {
    "request": [
      {
        "field": "event.filePath",
        "right": "read",
        "kind": "file",
        "maximumUses": 1
      }
    ]
  },
  "mailbox:syncDirect": {
    "request": []
  },
  "mailbox:publishGroup": {
    "request": [
      {
        "field": "event.filePath",
        "right": "read",
        "kind": "file",
        "maximumUses": 1
      }
    ]
  },
  "mailbox:syncGroup": {
    "request": []
  },
  "dataTransport:publishDirectFrame": {
    "request": [
      {
        "field": "**",
        "right": "read",
        "kind": "file",
        "maximumUses": 64
      }
    ]
  },
  "dataTransport:syncDirectFrames": {
    "request": []
  },
  "dataTransport:publishGroupFrame": {
    "request": [
      {
        "field": "**",
        "right": "read",
        "kind": "file",
        "maximumUses": 64
      }
    ]
  },
  "dataTransport:syncGroupFrames": {
    "request": []
  },
  "groups:governanceCreateProposal": {
    "request": []
  },
  "groups:governanceCreateVote": {
    "request": []
  },
  "groups:governanceFinalize": {
    "request": []
  },
  "groups:governanceApply": {
    "request": []
  },
  "groups:governanceVerify": {
    "request": []
  },
  "groups:multicastTopology": {
    "request": []
  },
  "mediaRelay:connect": {
    "request": []
  },
  "mediaRelay:send": {
    "request": []
  },
  "mediaRelay:setMaximumLayer": {
    "request": []
  },
  "mediaRelay:stats": {
    "request": []
  },
  "mediaRelay:disconnect": {
    "request": []
  },
  "groups:bootstrapCreateInvite": {
    "request": []
  },
  "groups:bootstrapPublishJoin": {
    "request": []
  },
  "groups:bootstrapSyncRequests": {
    "request": []
  },
  "groups:bootstrapPublishAdmission": {
    "request": []
  },
  "groups:bootstrapSyncAdmissions": {
    "request": []
  },
  "groups:bootstrapAbuseStats": {
    "request": []
  },
  "privacy:deleteManagedFiles": {
    "request": [
      {
        "field": "paths[]",
        "right": "delete",
        "kind": "file",
        "maximumUses": 1
      }
    ]
  },
  "privacy:setContentProtection": {
    "request": []
  },
  "privacy:getContentProtectionStatus": {
    "request": []
  },
  "privacy:clear": {
    "request": []
  },
  "tor:test": {
    "request": []
  },
  "tor:controlTest": {
    "request": [
      {
        "field": "cookiePath",
        "right": "read",
        "kind": "file",
        "maximumUses": 8
      }
    ]
  },
  "tor:onionStatus": {
    "request": [
      {
        "field": "cookiePath",
        "right": "read",
        "kind": "file",
        "maximumUses": 8
      }
    ]
  },
  "tor:createOnion": {
    "request": [
      {
        "field": "cookiePath",
        "right": "read",
        "kind": "file",
        "maximumUses": 8
      }
    ]
  },
  "tor:stopOnion": {
    "request": [
      {
        "field": "cookiePath",
        "right": "read",
        "kind": "file",
        "maximumUses": 8
      }
    ]
  },
  "tor:destroyOnion": {
    "request": [
      {
        "field": "cookiePath",
        "right": "read",
        "kind": "file",
        "maximumUses": 8
      }
    ]
  },
  "tor:runtimeStatus": {
    "request": []
  },
  "tor:discover": {
    "request": []
  },
  "tor:install": {
    "request": []
  },
  "tor:repair": {
    "request": []
  },
  "tor:startRuntime": {
    "request": []
  },
  "tor:stopRuntime": {
    "request": []
  },
  "clipboard:write": {
    "request": []
  },
  "clipboard:read": {
    "request": []
  },
  "shell:openPath": {
    "request": [
      {
        "field": "target",
        "right": "open",
        "kind": "file",
        "maximumUses": 1
      }
    ]
  },
  "shell:showItem": {
    "request": [
      {
        "field": "target",
        "right": "reveal",
        "kind": "file",
        "maximumUses": 1
      }
    ]
  },
  "shell:openLocalUrl": {
    "request": []
  },
  "window:minimize": {
    "request": []
  },
  "window:maximize": {
    "request": []
  },
  "window:close": {
    "request": []
  },
  "native:getState": {
    "request": []
  },
  "native:saveSettings": {
    "request": [
      {
        "field": "receiveDirectory",
        "right": "read",
        "kind": "directory",
        "maximumUses": 64
      }
    ]
  },
  "native:createOffer": {
    "request": []
  },
  "native:createOnionOffer": {
    "request": []
  },
  "native:joinOnion": {
    "request": []
  },
  "native:createAnswer": {
    "request": []
  },
  "native:applyAnswer": {
    "request": []
  },
  "native:disconnect": {
    "request": []
  },
  "native:panicWipe": {
    "request": []
  },
  "native:verifySafety": {
    "request": []
  },
  "native:getMediaKeys": {
    "request": []
  },
  "native:sendChat": {
    "request": []
  },
  "native:editMessage": {
    "request": []
  },
  "native:reactMessage": {
    "request": []
  },
  "native:typing": {
    "request": []
  },
  "native:markRead": {
    "request": []
  },
  "native:sendCollaborationEvent": {
    "request": []
  },
  "native:sendFile": {
    "request": [
      {
        "field": "path",
        "right": "read",
        "kind": "file",
        "maximumUses": 1
      }
    ]
  },
  "native:acceptIncoming": {
    "request": [
      {
        "field": "path",
        "right": "write",
        "kind": "file",
        "maximumUses": 1
      },
      {
        "field": "outputHandle",
        "right": "write",
        "kind": "file",
        "maximumUses": 1
      }
    ]
  },
  "native:rejectIncoming": {
    "request": []
  },
  "native:setTransferPaused": {
    "request": []
  },
  "native:sendMediaSignal": {
    "request": []
  },
  "native:sendOnionMediaChunk": {
    "request": []
  },
  "native:setCallActive": {
    "request": []
  },
  "native:shareLocalPort": {
    "request": []
  },
  "native:acceptLocalLink": {
    "request": []
  },
  "native:rejectLocalLink": {
    "request": []
  },
  "native:revokeLocalLink": {
    "request": []
  },
  "native:approveLocalLinkConnection": {
    "request": []
  },
  "native:denyLocalLinkConnection": {
    "request": []
  },
  "native:trustCurrentPeer": {
    "request": []
  },
  "native:removeTrustedPeer": {
    "request": []
  },
  "native:regenerateDeviceIdentity": {
    "request": []
  },
  "native:proposeKeyRotation": {
    "request": []
  },
  "native:voteKeyRotation": {
    "request": []
  },
  "native:connectionTest": {
    "request": []
  },
  "native:getDiagnostics": {
    "request": []
  },
  "native:shutdown": {
    "request": []
  }
})
export const GENERATED_EVENT_LIMITS = Object.freeze({
  "event:backendCrash": 65536,
  "event:backendLog": 65536,
  "event:backendRecovered": 65536,
  "event:backendRecovering": 65536,
  "event:backendRecoveryFailed": 65536,
  "event:chatEvent": 4194304,
  "event:groupInviteLink": 65536,
  "event:compromiseModeActivated": 65536,
  "event:compromiseModeUnlocked": 65536,
  "event:connectionCode": 2097152,
  "event:diagnostics": 2097152,
  "event:disconnected": 65536,
  "event:fullDataProgress": 65536,
  "event:gatewayError": 65536,
  "event:gatewayListening": 65536,
  "event:gatewayRouted": 65536,
  "event:identityRestored": 65536,
  "event:incomingFile": 65536,
  "event:keyRotationProposal": 65536,
  "event:keyRotationState": 65536,
  "event:localLinkAudit": 65536,
  "event:localLinkOffered": 65536,
  "event:localLinkPresenceRequired": 65536,
  "event:localLinkRemoved": 65536,
  "event:localLinkState": 65536,
  "event:log": 65536,
  "event:managedOnionStatus": 65536,
  "event:mediaKeyEpoch": 65536,
  "event:mediaRelayPacket": 2097152,
  "event:mediaRelayStatus": 65536,
  "event:mediaSignal": 524288,
  "event:nativeSessionClosed": 65536,
  "event:networkModeChanged": 65536,
  "event:networkModeChanging": 65536,
  "event:networkPrivacyUpdate": 2097152,
  "event:onionMediaChunk": 524288,
  "event:panicWiped": 65536,
  "event:peerDeviceIdentity": 65536,
  "event:peerIdentity": 65536,
  "event:peerSafetyVerification": 65536,
  "event:protocolError": 65536,
  "event:ready": 2097152,
  "event:recoveryRestored": 65536,
  "event:safetyVerification": 65536,
  "event:secureEstablished": 65536,
  "event:secureVaultDestroyed": 65536,
  "event:secureVaultLocked": 65536,
  "event:secureVaultUnavailable": 65536,
  "event:settingsChanged": 65536,
  "event:status": 65536,
  "event:torRuntimeStatus": 65536,
  "event:transferFinished": 65536,
  "event:transferProgress": 65536,
  "event:transferState": 65536,
  "event:windowState": 65536
})

export function assertGeneratedRegistry(endpoints, events) {
  const generated = Object.values(IPC_CHANNELS)
  const runtime = endpoints.map(item => item.channel)
  if (generated.length !== runtime.length || generated.some((channel, index) => channel !== runtime[index])) throw new Error('Generated main-process IPC bindings are stale')
  const generatedEvents = Object.values(IPC_EVENT_CHANNELS)
  const runtimeEvents = events.map(item => item.channel)
  if (generatedEvents.length !== runtimeEvents.length || generatedEvents.some((channel, index) => channel !== runtimeEvents[index])) throw new Error('Generated renderer-event bindings are stale')
  for (const endpoint of endpoints) {
    if (JSON.stringify(GENERATED_IPC_AUTHORIZATION_POLICIES[endpoint.channel]) !== JSON.stringify(endpoint.authorizationPolicy)) throw new Error(`Generated authorization policy is stale for ${endpoint.channel}`)
    if (GENERATED_IPC_CONTROLLERS[endpoint.channel] !== endpoint.controller) throw new Error(`Generated controller ownership is stale for ${endpoint.channel}`)
    if (JSON.stringify(GENERATED_FILE_ACCESS[endpoint.channel]) !== JSON.stringify(endpoint.fileAccess)) throw new Error(`Generated filesystem access policy is stale for ${endpoint.channel}`)
  }
  for (const event of events) if (GENERATED_EVENT_LIMITS[event.channel] !== event.maximumBytes) throw new Error(`Generated event limit is stale for ${event.channel}`)
  return true
}
