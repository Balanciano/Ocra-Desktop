#pragma once

#include <QByteArray>
#include <QCborArray>
#include <QCborMap>
#include <QCborValue>
#include <QString>
#include <QStringView>
#include <QVector>
#include <cstddef>
#include <exception>
#include <optional>
#include <type_traits>
#include <utility>
#include <variant>

namespace gpq::ipc {

enum class Endpoint {
    SystemRendererReady,
    SystemUpdateInfo,
    SystemUpdateStartupCheck,
    SystemUpdateCheck,
    SystemUpdateInstall,
    BackendSessionCreate,
    BackendSessionClose,
    BackendSessionList,
    BackendRestart,
    DiagnosticsSummary,
    DiagnosticsExport,
    RecoverySelect,
    RecoveryExport,
    RecoveryVerify,
    RecoveryImport,
    RecoverySaveCodes,
    DialogSelectFile,
    DialogSelectImage,
    DialogSelectFolder,
    FileRegisterDropped,
    FileInspect,
    FileCreateChild,
    FileExportCopy,
    TransferQueueLoad,
    TransferQueueSave,
    DefenderStatus,
    DefenderScan,
    ImageSanitize,
    ImageLoadSafe,
    VoiceSaveClip,
    VoiceLoadClip,
    MediaGetAccelerationInfo,
    MediaGetDesktopSources,
    UiPreferencesLoad,
    UiPreferencesSave,
    NetworkSetMode,
    NetworkQuiesced,
    NetworkGetMode,
    NetworkPrivacyState,
    NetworkPrivacyRefresh,
    NetworkPrivacyRunLeakTest,
    NetworkPrivacyConfigure,
    NetworkPrivacyReportRoute,
    CompromiseStatus,
    CompromiseConfigure,
    CompromiseActivate,
    CompromiseUnlock,
    SecurityPolicyNormalize,
    SecurityPolicyEffectiveGroup,
    SecurityPolicyEvaluate,
    ContactsLoad,
    ContactsSave,
    ContactsDelete,
    ContactsClearSaved,
    ContactsDeleteAll,
    IdentityTransparencyPrepare,
    IdentityTransparencyIngest,
    IdentityTransparencyState,
    IdentityTransparencyWitness,
    IdentityTransparencyAttachWitnesses,
    IdentityTransparencyPublishWitness,
    IdentityTransparencyLookupWitness,
    IdentityTransparencyForget,
    GroupsLoad,
    GroupsSave,
    GroupsDelete,
    GroupsRouteAcknowledge,
    HistoryLoad,
    HistoryReplace,
    HistoryDelete,
    HistoryClear,
    HistoryStats,
    DeletionsQueue,
    DeletionsPending,
    DeletionsMarkSent,
    DeletionsAcknowledge,
    DeletionsStats,
    RendezvousTestNostr,
    RendezvousTestDht,
    RendezvousGenerateMagnet,
    RendezvousGetIdentity,
    RendezvousPublishNostr,
    RendezvousLookupNostr,
    RendezvousPublishDht,
    RendezvousLookupDht,
    OfflineDeliveryCreateKey,
    OfflineDeliverySeal,
    OfflineDeliveryOpen,
    OfflineDeliveryAck,
    OfflineDeliveryAcceptAck,
    OfflineDeliveryRevoke,
    OfflineDeliveryPending,
    BondedTransferCreateKey,
    BondedTransferCreate,
    BondedTransferNextPiece,
    BondedTransferPieceResult,
    BondedTransferBeginReceive,
    BondedTransferAcceptPiece,
    BondedTransferFinalize,
    MailboxCreateGroupIdentity,
    GroupsDeriveMediaMaterial,
    MailboxPublishDirect,
    MailboxSyncDirect,
    MailboxPublishGroup,
    MailboxSyncGroup,
    DataTransportPublishDirectFrame,
    DataTransportSyncDirectFrames,
    DataTransportPublishGroupFrame,
    DataTransportSyncGroupFrames,
    GroupsGovernanceCreateProposal,
    GroupsGovernanceCreateVote,
    GroupsGovernanceFinalize,
    GroupsGovernanceApply,
    GroupsGovernanceVerify,
    GroupsMulticastTopology,
    MediaRelayConnect,
    MediaRelaySend,
    MediaRelaySetMaximumLayer,
    MediaRelayStats,
    MediaRelayDisconnect,
    GroupsBootstrapCreateInvite,
    GroupsBootstrapPublishJoin,
    GroupsBootstrapSyncRequests,
    GroupsBootstrapPublishAdmission,
    GroupsBootstrapSyncAdmissions,
    GroupsBootstrapAbuseStats,
    PrivacyDeleteManagedFiles,
    PrivacySetContentProtection,
    PrivacyGetContentProtectionStatus,
    PrivacyClear,
    TorTest,
    TorControlTest,
    TorOnionStatus,
    TorCreateOnion,
    TorStopOnion,
    TorDestroyOnion,
    TorRuntimeStatus,
    TorDiscover,
    TorInstall,
    TorRepair,
    TorStartRuntime,
    TorStopRuntime,
    ClipboardWrite,
    ClipboardRead,
    ShellOpenPath,
    ShellShowItem,
    ShellOpenLocalUrl,
    WindowMinimize,
    WindowMaximize,
    WindowClose,
    NativeGetState,
    NativeSaveSettings,
    NativeCreateOffer,
    NativeCreateOnionOffer,
    NativeJoinOnion,
    NativeCreateAnswer,
    NativeApplyAnswer,
    NativeDisconnect,
    NativePanicWipe,
    NativeVerifySafety,
    NativeGetMediaKeys,
    NativeSendChat,
    NativeEditMessage,
    NativeReactMessage,
    NativeTyping,
    NativeMarkRead,
    NativeSendCollaborationEvent,
    NativeSendFile,
    NativeAcceptIncoming,
    NativeRejectIncoming,
    NativeSetTransferPaused,
    NativeSendMediaSignal,
    NativeSendOnionMediaChunk,
    NativeSetCallActive,
    NativeShareLocalPort,
    NativeAcceptLocalLink,
    NativeRejectLocalLink,
    NativeRevokeLocalLink,
    NativeApproveLocalLinkConnection,
    NativeDenyLocalLinkConnection,
    NativeTrustCurrentPeer,
    NativeRemoveTrustedPeer,
    NativeRegenerateDeviceIdentity,
    NativeProposeKeyRotation,
    NativeVoteKeyRotation,
    NativeConnectionTest,
    NativeGetDiagnostics,
    NativeShutdown
};

enum class NativeCommand {
    SecureVaultDestroyAll,
    SecureVaultLock,
    SecureVaultStatus,
    SecureVaultContains,
    SecureVaultFind,
    SecureVaultGenerate,
    SecureVaultMigrateLegacy,
    SecureVaultDerive,
    SecureVaultSeal,
    SecureVaultWrap,
    SecureVaultImportWrapped,
    SecureVaultOpen,
    SecureVaultHmac,
    SecureVaultDigest,
    SecureVaultDestroy,
    SecureVaultPurgeExpired,
    SecureVaultAntiRollbackGet,
    SecureVaultAntiRollbackAdvance,
    SecureVaultNostrPublicKey,
    SecureVaultNostrSign,
    SecureVaultDeriveNostrSigner,
    SecureVaultNip44Encrypt,
    SecureVaultNip44Decrypt,
    SecureVaultDhtPublicKey,
    SecureVaultDhtSign,
    SecureVaultDeriveGroupTransport,
    SecureVaultSealGroupPayload,
    SecureVaultOpenGroupPayload,
    SecureVaultSealHandleForGroup,
    SecureVaultOpenHandleFromGroup,
    SecureVaultWrapHandleForRecovery,
    SecureVaultOpenHandleFromRecovery,
    SecureVaultWrapRecoveryRecord,
    SecureVaultOpenRecoveryRecord,
    SecureVaultRotateGroupKey,
    SecureVaultOpenGroupKeyPackage,
    SecureVaultCreateOnionService,
    DeriveRecoveryKey,
    ExportRecoveryIdentityWrapped,
    ValidateRecoveryIdentityWrapped,
    RestoreRecoveryIdentityWrapped,
    PqKemGenerateKeyPair,
    PqKemEncapsulate,
    PqKemDecapsulate,
    SignIdentityTransparency,
    VerifyIdentityTransparency,
    GetState,
    SaveSettings,
    CreateOffer,
    CreateOnionOffer,
    JoinOnion,
    CreateAnswer,
    ApplyAnswer,
    Disconnect,
    PanicWipe,
    VerifySafety,
    GetMediaKeys,
    SendChat,
    EditMessage,
    ReactMessage,
    Typing,
    MarkRead,
    SendCollaborationEvent,
    SendFile,
    AcceptIncoming,
    RejectIncoming,
    SetTransferPaused,
    SendMediaSignal,
    SendOnionMediaChunk,
    SetCallActive,
    ShareLocalPort,
    AcceptLocalLink,
    RejectLocalLink,
    RevokeLocalLink,
    ApproveLocalLinkConnection,
    DenyLocalLinkConnection,
    TrustCurrentPeer,
    RemoveTrustedPeer,
    RegenerateDeviceIdentity,
    ProposeKeyRotation,
    VoteKeyRotation,
    ConnectionTest,
    GetDiagnostics,
    Shutdown
};

inline QString nativeCommandName(NativeCommand command) {
    switch (command) {
        case NativeCommand::SecureVaultDestroyAll: return QStringLiteral("secureVaultDestroyAll");
        case NativeCommand::SecureVaultLock: return QStringLiteral("secureVaultLock");
        case NativeCommand::SecureVaultStatus: return QStringLiteral("secureVaultStatus");
        case NativeCommand::SecureVaultContains: return QStringLiteral("secureVaultContains");
        case NativeCommand::SecureVaultFind: return QStringLiteral("secureVaultFind");
        case NativeCommand::SecureVaultGenerate: return QStringLiteral("secureVaultGenerate");
        case NativeCommand::SecureVaultMigrateLegacy: return QStringLiteral("secureVaultMigrateLegacy");
        case NativeCommand::SecureVaultDerive: return QStringLiteral("secureVaultDerive");
        case NativeCommand::SecureVaultSeal: return QStringLiteral("secureVaultSeal");
        case NativeCommand::SecureVaultWrap: return QStringLiteral("secureVaultWrap");
        case NativeCommand::SecureVaultImportWrapped: return QStringLiteral("secureVaultImportWrapped");
        case NativeCommand::SecureVaultOpen: return QStringLiteral("secureVaultOpen");
        case NativeCommand::SecureVaultHmac: return QStringLiteral("secureVaultHmac");
        case NativeCommand::SecureVaultDigest: return QStringLiteral("secureVaultDigest");
        case NativeCommand::SecureVaultDestroy: return QStringLiteral("secureVaultDestroy");
        case NativeCommand::SecureVaultPurgeExpired: return QStringLiteral("secureVaultPurgeExpired");
        case NativeCommand::SecureVaultAntiRollbackGet: return QStringLiteral("secureVaultAntiRollbackGet");
        case NativeCommand::SecureVaultAntiRollbackAdvance: return QStringLiteral("secureVaultAntiRollbackAdvance");
        case NativeCommand::SecureVaultNostrPublicKey: return QStringLiteral("secureVaultNostrPublicKey");
        case NativeCommand::SecureVaultNostrSign: return QStringLiteral("secureVaultNostrSign");
        case NativeCommand::SecureVaultDeriveNostrSigner: return QStringLiteral("secureVaultDeriveNostrSigner");
        case NativeCommand::SecureVaultNip44Encrypt: return QStringLiteral("secureVaultNip44Encrypt");
        case NativeCommand::SecureVaultNip44Decrypt: return QStringLiteral("secureVaultNip44Decrypt");
        case NativeCommand::SecureVaultDhtPublicKey: return QStringLiteral("secureVaultDhtPublicKey");
        case NativeCommand::SecureVaultDhtSign: return QStringLiteral("secureVaultDhtSign");
        case NativeCommand::SecureVaultDeriveGroupTransport: return QStringLiteral("secureVaultDeriveGroupTransport");
        case NativeCommand::SecureVaultSealGroupPayload: return QStringLiteral("secureVaultSealGroupPayload");
        case NativeCommand::SecureVaultOpenGroupPayload: return QStringLiteral("secureVaultOpenGroupPayload");
        case NativeCommand::SecureVaultSealHandleForGroup: return QStringLiteral("secureVaultSealHandleForGroup");
        case NativeCommand::SecureVaultOpenHandleFromGroup: return QStringLiteral("secureVaultOpenHandleFromGroup");
        case NativeCommand::SecureVaultWrapHandleForRecovery: return QStringLiteral("secureVaultWrapHandleForRecovery");
        case NativeCommand::SecureVaultOpenHandleFromRecovery: return QStringLiteral("secureVaultOpenHandleFromRecovery");
        case NativeCommand::SecureVaultWrapRecoveryRecord: return QStringLiteral("secureVaultWrapRecoveryRecord");
        case NativeCommand::SecureVaultOpenRecoveryRecord: return QStringLiteral("secureVaultOpenRecoveryRecord");
        case NativeCommand::SecureVaultRotateGroupKey: return QStringLiteral("secureVaultRotateGroupKey");
        case NativeCommand::SecureVaultOpenGroupKeyPackage: return QStringLiteral("secureVaultOpenGroupKeyPackage");
        case NativeCommand::SecureVaultCreateOnionService: return QStringLiteral("secureVaultCreateOnionService");
        case NativeCommand::DeriveRecoveryKey: return QStringLiteral("deriveRecoveryKey");
        case NativeCommand::ExportRecoveryIdentityWrapped: return QStringLiteral("exportRecoveryIdentityWrapped");
        case NativeCommand::ValidateRecoveryIdentityWrapped: return QStringLiteral("validateRecoveryIdentityWrapped");
        case NativeCommand::RestoreRecoveryIdentityWrapped: return QStringLiteral("restoreRecoveryIdentityWrapped");
        case NativeCommand::PqKemGenerateKeyPair: return QStringLiteral("pqKemGenerateKeyPair");
        case NativeCommand::PqKemEncapsulate: return QStringLiteral("pqKemEncapsulate");
        case NativeCommand::PqKemDecapsulate: return QStringLiteral("pqKemDecapsulate");
        case NativeCommand::SignIdentityTransparency: return QStringLiteral("signIdentityTransparency");
        case NativeCommand::VerifyIdentityTransparency: return QStringLiteral("verifyIdentityTransparency");
        case NativeCommand::GetState: return QStringLiteral("getState");
        case NativeCommand::SaveSettings: return QStringLiteral("saveSettings");
        case NativeCommand::CreateOffer: return QStringLiteral("createOffer");
        case NativeCommand::CreateOnionOffer: return QStringLiteral("createOnionOffer");
        case NativeCommand::JoinOnion: return QStringLiteral("joinOnion");
        case NativeCommand::CreateAnswer: return QStringLiteral("createAnswer");
        case NativeCommand::ApplyAnswer: return QStringLiteral("applyAnswer");
        case NativeCommand::Disconnect: return QStringLiteral("disconnect");
        case NativeCommand::PanicWipe: return QStringLiteral("panicWipe");
        case NativeCommand::VerifySafety: return QStringLiteral("verifySafety");
        case NativeCommand::GetMediaKeys: return QStringLiteral("getMediaKeys");
        case NativeCommand::SendChat: return QStringLiteral("sendChat");
        case NativeCommand::EditMessage: return QStringLiteral("editMessage");
        case NativeCommand::ReactMessage: return QStringLiteral("reactMessage");
        case NativeCommand::Typing: return QStringLiteral("typing");
        case NativeCommand::MarkRead: return QStringLiteral("markRead");
        case NativeCommand::SendCollaborationEvent: return QStringLiteral("sendCollaborationEvent");
        case NativeCommand::SendFile: return QStringLiteral("sendFile");
        case NativeCommand::AcceptIncoming: return QStringLiteral("acceptIncoming");
        case NativeCommand::RejectIncoming: return QStringLiteral("rejectIncoming");
        case NativeCommand::SetTransferPaused: return QStringLiteral("setTransferPaused");
        case NativeCommand::SendMediaSignal: return QStringLiteral("sendMediaSignal");
        case NativeCommand::SendOnionMediaChunk: return QStringLiteral("sendOnionMediaChunk");
        case NativeCommand::SetCallActive: return QStringLiteral("setCallActive");
        case NativeCommand::ShareLocalPort: return QStringLiteral("shareLocalPort");
        case NativeCommand::AcceptLocalLink: return QStringLiteral("acceptLocalLink");
        case NativeCommand::RejectLocalLink: return QStringLiteral("rejectLocalLink");
        case NativeCommand::RevokeLocalLink: return QStringLiteral("revokeLocalLink");
        case NativeCommand::ApproveLocalLinkConnection: return QStringLiteral("approveLocalLinkConnection");
        case NativeCommand::DenyLocalLinkConnection: return QStringLiteral("denyLocalLinkConnection");
        case NativeCommand::TrustCurrentPeer: return QStringLiteral("trustCurrentPeer");
        case NativeCommand::RemoveTrustedPeer: return QStringLiteral("removeTrustedPeer");
        case NativeCommand::RegenerateDeviceIdentity: return QStringLiteral("regenerateDeviceIdentity");
        case NativeCommand::ProposeKeyRotation: return QStringLiteral("proposeKeyRotation");
        case NativeCommand::VoteKeyRotation: return QStringLiteral("voteKeyRotation");
        case NativeCommand::ConnectionTest: return QStringLiteral("connectionTest");
        case NativeCommand::GetDiagnostics: return QStringLiteral("getDiagnostics");
        case NativeCommand::Shutdown: return QStringLiteral("shutdown");
    }
    return {};
}

inline std::optional<NativeCommand> parseNativeCommand(QStringView value) {
    if (value == QStringView{u"secureVaultDestroyAll"}) return NativeCommand::SecureVaultDestroyAll;
    if (value == QStringView{u"secureVaultLock"}) return NativeCommand::SecureVaultLock;
    if (value == QStringView{u"secureVaultStatus"}) return NativeCommand::SecureVaultStatus;
    if (value == QStringView{u"secureVaultContains"}) return NativeCommand::SecureVaultContains;
    if (value == QStringView{u"secureVaultFind"}) return NativeCommand::SecureVaultFind;
    if (value == QStringView{u"secureVaultGenerate"}) return NativeCommand::SecureVaultGenerate;
    if (value == QStringView{u"secureVaultMigrateLegacy"}) return NativeCommand::SecureVaultMigrateLegacy;
    if (value == QStringView{u"secureVaultDerive"}) return NativeCommand::SecureVaultDerive;
    if (value == QStringView{u"secureVaultSeal"}) return NativeCommand::SecureVaultSeal;
    if (value == QStringView{u"secureVaultWrap"}) return NativeCommand::SecureVaultWrap;
    if (value == QStringView{u"secureVaultImportWrapped"}) return NativeCommand::SecureVaultImportWrapped;
    if (value == QStringView{u"secureVaultOpen"}) return NativeCommand::SecureVaultOpen;
    if (value == QStringView{u"secureVaultHmac"}) return NativeCommand::SecureVaultHmac;
    if (value == QStringView{u"secureVaultDigest"}) return NativeCommand::SecureVaultDigest;
    if (value == QStringView{u"secureVaultDestroy"}) return NativeCommand::SecureVaultDestroy;
    if (value == QStringView{u"secureVaultPurgeExpired"}) return NativeCommand::SecureVaultPurgeExpired;
    if (value == QStringView{u"secureVaultAntiRollbackGet"}) return NativeCommand::SecureVaultAntiRollbackGet;
    if (value == QStringView{u"secureVaultAntiRollbackAdvance"}) return NativeCommand::SecureVaultAntiRollbackAdvance;
    if (value == QStringView{u"secureVaultNostrPublicKey"}) return NativeCommand::SecureVaultNostrPublicKey;
    if (value == QStringView{u"secureVaultNostrSign"}) return NativeCommand::SecureVaultNostrSign;
    if (value == QStringView{u"secureVaultDeriveNostrSigner"}) return NativeCommand::SecureVaultDeriveNostrSigner;
    if (value == QStringView{u"secureVaultNip44Encrypt"}) return NativeCommand::SecureVaultNip44Encrypt;
    if (value == QStringView{u"secureVaultNip44Decrypt"}) return NativeCommand::SecureVaultNip44Decrypt;
    if (value == QStringView{u"secureVaultDhtPublicKey"}) return NativeCommand::SecureVaultDhtPublicKey;
    if (value == QStringView{u"secureVaultDhtSign"}) return NativeCommand::SecureVaultDhtSign;
    if (value == QStringView{u"secureVaultDeriveGroupTransport"}) return NativeCommand::SecureVaultDeriveGroupTransport;
    if (value == QStringView{u"secureVaultSealGroupPayload"}) return NativeCommand::SecureVaultSealGroupPayload;
    if (value == QStringView{u"secureVaultOpenGroupPayload"}) return NativeCommand::SecureVaultOpenGroupPayload;
    if (value == QStringView{u"secureVaultSealHandleForGroup"}) return NativeCommand::SecureVaultSealHandleForGroup;
    if (value == QStringView{u"secureVaultOpenHandleFromGroup"}) return NativeCommand::SecureVaultOpenHandleFromGroup;
    if (value == QStringView{u"secureVaultWrapHandleForRecovery"}) return NativeCommand::SecureVaultWrapHandleForRecovery;
    if (value == QStringView{u"secureVaultOpenHandleFromRecovery"}) return NativeCommand::SecureVaultOpenHandleFromRecovery;
    if (value == QStringView{u"secureVaultWrapRecoveryRecord"}) return NativeCommand::SecureVaultWrapRecoveryRecord;
    if (value == QStringView{u"secureVaultOpenRecoveryRecord"}) return NativeCommand::SecureVaultOpenRecoveryRecord;
    if (value == QStringView{u"secureVaultRotateGroupKey"}) return NativeCommand::SecureVaultRotateGroupKey;
    if (value == QStringView{u"secureVaultOpenGroupKeyPackage"}) return NativeCommand::SecureVaultOpenGroupKeyPackage;
    if (value == QStringView{u"secureVaultCreateOnionService"}) return NativeCommand::SecureVaultCreateOnionService;
    if (value == QStringView{u"deriveRecoveryKey"}) return NativeCommand::DeriveRecoveryKey;
    if (value == QStringView{u"exportRecoveryIdentityWrapped"}) return NativeCommand::ExportRecoveryIdentityWrapped;
    if (value == QStringView{u"validateRecoveryIdentityWrapped"}) return NativeCommand::ValidateRecoveryIdentityWrapped;
    if (value == QStringView{u"restoreRecoveryIdentityWrapped"}) return NativeCommand::RestoreRecoveryIdentityWrapped;
    if (value == QStringView{u"pqKemGenerateKeyPair"}) return NativeCommand::PqKemGenerateKeyPair;
    if (value == QStringView{u"pqKemEncapsulate"}) return NativeCommand::PqKemEncapsulate;
    if (value == QStringView{u"pqKemDecapsulate"}) return NativeCommand::PqKemDecapsulate;
    if (value == QStringView{u"signIdentityTransparency"}) return NativeCommand::SignIdentityTransparency;
    if (value == QStringView{u"verifyIdentityTransparency"}) return NativeCommand::VerifyIdentityTransparency;
    if (value == QStringView{u"getState"}) return NativeCommand::GetState;
    if (value == QStringView{u"saveSettings"}) return NativeCommand::SaveSettings;
    if (value == QStringView{u"createOffer"}) return NativeCommand::CreateOffer;
    if (value == QStringView{u"createOnionOffer"}) return NativeCommand::CreateOnionOffer;
    if (value == QStringView{u"joinOnion"}) return NativeCommand::JoinOnion;
    if (value == QStringView{u"createAnswer"}) return NativeCommand::CreateAnswer;
    if (value == QStringView{u"applyAnswer"}) return NativeCommand::ApplyAnswer;
    if (value == QStringView{u"disconnect"}) return NativeCommand::Disconnect;
    if (value == QStringView{u"panicWipe"}) return NativeCommand::PanicWipe;
    if (value == QStringView{u"verifySafety"}) return NativeCommand::VerifySafety;
    if (value == QStringView{u"getMediaKeys"}) return NativeCommand::GetMediaKeys;
    if (value == QStringView{u"sendChat"}) return NativeCommand::SendChat;
    if (value == QStringView{u"editMessage"}) return NativeCommand::EditMessage;
    if (value == QStringView{u"reactMessage"}) return NativeCommand::ReactMessage;
    if (value == QStringView{u"typing"}) return NativeCommand::Typing;
    if (value == QStringView{u"markRead"}) return NativeCommand::MarkRead;
    if (value == QStringView{u"sendCollaborationEvent"}) return NativeCommand::SendCollaborationEvent;
    if (value == QStringView{u"sendFile"}) return NativeCommand::SendFile;
    if (value == QStringView{u"acceptIncoming"}) return NativeCommand::AcceptIncoming;
    if (value == QStringView{u"rejectIncoming"}) return NativeCommand::RejectIncoming;
    if (value == QStringView{u"setTransferPaused"}) return NativeCommand::SetTransferPaused;
    if (value == QStringView{u"sendMediaSignal"}) return NativeCommand::SendMediaSignal;
    if (value == QStringView{u"sendOnionMediaChunk"}) return NativeCommand::SendOnionMediaChunk;
    if (value == QStringView{u"setCallActive"}) return NativeCommand::SetCallActive;
    if (value == QStringView{u"shareLocalPort"}) return NativeCommand::ShareLocalPort;
    if (value == QStringView{u"acceptLocalLink"}) return NativeCommand::AcceptLocalLink;
    if (value == QStringView{u"rejectLocalLink"}) return NativeCommand::RejectLocalLink;
    if (value == QStringView{u"revokeLocalLink"}) return NativeCommand::RevokeLocalLink;
    if (value == QStringView{u"approveLocalLinkConnection"}) return NativeCommand::ApproveLocalLinkConnection;
    if (value == QStringView{u"denyLocalLinkConnection"}) return NativeCommand::DenyLocalLinkConnection;
    if (value == QStringView{u"trustCurrentPeer"}) return NativeCommand::TrustCurrentPeer;
    if (value == QStringView{u"removeTrustedPeer"}) return NativeCommand::RemoveTrustedPeer;
    if (value == QStringView{u"regenerateDeviceIdentity"}) return NativeCommand::RegenerateDeviceIdentity;
    if (value == QStringView{u"proposeKeyRotation"}) return NativeCommand::ProposeKeyRotation;
    if (value == QStringView{u"voteKeyRotation"}) return NativeCommand::VoteKeyRotation;
    if (value == QStringView{u"connectionTest"}) return NativeCommand::ConnectionTest;
    if (value == QStringView{u"getDiagnostics"}) return NativeCommand::GetDiagnostics;
    if (value == QStringView{u"shutdown"}) return NativeCommand::Shutdown;
    return std::nullopt;
}

template <typename Handler>
decltype(auto) dispatchNativeCommand(NativeCommand command, Handler&& handler) {
    switch (command) {
        case NativeCommand::SecureVaultDestroyAll: return std::forward<Handler>(handler)(std::integral_constant<NativeCommand, NativeCommand::SecureVaultDestroyAll>{});
        case NativeCommand::SecureVaultLock: return std::forward<Handler>(handler)(std::integral_constant<NativeCommand, NativeCommand::SecureVaultLock>{});
        case NativeCommand::SecureVaultStatus: return std::forward<Handler>(handler)(std::integral_constant<NativeCommand, NativeCommand::SecureVaultStatus>{});
        case NativeCommand::SecureVaultContains: return std::forward<Handler>(handler)(std::integral_constant<NativeCommand, NativeCommand::SecureVaultContains>{});
        case NativeCommand::SecureVaultFind: return std::forward<Handler>(handler)(std::integral_constant<NativeCommand, NativeCommand::SecureVaultFind>{});
        case NativeCommand::SecureVaultGenerate: return std::forward<Handler>(handler)(std::integral_constant<NativeCommand, NativeCommand::SecureVaultGenerate>{});
        case NativeCommand::SecureVaultMigrateLegacy: return std::forward<Handler>(handler)(std::integral_constant<NativeCommand, NativeCommand::SecureVaultMigrateLegacy>{});
        case NativeCommand::SecureVaultDerive: return std::forward<Handler>(handler)(std::integral_constant<NativeCommand, NativeCommand::SecureVaultDerive>{});
        case NativeCommand::SecureVaultSeal: return std::forward<Handler>(handler)(std::integral_constant<NativeCommand, NativeCommand::SecureVaultSeal>{});
        case NativeCommand::SecureVaultWrap: return std::forward<Handler>(handler)(std::integral_constant<NativeCommand, NativeCommand::SecureVaultWrap>{});
        case NativeCommand::SecureVaultImportWrapped: return std::forward<Handler>(handler)(std::integral_constant<NativeCommand, NativeCommand::SecureVaultImportWrapped>{});
        case NativeCommand::SecureVaultOpen: return std::forward<Handler>(handler)(std::integral_constant<NativeCommand, NativeCommand::SecureVaultOpen>{});
        case NativeCommand::SecureVaultHmac: return std::forward<Handler>(handler)(std::integral_constant<NativeCommand, NativeCommand::SecureVaultHmac>{});
        case NativeCommand::SecureVaultDigest: return std::forward<Handler>(handler)(std::integral_constant<NativeCommand, NativeCommand::SecureVaultDigest>{});
        case NativeCommand::SecureVaultDestroy: return std::forward<Handler>(handler)(std::integral_constant<NativeCommand, NativeCommand::SecureVaultDestroy>{});
        case NativeCommand::SecureVaultPurgeExpired: return std::forward<Handler>(handler)(std::integral_constant<NativeCommand, NativeCommand::SecureVaultPurgeExpired>{});
        case NativeCommand::SecureVaultAntiRollbackGet: return std::forward<Handler>(handler)(std::integral_constant<NativeCommand, NativeCommand::SecureVaultAntiRollbackGet>{});
        case NativeCommand::SecureVaultAntiRollbackAdvance: return std::forward<Handler>(handler)(std::integral_constant<NativeCommand, NativeCommand::SecureVaultAntiRollbackAdvance>{});
        case NativeCommand::SecureVaultNostrPublicKey: return std::forward<Handler>(handler)(std::integral_constant<NativeCommand, NativeCommand::SecureVaultNostrPublicKey>{});
        case NativeCommand::SecureVaultNostrSign: return std::forward<Handler>(handler)(std::integral_constant<NativeCommand, NativeCommand::SecureVaultNostrSign>{});
        case NativeCommand::SecureVaultDeriveNostrSigner: return std::forward<Handler>(handler)(std::integral_constant<NativeCommand, NativeCommand::SecureVaultDeriveNostrSigner>{});
        case NativeCommand::SecureVaultNip44Encrypt: return std::forward<Handler>(handler)(std::integral_constant<NativeCommand, NativeCommand::SecureVaultNip44Encrypt>{});
        case NativeCommand::SecureVaultNip44Decrypt: return std::forward<Handler>(handler)(std::integral_constant<NativeCommand, NativeCommand::SecureVaultNip44Decrypt>{});
        case NativeCommand::SecureVaultDhtPublicKey: return std::forward<Handler>(handler)(std::integral_constant<NativeCommand, NativeCommand::SecureVaultDhtPublicKey>{});
        case NativeCommand::SecureVaultDhtSign: return std::forward<Handler>(handler)(std::integral_constant<NativeCommand, NativeCommand::SecureVaultDhtSign>{});
        case NativeCommand::SecureVaultDeriveGroupTransport: return std::forward<Handler>(handler)(std::integral_constant<NativeCommand, NativeCommand::SecureVaultDeriveGroupTransport>{});
        case NativeCommand::SecureVaultSealGroupPayload: return std::forward<Handler>(handler)(std::integral_constant<NativeCommand, NativeCommand::SecureVaultSealGroupPayload>{});
        case NativeCommand::SecureVaultOpenGroupPayload: return std::forward<Handler>(handler)(std::integral_constant<NativeCommand, NativeCommand::SecureVaultOpenGroupPayload>{});
        case NativeCommand::SecureVaultSealHandleForGroup: return std::forward<Handler>(handler)(std::integral_constant<NativeCommand, NativeCommand::SecureVaultSealHandleForGroup>{});
        case NativeCommand::SecureVaultOpenHandleFromGroup: return std::forward<Handler>(handler)(std::integral_constant<NativeCommand, NativeCommand::SecureVaultOpenHandleFromGroup>{});
        case NativeCommand::SecureVaultWrapHandleForRecovery: return std::forward<Handler>(handler)(std::integral_constant<NativeCommand, NativeCommand::SecureVaultWrapHandleForRecovery>{});
        case NativeCommand::SecureVaultOpenHandleFromRecovery: return std::forward<Handler>(handler)(std::integral_constant<NativeCommand, NativeCommand::SecureVaultOpenHandleFromRecovery>{});
        case NativeCommand::SecureVaultWrapRecoveryRecord: return std::forward<Handler>(handler)(std::integral_constant<NativeCommand, NativeCommand::SecureVaultWrapRecoveryRecord>{});
        case NativeCommand::SecureVaultOpenRecoveryRecord: return std::forward<Handler>(handler)(std::integral_constant<NativeCommand, NativeCommand::SecureVaultOpenRecoveryRecord>{});
        case NativeCommand::SecureVaultRotateGroupKey: return std::forward<Handler>(handler)(std::integral_constant<NativeCommand, NativeCommand::SecureVaultRotateGroupKey>{});
        case NativeCommand::SecureVaultOpenGroupKeyPackage: return std::forward<Handler>(handler)(std::integral_constant<NativeCommand, NativeCommand::SecureVaultOpenGroupKeyPackage>{});
        case NativeCommand::SecureVaultCreateOnionService: return std::forward<Handler>(handler)(std::integral_constant<NativeCommand, NativeCommand::SecureVaultCreateOnionService>{});
        case NativeCommand::DeriveRecoveryKey: return std::forward<Handler>(handler)(std::integral_constant<NativeCommand, NativeCommand::DeriveRecoveryKey>{});
        case NativeCommand::ExportRecoveryIdentityWrapped: return std::forward<Handler>(handler)(std::integral_constant<NativeCommand, NativeCommand::ExportRecoveryIdentityWrapped>{});
        case NativeCommand::ValidateRecoveryIdentityWrapped: return std::forward<Handler>(handler)(std::integral_constant<NativeCommand, NativeCommand::ValidateRecoveryIdentityWrapped>{});
        case NativeCommand::RestoreRecoveryIdentityWrapped: return std::forward<Handler>(handler)(std::integral_constant<NativeCommand, NativeCommand::RestoreRecoveryIdentityWrapped>{});
        case NativeCommand::PqKemGenerateKeyPair: return std::forward<Handler>(handler)(std::integral_constant<NativeCommand, NativeCommand::PqKemGenerateKeyPair>{});
        case NativeCommand::PqKemEncapsulate: return std::forward<Handler>(handler)(std::integral_constant<NativeCommand, NativeCommand::PqKemEncapsulate>{});
        case NativeCommand::PqKemDecapsulate: return std::forward<Handler>(handler)(std::integral_constant<NativeCommand, NativeCommand::PqKemDecapsulate>{});
        case NativeCommand::SignIdentityTransparency: return std::forward<Handler>(handler)(std::integral_constant<NativeCommand, NativeCommand::SignIdentityTransparency>{});
        case NativeCommand::VerifyIdentityTransparency: return std::forward<Handler>(handler)(std::integral_constant<NativeCommand, NativeCommand::VerifyIdentityTransparency>{});
        case NativeCommand::GetState: return std::forward<Handler>(handler)(std::integral_constant<NativeCommand, NativeCommand::GetState>{});
        case NativeCommand::SaveSettings: return std::forward<Handler>(handler)(std::integral_constant<NativeCommand, NativeCommand::SaveSettings>{});
        case NativeCommand::CreateOffer: return std::forward<Handler>(handler)(std::integral_constant<NativeCommand, NativeCommand::CreateOffer>{});
        case NativeCommand::CreateOnionOffer: return std::forward<Handler>(handler)(std::integral_constant<NativeCommand, NativeCommand::CreateOnionOffer>{});
        case NativeCommand::JoinOnion: return std::forward<Handler>(handler)(std::integral_constant<NativeCommand, NativeCommand::JoinOnion>{});
        case NativeCommand::CreateAnswer: return std::forward<Handler>(handler)(std::integral_constant<NativeCommand, NativeCommand::CreateAnswer>{});
        case NativeCommand::ApplyAnswer: return std::forward<Handler>(handler)(std::integral_constant<NativeCommand, NativeCommand::ApplyAnswer>{});
        case NativeCommand::Disconnect: return std::forward<Handler>(handler)(std::integral_constant<NativeCommand, NativeCommand::Disconnect>{});
        case NativeCommand::PanicWipe: return std::forward<Handler>(handler)(std::integral_constant<NativeCommand, NativeCommand::PanicWipe>{});
        case NativeCommand::VerifySafety: return std::forward<Handler>(handler)(std::integral_constant<NativeCommand, NativeCommand::VerifySafety>{});
        case NativeCommand::GetMediaKeys: return std::forward<Handler>(handler)(std::integral_constant<NativeCommand, NativeCommand::GetMediaKeys>{});
        case NativeCommand::SendChat: return std::forward<Handler>(handler)(std::integral_constant<NativeCommand, NativeCommand::SendChat>{});
        case NativeCommand::EditMessage: return std::forward<Handler>(handler)(std::integral_constant<NativeCommand, NativeCommand::EditMessage>{});
        case NativeCommand::ReactMessage: return std::forward<Handler>(handler)(std::integral_constant<NativeCommand, NativeCommand::ReactMessage>{});
        case NativeCommand::Typing: return std::forward<Handler>(handler)(std::integral_constant<NativeCommand, NativeCommand::Typing>{});
        case NativeCommand::MarkRead: return std::forward<Handler>(handler)(std::integral_constant<NativeCommand, NativeCommand::MarkRead>{});
        case NativeCommand::SendCollaborationEvent: return std::forward<Handler>(handler)(std::integral_constant<NativeCommand, NativeCommand::SendCollaborationEvent>{});
        case NativeCommand::SendFile: return std::forward<Handler>(handler)(std::integral_constant<NativeCommand, NativeCommand::SendFile>{});
        case NativeCommand::AcceptIncoming: return std::forward<Handler>(handler)(std::integral_constant<NativeCommand, NativeCommand::AcceptIncoming>{});
        case NativeCommand::RejectIncoming: return std::forward<Handler>(handler)(std::integral_constant<NativeCommand, NativeCommand::RejectIncoming>{});
        case NativeCommand::SetTransferPaused: return std::forward<Handler>(handler)(std::integral_constant<NativeCommand, NativeCommand::SetTransferPaused>{});
        case NativeCommand::SendMediaSignal: return std::forward<Handler>(handler)(std::integral_constant<NativeCommand, NativeCommand::SendMediaSignal>{});
        case NativeCommand::SendOnionMediaChunk: return std::forward<Handler>(handler)(std::integral_constant<NativeCommand, NativeCommand::SendOnionMediaChunk>{});
        case NativeCommand::SetCallActive: return std::forward<Handler>(handler)(std::integral_constant<NativeCommand, NativeCommand::SetCallActive>{});
        case NativeCommand::ShareLocalPort: return std::forward<Handler>(handler)(std::integral_constant<NativeCommand, NativeCommand::ShareLocalPort>{});
        case NativeCommand::AcceptLocalLink: return std::forward<Handler>(handler)(std::integral_constant<NativeCommand, NativeCommand::AcceptLocalLink>{});
        case NativeCommand::RejectLocalLink: return std::forward<Handler>(handler)(std::integral_constant<NativeCommand, NativeCommand::RejectLocalLink>{});
        case NativeCommand::RevokeLocalLink: return std::forward<Handler>(handler)(std::integral_constant<NativeCommand, NativeCommand::RevokeLocalLink>{});
        case NativeCommand::ApproveLocalLinkConnection: return std::forward<Handler>(handler)(std::integral_constant<NativeCommand, NativeCommand::ApproveLocalLinkConnection>{});
        case NativeCommand::DenyLocalLinkConnection: return std::forward<Handler>(handler)(std::integral_constant<NativeCommand, NativeCommand::DenyLocalLinkConnection>{});
        case NativeCommand::TrustCurrentPeer: return std::forward<Handler>(handler)(std::integral_constant<NativeCommand, NativeCommand::TrustCurrentPeer>{});
        case NativeCommand::RemoveTrustedPeer: return std::forward<Handler>(handler)(std::integral_constant<NativeCommand, NativeCommand::RemoveTrustedPeer>{});
        case NativeCommand::RegenerateDeviceIdentity: return std::forward<Handler>(handler)(std::integral_constant<NativeCommand, NativeCommand::RegenerateDeviceIdentity>{});
        case NativeCommand::ProposeKeyRotation: return std::forward<Handler>(handler)(std::integral_constant<NativeCommand, NativeCommand::ProposeKeyRotation>{});
        case NativeCommand::VoteKeyRotation: return std::forward<Handler>(handler)(std::integral_constant<NativeCommand, NativeCommand::VoteKeyRotation>{});
        case NativeCommand::ConnectionTest: return std::forward<Handler>(handler)(std::integral_constant<NativeCommand, NativeCommand::ConnectionTest>{});
        case NativeCommand::GetDiagnostics: return std::forward<Handler>(handler)(std::integral_constant<NativeCommand, NativeCommand::GetDiagnostics>{});
        case NativeCommand::Shutdown: return std::forward<Handler>(handler)(std::integral_constant<NativeCommand, NativeCommand::Shutdown>{});
    }
    std::terminate();
}

struct SystemRendererReadyRequest {

};

struct SystemRendererReadyResponse {
    bool value{};
};

struct SystemUpdateInfoRequest {

};

struct SystemUpdateInfoResponse {
    QString version{};
    bool supported{};
};

struct SystemUpdateStartupCheckRequest {

};

struct SystemUpdateStartupCheckResponse {
    std::optional<QString> value{};
};

struct SystemUpdateCheckRequest {

};

struct SystemUpdateCheckResponse {
    std::optional<QString> value{};
};

struct SystemUpdateInstallRequest {

};

struct SystemUpdateInstallResponse {
    std::optional<QString> value{};
};

struct BackendSessionCreateRequest {
    std::optional<QString> label;
    std::optional<QString> expectedFingerprint;
};

struct BackendSessionCreateResponse {
    QString nativeSessionId{};
    QString label{};
    QCborValue expectedFingerprint{};
    bool ready{};
    bool closed{};
};

struct BackendSessionCloseRequest {
    QString nativeSessionId{};
};

struct BackendSessionCloseResponse {
    bool value{};
};

struct BackendSessionListRequest {

};

struct BackendSessionListResponse {
    QVector<QCborMap> value{};
};

struct BackendRestartRequest {

};

struct BackendRestartResponse {
    bool value{};
};

struct DiagnosticsSummaryRequest {

};

struct DiagnosticsSummaryResponse {
    bool backendReady{};
    qint64 restartAttempts{};
    QString networkMode{};
    QVector<QCborMap> nativeSessions{};
    QCborMap onionGateway{};
    QCborMap mediaRelay{};
    std::optional<QCborMap> networkPrivacy{};
    QVector<QCborMap> filesystemCapabilities{};
    QVector<QCborMap> events{};
};

struct DiagnosticsExportRequest {

};

struct DiagnosticsExportResponse {
    std::optional<QString> value{};
};

struct RecoverySelectRequest {

};

struct RecoverySelectResponse {
    std::optional<QCborMap> value{};
};

struct RecoveryExportRequest {
    QString password{};
    QString confirmPassword{};
    std::optional<bool> includeRecoveryCodes;
};

struct RecoveryExportResponse {
    std::optional<QCborMap> value{};
};

struct RecoveryVerifyRequest {
    QString path{};
    std::optional<QString> password;
    std::optional<QVector<QString>> recoveryCodes;
};

struct RecoveryVerifyResponse {
    QString ok{};
    QCborMap metadata{};
    QCborValue fingerprint{};
    qint64 contacts{};
    qint64 groups{};
    bool hasOnionIdentity{};
    bool hasRendezvousIdentity{};
};

struct RecoveryImportRequest {
    std::optional<QString> path;
    std::optional<QString> password;
    std::optional<QCborValue> recoveryCodes;
};

struct RecoveryImportResponse {
    QString ok{};
    QCborMap metadata{};
    QCborValue fingerprint{};
    qint64 contacts{};
    qint64 groups{};
    QString networkMode{};
    QString reloadRequired{};
};

struct RecoverySaveCodesRequest {
    QString recoveryId{};
    QString createdAt{};
    QVector<QString> codes{};
};

struct RecoverySaveCodesResponse {
    std::optional<QString> value{};
};

struct DialogSelectFileRequest {

};

struct DialogSelectFileResponse {
    std::optional<QString> value{};
};

struct DialogSelectImageRequest {

};

struct DialogSelectImageResponse {
    std::optional<QString> value{};
};

struct DialogSelectFolderRequest {
    std::optional<QString> initialPath;
};

struct DialogSelectFolderResponse {
    std::optional<QString> value{};
};

struct FileRegisterDroppedRequest {
    std::optional<QString> path;
};

struct FileRegisterDroppedResponse {
    QString value{};
};

struct FileInspectRequest {
    QString path{};
};

struct FileInspectResponse {
    QString path{};
    QString fileName{};
    QCborValue size{};
    QString modifiedAt{};
    QString sha256{};
    QString extension{};
    QString mime{};
    QString detectedType{};
    bool extensionMismatch{};
    QString risk{};
    bool activeContent{};
    QString warning{};
};

struct FileCreateChildRequest {
    QString directory{};
    QString name{};
};

struct FileCreateChildResponse {
    QString value{};
};

struct FileExportCopyRequest {
    QString source{};
    QString destination{};
    QString name{};
};

struct FileExportCopyResponse {
    QString value{};
};

struct TransferQueueLoadRequest {

};

struct TransferQueueLoadResponse {
    QVector<QCborMap> value{};
};

struct TransferQueueSaveRequest {
    QVector<QCborMap> value{};
};

struct TransferQueueSaveResponse {
    QVector<QCborMap> value{};
};

struct DefenderStatusRequest {

};

struct DefenderStatusResponse {
    bool available{};
    QString reason{};
    std::optional<qint64> checkedAt;
};

struct DefenderScanRequest {
    QString path{};
};

struct DefenderScanResponse {
    QString scanned{};
    bool clean{};
    bool threat{};
};

struct ImageSanitizeRequest {
    QString path{};
};

struct ImageSanitizeResponse {
    QString path{};
    QString fileName{};
    QString mime{};
    qint64 width{};
    qint64 height{};
    qint64 size{};
};

struct ImageLoadSafeRequest {
    QString path{};
};

struct ImageLoadSafeResponse {
    QString dataUrl{};
    QString mime{};
    qint64 width{};
    qint64 height{};
    qint64 size{};
};

struct VoiceSaveClipRequest {
    std::optional<QCborValue> data;
    std::optional<QString> mime;
    std::optional<double> durationMs;
};

struct VoiceSaveClipResponse {
    QString path{};
    QString fileName{};
    QString mime{};
    qint64 size{};
    qint64 durationMs{};
};

struct VoiceLoadClipRequest {
    QString path{};
};

struct VoiceLoadClipResponse {
    QString dataUrl{};
    QString mime{};
    qint64 size{};
};

struct MediaGetAccelerationInfoRequest {

};

struct MediaGetAccelerationInfoResponse {
    bool zeroCopyRequested{};
    bool gpuRasterizationRequested{};
    QString gpuCompositing{};
    QString videoDecode{};
    QString videoEncode{};
    bool hardwareVideoDecodeAvailable{};
    bool hardwareVideoEncodeAvailable{};
    bool gpuCompositingAvailable{};
    QVector<QCborMap> devices{};
};

struct MediaGetDesktopSourcesRequest {

};

struct MediaGetDesktopSourcesResponse {
    QVector<QCborMap> value{};
};

struct UiPreferencesLoadRequest {

};

struct UiPreferencesLoadResponse {
    std::optional<QString> audioinput;
    std::optional<QString> videoinput;
    std::optional<QString> audiooutput;
    std::optional<double> outputVolume;
    std::optional<double> microphoneVolume;
    std::optional<bool> pushToTalk;
    std::optional<QString> pushToTalkKey;
    std::optional<bool> voiceActivation;
    std::optional<double> voiceActivationThreshold;
    std::optional<qint64> voiceActivationHangoverMs;
    std::optional<QString> callQuality;
    std::optional<QString> groupMediaTransport;
    std::optional<QVector<QString>> mediaRelayUrls;
    std::optional<QString> screenQuality;
    std::optional<qint64> screenFrameRate;
    std::optional<QString> screenCursor;
    std::optional<bool> shareSystemAudio;
    std::optional<bool> preferHardwareMedia;
    std::optional<QString> videoCodec;
    std::optional<QString> screenContentMode;
    std::optional<bool> onboardingComplete;
    std::optional<QString> username;
    std::optional<bool> screenCaptureProtection;
    std::optional<QString> onionAddress;
    std::optional<QVector<QString>> nostrRelays;
    std::optional<QString> magnetDht;
    std::optional<QString> trafficCamouflage;
    std::optional<qint64> highPrivacyRecordBytes;
    std::optional<qint64> highPrivacyIntervalMs;
    std::optional<bool> highPrivacyGroupCalls;
    std::optional<qint64> highPrivacyGroupEpochMs;
    std::optional<qint64> highPrivacyGroupStopPaddingEpochs;
    std::optional<QString> highPrivacyGroupRelayMode;
    std::optional<qint64> highPrivacyGroupBatchSlots;
    std::optional<qint64> highPrivacyGroupIdentifierEpochs;
    std::optional<qint64> highPrivacyMaxDeliveryDelayMs;
    std::optional<qint64> highPrivacyFilePaddingRecords;
    std::optional<qint64> highPrivacyStartPaddingRecords;
    std::optional<qint64> highPrivacyStopPaddingRecords;
    std::optional<bool> networkPrivacyContinuousTest;
    std::optional<qint64> networkPrivacyTestIntervalSeconds;
    std::optional<QString> networkMode;
    std::optional<bool> torOnly;
    std::optional<bool> directNetworkConsent;
    std::optional<QString> torSocksHost;
    std::optional<qint64> torSocksPort;
    std::optional<QString> torControlHost;
    std::optional<qint64> torControlPort;
    std::optional<QCborValue> torControlCookiePath;
    std::optional<QCborValue> torBinaryPath;
    std::optional<bool> torRuntimeManaged;
    std::optional<bool> torRuntimeAutoStart;
    std::optional<qint64> onionVirtualPort;
    std::optional<qint64> onionLocalPort;
    std::optional<bool> onionAutoStart;
    std::optional<qint64> uploadLimitKbps;
    std::optional<qint64> downloadLimitKbps;
    std::optional<qint64> concurrentTransfers;
    std::optional<QString> defenderMode;
    std::optional<QString> theme;
    std::optional<QString> density;
    std::optional<double> fontScale;
    std::optional<bool> reducedMotion;
    std::optional<bool> highContrast;
    std::optional<bool> colorBlindMode;
    std::optional<bool> underlineLinks;
    std::optional<bool> readReceipts;
    std::optional<bool> typingIndicators;
    std::optional<QString> emojiSkinTone;
    std::optional<QVector<QString>> recentEmoji;
    std::optional<QVector<QCborValue>> serviceProfiles;
    std::optional<QCborValue> receiveDirectory;
    std::optional<QString> receiveDirectoryLabel;
};

struct UiPreferencesSaveRequest {
    std::optional<QString> audioinput;
    std::optional<QString> videoinput;
    std::optional<QString> audiooutput;
    std::optional<double> outputVolume;
    std::optional<double> microphoneVolume;
    std::optional<bool> pushToTalk;
    std::optional<QString> pushToTalkKey;
    std::optional<bool> voiceActivation;
    std::optional<double> voiceActivationThreshold;
    std::optional<qint64> voiceActivationHangoverMs;
    std::optional<QString> callQuality;
    std::optional<QString> groupMediaTransport;
    std::optional<QVector<QString>> mediaRelayUrls;
    std::optional<QString> screenQuality;
    std::optional<qint64> screenFrameRate;
    std::optional<QString> screenCursor;
    std::optional<bool> shareSystemAudio;
    std::optional<bool> preferHardwareMedia;
    std::optional<QString> videoCodec;
    std::optional<QString> screenContentMode;
    std::optional<bool> onboardingComplete;
    std::optional<QString> username;
    std::optional<bool> screenCaptureProtection;
    std::optional<QString> onionAddress;
    std::optional<QVector<QString>> nostrRelays;
    std::optional<QString> magnetDht;
    std::optional<QString> trafficCamouflage;
    std::optional<qint64> highPrivacyRecordBytes;
    std::optional<qint64> highPrivacyIntervalMs;
    std::optional<bool> highPrivacyGroupCalls;
    std::optional<qint64> highPrivacyGroupEpochMs;
    std::optional<qint64> highPrivacyGroupStopPaddingEpochs;
    std::optional<QString> highPrivacyGroupRelayMode;
    std::optional<qint64> highPrivacyGroupBatchSlots;
    std::optional<qint64> highPrivacyGroupIdentifierEpochs;
    std::optional<qint64> highPrivacyMaxDeliveryDelayMs;
    std::optional<qint64> highPrivacyFilePaddingRecords;
    std::optional<qint64> highPrivacyStartPaddingRecords;
    std::optional<qint64> highPrivacyStopPaddingRecords;
    std::optional<bool> networkPrivacyContinuousTest;
    std::optional<qint64> networkPrivacyTestIntervalSeconds;
    std::optional<QString> networkMode;
    std::optional<bool> torOnly;
    std::optional<bool> directNetworkConsent;
    std::optional<QString> torSocksHost;
    std::optional<qint64> torSocksPort;
    std::optional<QString> torControlHost;
    std::optional<qint64> torControlPort;
    std::optional<QCborValue> torControlCookiePath;
    std::optional<QCborValue> torBinaryPath;
    std::optional<bool> torRuntimeManaged;
    std::optional<bool> torRuntimeAutoStart;
    std::optional<qint64> onionVirtualPort;
    std::optional<qint64> onionLocalPort;
    std::optional<bool> onionAutoStart;
    std::optional<qint64> uploadLimitKbps;
    std::optional<qint64> downloadLimitKbps;
    std::optional<qint64> concurrentTransfers;
    std::optional<QString> defenderMode;
    std::optional<QString> theme;
    std::optional<QString> density;
    std::optional<double> fontScale;
    std::optional<bool> reducedMotion;
    std::optional<bool> highContrast;
    std::optional<bool> colorBlindMode;
    std::optional<bool> underlineLinks;
    std::optional<bool> readReceipts;
    std::optional<bool> typingIndicators;
    std::optional<QString> emojiSkinTone;
    std::optional<QVector<QString>> recentEmoji;
    std::optional<QVector<QCborValue>> serviceProfiles;
    std::optional<QCborValue> receiveDirectory;
    std::optional<QString> receiveDirectoryLabel;
};

struct UiPreferencesSaveResponse {
    std::optional<QString> audioinput;
    std::optional<QString> videoinput;
    std::optional<QString> audiooutput;
    std::optional<double> outputVolume;
    std::optional<double> microphoneVolume;
    std::optional<bool> pushToTalk;
    std::optional<QString> pushToTalkKey;
    std::optional<bool> voiceActivation;
    std::optional<double> voiceActivationThreshold;
    std::optional<qint64> voiceActivationHangoverMs;
    std::optional<QString> callQuality;
    std::optional<QString> groupMediaTransport;
    std::optional<QVector<QString>> mediaRelayUrls;
    std::optional<QString> screenQuality;
    std::optional<qint64> screenFrameRate;
    std::optional<QString> screenCursor;
    std::optional<bool> shareSystemAudio;
    std::optional<bool> preferHardwareMedia;
    std::optional<QString> videoCodec;
    std::optional<QString> screenContentMode;
    std::optional<bool> onboardingComplete;
    std::optional<QString> username;
    std::optional<bool> screenCaptureProtection;
    std::optional<QString> onionAddress;
    std::optional<QVector<QString>> nostrRelays;
    std::optional<QString> magnetDht;
    std::optional<QString> trafficCamouflage;
    std::optional<qint64> highPrivacyRecordBytes;
    std::optional<qint64> highPrivacyIntervalMs;
    std::optional<bool> highPrivacyGroupCalls;
    std::optional<qint64> highPrivacyGroupEpochMs;
    std::optional<qint64> highPrivacyGroupStopPaddingEpochs;
    std::optional<QString> highPrivacyGroupRelayMode;
    std::optional<qint64> highPrivacyGroupBatchSlots;
    std::optional<qint64> highPrivacyGroupIdentifierEpochs;
    std::optional<qint64> highPrivacyMaxDeliveryDelayMs;
    std::optional<qint64> highPrivacyFilePaddingRecords;
    std::optional<qint64> highPrivacyStartPaddingRecords;
    std::optional<qint64> highPrivacyStopPaddingRecords;
    std::optional<bool> networkPrivacyContinuousTest;
    std::optional<qint64> networkPrivacyTestIntervalSeconds;
    std::optional<QString> networkMode;
    std::optional<bool> torOnly;
    std::optional<bool> directNetworkConsent;
    std::optional<QString> torSocksHost;
    std::optional<qint64> torSocksPort;
    std::optional<QString> torControlHost;
    std::optional<qint64> torControlPort;
    std::optional<QCborValue> torControlCookiePath;
    std::optional<QCborValue> torBinaryPath;
    std::optional<bool> torRuntimeManaged;
    std::optional<bool> torRuntimeAutoStart;
    std::optional<qint64> onionVirtualPort;
    std::optional<qint64> onionLocalPort;
    std::optional<bool> onionAutoStart;
    std::optional<qint64> uploadLimitKbps;
    std::optional<qint64> downloadLimitKbps;
    std::optional<qint64> concurrentTransfers;
    std::optional<QString> defenderMode;
    std::optional<QString> theme;
    std::optional<QString> density;
    std::optional<double> fontScale;
    std::optional<bool> reducedMotion;
    std::optional<bool> highContrast;
    std::optional<bool> colorBlindMode;
    std::optional<bool> underlineLinks;
    std::optional<bool> readReceipts;
    std::optional<bool> typingIndicators;
    std::optional<QString> emojiSkinTone;
    std::optional<QVector<QString>> recentEmoji;
    std::optional<QVector<QCborValue>> serviceProfiles;
    std::optional<QCborValue> receiveDirectory;
    std::optional<QString> receiveDirectoryLabel;
};

struct NetworkSetModeRequest {
    QString mode{};
};

struct NetworkSetModeResponse {
    std::optional<QString> audioinput;
    std::optional<QString> videoinput;
    std::optional<QString> audiooutput;
    std::optional<double> outputVolume;
    std::optional<double> microphoneVolume;
    std::optional<bool> pushToTalk;
    std::optional<QString> pushToTalkKey;
    std::optional<bool> voiceActivation;
    std::optional<double> voiceActivationThreshold;
    std::optional<qint64> voiceActivationHangoverMs;
    std::optional<QString> callQuality;
    std::optional<QString> groupMediaTransport;
    std::optional<QVector<QString>> mediaRelayUrls;
    std::optional<QString> screenQuality;
    std::optional<qint64> screenFrameRate;
    std::optional<QString> screenCursor;
    std::optional<bool> shareSystemAudio;
    std::optional<bool> preferHardwareMedia;
    std::optional<QString> videoCodec;
    std::optional<QString> screenContentMode;
    std::optional<bool> onboardingComplete;
    std::optional<QString> username;
    std::optional<bool> screenCaptureProtection;
    std::optional<QString> onionAddress;
    std::optional<QVector<QString>> nostrRelays;
    std::optional<QString> magnetDht;
    std::optional<QString> trafficCamouflage;
    std::optional<qint64> highPrivacyRecordBytes;
    std::optional<qint64> highPrivacyIntervalMs;
    std::optional<bool> highPrivacyGroupCalls;
    std::optional<qint64> highPrivacyGroupEpochMs;
    std::optional<qint64> highPrivacyGroupStopPaddingEpochs;
    std::optional<QString> highPrivacyGroupRelayMode;
    std::optional<qint64> highPrivacyGroupBatchSlots;
    std::optional<qint64> highPrivacyGroupIdentifierEpochs;
    std::optional<qint64> highPrivacyMaxDeliveryDelayMs;
    std::optional<qint64> highPrivacyFilePaddingRecords;
    std::optional<qint64> highPrivacyStartPaddingRecords;
    std::optional<qint64> highPrivacyStopPaddingRecords;
    std::optional<bool> networkPrivacyContinuousTest;
    std::optional<qint64> networkPrivacyTestIntervalSeconds;
    std::optional<QString> networkMode;
    std::optional<bool> torOnly;
    std::optional<bool> directNetworkConsent;
    std::optional<QString> torSocksHost;
    std::optional<qint64> torSocksPort;
    std::optional<QString> torControlHost;
    std::optional<qint64> torControlPort;
    std::optional<QCborValue> torControlCookiePath;
    std::optional<QCborValue> torBinaryPath;
    std::optional<bool> torRuntimeManaged;
    std::optional<bool> torRuntimeAutoStart;
    std::optional<qint64> onionVirtualPort;
    std::optional<qint64> onionLocalPort;
    std::optional<bool> onionAutoStart;
    std::optional<qint64> uploadLimitKbps;
    std::optional<qint64> downloadLimitKbps;
    std::optional<qint64> concurrentTransfers;
    std::optional<QString> defenderMode;
    std::optional<QString> theme;
    std::optional<QString> density;
    std::optional<double> fontScale;
    std::optional<bool> reducedMotion;
    std::optional<bool> highContrast;
    std::optional<bool> colorBlindMode;
    std::optional<bool> underlineLinks;
    std::optional<bool> readReceipts;
    std::optional<bool> typingIndicators;
    std::optional<QString> emojiSkinTone;
    std::optional<QVector<QString>> recentEmoji;
    std::optional<QVector<QCborValue>> serviceProfiles;
    std::optional<QCborValue> receiveDirectory;
    std::optional<QString> receiveDirectoryLabel;
};

struct NetworkQuiescedRequest {
    QString token{};
};

struct NetworkQuiescedResponse {
    bool value{};
};

struct NetworkGetModeRequest {

};

struct NetworkGetModeResponse {
    QString networkMode{};
    bool torOnly{};
    bool directNetworkConsent{};
};

struct NetworkPrivacyStateRequest {

};

struct NetworkPrivacyStateResponse {
    std::optional<QCborMap> value{};
};

struct NetworkPrivacyRefreshRequest {

};

struct NetworkPrivacyRefreshResponse {
    QString version{};
    qint64 updatedAt{};
    QString networkMode{};
    QString activeTransport{};
    bool trafficThroughTor{};
    bool udpEnabled{};
    QString coverTrafficProfile{};
    bool directExposureWarning{};
    QCborMap onionService{};
    QVector<QCborMap> relayReachability{};
    QCborMap dht{};
    QCborMap chatRoute{};
    QCborMap mediaRoute{};
    QCborMap leakTest{};
    bool continuousLeakTest{};
    qint64 intervalMs{};
    QVector<QCborMap> routeHistory{};
};

struct NetworkPrivacyRunLeakTestRequest {

};

struct NetworkPrivacyRunLeakTestResponse {
    QString version{};
    qint64 updatedAt{};
    QString networkMode{};
    QString activeTransport{};
    bool trafficThroughTor{};
    bool udpEnabled{};
    QString coverTrafficProfile{};
    bool directExposureWarning{};
    QCborMap onionService{};
    QVector<QCborMap> relayReachability{};
    QCborMap dht{};
    QCborMap chatRoute{};
    QCborMap mediaRoute{};
    QCborMap leakTest{};
    bool continuousLeakTest{};
    qint64 intervalMs{};
    QVector<QCborMap> routeHistory{};
};

struct NetworkPrivacyConfigureRequest {
    std::optional<bool> enabled;
    std::optional<double> intervalSeconds;
};

struct NetworkPrivacyConfigureResponse {
    QString version{};
    qint64 updatedAt{};
    QString networkMode{};
    QString activeTransport{};
    bool trafficThroughTor{};
    bool udpEnabled{};
    QString coverTrafficProfile{};
    bool directExposureWarning{};
    QCborMap onionService{};
    QVector<QCborMap> relayReachability{};
    QCborMap dht{};
    QCborMap chatRoute{};
    QCborMap mediaRoute{};
    QCborMap leakTest{};
    bool continuousLeakTest{};
    qint64 intervalMs{};
    QVector<QCborMap> routeHistory{};
};

struct NetworkPrivacyReportRouteRequest {
    std::optional<QCborValue> channel;
    std::optional<QCborValue> transport;
    std::optional<QCborValue> peer;
    std::optional<QCborValue> relay;
    std::optional<QCborValue> latencyMs;
    std::optional<QCborValue> success;
    std::optional<QCborValue> failoverReason;
    std::optional<QCborValue> throughTor;
};

struct NetworkPrivacyReportRouteResponse {
    QString channel{};
    QString transport{};
    QString peer{};
    QString relay{};
    bool throughTor{};
    qint64 latencyMs{};
    qint64 verifiedAt{};
    qint64 lastSuccessfulAt{};
    bool success{};
    QString failoverReason{};
};

struct CompromiseStatusRequest {

};

struct CompromiseStatusResponse {
    bool configured{};
    bool locked{};
    qint64 activatedAt{};
    qint64 unlockedAt{};
    qint64 failedAttempts{};
    qint64 backoffUntil{};
};

struct CompromiseConfigureRequest {
    std::optional<QString> currentPassword;
    std::optional<QString> password;
    std::optional<QString> confirmPassword;
};

struct CompromiseConfigureResponse {
    bool configured{};
    bool locked{};
    qint64 activatedAt{};
    qint64 unlockedAt{};
    qint64 failedAttempts{};
    qint64 backoffUntil{};
};

struct CompromiseActivateRequest {

};

struct CompromiseActivateResponse {
    bool configured{};
    bool locked{};
    qint64 activatedAt{};
    qint64 unlockedAt{};
    qint64 failedAttempts{};
    qint64 backoffUntil{};
};

struct CompromiseUnlockRequest {
    QString password{};
};

struct CompromiseUnlockResponse {
    bool configured{};
    bool locked{};
    qint64 activatedAt{};
    qint64 unlockedAt{};
    qint64 failedAttempts{};
    qint64 backoffUntil{};
};

struct SecurityPolicyNormalizeRequest {
    std::optional<QString> version;
    std::optional<QString> transportPolicy;
    std::optional<bool> filesAllowed;
    std::optional<QCborValue> maximumFileBytes;
    std::optional<bool> callsAllowed;
    std::optional<QString> capturePolicy;
    std::optional<bool> autoDeleteAfterSession;
    std::optional<bool> requireVerifiedIdentity;
    std::optional<qint64> minimumProtocolVersion;
};

struct SecurityPolicyNormalizeResponse {
    QString version{};
    QString transportPolicy{};
    bool filesAllowed{};
    QCborValue maximumFileBytes{};
    bool callsAllowed{};
    QString capturePolicy{};
    bool autoDeleteAfterSession{};
    bool requireVerifiedIdentity{};
    qint64 minimumProtocolVersion{};
};

struct SecurityPolicyEffectiveGroupRequest {
    QCborMap group{};
    QCborValue participantPolicies{};
};

struct SecurityPolicyEffectiveGroupResponse {
    QString version{};
    QString transportPolicy{};
    bool filesAllowed{};
    QCborValue maximumFileBytes{};
    bool callsAllowed{};
    QString capturePolicy{};
    bool autoDeleteAfterSession{};
    bool requireVerifiedIdentity{};
    qint64 minimumProtocolVersion{};
};

struct SecurityPolicyEvaluateRequest {
    QString action{};
    std::optional<QCborValue> contactId;
    std::optional<QCborValue> groupId;
    std::optional<QCborMap> securityPolicy;
    std::optional<QVector<QCborMap>> participantPolicies;
    std::optional<QString> transport;
    std::optional<bool> identityVerified;
    std::optional<qint64> protocolVersion;
    std::optional<QCborValue> fileSize;
};

struct SecurityPolicyEvaluateResponse {
    bool ok{};
    QCborMap policy{};
    QVector<QString> violations{};
    qint64 currentProtocolVersion{};
};

struct ContactsLoadRequest {

};

struct ContactsLoadResponse {
    QVector<QCborMap> value{};
};

struct ContactsSaveRequest {
    std::optional<QString> id;
    std::optional<QCborValue> fingerprint;
    std::optional<QString> username;
    std::optional<QString> nickname;
    std::optional<QString> dateAdded;
    std::optional<QString> lastSeen;
    std::optional<QString> localUsernameSharedAt;
    std::optional<QString> peerUsernameReceivedAt;
    std::optional<qint64> routeVersion;
    std::optional<QString> routeUpdatedAt;
    std::optional<QCborMap> routeHealth;
    std::optional<QVector<QString>> groupConsentIds;
    std::optional<bool> permanent;
    std::optional<bool> mutualConsent;
    std::optional<QCborMap> endpoints;
    std::optional<QString> notes;
    std::optional<QCborMap> securityPolicy;
    std::optional<QCborMap> peerSecurityPolicy;
    std::optional<qint64> peerProtocolVersion;
    std::optional<QString> peerPolicyReceivedAt;
};

struct ContactsSaveResponse {
    QString id{};
    QCborValue fingerprint{};
    QString username{};
    QString nickname{};
    QString dateAdded{};
    QString lastSeen{};
    QString localUsernameSharedAt{};
    QString peerUsernameReceivedAt{};
    qint64 routeVersion{};
    QString routeUpdatedAt{};
    QCborMap routeHealth{};
    QVector<QString> groupConsentIds{};
    bool permanent{};
    bool mutualConsent{};
    QCborMap endpoints{};
    QString notes{};
    QCborMap securityPolicy{};
    QCborMap peerSecurityPolicy{};
    qint64 peerProtocolVersion{};
    QString peerPolicyReceivedAt{};
};

struct ContactsDeleteRequest {
    QString id{};
};

struct ContactsDeleteResponse {
    qint64 deleted{};
};

struct ContactsClearSavedRequest {

};

struct ContactsClearSavedResponse {
    qint64 deleted{};
    qint64 trustedRemoved{};
};

struct ContactsDeleteAllRequest {

};

struct ContactsDeleteAllResponse {
    qint64 deleted{};
};

struct IdentityTransparencyPrepareRequest {
    std::optional<QCborValue> fingerprint;
    std::optional<QCborValue> identityFingerprint;
    std::optional<QCborValue> deviceCertificates;
    std::optional<QCborValue> routes;
    std::optional<QCborValue> routeVersion;
    std::optional<QCborValue> onionKey;
    std::optional<QCborValue> nostrMailboxKey;
    std::optional<QCborValue> dhtCapability;
    std::optional<QCborValue> revokedDevices;
    std::optional<QCborValue> sequence;
    std::optional<QCborValue> previousHash;
    std::optional<QCborValue> record;
    std::optional<QCborValue> checkpoint;
    std::optional<QCborValue> witnesses;
    std::optional<QCborValue> routeBindings;
    std::optional<QCborValue> presentedRoutes;
    std::optional<QCborValue> deviceLabel;
    std::optional<QCborValue> checkpointIntervalMs;
    std::optional<QCborValue> lookupEpoch;
    std::optional<QCborValue> checkpointExpiresMs;
};

struct IdentityTransparencyPrepareResponse {
    QCborMap bundle{};
    QCborValue summaries{};
    bool appended{};
    bool checkpointAppended{};
    std::optional<QCborMap> checkpoint{};
    std::optional<QCborValue> witnessAssessment{};
};

struct IdentityTransparencyIngestRequest {
    QString reporterFingerprint{};
    QVector<QCborValue> historyTail{};
    std::optional<QString> expectedFingerprint;
    std::optional<QString> protocol;
    std::optional<QCborMap> presentedRoutes;
    std::optional<QVector<QCborMap>> claims;
    std::optional<std::optional<QCborValue>> witnessBundle;
    std::optional<bool> witnessesReachable;
};

struct IdentityTransparencyIngestResponse {
    QCborValue peer{};
    QVector<QString> changedFingerprints{};
    QCborValue rejected{};
    QCborValue summaries{};
};

struct IdentityTransparencyStateRequest {

};

struct IdentityTransparencyStateResponse {
    QCborValue value{};
};

struct IdentityTransparencyWitnessRequest {
    std::optional<QCborValue> fingerprint;
    std::optional<QCborValue> identityFingerprint;
    std::optional<QCborValue> checkpoint;
    std::optional<QCborValue> recordHash;
    std::optional<QCborValue> witnessFingerprint;
    std::optional<QCborValue> timestamp;
};

struct IdentityTransparencyWitnessResponse {
    QString protocol{};
    QString checkpointHash{};
    qint64 checkpointSequence{};
    QString subjectFingerprint{};
    QString witnessFingerprint{};
    QString witnessPublicKey{};
    QString algorithm{};
    QString observedAt{};
    QString signature{};
    QString attestationHash{};
};

struct IdentityTransparencyAttachWitnessesRequest {
    std::optional<QCborValue> fingerprint;
    std::optional<QCborValue> identityFingerprint;
    std::optional<QCborValue> checkpoint;
    std::optional<QCborValue> witnesses;
    std::optional<QCborValue> bundle;
};

struct IdentityTransparencyAttachWitnessesResponse {
    QCborMap checkpoint{};
    QCborValue assessment{};
    QCborValue summaries{};
};

struct IdentityTransparencyPublishWitnessRequest {
    std::optional<QCborValue> fingerprint;
    std::optional<QCborValue> identityFingerprint;
    std::optional<QCborValue> checkpoint;
    std::optional<QCborValue> witness;
    std::optional<QCborValue> witnesses;
    std::optional<QCborValue> relays;
    std::optional<QCborValue> transports;
    std::optional<QCborValue> expiresSeconds;
};

struct IdentityTransparencyPublishWitnessResponse {
    QCborValue lookup{};
    std::optional<QCborValue> nostr{};
    std::optional<QCborValue> dht{};
    QVector<QString> errors{};
};

struct IdentityTransparencyLookupWitnessRequest {
    std::optional<QCborValue> fingerprint;
    std::optional<QCborValue> identityFingerprint;
    std::optional<QCborValue> epoch;
    std::optional<QCborValue> checkpoint;
    std::optional<QCborValue> relays;
    std::optional<QCborValue> transports;
    std::optional<QCborValue> since;
    std::optional<QCborValue> limit;
};

struct IdentityTransparencyLookupWitnessResponse {
    QString transport{};
    QCborMap ingested{};
    QVector<QString> errors{};
};

struct IdentityTransparencyForgetRequest {
    QString fingerprint{};
};

struct IdentityTransparencyForgetResponse {
    QCborValue value{};
};

struct GroupsLoadRequest {

};

struct GroupsLoadResponse {
    QVector<QCborMap> value{};
};

struct GroupsSaveRequest {
    std::optional<QString> id;
    std::optional<QString> name;
    std::optional<QString> createdAt;
    std::optional<QCborValue> ownerFingerprint;
    std::optional<bool> permanent;
    std::optional<QCborValue> mailboxSecret;
    std::optional<QCborValue> mailboxRoutingSecret;
    std::optional<QString> mailboxTopic;
    std::optional<qint64> mailboxKeyVersion;
    std::optional<QVector<QString>> rotationPendingFingerprints;
    std::optional<QVector<QString>> removalPendingFingerprints;
    std::optional<QString> mailboxRotationId;
    std::optional<QString> rotationLastPublishedAt;
    std::optional<QString> lastKeyRotationAt;
    std::optional<qint64> mailboxRouteVersion;
    std::optional<QString> mailboxRouteBundleId;
    std::optional<QVector<QString>> routePendingFingerprints;
    std::optional<QString> routeLastPublishedAt;
    std::optional<QString> governanceVersion;
    std::optional<QString> governanceMode;
    std::optional<QString> governancePolicy;
    std::optional<qint64> governanceEpoch;
    std::optional<QString> governanceStateHash;
    std::optional<QVector<QCborMap>> governanceProposals;
    std::optional<QVector<QCborMap>> governanceVotes;
    std::optional<QVector<QCborMap>> governanceCommits;
    std::optional<bool> bootstrapEnabled;
    std::optional<QString> bootstrapSecret;
    std::optional<QString> bootstrapKemPublicKey;
    std::optional<QCborValue> bootstrapKemPrivateKey;
    std::optional<QString> bootstrapReplyKemPublicKey;
    std::optional<QCborValue> bootstrapReplyKemPrivateKey;
    std::optional<QString> bootstrapCapability;
    std::optional<QCborValue> bootstrapCapabilityId;
    std::optional<QCborMap> bootstrapAbusePolicy;
    std::optional<QCborMap> bootstrapAbuseStats;
    std::optional<QCborValue> bootstrapConsumedCapabilityId;
    std::optional<QString> bootstrapConsumedRequestId;
    std::optional<QVector<QString>> bootstrapPendingRequestIds;
    std::optional<QVector<QString>> bootstrapRelays;
    std::optional<qint64> bootstrapInviteCreatedAt;
    std::optional<qint64> bootstrapInviteExpiresAt;
    std::optional<QVector<QString>> bootstrapProcessedRequestIds;
    std::optional<bool> bootstrapPending;
    std::optional<QString> bootstrapInviteCode;
    std::optional<QString> bootstrapPendingRequestId;
    std::optional<qint64> bootstrapRequestedAt;
    std::optional<qint64> multicastFanout;
    std::optional<QVector<QString>> mediaRelays;
    std::optional<QCborMap> securityPolicy;
    std::optional<QString> multicastNostrPubkey;
    std::optional<QString> multicastMagnetDht;
    std::optional<QVector<QCborMap>> members;
};

struct GroupsSaveResponse {
    QString id{};
    QString name{};
    QString createdAt{};
    QCborValue ownerFingerprint{};
    bool permanent{};
    QCborValue mailboxSecret{};
    QCborValue mailboxRoutingSecret{};
    QString mailboxTopic{};
    qint64 mailboxKeyVersion{};
    QVector<QString> rotationPendingFingerprints{};
    QVector<QString> removalPendingFingerprints{};
    QString mailboxRotationId{};
    QString rotationLastPublishedAt{};
    QString lastKeyRotationAt{};
    qint64 mailboxRouteVersion{};
    QString mailboxRouteBundleId{};
    QVector<QString> routePendingFingerprints{};
    QString routeLastPublishedAt{};
    QString governanceVersion{};
    QString governanceMode{};
    QString governancePolicy{};
    qint64 governanceEpoch{};
    QString governanceStateHash{};
    QVector<QCborMap> governanceProposals{};
    QVector<QCborMap> governanceVotes{};
    QVector<QCborMap> governanceCommits{};
    bool bootstrapEnabled{};
    QString bootstrapSecret{};
    QString bootstrapKemPublicKey{};
    QCborValue bootstrapKemPrivateKey{};
    QString bootstrapReplyKemPublicKey{};
    QCborValue bootstrapReplyKemPrivateKey{};
    QString bootstrapCapability{};
    QCborValue bootstrapCapabilityId{};
    QCborMap bootstrapAbusePolicy{};
    QCborMap bootstrapAbuseStats{};
    QCborValue bootstrapConsumedCapabilityId{};
    QString bootstrapConsumedRequestId{};
    QVector<QString> bootstrapPendingRequestIds{};
    QVector<QString> bootstrapRelays{};
    qint64 bootstrapInviteCreatedAt{};
    qint64 bootstrapInviteExpiresAt{};
    QVector<QString> bootstrapProcessedRequestIds{};
    bool bootstrapPending{};
    QString bootstrapInviteCode{};
    QString bootstrapPendingRequestId{};
    qint64 bootstrapRequestedAt{};
    qint64 multicastFanout{};
    QVector<QString> mediaRelays{};
    QCborMap securityPolicy{};
    QString multicastNostrPubkey{};
    QString multicastMagnetDht{};
    QVector<QCborMap> members{};
};

struct GroupsDeleteRequest {
    QString id{};
};

struct GroupsDeleteResponse {
    qint64 deleted{};
};

struct GroupsRouteAcknowledgeRequest {
    QString groupId{};
    QString fingerprint{};
    qint64 routeVersion{};
    QString bundleId{};
    std::optional<QCborValue> acknowledgedAt;
};

struct GroupsRouteAcknowledgeResponse {
    QString groupId{};
    QString senderFingerprint{};
    QString bundleId{};
    qint64 routeVersion{};
    qint64 keyVersion{};
    QString acknowledgedAt{};
};

struct HistoryLoadRequest {
    QString fingerprint{};
};

struct HistoryLoadResponse {
    QVector<QCborValue> value{};
};

struct HistoryReplaceRequest {
    std::optional<QString> fingerprint;
    std::optional<QVector<QCborValue>> items;
};

struct HistoryReplaceResponse {
    qint64 items{};
    qint64 bytes{};
};

struct HistoryDeleteRequest {
    std::optional<QString> fingerprint;
    std::optional<QString> itemId;
};

struct HistoryDeleteResponse {
    qint64 items{};
    qint64 bytes{};
};

struct HistoryClearRequest {
    std::optional<QString> fingerprint;
    std::optional<QString> category;
};

struct HistoryClearResponse {
    qint64 items{};
    qint64 bytes{};
};

struct HistoryStatsRequest {

};

struct HistoryStatsResponse {
    qint64 conversations{};
    qint64 items{};
    qint64 bytes{};
    QString storage{};
};

struct DeletionsQueueRequest {
    std::optional<QCborValue> id;
    std::optional<QCborValue> fingerprint;
    std::optional<QCborValue> peerFingerprint;
    std::optional<QCborValue> kind;
    std::optional<QCborValue> category;
    std::optional<QCborValue> targetId;
    std::optional<QString> transferId;
    std::optional<QCborValue> createdAt;
    std::optional<QCborValue> expiresAt;
    std::optional<QCborValue> payload;
};

struct DeletionsQueueResponse {
    QString id{};
    QString peerFingerprint{};
    QString kind{};
    QCborValue targetId{};
    QCborValue transferId{};
    QString createdAt{};
    qint64 attempts{};
    QString lastSentAt{};
};

struct DeletionsPendingRequest {
    QString fingerprint{};
};

struct DeletionsPendingResponse {
    QVector<QCborMap> value{};
};

struct DeletionsMarkSentRequest {
    std::optional<QString> fingerprint;
    std::optional<QVector<QString>> ids;
};

struct DeletionsMarkSentResponse {
    qint64 value{};
};

struct DeletionsAcknowledgeRequest {
    std::optional<QString> fingerprint;
    std::optional<QVector<QString>> ids;
};

struct DeletionsAcknowledgeResponse {
    qint64 value{};
};

struct DeletionsStatsRequest {

};

struct DeletionsStatsResponse {
    qint64 pending{};
    qint64 peers{};
    QString storage{};
};

struct RendezvousTestNostrRequest {
    QString url{};
};

struct RendezvousTestNostrResponse {
    bool ok{};
    qint64 latencyMs{};
    QString detail{};
    std::optional<QString> relay;
    std::optional<QString> transport;
    std::optional<QString> host;
    std::optional<qint64> port;
};

struct RendezvousTestDhtRequest {
    QString magnet{};
};

struct RendezvousTestDhtResponse {
    bool ok{};
    QString target{};
    qint64 latencyMs{};
    qint64 respondingNodes{};
    qint64 writableNodes{};
    QString detail{};
};

struct RendezvousGenerateMagnetRequest {
    std::optional<QCborValue> targetFingerprint;
    std::optional<QCborValue> fingerprint;
    std::optional<QCborValue> relays;
    std::optional<QCborValue> relay;
    std::optional<QCborValue> url;
    std::optional<QCborValue> magnet;
    std::optional<QCborValue> topic;
    std::optional<QCborValue> nostrTopic;
    std::optional<QCborValue> nostrPubkey;
    std::optional<QCborValue> rendezvousSecret;
    std::optional<QCborValue> payload;
    std::optional<QCborValue> record;
    std::optional<QCborValue> expiresSeconds;
    std::optional<QCborValue> since;
    std::optional<QCborValue> limit;
    std::optional<QCborValue> compression;
    std::optional<QCborValue> networkMode;
    std::optional<QCborValue> transports;
    std::optional<QCborValue> capability;
    std::optional<QCborValue> privateKey;
    std::optional<QCborValue> publicKey;
    std::optional<QString> inviteCode;
    std::optional<QString> authorFingerprint;
    std::optional<QString> expectedFingerprint;
    std::optional<QString> localFingerprint;
};

struct RendezvousGenerateMagnetResponse {
    QString value{};
};

struct RendezvousGetIdentityRequest {
    std::optional<QCborValue> targetFingerprint;
    std::optional<QCborValue> fingerprint;
    std::optional<QCborValue> relays;
    std::optional<QCborValue> relay;
    std::optional<QCborValue> url;
    std::optional<QCborValue> magnet;
    std::optional<QCborValue> topic;
    std::optional<QCborValue> nostrTopic;
    std::optional<QCborValue> nostrPubkey;
    std::optional<QCborValue> rendezvousSecret;
    std::optional<QCborValue> payload;
    std::optional<QCborValue> record;
    std::optional<QCborValue> expiresSeconds;
    std::optional<QCborValue> since;
    std::optional<QCborValue> limit;
    std::optional<QCborValue> compression;
    std::optional<QCborValue> networkMode;
    std::optional<QCborValue> transports;
    std::optional<QCborValue> capability;
    std::optional<QCborValue> privateKey;
    std::optional<QCborValue> publicKey;
    std::optional<QString> inviteCode;
    std::optional<QString> authorFingerprint;
    std::optional<QString> expectedFingerprint;
    std::optional<QString> localFingerprint;
};

struct RendezvousGetIdentityResponse {
    QString nostrPubkey{};
    QString magnetDht{};
    QString nostrTopic{};
    QString rendezvousSecret{};
    std::optional<QCborValue> createdAt;
    std::optional<bool> targeted;
};

struct RendezvousPublishNostrRequest {
    std::optional<QCborValue> targetFingerprint;
    std::optional<QCborValue> fingerprint;
    std::optional<QCborValue> relays;
    std::optional<QCborValue> relay;
    std::optional<QCborValue> url;
    std::optional<QCborValue> magnet;
    std::optional<QCborValue> topic;
    std::optional<QCborValue> nostrTopic;
    std::optional<QCborValue> nostrPubkey;
    std::optional<QCborValue> rendezvousSecret;
    std::optional<QCborValue> payload;
    std::optional<QCborValue> record;
    std::optional<QCborValue> expiresSeconds;
    std::optional<QCborValue> since;
    std::optional<QCborValue> limit;
    std::optional<QCborValue> compression;
    std::optional<QCborValue> networkMode;
    std::optional<QCborValue> transports;
    std::optional<QCborValue> capability;
    std::optional<QCborValue> privateKey;
    std::optional<QCborValue> publicKey;
    std::optional<QString> inviteCode;
    std::optional<QString> authorFingerprint;
    std::optional<QString> expectedFingerprint;
    std::optional<QString> localFingerprint;
};

struct RendezvousPublishNostrResponse {
    bool ok{};
    std::optional<QString> eventId;
    std::optional<QString> relay;
    std::optional<QString> topic;
    std::optional<QString> pubkey;
    std::optional<QString> magnet;
    std::optional<qint64> sequence;
    std::optional<QCborValue> expiresAt;
    std::optional<QVector<QCborValue>> accepted;
    std::optional<qint64> failed;
    std::optional<qint64> published;
    std::optional<QString> target;
    std::optional<qint64> chunks;
    std::optional<qint64> nodes;
    std::optional<qint64> minimumReplicas;
    std::optional<QVector<qint64>> acknowledgements;
};

struct RendezvousLookupNostrRequest {
    std::optional<QCborValue> targetFingerprint;
    std::optional<QCborValue> fingerprint;
    std::optional<QCborValue> relays;
    std::optional<QCborValue> relay;
    std::optional<QCborValue> url;
    std::optional<QCborValue> magnet;
    std::optional<QCborValue> topic;
    std::optional<QCborValue> nostrTopic;
    std::optional<QCborValue> nostrPubkey;
    std::optional<QCborValue> rendezvousSecret;
    std::optional<QCborValue> payload;
    std::optional<QCborValue> record;
    std::optional<QCborValue> expiresSeconds;
    std::optional<QCborValue> since;
    std::optional<QCborValue> limit;
    std::optional<QCborValue> compression;
    std::optional<QCborValue> networkMode;
    std::optional<QCborValue> transports;
    std::optional<QCborValue> capability;
    std::optional<QCborValue> privateKey;
    std::optional<QCborValue> publicKey;
    std::optional<QString> inviteCode;
    std::optional<QString> authorFingerprint;
    std::optional<QString> expectedFingerprint;
    std::optional<QString> localFingerprint;
};

struct RendezvousLookupNostrResponse {
    std::optional<bool> found;
    std::optional<QCborValue> payload;
    std::optional<QVector<QCborValue>> records;
    std::optional<QString> relay;
    std::optional<QString> topic;
    std::optional<QString> magnet;
    std::optional<qint64> sequence;
    std::optional<QString> transport;
    std::optional<QString> version;
    std::optional<QString> inviteCode;
    std::optional<QCborValue> createdAt;
    std::optional<QCborValue> expiresAt;
    std::optional<QCborValue> authorFingerprint;
    std::optional<QCborValue> targetFingerprint;
    std::optional<QString> eventId;
    std::optional<qint64> createdAtUnix;
    std::optional<QString> dhtTarget;
    std::optional<qint64> chunks;
};

struct RendezvousPublishDhtRequest {
    std::optional<QCborValue> targetFingerprint;
    std::optional<QCborValue> fingerprint;
    std::optional<QCborValue> relays;
    std::optional<QCborValue> relay;
    std::optional<QCborValue> url;
    std::optional<QCborValue> magnet;
    std::optional<QCborValue> topic;
    std::optional<QCborValue> nostrTopic;
    std::optional<QCborValue> nostrPubkey;
    std::optional<QCborValue> rendezvousSecret;
    std::optional<QCborValue> payload;
    std::optional<QCborValue> record;
    std::optional<QCborValue> expiresSeconds;
    std::optional<QCborValue> since;
    std::optional<QCborValue> limit;
    std::optional<QCborValue> compression;
    std::optional<QCborValue> networkMode;
    std::optional<QCborValue> transports;
    std::optional<QCborValue> capability;
    std::optional<QCborValue> privateKey;
    std::optional<QCborValue> publicKey;
    std::optional<QString> inviteCode;
    std::optional<QString> authorFingerprint;
    std::optional<QString> expectedFingerprint;
    std::optional<QString> localFingerprint;
};

struct RendezvousPublishDhtResponse {
    bool ok{};
    std::optional<QString> eventId;
    std::optional<QString> relay;
    std::optional<QString> topic;
    std::optional<QString> pubkey;
    std::optional<QString> magnet;
    std::optional<qint64> sequence;
    std::optional<QCborValue> expiresAt;
    std::optional<QVector<QCborValue>> accepted;
    std::optional<qint64> failed;
    std::optional<qint64> published;
    std::optional<QString> target;
    std::optional<qint64> chunks;
    std::optional<qint64> nodes;
    std::optional<qint64> minimumReplicas;
    std::optional<QVector<qint64>> acknowledgements;
};

struct RendezvousLookupDhtRequest {
    std::optional<QCborValue> targetFingerprint;
    std::optional<QCborValue> fingerprint;
    std::optional<QCborValue> relays;
    std::optional<QCborValue> relay;
    std::optional<QCborValue> url;
    std::optional<QCborValue> magnet;
    std::optional<QCborValue> topic;
    std::optional<QCborValue> nostrTopic;
    std::optional<QCborValue> nostrPubkey;
    std::optional<QCborValue> rendezvousSecret;
    std::optional<QCborValue> payload;
    std::optional<QCborValue> record;
    std::optional<QCborValue> expiresSeconds;
    std::optional<QCborValue> since;
    std::optional<QCborValue> limit;
    std::optional<QCborValue> compression;
    std::optional<QCborValue> networkMode;
    std::optional<QCborValue> transports;
    std::optional<QCborValue> capability;
    std::optional<QCborValue> privateKey;
    std::optional<QCborValue> publicKey;
    std::optional<QString> inviteCode;
    std::optional<QString> authorFingerprint;
    std::optional<QString> expectedFingerprint;
    std::optional<QString> localFingerprint;
};

struct RendezvousLookupDhtResponse {
    std::optional<bool> found;
    std::optional<QCborValue> payload;
    std::optional<QVector<QCborValue>> records;
    std::optional<QString> relay;
    std::optional<QString> topic;
    std::optional<QString> magnet;
    std::optional<qint64> sequence;
    std::optional<QString> transport;
    std::optional<QString> version;
    std::optional<QString> inviteCode;
    std::optional<QCborValue> createdAt;
    std::optional<QCborValue> expiresAt;
    std::optional<QCborValue> authorFingerprint;
    std::optional<QCborValue> targetFingerprint;
    std::optional<QString> eventId;
    std::optional<qint64> createdAtUnix;
    std::optional<QString> dhtTarget;
    std::optional<qint64> chunks;
};

struct OfflineDeliveryCreateKeyRequest {

};

struct OfflineDeliveryCreateKeyResponse {
    QString value{};
};

struct OfflineDeliverySealRequest {
    std::optional<QCborValue> bundle;
    std::optional<QCborValue> bundleId;
    std::optional<QCborValue> encryptionKey;
    std::optional<QCborValue> recipientFingerprint;
    std::optional<QCborValue> senderFingerprint;
    std::optional<QCborValue> recipientAllowsOffline;
    std::optional<QCborValue> plaintext;
    std::optional<QCborValue> payload;
    std::optional<QCborValue> expiresAt;
    std::optional<QCborValue> expiresSeconds;
    std::optional<QCborValue> groupId;
    std::optional<QCborValue> maximumRetentionSeconds;
    std::optional<QCborValue> routes;
    std::optional<QCborValue> ack;
    std::optional<QCborValue> reason;
    std::optional<QCborValue> createdAt;
    std::optional<QCborValue> nonce;
    std::optional<QCborValue> replayId;
};

struct OfflineDeliverySealResponse {
    qint64 version{};
    QString bundleId{};
    QString recipientFingerprint{};
    QString senderFingerprint{};
    qint64 createdAt{};
    qint64 expiresAt{};
    QString nonce{};
    QString ciphertext{};
    QString tag{};
    QString replayId{};
    std::optional<QCborValue> groupId;
    std::optional<QVector<QCborMap>> routes;
    std::optional<QCborValue> metadata;
};

struct OfflineDeliveryOpenRequest {
    std::optional<QCborValue> bundle;
    std::optional<QCborValue> bundleId;
    std::optional<QCborValue> encryptionKey;
    std::optional<QCborValue> recipientFingerprint;
    std::optional<QCborValue> senderFingerprint;
    std::optional<QCborValue> recipientAllowsOffline;
    std::optional<QCborValue> plaintext;
    std::optional<QCborValue> payload;
    std::optional<QCborValue> expiresAt;
    std::optional<QCborValue> expiresSeconds;
    std::optional<QCborValue> groupId;
    std::optional<QCborValue> maximumRetentionSeconds;
    std::optional<QCborValue> routes;
    std::optional<QCborValue> ack;
    std::optional<QCborValue> reason;
    std::optional<QCborValue> createdAt;
    std::optional<QCborValue> nonce;
    std::optional<QCborValue> replayId;
};

struct OfflineDeliveryOpenResponse {
    qint64 version{};
    QString bundleId{};
    QString recipientFingerprint{};
    QString senderFingerprint{};
    qint64 createdAt{};
    qint64 expiresAt{};
    QString nonce{};
    QString ciphertext{};
    QString tag{};
    QString replayId{};
    std::optional<QCborValue> groupId;
    std::optional<QVector<QCborMap>> routes;
    std::optional<QCborValue> metadata;
};

struct OfflineDeliveryAckRequest {
    std::optional<QCborValue> bundle;
    std::optional<QCborValue> bundleId;
    std::optional<QCborValue> encryptionKey;
    std::optional<QCborValue> recipientFingerprint;
    std::optional<QCborValue> senderFingerprint;
    std::optional<QCborValue> recipientAllowsOffline;
    std::optional<QCborValue> plaintext;
    std::optional<QCborValue> payload;
    std::optional<QCborValue> expiresAt;
    std::optional<QCborValue> expiresSeconds;
    std::optional<QCborValue> groupId;
    std::optional<QCborValue> maximumRetentionSeconds;
    std::optional<QCborValue> routes;
    std::optional<QCborValue> ack;
    std::optional<QCborValue> reason;
    std::optional<QCborValue> createdAt;
    std::optional<QCborValue> nonce;
    std::optional<QCborValue> replayId;
};

struct OfflineDeliveryAckResponse {
    QString version{};
    QString bundleId{};
    QString kind{};
    qint64 createdAt{};
    QString nonce{};
    QString tag{};
    std::optional<QString> reason;
    std::optional<QCborValue> senderFingerprint;
};

struct OfflineDeliveryAcceptAckRequest {
    std::optional<QCborValue> bundle;
    std::optional<QCborValue> bundleId;
    std::optional<QCborValue> encryptionKey;
    std::optional<QCborValue> recipientFingerprint;
    std::optional<QCborValue> senderFingerprint;
    std::optional<QCborValue> recipientAllowsOffline;
    std::optional<QCborValue> plaintext;
    std::optional<QCborValue> payload;
    std::optional<QCborValue> expiresAt;
    std::optional<QCborValue> expiresSeconds;
    std::optional<QCborValue> groupId;
    std::optional<QCborValue> maximumRetentionSeconds;
    std::optional<QCborValue> routes;
    std::optional<QCborValue> ack;
    std::optional<QCborValue> reason;
    std::optional<QCborValue> createdAt;
    std::optional<QCborValue> nonce;
    std::optional<QCborValue> replayId;
};

struct OfflineDeliveryAcceptAckResponse {
    QString ok{};
};

struct OfflineDeliveryRevokeRequest {
    std::optional<QCborValue> bundle;
    std::optional<QCborValue> bundleId;
    std::optional<QCborValue> encryptionKey;
    std::optional<QCborValue> recipientFingerprint;
    std::optional<QCborValue> senderFingerprint;
    std::optional<QCborValue> recipientAllowsOffline;
    std::optional<QCborValue> plaintext;
    std::optional<QCborValue> payload;
    std::optional<QCborValue> expiresAt;
    std::optional<QCborValue> expiresSeconds;
    std::optional<QCborValue> groupId;
    std::optional<QCborValue> maximumRetentionSeconds;
    std::optional<QCborValue> routes;
    std::optional<QCborValue> ack;
    std::optional<QCborValue> reason;
    std::optional<QCborValue> createdAt;
    std::optional<QCborValue> nonce;
    std::optional<QCborValue> replayId;
};

struct OfflineDeliveryRevokeResponse {
    qint64 version{};
    QString bundleId{};
    QString recipientFingerprint{};
    QString senderFingerprint{};
    qint64 createdAt{};
    qint64 expiresAt{};
    QString nonce{};
    QString ciphertext{};
    QString tag{};
    QString replayId{};
    std::optional<QCborValue> groupId;
    std::optional<QVector<QCborMap>> routes;
    std::optional<QCborValue> metadata;
};

struct OfflineDeliveryPendingRequest {

};

struct OfflineDeliveryPendingResponse {
    QVector<QCborMap> items{};
    QCborMap stats{};
};

struct BondedTransferCreateKeyRequest {

};

struct BondedTransferCreateKeyResponse {
    QString value{};
};

struct BondedTransferCreateRequest {
    QString sourceHandle{};
    QString encryptionKey{};
    QVector<QCborMap> routes{};
    std::optional<QString> name;
    std::optional<QString> mime;
    std::optional<qint64> pieceBytes;
    std::optional<qint64> maximumInflight;
    std::optional<QCborValue> expiresAt;
    std::optional<QCborMap> metadata;
};

struct BondedTransferCreateResponse {
    QString transferId{};
    QString name{};
    QString mime{};
    QCborValue size{};
    QString sha256{};
    qint64 pieceBytes{};
    qint64 pieceCount{};
    QCborMap progress{};
    std::optional<QCborValue> createdAt;
    std::optional<QCborValue> expiresAt;
    std::optional<QString> kind;
    std::optional<QCborValue> metadata;
};

struct BondedTransferNextPieceRequest {
    QString transferId{};
};

struct BondedTransferNextPieceResponse {
    std::optional<QCborMap> assignment{};
    QCborMap progress{};
    std::optional<QCborMap> packet;
};

struct BondedTransferPieceResultRequest {
    QString transferId{};
    qint64 index{};
    QString routeId{};
    bool ok{};
    std::optional<QCborMap> metrics;
    std::optional<QString> error;
};

struct BondedTransferPieceResultResponse {
    qint64 completedPieces{};
    qint64 totalPieces{};
    qint64 inflightPieces{};
    qint64 failedPieces{};
    std::optional<QCborValue> bytesCompleted;
    std::optional<QCborValue> bytesTotal;
    std::optional<double> percent;
    std::optional<QVector<QCborMap>> routes;
};

struct BondedTransferBeginReceiveRequest {
    QCborMap manifest{};
    QString outputHandle{};
    QString encryptionKey{};
};

struct BondedTransferBeginReceiveResponse {
    QString ok{};
    QString transferId{};
};

struct BondedTransferAcceptPieceRequest {
    QString transferId{};
    QCborMap packet{};
};

struct BondedTransferAcceptPieceResponse {
    bool accepted{};
    qint64 index{};
    std::optional<bool> duplicate;
    std::optional<qint64> completedPieces;
    std::optional<qint64> totalPieces;
};

struct BondedTransferFinalizeRequest {
    QString transferId{};
};

struct BondedTransferFinalizeResponse {
    QString ok{};
    QString path{};
};

struct MailboxCreateGroupIdentityRequest {
    QString groupId{};
    QString localFingerprint{};
    std::optional<QString> groupSecret;
    std::optional<QString> groupRoutingSecret;
};

struct MailboxCreateGroupIdentityResponse {
    QString groupSecret{};
    QString groupRoutingSecret{};
    QString topic{};
    QString nostrPubkey{};
    QString magnetDht{};
};

struct GroupsDeriveMediaMaterialRequest {
    QString mode{};
    QString groupHandle{};
    QString groupId{};
    QString callId{};
    std::optional<QString> senderFingerprint;
    std::optional<QString> receiverFingerprint;
    std::optional<QString> kind;
};

struct GroupsDeriveMediaMaterialResponse {
    QString roomId{};
    QString accessToken{};
    QString keyBase64{};
    QString noncePrefixBase64{};
};

struct MailboxPublishDirectRequest {
    QString localFingerprint{};
    QString targetFingerprint{};
    QCborValue event{};
    std::optional<QVector<QString>> relays;
    std::optional<QVector<QString>> transports;
};

struct MailboxPublishDirectResponse {
    QCborValue value{};
};

struct MailboxSyncDirectRequest {
    QString localFingerprint{};
    QString remoteFingerprint{};
    QCborMap endpoints{};
    std::optional<QCborValue> since;
};

struct MailboxSyncDirectResponse {
    QCborValue value{};
};

struct MailboxPublishGroupRequest {
    QString groupId{};
    QString groupSecret{};
    QString localFingerprint{};
    QCborValue event{};
    std::optional<QString> groupRoutingSecret;
    std::optional<QVector<QString>> relays;
    std::optional<QVector<QString>> transports;
};

struct MailboxPublishGroupResponse {
    QCborValue value{};
};

struct MailboxSyncGroupRequest {
    QString groupId{};
    QString groupSecret{};
    QString localFingerprint{};
    QVector<QCborMap> members{};
    std::optional<QString> groupRoutingSecret;
    std::optional<QVector<QString>> relays;
    std::optional<QCborValue> since;
    std::optional<qint64> fanout;
};

struct MailboxSyncGroupResponse {
    QCborValue value{};
};

struct DataTransportPublishDirectFrameRequest {
    QString localFingerprint{};
    QString targetFingerprint{};
    QString channelId{};
    qint64 sequence{};
    QString payloadBase64{};
    std::optional<QVector<QString>> relays;
    std::optional<QVector<QString>> transports;
    std::optional<QCborMap> metadata;
    std::optional<bool> final;
    std::optional<qint64> expiresSeconds;
    std::optional<QCborMap> dhtOptions;
};

struct DataTransportPublishDirectFrameResponse {
    QCborValue value{};
};

struct DataTransportSyncDirectFramesRequest {
    QString localFingerprint{};
    QString remoteFingerprint{};
    QCborMap endpoints{};
    QString channelId{};
    std::optional<qint64> afterSequence;
    std::optional<QCborValue> since;
    std::optional<QCborMap> dhtOptions;
};

struct DataTransportSyncDirectFramesResponse {
    QCborValue value{};
};

struct DataTransportPublishGroupFrameRequest {
    QString groupId{};
    QString groupSecret{};
    QString localFingerprint{};
    QVector<QCborMap> members{};
    QString channelId{};
    qint64 sequence{};
    QString payloadBase64{};
    std::optional<QString> groupRoutingSecret;
    std::optional<QVector<QString>> relays;
    std::optional<QVector<QString>> transports;
    std::optional<QCborMap> metadata;
    std::optional<bool> final;
    std::optional<qint64> expiresSeconds;
    std::optional<QCborMap> dhtOptions;
    std::optional<qint64> fanout;
};

struct DataTransportPublishGroupFrameResponse {
    QCborValue value{};
};

struct DataTransportSyncGroupFramesRequest {
    QString groupId{};
    QString groupSecret{};
    QString localFingerprint{};
    QString senderFingerprint{};
    QVector<QCborMap> members{};
    QString channelId{};
    std::optional<QString> groupRoutingSecret;
    std::optional<QVector<QString>> relays;
    std::optional<qint64> afterSequence;
    std::optional<QCborValue> since;
    std::optional<QCborMap> dhtOptions;
    std::optional<qint64> fanout;
    std::optional<bool> reseed;
};

struct DataTransportSyncGroupFramesResponse {
    QCborValue value{};
};

struct GroupsGovernanceCreateProposalRequest {
    QCborMap group{};
    QString action{};
    QCborMap payload{};
    QString localFingerprint{};
    std::optional<qint64> lifetimeMs;
};

struct GroupsGovernanceCreateProposalResponse {
    QCborMap group{};
    QCborMap proposal{};
    QCborMap vote{};
    qint64 threshold{};
};

struct GroupsGovernanceCreateVoteRequest {
    QCborMap group{};
    QCborMap proposal{};
    bool approve{};
    QString localFingerprint{};
};

struct GroupsGovernanceCreateVoteResponse {
    QCborMap vote{};
};

struct GroupsGovernanceFinalizeRequest {
    QCborMap group{};
    QCborMap proposal{};
    QVector<QCborMap> votes{};
    QString localFingerprint{};
};

struct GroupsGovernanceFinalizeResponse {
    QCborMap commit{};
};

struct GroupsGovernanceApplyRequest {
    QCborMap group{};
    QCborMap commit{};
    QString localFingerprint{};
};

struct GroupsGovernanceApplyResponse {
    bool deleted{};
    bool removed{};
    std::optional<QCborMap> group{};
    QCborMap commit{};
};

struct GroupsGovernanceVerifyRequest {
    QCborMap group{};
    std::optional<QCborMap> proposal;
    std::optional<QCborMap> vote;
    std::optional<QCborMap> commit;
};

struct GroupsGovernanceVerifyResponse {
    std::optional<bool> proposal{};
    std::optional<bool> vote{};
    std::optional<bool> commit{};
};

struct GroupsMulticastTopologyRequest {
    QCborMap group{};
    QString senderFingerprint{};
    std::optional<QString> seed;
    std::optional<qint64> fanout;
};

struct GroupsMulticastTopologyResponse {
    QCborValue root{};
    qint64 fanout{};
    QVector<QString> members{};
    QVector<QCborMap> edges{};
    std::optional<QVector<QVector<QString>>> levels;
};

struct MediaRelayConnectRequest {
    QString roomId{};
    QString accessToken{};
    QString clientId{};
    QVector<QString> relays{};
    std::optional<qint64> maximumLayer;
    std::optional<QCborMap> privacy;
};

struct MediaRelayConnectResponse {
    QString protocol{};
    QString state{};
    QString primary{};
    QVector<QString> configured{};
    QVector<QString> connected{};
    QCborValue bytesSent{};
    QCborValue bytesReceived{};
    qint64 packetsSent{};
    qint64 packetsReceived{};
    qint64 droppedPackets{};
    qint64 failovers{};
    QString lastError{};
    qint64 connectedAt{};
    QString receiver{};
    QString privacyMode{};
    QString relayMode{};
    qint64 recordBytes{};
    qint64 intervalMs{};
    qint64 batchSlots{};
    qint64 failoverAt{};
};

struct MediaRelaySendRequest {
    QByteArray packet{};
};

struct MediaRelaySendResponse {
    QCborValue value{};
};

struct MediaRelaySetMaximumLayerRequest {
    qint64 value{};
};

struct MediaRelaySetMaximumLayerResponse {
    QString protocol{};
    QString state{};
    QString primary{};
    QVector<QString> configured{};
    QVector<QString> connected{};
    QCborValue bytesSent{};
    QCborValue bytesReceived{};
    qint64 packetsSent{};
    qint64 packetsReceived{};
    qint64 droppedPackets{};
    qint64 failovers{};
    QString lastError{};
    qint64 connectedAt{};
    QString receiver{};
    QString privacyMode{};
    QString relayMode{};
    qint64 recordBytes{};
    qint64 intervalMs{};
    qint64 batchSlots{};
    qint64 failoverAt{};
};

struct MediaRelayStatsRequest {

};

struct MediaRelayStatsResponse {
    QString protocol{};
    QString state{};
    QString primary{};
    QVector<QString> configured{};
    QVector<QString> connected{};
    QCborValue bytesSent{};
    QCborValue bytesReceived{};
    qint64 packetsSent{};
    qint64 packetsReceived{};
    qint64 droppedPackets{};
    qint64 failovers{};
    QString lastError{};
    qint64 connectedAt{};
    QString receiver{};
    QString privacyMode{};
    QString relayMode{};
    qint64 recordBytes{};
    qint64 intervalMs{};
    qint64 batchSlots{};
    qint64 failoverAt{};
};

struct MediaRelayDisconnectRequest {

};

struct MediaRelayDisconnectResponse {
    std::optional<QCborMap> value{};
};

struct GroupsBootstrapCreateInviteRequest {
    QCborMap group{};
    QString localFingerprint{};
    std::optional<QVector<QString>> relays;
    std::optional<qint64> expiresSeconds;
    std::optional<QCborMap> abusePolicy;
};

struct GroupsBootstrapCreateInviteResponse {
    QString inviteCode{};
    QCborMap invite{};
    QCborMap group{};
};

struct GroupsBootstrapPublishJoinRequest {
    QString inviteCode{};
    QString localFingerprint{};
    QString username{};
    QCborMap endpoints{};
};

struct GroupsBootstrapPublishJoinResponse {
    QString eventId{};
    QVector<QString> accepted{};
    qint64 failed{};
    QCborMap request{};
    QCborMap protection{};
    QCborMap invite{};
    QString replyPubkey{};
    QString replyKemPublicKey{};
    QString replyKemPrivateKey{};
    QCborMap temporaryMailbox{};
};

struct GroupsBootstrapSyncRequestsRequest {
    QCborMap group{};
    QString localFingerprint{};
    std::optional<QVector<QString>> relays;
    std::optional<QCborValue> since;
};

struct GroupsBootstrapSyncRequestsResponse {
    QVector<QCborMap> requests{};
    qint64 respondingRelays{};
    QString bootstrapPubkey{};
    QCborValue consumedCapabilityId{};
    QString consumedRequestId{};
    QCborMap abuseStats{};
    QCborMap group{};
    std::optional<QCborMap> rotation{};
};

struct GroupsBootstrapPublishAdmissionRequest {
    QCborMap group{};
    QString localFingerprint{};
    QString inviteCode{};
    QCborMap commit{};
    std::optional<qint64> expiresSeconds;
};

struct GroupsBootstrapPublishAdmissionResponse {
    QString eventId{};
    QVector<QString> accepted{};
    qint64 failed{};
    QCborMap payload{};
};

struct GroupsBootstrapSyncAdmissionsRequest {
    QCborMap group{};
    QString inviteCode{};
    QString requestId{};
    std::optional<QCborValue> since;
};

struct GroupsBootstrapSyncAdmissionsResponse {
    QVector<QCborMap> notices{};
    qint64 respondingRelays{};
    QCborMap invite{};
    std::optional<QCborMap> abuseStats{};
};

struct GroupsBootstrapAbuseStatsRequest {
    QString groupId{};
};

struct GroupsBootstrapAbuseStatsResponse {
    std::optional<QString> version;
    std::optional<qint64> since;
    std::optional<qint64> updatedAt;
    std::optional<QCborMap> counters;
    std::optional<qint64> currentPending;
    std::optional<qint64> replayCacheEntries;
    std::optional<qint64> activeBackoffs;
    std::optional<qint64> suspiciousScore;
    std::optional<bool> rotationRecommended;
    std::optional<qint64> lastRotationAt;
    std::optional<qint64> accepted;
    std::optional<qint64> rejected;
    std::optional<qint64> replayed;
    std::optional<qint64> rateLimited;
    std::optional<qint64> invalidProofOfWork;
    std::optional<qint64> expired;
    std::optional<qint64> oversized;
    std::optional<QCborValue> lastRejectedAt;
};

struct PrivacyDeleteManagedFilesRequest {
    QVector<QString> paths{};
};

struct PrivacyDeleteManagedFilesResponse {
    qint64 deleted{};
    std::optional<qint64> failed;
    std::optional<QVector<QString>> paths;
};

struct PrivacySetContentProtectionRequest {
    bool enabled{};
};

struct PrivacySetContentProtectionResponse {
    bool value{};
};

struct PrivacyGetContentProtectionStatusRequest {

};

struct PrivacyGetContentProtectionStatusResponse {
    bool enabled{};
};

struct PrivacyClearRequest {

};

struct PrivacyClearResponse {
    bool value{};
};

struct TorTestRequest {
    QString host{};
    qint64 port{};
};

struct TorTestResponse {
    bool ok{};
    qint64 latencyMs{};
    QString detail{};
    std::optional<QString> relay;
    std::optional<QString> host;
    std::optional<qint64> port;
    std::optional<QString> version;
    std::optional<qint64> processId;
    std::optional<QString> configFile;
    std::optional<std::optional<bool>> resolveOk;
    std::optional<std::optional<qint64>> resolveReplyCode;
    std::optional<QString> bootstrapPhase;
    std::optional<std::optional<qint64>> bootstrapProgress;
    std::optional<QString> networkLiveness;
};

struct TorControlTestRequest {
    std::optional<QString> host;
    std::optional<qint64> port;
    std::optional<QCborValue> cookiePath;
    std::optional<QString> password;
    std::optional<qint64> timeoutMs;
    std::optional<qint64> virtualPort;
    std::optional<qint64> localPort;
};

struct TorControlTestResponse {
    bool ok{};
    qint64 latencyMs{};
    QString detail{};
    std::optional<QString> relay;
    std::optional<QString> host;
    std::optional<qint64> port;
    std::optional<QString> version;
    std::optional<qint64> processId;
    std::optional<QString> configFile;
    std::optional<std::optional<bool>> resolveOk;
    std::optional<std::optional<qint64>> resolveReplyCode;
    std::optional<QString> bootstrapPhase;
    std::optional<std::optional<qint64>> bootstrapProgress;
    std::optional<QString> networkLiveness;
};

struct TorOnionStatusRequest {
    std::optional<QString> host;
    std::optional<qint64> port;
    std::optional<QString> cookiePath;
    std::optional<QString> password;
    std::optional<qint64> timeoutMs;
    std::optional<qint64> virtualPort;
    std::optional<qint64> localPort;
    std::optional<bool> rotate;
};

struct TorOnionStatusResponse {
    std::optional<bool> configured;
    std::optional<bool> active;
    std::optional<QString> onionAddress;
    std::optional<QString> serviceId;
    std::optional<qint64> virtualPort;
    std::optional<qint64> localPort;
    std::optional<QString> keyType;
    std::optional<QString> error;
    std::optional<QCborMap> runtime;
    std::optional<bool> restored;
    std::optional<QCborValue> createdAt;
};

struct TorCreateOnionRequest {
    std::optional<QString> host;
    std::optional<qint64> port;
    std::optional<QString> cookiePath;
    std::optional<QString> password;
    std::optional<qint64> timeoutMs;
    std::optional<qint64> virtualPort;
    std::optional<qint64> localPort;
    std::optional<bool> rotate;
};

struct TorCreateOnionResponse {
    std::optional<bool> configured;
    std::optional<bool> active;
    std::optional<QString> onionAddress;
    std::optional<QString> serviceId;
    std::optional<qint64> virtualPort;
    std::optional<qint64> localPort;
    std::optional<QString> keyType;
    std::optional<QString> error;
    std::optional<QCborMap> runtime;
    std::optional<bool> restored;
    std::optional<QCborValue> createdAt;
};

struct TorStopOnionRequest {
    std::optional<QString> host;
    std::optional<qint64> port;
    std::optional<QString> cookiePath;
    std::optional<QString> password;
    std::optional<qint64> timeoutMs;
    std::optional<qint64> virtualPort;
    std::optional<qint64> localPort;
    std::optional<bool> rotate;
};

struct TorStopOnionResponse {
    std::optional<bool> configured;
    std::optional<bool> active;
    std::optional<QString> onionAddress;
    std::optional<QString> serviceId;
    std::optional<qint64> virtualPort;
    std::optional<qint64> localPort;
    std::optional<QString> keyType;
    std::optional<QString> error;
    std::optional<QCborMap> runtime;
    std::optional<bool> restored;
    std::optional<QCborValue> createdAt;
};

struct TorDestroyOnionRequest {
    std::optional<QString> host;
    std::optional<qint64> port;
    std::optional<QString> cookiePath;
    std::optional<QString> password;
    std::optional<qint64> timeoutMs;
    std::optional<qint64> virtualPort;
    std::optional<qint64> localPort;
    std::optional<bool> rotate;
};

struct TorDestroyOnionResponse {
    std::optional<bool> configured;
    std::optional<bool> active;
    std::optional<QString> onionAddress;
    std::optional<QString> serviceId;
    std::optional<qint64> virtualPort;
    std::optional<qint64> localPort;
    std::optional<QString> keyType;
    std::optional<QString> error;
    std::optional<QCborMap> runtime;
    std::optional<bool> restored;
    std::optional<QCborValue> createdAt;
};

struct TorRuntimeStatusRequest {
    std::optional<bool> refresh;
};

struct TorRuntimeStatusResponse {
    std::optional<QString> state;
    std::optional<bool> installed;
    std::optional<bool> running;
    std::optional<bool> managed;
    std::optional<double> progress;
    std::optional<QCborValue> binaryPath;
    std::optional<QCborValue> dataDirectory;
    std::optional<QString> socksHost;
    std::optional<qint64> socksPort;
    std::optional<QString> controlHost;
    std::optional<qint64> controlPort;
    std::optional<QCborValue> cookiePath;
    std::optional<QCborValue> torrcPath;
    std::optional<QString> version;
    std::optional<qint64> pid;
    std::optional<QString> detail;
    std::optional<QString> error;
    std::optional<QCborValue> updatedAt;
    std::optional<QCborValue> preferences;
    std::optional<QVector<QCborMap>> discovered;
    std::optional<QString> sourceUrl;
    std::optional<QString> downloadRoute;
    std::optional<bool> repaired;
    std::optional<bool> downloaded;
    std::optional<QString> signatureFingerprint;
    std::optional<qint64> socksLatencyMs;
};

struct TorDiscoverRequest {

};

struct TorDiscoverResponse {
    std::optional<QString> state;
    std::optional<bool> installed;
    std::optional<bool> running;
    std::optional<bool> managed;
    std::optional<double> progress;
    std::optional<QString> detail;
    std::optional<QString> error;
    std::optional<QCborValue> binaryPath;
    std::optional<QCborValue> dataDirectory;
    std::optional<QString> version;
    std::optional<qint64> pid;
    std::optional<QString> socksHost;
    std::optional<qint64> socksPort;
    std::optional<QString> controlHost;
    std::optional<qint64> controlPort;
    std::optional<QCborValue> cookiePath;
    std::optional<QCborValue> torrcPath;
    std::optional<QVector<QCborMap>> discovered;
    std::optional<bool> repaired;
    std::optional<bool> downloaded;
    std::optional<QString> sourceUrl;
    std::optional<QString> downloadRoute;
    std::optional<QString> signatureFingerprint;
    std::optional<qint64> socksLatencyMs;
    std::optional<QString> updatedAt;
    std::optional<QCborMap> preferences;
};

struct TorInstallRequest {
    std::optional<bool> forceDownload;
};

struct TorInstallResponse {
    std::optional<QString> state;
    std::optional<bool> installed;
    std::optional<bool> running;
    std::optional<bool> managed;
    std::optional<double> progress;
    std::optional<QString> detail;
    std::optional<QString> error;
    std::optional<QCborValue> binaryPath;
    std::optional<QCborValue> dataDirectory;
    std::optional<QString> version;
    std::optional<qint64> pid;
    std::optional<QString> socksHost;
    std::optional<qint64> socksPort;
    std::optional<QString> controlHost;
    std::optional<qint64> controlPort;
    std::optional<QCborValue> cookiePath;
    std::optional<QCborValue> torrcPath;
    std::optional<QVector<QCborMap>> discovered;
    std::optional<bool> repaired;
    std::optional<bool> downloaded;
    std::optional<QString> sourceUrl;
    std::optional<QString> downloadRoute;
    std::optional<QString> signatureFingerprint;
    std::optional<qint64> socksLatencyMs;
    std::optional<QString> updatedAt;
    std::optional<QCborMap> preferences;
};

struct TorRepairRequest {

};

struct TorRepairResponse {
    std::optional<QString> state;
    std::optional<bool> installed;
    std::optional<bool> running;
    std::optional<bool> managed;
    std::optional<double> progress;
    std::optional<QString> detail;
    std::optional<QString> error;
    std::optional<QCborValue> binaryPath;
    std::optional<QCborValue> dataDirectory;
    std::optional<QString> version;
    std::optional<qint64> pid;
    std::optional<QString> socksHost;
    std::optional<qint64> socksPort;
    std::optional<QString> controlHost;
    std::optional<qint64> controlPort;
    std::optional<QCborValue> cookiePath;
    std::optional<QCborValue> torrcPath;
    std::optional<QVector<QCborMap>> discovered;
    std::optional<bool> repaired;
    std::optional<bool> downloaded;
    std::optional<QString> sourceUrl;
    std::optional<QString> downloadRoute;
    std::optional<QString> signatureFingerprint;
    std::optional<qint64> socksLatencyMs;
    std::optional<QString> updatedAt;
    std::optional<QCborMap> preferences;
};

struct TorStartRuntimeRequest {

};

struct TorStartRuntimeResponse {
    std::optional<QString> state;
    std::optional<bool> installed;
    std::optional<bool> running;
    std::optional<bool> managed;
    std::optional<double> progress;
    std::optional<QString> detail;
    std::optional<QString> error;
    std::optional<QCborValue> binaryPath;
    std::optional<QCborValue> dataDirectory;
    std::optional<QString> version;
    std::optional<qint64> pid;
    std::optional<QString> socksHost;
    std::optional<qint64> socksPort;
    std::optional<QString> controlHost;
    std::optional<qint64> controlPort;
    std::optional<QCborValue> cookiePath;
    std::optional<QCborValue> torrcPath;
    std::optional<QVector<QCborMap>> discovered;
    std::optional<bool> repaired;
    std::optional<bool> downloaded;
    std::optional<QString> sourceUrl;
    std::optional<QString> downloadRoute;
    std::optional<QString> signatureFingerprint;
    std::optional<qint64> socksLatencyMs;
    std::optional<QString> updatedAt;
    std::optional<QCborMap> preferences;
};

struct TorStopRuntimeRequest {

};

struct TorStopRuntimeResponse {
    std::optional<QCborMap> value{};
};

struct ClipboardWriteRequest {
    QString text{};
};

struct ClipboardWriteResponse {
    std::nullptr_t value{};
};

struct ClipboardReadRequest {

};

struct ClipboardReadResponse {
    QString value{};
};

struct ShellOpenPathRequest {
    QString target{};
};

struct ShellOpenPathResponse {
    bool value{};
};

struct ShellShowItemRequest {
    QString target{};
};

struct ShellShowItemResponse {
    bool value{};
};

struct ShellOpenLocalUrlRequest {
    QString value{};
};

struct ShellOpenLocalUrlResponse {
    bool value{};
};

struct WindowMinimizeRequest {

};

struct WindowMinimizeResponse {
    bool value{};
};

struct WindowMaximizeRequest {

};

struct WindowMaximizeResponse {
    bool value{};
};

struct WindowCloseRequest {

};

struct WindowCloseResponse {
    bool value{};
};

struct NativeGetStateRequest {
    std::optional<QString> nativeSessionId;
};

struct NativeGetStateResponse {
    QCborMap settings{};
    QCborMap secureVault{};
    QString status{};
    bool secure{};
    QString safetyCode{};
    QString sessionBinding{};
    QString peerName{};
    QCborMap identity{};
    QVector<QCborMap> trustedPeers{};
    QCborMap keyRotation{};
    QCborMap diagnostics{};
    bool localVerified{};
    bool peerVerified{};
    bool readyToContinue{};
};

struct NativeSaveSettingsRequest {
    std::optional<QString> nativeSessionId;
    std::optional<QString> displayName;
    std::optional<QCborValue> receiveDirectory;
    std::optional<bool> shareDisplayName;
    std::optional<QCborValue> uploadLimitKbps;
    std::optional<QCborValue> downloadLimitKbps;
    std::optional<qint64> concurrentTransfers;
    std::optional<qint64> keyRotationHours;
    std::optional<bool> torOnly;
    std::optional<QString> torSocksHost;
    std::optional<qint64> torSocksPort;
    std::optional<QString> trafficCamouflage;
    std::optional<qint64> highPrivacyRecordBytes;
    std::optional<qint64> highPrivacyIntervalMs;
    std::optional<bool> highPrivacyGroupCalls;
    std::optional<qint64> highPrivacyGroupEpochMs;
    std::optional<qint64> highPrivacyGroupStopPaddingEpochs;
    std::optional<QString> highPrivacyGroupRelayMode;
    std::optional<qint64> highPrivacyGroupBatchSlots;
    std::optional<qint64> highPrivacyGroupIdentifierEpochs;
    std::optional<qint64> highPrivacyMaxDeliveryDelayMs;
    std::optional<qint64> highPrivacyFilePaddingRecords;
    std::optional<qint64> highPrivacyStartPaddingRecords;
    std::optional<qint64> highPrivacyStopPaddingRecords;
    std::optional<QVector<QCborValue>> serviceProfiles;
    std::optional<QString> receiveDirectoryLabel;
};

struct NativeSaveSettingsResponse {
    QCborMap settings{};
};

struct NativeCreateOfferRequest {
    std::optional<QString> nativeSessionId;
};

struct NativeCreateOfferResponse {

};

struct NativeCreateOnionOfferRequest {
    std::optional<QString> nativeSessionId;
    std::optional<QString> onionAddress;
    std::optional<qint64> virtualPort;
    std::optional<qint64> localPort;
    std::optional<bool> multiplexGateway;
};

struct NativeCreateOnionOfferResponse {
    QString inviteCode{};
    QString transport{};
    bool multiplexGateway{};
    qint64 localListenPort{};
    QString onionSessionId{};
    QCborMap gateway{};
};

struct NativeJoinOnionRequest {
    QString inviteCode{};
    std::optional<QString> nativeSessionId;
    std::optional<QCborMap> securityContext;
};

struct NativeJoinOnionResponse {
    QString transport{};
};

struct NativeCreateAnswerRequest {
    QString code{};
    std::optional<QString> nativeSessionId;
};

struct NativeCreateAnswerResponse {

};

struct NativeApplyAnswerRequest {
    QString code{};
    std::optional<QString> nativeSessionId;
};

struct NativeApplyAnswerResponse {

};

struct NativeDisconnectRequest {
    std::optional<QString> nativeSessionId;
};

struct NativeDisconnectResponse {

};

struct NativePanicWipeRequest {
    std::optional<QString> nativeSessionId;
};

struct NativePanicWipeResponse {
    qint64 destroyedVaultHandles{};
};

struct NativeVerifySafetyRequest {
    bool verified{};
    std::optional<QString> nativeSessionId;
};

struct NativeVerifySafetyResponse {
    bool localVerified{};
    bool peerVerified{};
    bool readyToContinue{};
    std::optional<QString> safetyCode;
    std::optional<QString> sessionBinding;
};

struct NativeGetMediaKeysRequest {
    QString callId{};
    std::optional<QString> nativeSessionId;
};

struct NativeGetMediaKeysResponse {
    QString suite{};
    QString epoch{};
    QString sendAudioKey{};
    QString receiveAudioKey{};
    QString sendVideoKey{};
    QString receiveVideoKey{};
    QString sendAudioNoncePrefix{};
    QString receiveAudioNoncePrefix{};
    QString sendVideoNoncePrefix{};
    QString receiveVideoNoncePrefix{};
};

struct NativeSendChatRequest {
    QString text{};
    std::optional<QString> nativeSessionId;
    std::optional<qint64> expiresSeconds;
    std::optional<QCborValue> replyTo;
};

struct NativeSendChatResponse {
    QCborValue value{};
};

struct NativeEditMessageRequest {
    QString messageId{};
    QString text{};
    std::optional<QString> nativeSessionId;
};

struct NativeEditMessageResponse {
    QCborValue value{};
};

struct NativeReactMessageRequest {
    QString messageId{};
    QString emoji{};
    bool add{};
    std::optional<QString> nativeSessionId;
};

struct NativeReactMessageResponse {
    QCborValue value{};
};

struct NativeTypingRequest {
    bool typing{};
    std::optional<QString> nativeSessionId;
};

struct NativeTypingResponse {

};

struct NativeMarkReadRequest {
    QString messageId{};
    std::optional<QString> nativeSessionId;
};

struct NativeMarkReadResponse {

};

struct NativeSendCollaborationEventRequest {
    QCborValue event{};
    std::optional<QString> nativeSessionId;
};

struct NativeSendCollaborationEventResponse {
    QCborValue value{};
};

struct NativeSendFileRequest {
    QString path{};
    QString kind{};
    QString sha256{};
    std::optional<QString> nativeSessionId;
    std::optional<QString> mime;
    std::optional<qint64> width;
    std::optional<qint64> height;
    std::optional<QString> transferId;
    std::optional<QString> detectedType;
    std::optional<QString> extension;
    std::optional<bool> extensionMismatch;
    std::optional<QString> risk;
    std::optional<QCborMap> securityContext;
};

struct NativeSendFileResponse {
    QString transferId{};
    QString fileName{};
    QCborValue size{};
    QString kind{};
    QString transferFormat{};
    QString compression{};
};

struct NativeAcceptIncomingRequest {
    QString transferId{};
    std::optional<QString> nativeSessionId;
    std::optional<QString> path;
    std::optional<QString> outputHandle;
    std::optional<QCborMap> securityContext;
};

struct NativeAcceptIncomingResponse {

};

struct NativeRejectIncomingRequest {
    QString transferId{};
    std::optional<QString> nativeSessionId;
};

struct NativeRejectIncomingResponse {

};

struct NativeSetTransferPausedRequest {
    QString transferId{};
    bool paused{};
    std::optional<QString> nativeSessionId;
};

struct NativeSetTransferPausedResponse {

};

struct NativeSendMediaSignalRequest {
    QCborValue signal{};
    std::optional<QString> nativeSessionId;
};

struct NativeSendMediaSignalResponse {

};

struct NativeSendOnionMediaChunkRequest {
    QString callId{};
    QString streamId{};
    QString kind{};
    QCborValue mime{};
    QCborValue sequence{};
    bool start{};
    bool final{};
    QString dataBase64{};
    std::optional<QString> nativeSessionId;
};

struct NativeSendOnionMediaChunkResponse {

};

struct NativeSetCallActiveRequest {
    bool active{};
    std::optional<QString> nativeSessionId;
    std::optional<QString> callId;
    std::optional<QCborMap> securityContext;
};

struct NativeSetCallActiveResponse {

};

struct NativeShareLocalPortRequest {
    QCborMap profile{};
    std::optional<QString> nativeSessionId;
    std::optional<QCborMap> securityContext;
};

struct NativeShareLocalPortResponse {
    QString shareId{};
};

struct NativeAcceptLocalLinkRequest {
    QString shareId{};
    std::optional<QString> nativeSessionId;
    std::optional<QCborMap> mountOptions;
};

struct NativeAcceptLocalLinkResponse {

};

struct NativeRejectLocalLinkRequest {
    QString shareId{};
    std::optional<QString> nativeSessionId;
};

struct NativeRejectLocalLinkResponse {

};

struct NativeRevokeLocalLinkRequest {
    QString shareId{};
    std::optional<QString> nativeSessionId;
};

struct NativeRevokeLocalLinkResponse {

};

struct NativeApproveLocalLinkConnectionRequest {
    QString shareId{};
    QString streamId{};
    std::optional<QString> nativeSessionId;
};

struct NativeApproveLocalLinkConnectionResponse {

};

struct NativeDenyLocalLinkConnectionRequest {
    QString shareId{};
    QString streamId{};
    std::optional<QString> nativeSessionId;
};

struct NativeDenyLocalLinkConnectionResponse {

};

struct NativeTrustCurrentPeerRequest {
    std::optional<QString> nativeSessionId;
    std::optional<QString> label;
};

struct NativeTrustCurrentPeerResponse {
    QVector<QCborMap> trustedPeers{};
};

struct NativeRemoveTrustedPeerRequest {
    QString fingerprint{};
    std::optional<QString> nativeSessionId;
};

struct NativeRemoveTrustedPeerResponse {
    QVector<QCborMap> trustedPeers{};
};

struct NativeRegenerateDeviceIdentityRequest {
    std::optional<QString> nativeSessionId;
};

struct NativeRegenerateDeviceIdentityResponse {
    QCborMap identity{};
};

struct NativeProposeKeyRotationRequest {
    qint64 hours{};
    std::optional<QString> nativeSessionId;
};

struct NativeProposeKeyRotationResponse {
    QString proposalId{};
};

struct NativeVoteKeyRotationRequest {
    QString proposalId{};
    bool accept{};
    std::optional<QString> nativeSessionId;
};

struct NativeVoteKeyRotationResponse {

};

struct NativeConnectionTestRequest {
    std::optional<QString> nativeSessionId;
};

struct NativeConnectionTestResponse {
    QString testId{};
    QCborMap diagnostics{};
};

struct NativeGetDiagnosticsRequest {
    std::optional<QString> nativeSessionId;
};

struct NativeGetDiagnosticsResponse {
    QCborMap diagnostics{};
};

struct NativeShutdownRequest {
    std::optional<QString> nativeSessionId;
};

struct NativeShutdownResponse {

};

struct NativeSecureVaultDestroyAllRequest {

};

struct NativeSecureVaultDestroyAllResponse {
    qint64 destroyed{};
};

struct NativeSecureVaultLockRequest {

};

struct NativeSecureVaultLockResponse {
    qint64 destroyedHandles{};
    QString locked{};
};

struct NativeSecureVaultStatusRequest {

};

struct NativeSecureVaultStatusResponse {
    QCborMap vault{};
};

struct NativeSecureVaultContainsRequest {
    QString handle{};
};

struct NativeSecureVaultContainsResponse {
    bool exists{};
};

struct NativeSecureVaultFindRequest {
    QString purpose{};
    std::optional<QString> label;
};

struct NativeSecureVaultFindResponse {
    QCborValue handle{};
    bool found{};
};

struct NativeSecureVaultGenerateRequest {
    QString purpose{};
    qint64 bytes{};
    bool persistent{};
    std::optional<qint64> expiresAt;
    std::optional<qint64> maxUses;
    std::optional<QString> label;
};

struct NativeSecureVaultGenerateResponse {
    QString handle{};
};

struct NativeSecureVaultMigrateLegacyRequest {
    QString purpose{};
    QString secret{};
    bool persistent{};
    std::optional<qint64> expiresAt;
    std::optional<qint64> maxUses;
    std::optional<QString> label;
};

struct NativeSecureVaultMigrateLegacyResponse {
    QString handle{};
    QString migrated{};
};

struct NativeSecureVaultDeriveRequest {
    QString handle{};
    QString purpose{};
    QString context{};
    qint64 bytes{};
    bool persistent{};
    std::optional<qint64> expiresAt;
    std::optional<qint64> maxUses;
    std::optional<QString> label;
};

struct NativeSecureVaultDeriveResponse {
    QString handle{};
};

struct NativeSecureVaultSealRequest {
    QString handle{};
    QString plaintext{};
    QString aad{};
};

struct NativeSecureVaultSealResponse {
    QString version{};
    QString suite{};
    QString nonce{};
    QString ciphertext{};
    QString tag{};
};

struct NativeSecureVaultWrapRequest {
    QString handle{};
    QString wrappingKey{};
    QString aad{};
};

struct NativeSecureVaultWrapResponse {
    QString version{};
    QString suite{};
    QString nonce{};
    QString ciphertext{};
    QString tag{};
};

struct NativeSecureVaultImportWrappedRequest {
    QString purpose{};
    QString wrappingKey{};
    QString nonce{};
    QString ciphertext{};
    QString tag{};
    QString aad{};
    bool persistent{};
    std::optional<qint64> expiresAt;
    std::optional<qint64> maxUses;
    std::optional<QString> label;
};

struct NativeSecureVaultImportWrappedResponse {
    QString handle{};
    QString imported{};
};

struct NativeSecureVaultOpenRequest {
    QString handle{};
    QString nonce{};
    QString ciphertext{};
    QString tag{};
    QString aad{};
};

struct NativeSecureVaultOpenResponse {
    QString plaintext{};
};

struct NativeSecureVaultHmacRequest {
    QString handle{};
    QString message{};
};

struct NativeSecureVaultHmacResponse {
    QString digest{};
};

struct NativeSecureVaultDigestRequest {
    QString handle{};
    QString domain{};
};

struct NativeSecureVaultDigestResponse {
    QString digest{};
};

struct NativeSecureVaultDestroyRequest {
    QString handle{};
};

struct NativeSecureVaultDestroyResponse {

};

struct NativeSecureVaultPurgeExpiredRequest {

};

struct NativeSecureVaultPurgeExpiredResponse {
    qint64 purged{};
};

struct NativeSecureVaultAntiRollbackGetRequest {
    QString name{};
};

struct NativeSecureVaultAntiRollbackGetResponse {
    QString name{};
    QString sequence{};
    QCborValue commitHash{};
};

struct NativeSecureVaultAntiRollbackAdvanceRequest {
    QString name{};
    QString expectedSequence{};
    QCborValue expectedCommitHash{};
    QString nextSequence{};
    QString nextCommitHash{};
};

struct NativeSecureVaultAntiRollbackAdvanceResponse {
    QString advanced{};
};

struct NativeSecureVaultNostrPublicKeyRequest {
    QString handle{};
};

struct NativeSecureVaultNostrPublicKeyResponse {
    QString publicKey{};
};

struct NativeSecureVaultNostrSignRequest {
    QString handle{};
    QString eventDigest{};
};

struct NativeSecureVaultNostrSignResponse {
    QString publicKey{};
    QString signature{};
};

struct NativeSecureVaultDeriveNostrSignerRequest {
    QString parentHandle{};
    QString context{};
    bool persistent{};
    std::optional<qint64> expiresAt;
    std::optional<qint64> maxUses;
    std::optional<QString> label;
};

struct NativeSecureVaultDeriveNostrSignerResponse {
    QString handle{};
    QString publicKey{};
    QString contextDigest{};
};

struct NativeSecureVaultNip44EncryptRequest {
    QString handle{};
    QString recipientPublicKey{};
    QString plaintext{};
};

struct NativeSecureVaultNip44EncryptResponse {
    QString publicKey{};
    QString payload{};
};

struct NativeSecureVaultNip44DecryptRequest {
    QString handle{};
    QString senderPublicKey{};
    QString payload{};
};

struct NativeSecureVaultNip44DecryptResponse {
    QString plaintext{};
};

struct NativeSecureVaultDhtPublicKeyRequest {
    QString handle{};
    QString salt{};
};

struct NativeSecureVaultDhtPublicKeyResponse {
    QString publicKey{};
    QString target{};
};

struct NativeSecureVaultDhtSignRequest {
    QString handle{};
    QString mutableRecord{};
    QString sequence{};
    QString salt{};
};

struct NativeSecureVaultDhtSignResponse {
    QString publicKey{};
    QString signature{};
    QString target{};
};

struct NativeSecureVaultDeriveGroupTransportRequest {
    QString contentParentHandle{};
    QString routingParentHandle{};
    QString context{};
    bool persistent{};
    std::optional<qint64> expiresAt;
    std::optional<qint64> maxUses;
    std::optional<QString> label;
};

struct NativeSecureVaultDeriveGroupTransportResponse {
    QString contentHandle{};
    QString routingHandle{};
    QString contextDigest{};
};

struct NativeSecureVaultSealGroupPayloadRequest {
    QString handle{};
    QString plaintext{};
    QCborMap metadata{};
};

struct NativeSecureVaultSealGroupPayloadResponse {
    QString version{};
    QString suite{};
    QString nonce{};
    QString ciphertext{};
    QString tag{};
};

struct NativeSecureVaultOpenGroupPayloadRequest {
    QString handle{};
    QString nonce{};
    QString ciphertext{};
    QString tag{};
    QCborMap metadata{};
};

struct NativeSecureVaultOpenGroupPayloadResponse {
    QString plaintext{};
};

struct NativeSecureVaultSealHandleForGroupRequest {
    QString groupHandle{};
    QString secretHandle{};
    QCborMap metadata{};
};

struct NativeSecureVaultSealHandleForGroupResponse {
    QString version{};
    QString suite{};
    QString nonce{};
    QString ciphertext{};
    QString tag{};
};

struct NativeSecureVaultOpenHandleFromGroupRequest {
    QString groupHandle{};
    QString purpose{};
    QString nonce{};
    QString ciphertext{};
    QString tag{};
    QCborMap metadata{};
    bool persistent{};
    std::optional<qint64> expiresAt;
    std::optional<qint64> maxUses;
    std::optional<QString> label;
};

struct NativeSecureVaultOpenHandleFromGroupResponse {
    QString handle{};
};

struct NativeSecureVaultWrapHandleForRecoveryRequest {
    QString recoveryHandle{};
    QString secretHandle{};
    QCborMap metadata{};
};

struct NativeSecureVaultWrapHandleForRecoveryResponse {
    QString purpose{};
    QCborMap wrapped{};
};

struct NativeSecureVaultOpenHandleFromRecoveryRequest {
    QString recoveryHandle{};
    QString purpose{};
    QCborMap wrapped{};
    QCborMap metadata{};
    bool persistent{};
    std::optional<qint64> expiresAt;
    std::optional<qint64> maxUses;
    std::optional<QString> label;
};

struct NativeSecureVaultOpenHandleFromRecoveryResponse {
    QString handle{};
};

struct NativeSecureVaultWrapRecoveryRecordRequest {
    QString handle{};
    QString record{};
    QCborMap metadata{};
};

struct NativeSecureVaultWrapRecoveryRecordResponse {
    QString version{};
    QString suite{};
    QString nonce{};
    QString ciphertext{};
    QString tag{};
};

struct NativeSecureVaultOpenRecoveryRecordRequest {
    QString handle{};
    QString nonce{};
    QString ciphertext{};
    QString tag{};
    QCborMap metadata{};
};

struct NativeSecureVaultOpenRecoveryRecordResponse {
    QString record{};
};

struct NativeSecureVaultRotateGroupKeyRequest {
    QString oldHandle{};
    QString routingHandle{};
    QVector<QCborMap> memberSet{};
    QString governanceEpoch{};
    bool persistent{};
    std::optional<qint64> expiresAt;
    std::optional<qint64> maxUses;
    std::optional<QString> label;
};

struct NativeSecureVaultRotateGroupKeyResponse {
    QString newHandle{};
    QString governanceEpoch{};
    QString memberSetHash{};
    QString keyDigest{};
    QCborValue keyPackages{};
};

struct NativeSecureVaultOpenGroupKeyPackageRequest {
    QString recipientHandle{};
    QCborMap package{};
    QString aad{};
    QString expectedKeyVersion{};
    bool persistent{};
    std::optional<qint64> expiresAt;
    std::optional<qint64> maxUses;
    std::optional<QString> label;
};

struct NativeSecureVaultOpenGroupKeyPackageResponse {
    QString contentHandle{};
    QString routingHandle{};
    QString keyVersion{};
    QString memberSetHash{};
    QString keyDigest{};
};

struct NativeSecureVaultCreateOnionServiceRequest {
    QString controlHost{};
    qint64 controlPort{};
    QString cookiePath{};
    QString password{};
    qint64 virtualPort{};
    QString localHost{};
    qint64 localPort{};
    qint64 timeoutMs{};
    std::optional<QString> handle;
};

struct NativeSecureVaultCreateOnionServiceResponse {
    QString handle{};
    QString serviceId{};
    QString onionAddress{};
    qint64 virtualPort{};
    qint64 localPort{};
    QString localHost{};
};

struct NativeDeriveRecoveryKeyRequest {
    QString password{};
    QString salt{};
    qint64 memoryKiB{};
    qint64 iterations{};
    qint64 parallelism{};
};

struct NativeDeriveRecoveryKeyResponse {
    QString suite{};
    QString handle{};
    qint64 expiresAt{};
};

struct NativeExportRecoveryIdentityWrappedRequest {
    QString recoveryHandle{};
    QCborMap metadata{};
};

struct NativeExportRecoveryIdentityWrappedResponse {
    QCborMap identity{};
    QCborMap wrapped{};
};

struct NativeValidateRecoveryIdentityWrappedRequest {
    QString recoveryHandle{};
    QCborMap wrapped{};
    QCborMap metadata{};
};

struct NativeValidateRecoveryIdentityWrappedResponse {
    QCborMap identity{};
    QString valid{};
};

struct NativeRestoreRecoveryIdentityWrappedRequest {
    QString recoveryHandle{};
    QCborMap wrapped{};
    QCborMap metadata{};
};

struct NativeRestoreRecoveryIdentityWrappedResponse {
    QCborMap identity{};
    QVector<QCborMap> trustedPeers{};
};

struct NativePqKemGenerateKeyPairRequest {

};

struct NativePqKemGenerateKeyPairResponse {
    QString suite{};
    QString publicKey{};
    QString privateKey{};
    QString privateKeyHandle{};
};

struct NativePqKemEncapsulateRequest {
    QString publicKey{};
};

struct NativePqKemEncapsulateResponse {
    QString suite{};
    QString ciphertext{};
    QString sharedSecret{};
};

struct NativePqKemDecapsulateRequest {
    QString ciphertext{};
    QString privateKey{};
};

struct NativePqKemDecapsulateResponse {
    QString suite{};
    QString sharedSecret{};
};

struct NativeSignIdentityTransparencyRequest {
    QString message{};
};

struct NativeSignIdentityTransparencyResponse {
    QString algorithm{};
    QString fingerprint{};
    QString publicKey{};
    QString signature{};
};

struct NativeVerifyIdentityTransparencyRequest {
    QString message{};
    QString publicKey{};
    QString signature{};
};

struct NativeVerifyIdentityTransparencyResponse {
    QString valid{};
};

struct ProtocolIdentityDeviceCertificateCore {
    static constexpr quint16 protocolId = 1;
    static constexpr quint16 protocolMessageType = 1;
    qint64 version{};
    QString deviceFingerprint{};
    QString devicePublicKey{};
    QString algorithm{};
    QString label{};
    QString issuedAt{};
    qint64 authorizationSequence{};
    QString issuerFingerprint{};
};

struct ProtocolIdentityRecordCore {
    static constexpr quint16 protocolId = 1;
    static constexpr quint16 protocolMessageType = 2;
    QString protocol{};
    QString identityFingerprint{};
    QString identityPublicKey{};
    qint64 sequence{};
    QString previousRecordHash{};
    QString issuedAt{};
    QCborArray devices{};
    QCborArray revokedDevices{};
    QCborMap routes{};
};

struct ProtocolIdentityRecordHash {
    static constexpr quint16 protocolId = 1;
    static constexpr quint16 protocolMessageType = 3;
    QCborMap core{};
    QString signature{};
};

struct ProtocolIdentityGossipBundle {
    static constexpr quint16 protocolId = 1;
    static constexpr quint16 protocolMessageType = 4;
    QString protocol{};
    QCborArray historyTail{};
    QCborMap presentedRoutes{};
    QCborArray claims{};
};

struct ProtocolGroupState {
    static constexpr quint16 protocolId = 2;
    static constexpr quint16 protocolMessageType = 1;
    qint64 version{};
    QString id{};
    QString name{};
    qint64 epoch{};
    qint64 mailboxKeyVersion{};
    QCborArray mediaRelays{};
    QCborArray members{};
};

struct ProtocolGroupKeyPackage {
    static constexpr quint16 protocolId = 2;
    static constexpr quint16 protocolMessageType = 2;
    QString groupSecret{};
    QString groupRoutingSecret{};
    qint64 keyVersion{};
    std::optional<QString> bootstrapSecret;
    std::optional<QString> bootstrapKemPrivateKey;
    std::optional<QString> bootstrapKemPublicKey;
    std::optional<QString> bootstrapCapability;
    std::optional<QString> bootstrapCapabilityId;
    std::optional<QCborMap> bootstrapAbusePolicy;
};

struct ProtocolGovernanceProposal {
    static constexpr quint16 protocolId = 2;
    static constexpr quint16 protocolMessageType = 3;
    qint64 version{};
    QString proposalId{};
    QString groupId{};
    qint64 epoch{};
    QString baseStateHash{};
    QString action{};
    QCborMap payload{};
    QString proposerFingerprint{};
    QString proposerPubkey{};
    qint64 createdAt{};
    qint64 expiresAt{};
};

struct ProtocolGovernanceVote {
    static constexpr quint16 protocolId = 2;
    static constexpr quint16 protocolMessageType = 4;
    qint64 version{};
    QString voteId{};
    QString groupId{};
    QString proposalId{};
    qint64 epoch{};
    QString voterFingerprint{};
    QString voterPubkey{};
    bool approve{};
    qint64 createdAt{};
};

struct ProtocolGovernanceCommit {
    static constexpr quint16 protocolId = 2;
    static constexpr quint16 protocolMessageType = 5;
    qint64 version{};
    QString commitId{};
    QString groupId{};
    qint64 epoch{};
    QCborMap previousState{};
    QString previousStateHash{};
    QString resultingStateHash{};
    QCborMap proposal{};
    QCborArray votes{};
    qint64 threshold{};
    QString committerFingerprint{};
    QString committerPubkey{};
    qint64 committedAt{};
};

struct ProtocolBootstrapInvitation {
    static constexpr quint16 protocolId = 3;
    static constexpr quint16 protocolMessageType = 1;
    qint64 version{};
    QString suite{};
    QString kem{};
    QString groupId{};
    QString groupName{};
    QString bootstrapPubkey{};
    QString bootstrapKemPublicKey{};
    QString capability{};
    QString capabilityId{};
    QCborMap abusePolicy{};
    QCborArray relays{};
    qint64 createdAt{};
    qint64 expiresAt{};
};

struct ProtocolBootstrapJoin {
    static constexpr quint16 protocolId = 3;
    static constexpr quint16 protocolMessageType = 2;
    qint64 version{};
    QString type{};
    QString requestId{};
    QString groupId{};
    qint64 createdAt{};
    qint64 expiresAt{};
    QString replyPubkey{};
    QString replyKemPublicKey{};
    QCborMap applicant{};
};

struct ProtocolBootstrapAdmission {
    static constexpr quint16 protocolId = 3;
    static constexpr quint16 protocolMessageType = 3;
    qint64 version{};
    QString type{};
    QString groupId{};
    QString requestId{};
    qint64 expiresAt{};
    QString inviteCode{};
    QString responderFingerprint{};
    QString responderPubkey{};
    QCborMap commit{};
};

struct ProtocolBootstrapEnvelope {
    static constexpr quint16 protocolId = 3;
    static constexpr quint16 protocolMessageType = 4;
    qint64 version{};
    QString suite{};
    QString kem{};
    QString messageType{};
    QString groupId{};
    QString kemCiphertext{};
    QCborMap protection{};
    QString salt{};
    QString nonce{};
    QString ciphertext{};
    QString tag{};
};

struct ProtocolMailboxEvent {
    static constexpr quint16 protocolId = 4;
    static constexpr quint16 protocolMessageType = 1;
    qint64 version{};
    QString id{};
    QString kind{};
    qint64 sentAt{};
    qint64 expiresAt{};
    QString senderFingerprint{};
    QString groupId{};
    std::optional<QString> text;
    std::optional<QString> replyTo;
    std::optional<QString> name;
    std::optional<QString> mime;
    std::optional<qint64> size;
    std::optional<QString> sha256;
    std::optional<QString> data;
    std::optional<QString> objectId;
    std::optional<QCborMap> dataTransports;
    std::optional<QString> targetId;
    std::optional<QString> deleteKind;
    std::optional<QString> groupSecret;
    std::optional<qint64> keyVersion;
    std::optional<QString> removedFingerprint;
    std::optional<QCborArray> memberFingerprints;
    std::optional<qint64> routeVersion;
    std::optional<QString> bundleId;
    std::optional<QCborArray> members;
    std::optional<QString> callId;
    std::optional<QString> mode;
    std::optional<QString> transport;
    std::optional<QString> mediaSuite;
    std::optional<QCborArray> mediaTypes;
    std::optional<QString> relaySetHash;
    std::optional<qint64> senderKeyId;
    std::optional<QString> senderKey;
    std::optional<bool> initial;
    std::optional<QString> targetFingerprint;
    std::optional<QString> signalType;
    std::optional<QString> onionInvite;
    std::optional<QString> sdp;
    std::optional<bool> muted;
    std::optional<bool> camera;
    std::optional<bool> screen;
    std::optional<QString> bootstrapPubkey;
    std::optional<QString> bootstrapKemPublicKey;
    std::optional<QString> bootstrapKemPrivateKey;
    std::optional<QCborMap> bootstrapKemPrivateKeyWrapped;
    std::optional<QString> bootstrapCapability;
    std::optional<QString> bootstrapCapabilityId;
    std::optional<QCborMap> bootstrapAbusePolicy;
    std::optional<QCborArray> bootstrapRelays;
    std::optional<qint64> inviteCreatedAt;
    std::optional<qint64> inviteExpiresAt;
    std::optional<QCborMap> governance;
    std::optional<QString> status;
    std::optional<QCborMap> privacyProfile;
    std::optional<qint64> privacyEpoch;
    std::optional<QString> relay;
    std::optional<qint64> sendLayer;
};

struct ProtocolMailboxSnapshot {
    static constexpr quint16 protocolId = 4;
    static constexpr quint16 protocolMessageType = 2;
    qint64 version{};
    QString topic{};
    QCborArray events{};
};

struct ProtocolMailboxCiphertext {
    static constexpr quint16 protocolId = 4;
    static constexpr quint16 protocolMessageType = 3;
    qint64 version{};
    QByteArray nonce{};
    QByteArray ciphertext{};
    QByteArray tag{};
};

struct ProtocolMailboxCompressed {
    static constexpr quint16 protocolId = 4;
    static constexpr quint16 protocolMessageType = 4;
    qint64 version{};
    QString compressed{};
};

struct ProtocolMailboxDhtWrapper {
    static constexpr quint16 protocolId = 4;
    static constexpr quint16 protocolMessageType = 5;
    qint64 version{};
    QString topic{};
    QCborMap envelope{};
};

struct ProtocolFullDataMessage {
    static constexpr quint16 protocolId = 5;
    static constexpr quint16 protocolMessageType = 1;
    QString kind{};
    qint64 sequence{};
    qint64 createdAt{};
    qint64 expiresAt{};
    QString replayId{};
    QCborMap payload{};
};

struct ProtocolFullDataCiphertext {
    static constexpr quint16 protocolId = 5;
    static constexpr quint16 protocolMessageType = 2;
    qint64 version{};
    QByteArray nonce{};
    QByteArray ciphertext{};
    QByteArray tag{};
};

struct ProtocolMediaRelayHello {
    static constexpr quint16 protocolId = 6;
    static constexpr quint16 protocolMessageType = 1;
    qint64 version{};
    QString roomId{};
    QString accessToken{};
    QString clientId{};
    qint64 maximumLayer{};
    qint64 sequence{};
    qint64 createdAt{};
    qint64 expiresAt{};
    QString replayId{};
    std::optional<QString> privacyMode;
    std::optional<QString> relayMode;
    std::optional<QString> relayRole;
    std::optional<qint64> recordBytes;
    std::optional<qint64> intervalMs;
    std::optional<qint64> batchSlots;
    std::optional<qint64> lifecycleEpochMs;
    std::optional<qint64> identifierRotationEpochs;
    std::optional<qint64> activationEpoch;
    std::optional<QString> participantCapability;
};

struct ProtocolMediaRelaySubscription {
    static constexpr quint16 protocolId = 6;
    static constexpr quint16 protocolMessageType = 2;
    qint64 version{};
    qint64 maximumLayer{};
    qint64 sequence{};
    qint64 createdAt{};
    qint64 expiresAt{};
    QString replayId{};
};

struct ProtocolMediaRelayWelcome {
    static constexpr quint16 protocolId = 6;
    static constexpr quint16 protocolMessageType = 3;
    qint64 version{};
    qint64 maximumLayer{};
    qint64 sequence{};
    qint64 createdAt{};
    qint64 expiresAt{};
    QString replayId{};
    std::optional<QString> privacyMode;
    std::optional<QString> relayMode;
    std::optional<QString> relayRole;
    std::optional<qint64> serverEpoch;
    std::optional<qint64> recordBytes;
    std::optional<qint64> intervalMs;
    std::optional<qint64> batchSlots;
};

struct ProtocolMediaRelayDrop {
    static constexpr quint16 protocolId = 6;
    static constexpr quint16 protocolMessageType = 4;
    qint64 version{};
    qint64 count{};
    qint64 sequence{};
    qint64 createdAt{};
    qint64 expiresAt{};
    QString replayId{};
};

struct ProtocolMediaRelayError {
    static constexpr quint16 protocolId = 6;
    static constexpr quint16 protocolMessageType = 5;
    qint64 version{};
    QString message{};
    qint64 sequence{};
    qint64 createdAt{};
    qint64 expiresAt{};
    QString replayId{};
};

struct ProtocolMediaFrameMetadata {
    static constexpr quint16 protocolId = 6;
    static constexpr quint16 protocolMessageType = 6;
    qint64 version{};
    QString callId{};
    QString kind{};
    qint64 layer{};
    QString streamId{};
    qint64 redundantSequence{};
    std::optional<QString> mime;
    std::optional<bool> start;
    std::optional<bool> final;
    std::optional<qint64> durationMs;
};

struct ProtocolMediaKeyframeRequest {
    static constexpr quint16 protocolId = 6;
    static constexpr quint16 protocolMessageType = 7;
    qint64 version{};
    QString type{};
    QString targetTag{};
    QString kind{};
    qint64 layer{};
    qint64 sentAt{};
    qint64 sequence{};
    qint64 expiresAt{};
    QString replayId{};
};

struct ProtocolOnionRendezvous {
    static constexpr quint16 protocolId = 7;
    static constexpr quint16 protocolMessageType = 1;
    qint64 version{};
    QString transport{};
    QString inviteCode{};
    qint64 createdAt{};
    qint64 expiresAt{};
    QString authorFingerprint{};
    QString targetFingerprint{};
};

struct ProtocolOnionRendezvousCiphertext {
    static constexpr quint16 protocolId = 7;
    static constexpr quint16 protocolMessageType = 2;
    qint64 version{};
    QString compression{};
    QByteArray nonce{};
    QByteArray ciphertext{};
    QByteArray tag{};
};

struct ProtocolTransparencyCheckpointCore {
    static constexpr quint16 protocolId = 8;
    static constexpr quint16 protocolMessageType = 1;
    QString protocol{};
    QString identityFingerprint{};
    QString identityPublicKey{};
    qint64 sequence{};
    QString previousCheckpointHash{};
    qint64 identityRecordSequence{};
    QString identityRecordHash{};
    QString historyRoot{};
    QString routeCommitment{};
    QString deviceCommitment{};
    QString issuedAt{};
    QString expiresAt{};
    QCborMap lookup{};
};

struct ProtocolTransparencyCheckpointHash {
    static constexpr quint16 protocolId = 8;
    static constexpr quint16 protocolMessageType = 2;
    QCborMap core{};
    QString signature{};
};

struct ProtocolTransparencyWitnessCore {
    static constexpr quint16 protocolId = 8;
    static constexpr quint16 protocolMessageType = 3;
    QString protocol{};
    QString checkpointHash{};
    qint64 checkpointSequence{};
    QString subjectFingerprint{};
    QString witnessFingerprint{};
    QString witnessPublicKey{};
    QString algorithm{};
    QString observedAt{};
};

struct ProtocolTransparencyWitnessHash {
    static constexpr quint16 protocolId = 8;
    static constexpr quint16 protocolMessageType = 4;
    QCborMap core{};
    QString signature{};
};

using ProtocolMessage = std::variant<ProtocolIdentityDeviceCertificateCore, ProtocolIdentityRecordCore, ProtocolIdentityRecordHash, ProtocolIdentityGossipBundle, ProtocolGroupState, ProtocolGroupKeyPackage, ProtocolGovernanceProposal, ProtocolGovernanceVote, ProtocolGovernanceCommit, ProtocolBootstrapInvitation, ProtocolBootstrapJoin, ProtocolBootstrapAdmission, ProtocolBootstrapEnvelope, ProtocolMailboxEvent, ProtocolMailboxSnapshot, ProtocolMailboxCiphertext, ProtocolMailboxCompressed, ProtocolMailboxDhtWrapper, ProtocolFullDataMessage, ProtocolFullDataCiphertext, ProtocolMediaRelayHello, ProtocolMediaRelaySubscription, ProtocolMediaRelayWelcome, ProtocolMediaRelayDrop, ProtocolMediaRelayError, ProtocolMediaFrameMetadata, ProtocolMediaKeyframeRequest, ProtocolOnionRendezvous, ProtocolOnionRendezvousCiphertext, ProtocolTransparencyCheckpointCore, ProtocolTransparencyCheckpointHash, ProtocolTransparencyWitnessCore, ProtocolTransparencyWitnessHash>;

inline constexpr std::size_t endpointCount = 188;
inline constexpr std::size_t nativeCommandCount = 84;
inline constexpr std::size_t protocolMessageCount = 33;

}
