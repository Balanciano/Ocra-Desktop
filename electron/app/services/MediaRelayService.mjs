import { ServiceBoundary } from './ServiceBoundary.mjs';

export const mediaRelayOperations = Object.freeze([
  'deriveGroupMediaMaterial', 'mediaAccelerationInfo', 'mediaRelayPool'
]);

export class MediaRelayService extends ServiceBoundary {
  constructor(operations) {
    super('MediaRelay', operations, mediaRelayOperations);
  }
}

export function createMediaRelayOperations(context) {
  async function deriveGroupMediaMaterial(value = {}) {
      const groupId = String(value.groupId || '').toLowerCase();
      const callId = String(value.callId || '');
      const groupHandle = await context.migrateOrCreateGroupHandle(value.groupHandle, 'group-content', `group:${groupId}:content`);
      if (!context.secureVaultHandlePattern.test(groupHandle) || !/^[0-9a-f-]{36}$/.test(groupId) || !callId)
          throw new Error('The native group media derivation context is invalid');
      if (value.mode === 'relay-room') {
          const token = await context.nativeVaultCrypto.hmac(groupHandle, Buffer.from(`GooglePQShare/MediaRelay/RoomCapability/v1\0${groupId}\0${callId}`, 'utf8'));
          const tokenBytes = Buffer.from(token, 'base64url');
          const roomId = context.createHash('sha256').update(tokenBytes).digest('hex');
          tokenBytes.fill(0);
          return { roomId, accessToken: token, keyBase64: '', noncePrefixBase64: '' };
      }
      if (value.mode === 'sender-epoch') {
          const sender = context.normalizeDeviceFingerprint(value.senderFingerprint);
          if (!sender) throw new Error('The group sender-epoch derivation context is incomplete');
          const token = await context.nativeVaultCrypto.hmac(groupHandle, Buffer.from(`GooglePQShare/GroupSenderEpoch/v1\0${groupId}\0${callId}\0${sender}`, 'utf8'));
          const tokenBytes = Buffer.from(token, 'base64url');
          const roomId = context.createHash('sha256').update(tokenBytes).digest('hex');
          tokenBytes.fill(0);
          return { roomId, accessToken: '', keyBase64: '', noncePrefixBase64: '' };
      }
      if (value.mode !== 'direct-transform')
          throw new Error('The group media derivation mode is unsupported');
      const sender = context.normalizeDeviceFingerprint(value.senderFingerprint);
      const receiver = context.normalizeDeviceFingerprint(value.receiverFingerprint);
      const kind = String(value.kind || '');
      if (!sender || !receiver || !['audio', 'video', 'screen', 'control'].includes(kind))
          throw new Error('The direct group media derivation context is incomplete');
      const derivationContext = `${groupId}\0${callId}\0${sender}\0${receiver}\0${kind}`;
      const keyBase64 = await context.nativeVaultCrypto.hmac(groupHandle, Buffer.from(`GooglePQShare/GroupMedia/key/v1\0${derivationContext}`, 'utf8'));
      const nonceMaterial = await context.nativeVaultCrypto.hmac(groupHandle, Buffer.from(`GooglePQShare/GroupMedia/nonce/v1\0${derivationContext}`, 'utf8'));
      const nonceBytes = Buffer.from(nonceMaterial, 'base64url');
      const noncePrefixBase64 = nonceBytes.subarray(0, 4).toString('base64url');
      nonceBytes.fill(0);
      return { roomId: '', accessToken: '', keyBase64, noncePrefixBase64 };
  }

  async function mediaAccelerationInfo() {
      const featureStatus = context.app.getGPUFeatureStatus();
      const info = await context.app.getGPUInfo('basic').catch(() => ({}));
      const devices = Array.isArray(info.gpuDevice) ? info.gpuDevice.slice(0, 4).map(device => ({
          active: Boolean(device.active),
          vendorId: Number(device.vendorId || 0),
          deviceId: Number(device.deviceId || 0),
          vendor: String(device.vendorString || '').slice(0, 96),
          device: String(device.deviceString || '').slice(0, 128)
      })) : [];
      const accelerated = value => String(value || '').toLowerCase().startsWith('enabled');
      return {
          zeroCopyRequested: true,
          gpuRasterizationRequested: true,
          gpuCompositing: String(featureStatus.gpu_compositing || 'unknown'),
          videoDecode: String(featureStatus.video_decode || 'unknown'),
          videoEncode: String(featureStatus.video_encode || 'unknown'),
          hardwareVideoDecodeAvailable: accelerated(featureStatus.video_decode),
          hardwareVideoEncodeAvailable: accelerated(featureStatus.video_encode),
          gpuCompositingAvailable: accelerated(featureStatus.gpu_compositing),
          devices
      };
  }

  return Object.freeze({
    deriveGroupMediaMaterial,
    mediaAccelerationInfo,
    mediaRelayPool: context.mediaRelayPool,
  });
}
