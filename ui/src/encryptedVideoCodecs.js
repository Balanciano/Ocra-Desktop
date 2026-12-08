// The existing complete-frame encrypted envelope requires a packetizer that
// does not parse the ciphertext as codec headers. Fail closed on other codecs.
export function setEncryptedVideoCodecPreferences(transceiver) {
  const caps = globalThis.RTCRtpSender?.getCapabilities?.('video')?.codecs || [];
  const vp9 = caps.filter(codec => codec.mimeType?.toLowerCase() === 'video/vp9');
  if (!transceiver?.setCodecPreferences || !vp9.length)
    throw new Error('Encrypted video requires VP9 codec negotiation support');
  const auxiliary = caps.filter(codec => /^video\/(rtx|red|ulpfec|flexfec-03)$/i.test(codec.mimeType || ''));
  transceiver.setCodecPreferences([...vp9, ...auxiliary]);
}
