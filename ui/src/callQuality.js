export const DIRECT_MEDIA_TIMEOUT_MS = 45_000;
export const DIRECT_MEDIA_RECOVERY_MS = 15_000;

export function readCallQuality(reports, previous = null) {
  const counters = new Map();
  const inbound = { lost: 0, delivered: 0 };
  const outbound = { lost: 0, delivered: 0 };
  let bitrate = 0;
  let selectedPair;
  let fallbackPair;
  const stats = { jitterMs: 0, rttMs: 0, route: '', audioCodec: '', videoCodec: '',
    encoderImplementation: '', decoderImplementation: '', powerEfficientEncoder: false, powerEfficientDecoder: false };
  reports.forEach(report => {
    if (report.type === 'transport' && report.selectedCandidatePairId)
      selectedPair = reports.get(report.selectedCandidatePairId) || selectedPair;
    if (report.type === 'candidate-pair' && report.state === 'succeeded' && report.nominated)
      fallbackPair = report;
    const kind = report.kind || report.mediaType;
    const earlier = previous?.get(report.id);
    if (report.type === 'inbound-rtp' || report.type === 'remote-inbound-rtp') {
      counters.set(report.id, report);
      stats.jitterMs = Math.max(stats.jitterMs, (report.jitter || 0) * 1000);
      if (earlier && report.timestamp > earlier.timestamp) {
        const lost = report.packetsLost - earlier.packetsLost;
        const received = report.packetsReceived - earlier.packetsReceived;
        const local = report.type === 'inbound-rtp';
        const target = local ? inbound : outbound;
        // Remote reports may expose a fractional loss estimate without receive counters.
        if (!local && !Number.isFinite(received) && Number.isFinite(report.fractionLost)) {
          stats.sendLoss = Math.max(stats.sendLoss || 0, report.fractionLost * 100);
        } else if (Number.isFinite(lost) && received >= 0) {
          target.lost += Math.max(0, lost);
          target.delivered += received;
        }
      }
    }
    if (report.type === 'outbound-rtp') {
      counters.set(report.id, report);
      if (earlier && report.timestamp > earlier.timestamp)
        bitrate += Math.max(0, (report.bytesSent - earlier.bytesSent) * 8000 / (report.timestamp - earlier.timestamp)) || 0;
    }
    if (report.type !== 'outbound-rtp' && report.type !== 'inbound-rtp') return;
    const codec = reports.get(report.codecId)?.mimeType;
    if (kind === 'audio' && codec) stats.audioCodec = codec;
    if (kind === 'video') {
      if (codec && !codec.endsWith('/rtx')) stats.videoCodec = codec;
      if (report.type === 'outbound-rtp' && report.encoderImplementation) {
        stats.encoderImplementation = report.encoderImplementation;
        stats.powerEfficientEncoder = Boolean(report.powerEfficientEncoder);
      } else if (report.type === 'inbound-rtp' && report.decoderImplementation) {
        stats.decoderImplementation = report.decoderImplementation;
        stats.powerEfficientDecoder = Boolean(report.powerEfficientDecoder);
      }
    }
  });
  const pair = selectedPair || fallbackPair;
  if (pair) {
    stats.rttMs = (pair.currentRoundTripTime || 0) * 1000;
    stats.route = 'WebRTC candidate pair';
    stats.availableOutgoingBitrate = pair.availableOutgoingBitrate;
  }
  const lossPercent = ({ lost, delivered }) => lost + delivered ? lost * 100 / (lost + delivered) : 0;
  stats.packetLoss = lossPercent(inbound);
  stats.sendLoss = Math.max(stats.sendLoss || 0, lossPercent(outbound));
  stats.bitrate = bitrate;
  return { stats, counters };
}

export function adaptCameraQuality(previous, stats) {
  const available = stats.availableOutgoingBitrate;
  const loss = stats.sendLoss;
  let target = 'normal';
  if (loss >= 12 || (available > 0 && available < 350_000)) target = 'voice-first';
  else if (loss >= 5 || stats.rttMs >= 350 || (available > 0 && available < 900_000)) target = 'reduced';

  const current = previous?.level || 'normal';
  const levels = ['normal', 'reduced', 'voice-first'];
  if (levels.indexOf(target) >= levels.indexOf(current)) return { level: target, stableSamples: 0 };
  const stableSamples = (previous.stableSamples || 0) + 1;
  return stableSamples >= 3 ? { level: target, stableSamples: 0 } : { level: current, stableSamples };
}

export async function applyCameraQuality(sender, level) {
  const parameters = sender.getParameters();
  const encoding = parameters.encodings?.[0];
  if (!encoding) return false;
  const maxBitrate = level === 'voice-first' ? 120_000 : level === 'reduced' ? 450_000 : 1_800_000;
  const scaleResolutionDownBy = level === 'voice-first' ? 3 : level === 'reduced' ? 2 : 1;
  if (encoding.maxBitrate === maxBitrate && encoding.scaleResolutionDownBy === scaleResolutionDownBy) return true;
  Object.assign(encoding, { maxBitrate, scaleResolutionDownBy });
  await sender.setParameters(parameters);
  return true;
}

export async function clearCameraQuality(sender) {
  const parameters = sender.getParameters();
  const encoding = parameters.encodings?.[0];
  if (!encoding || (encoding.maxBitrate === undefined && encoding.scaleResolutionDownBy === undefined)) return;
  delete encoding.maxBitrate;
  delete encoding.scaleResolutionDownBy;
  await sender.setParameters(parameters);
}
