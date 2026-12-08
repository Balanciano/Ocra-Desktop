'use strict'

const binaryTag = 'gpq.binary.v1'
const bigintTag = 'gpq.bigint.v1'

function encodePayload(value) {
  return JSON.stringify(value, (_key, item) => {
    if (typeof item === 'bigint') return { $type: bigintTag, value: item.toString() }
    if (item?.type === 'Buffer' && Array.isArray(item.data)) {
      return { $type: binaryTag, value: Buffer.from(item.data).toString('base64') }
    }
    if (item instanceof ArrayBuffer) {
      const bytes = new Uint8Array(item)
      return { $type: binaryTag, value: Buffer.from(bytes.buffer, bytes.byteOffset, bytes.byteLength).toString('base64') }
    }
    if (ArrayBuffer.isView(item)) {
      return { $type: binaryTag, value: Buffer.from(item.buffer, item.byteOffset, item.byteLength).toString('base64') }
    }
    return item
  })
}

function decodePayload(serialized) {
  return JSON.parse(serialized, (_key, item) => {
    if (!item || typeof item !== 'object') return item
    if (item.$type === bigintTag && typeof item.value === 'string' && /^-?\d+$/.test(item.value)) return BigInt(item.value)
    if (item.$type === binaryTag && typeof item.value === 'string') return Buffer.from(item.value, 'base64')
    return item
  })
}

module.exports = Object.freeze({ encodePayload, decodePayload })
