export class DeterministicRandom {
  constructor(seed = 0x9e3779b9) {
    this.state = Number(seed) >>> 0 || 1
  }

  nextUint32() {
    let value = this.state
    value ^= value << 13
    value ^= value >>> 17
    value ^= value << 5
    this.state = value >>> 0
    return this.state
  }

  float() {
    return this.nextUint32() / 0x100000000
  }

  integer(minimum, maximum) {
    const min = Math.ceil(Number(minimum))
    const max = Math.floor(Number(maximum))
    if (!Number.isFinite(min) || !Number.isFinite(max) || max < min) throw new Error('Invalid random integer range')
    return min + (this.nextUint32() % (max - min + 1))
  }

  boolean() {
    return (this.nextUint32() & 1) === 1
  }

  pick(values) {
    if (!Array.isArray(values) || !values.length) throw new Error('Cannot pick from an empty collection')
    return values[this.integer(0, values.length - 1)]
  }

  bytes(length) {
    const output = Buffer.alloc(length)
    for (let index = 0; index < output.length; index += 1) output[index] = this.nextUint32() & 0xff
    return output
  }

  ascii(length, alphabet = 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-') {
    let output = ''
    for (let index = 0; index < length; index += 1) output += alphabet[this.integer(0, alphabet.length - 1)]
    return output
  }
}
