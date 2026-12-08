import fs from 'node:fs'
import path from 'node:path'
import { randomBytes } from 'node:crypto'

const filePattern = /^gpqfile:v1:[0-9a-f]{32}$/
const directoryPattern = /^gpqdir:v1:[0-9a-f]{32}$/
const grantPattern = /^gpqcap:v1:[0-9a-f]{32}$/
const allowedRights = new Set(['read', 'write', 'delete', 'scan', 'open', 'reveal', 'export'])
const defaultUses = Object.freeze({ read: 256, write: 64, delete: 1, scan: 1, open: 8, reveal: 32, export: 1 })
const defaultEndpoints = Object.freeze({
  read: Object.freeze([
    'dialog:selectFolder', 'file:inspect', 'recovery:verify', 'recovery:import', 'transfer-queue:save',
    'image:sanitize', 'image:loadSafe', 'voice:loadClip', 'ui-preferences:save', 'history:replace', 'bondedTransfer:create',
    'mailbox:publishDirect', 'mailbox:publishGroup', 'dataTransport:publishDirectFrame',
    'dataTransport:publishGroupFrame', 'tor:controlTest', 'tor:onionStatus', 'tor:createOnion',
    'tor:stopOnion', 'tor:destroyOnion', 'native:saveSettings', 'native:sendFile'
  ]),
  write: Object.freeze(['file:createChild', 'file:exportCopy', 'bondedTransfer:beginReceive', 'native:acceptIncoming']),
  delete: Object.freeze(['privacy:deleteManagedFiles', 'deletions:queue']),
  scan: Object.freeze(['defender:scan']),
  open: Object.freeze(['shell:openPath']),
  reveal: Object.freeze(['shell:showItem']),
  export: Object.freeze(['file:exportCopy'])
})

function pathBearingKey(value) {
  return /(?:path|directory|target|file)$/i.test(String(value || ''))
}

function referenceId(kind) {
  return `${kind === 'directory' ? 'gpqdir' : 'gpqfile'}:v1:${randomBytes(16).toString('hex')}`
}

function grantId() {
  return `gpqcap:v1:${randomBytes(16).toString('hex')}`
}

function rendererIdFrom(value) {
  const id = Number(value?.event?.sender?.id ?? value?.sender?.id ?? value?.rendererId ?? value)
  return Number.isSafeInteger(id) && id >= 0 ? id : 0
}

function endpointFrom(value) {
  return String(value?.channel ?? value?.endpoint ?? '').slice(0, 128)
}

function boundedUses(value, right) {
  const fallback = defaultUses[right]
  const parsed = Number(value)
  return Math.max(1, Math.min(1_000_000, Number.isSafeInteger(parsed) ? parsed : fallback))
}

function normalizeRights(value) {
  const source = Array.isArray(value) ? value : [value || 'read']
  const rights = [...new Set(source.map(item => String(item || '')).filter(item => allowedRights.has(item)))]
  if (!rights.length) throw new Error('At least one valid filesystem capability right is required')
  return rights
}

function statIdentity(stat) {
  return Object.freeze({
    dev: String(stat.dev),
    ino: String(stat.ino),
    mode: Number(stat.mode),
    size: String(stat.size),
    mtimeMs: Number(stat.mtimeMs)
  })
}

function identityMatches(left, right) {
  return left.dev === right.dev && left.ino === right.ino && left.mode === right.mode
}

function cloneValue(value, seen = new WeakMap()) {
  if (Buffer.isBuffer(value)) return Buffer.from(value)
  if (value instanceof Uint8Array) return new Uint8Array(value)
  if (value == null || typeof value !== 'object') return value
  if (seen.has(value)) throw new Error('Circular values cannot cross the IPC boundary')
  const result = Array.isArray(value) ? [] : {}
  seen.set(value, result)
  if (Array.isArray(value)) {
    for (const item of value) result.push(cloneValue(item, seen))
  } else {
    for (const [key, item] of Object.entries(value)) result[key] = cloneValue(item, seen)
  }
  seen.delete(value)
  return result
}

export class FileCapabilityBroker {
  constructor({ maximumCapabilities = 8192, lifetimeMs = 24 * 60 * 60 * 1000, maximumAuditRecords = 4096, auditSink = null } = {}) {
    this.maximumCapabilities = Math.max(128, Math.min(65536, Number(maximumCapabilities) || 8192))
    this.lifetimeMs = Math.max(60_000, Math.min(7 * 24 * 60 * 60 * 1000, Number(lifetimeMs) || 24 * 60 * 60 * 1000))
    this.maximumAuditRecords = Math.max(128, Math.min(65536, Number(maximumAuditRecords) || 4096))
    this.auditSink = typeof auditSink === 'function' ? auditSink : null
    this.references = new Map()
    this.grants = new Map()
    this.leases = new Map()
    this.auditLog = []
  }

  context(context, options = {}) {
    return {
      ...options,
      context,
      rendererId: rendererIdFrom(context),
      endpoint: endpointFrom(context)
    }
  }

  register(target, options = {}) {
    const candidate = String(target || '')
    if (!candidate || candidate.includes('\0') || !path.isAbsolute(candidate)) throw new Error('The filesystem target must be an absolute path')
    const normalized = path.normalize(candidate)
    const original = fs.lstatSync(normalized, { throwIfNoEntry: false })
    if (!original) throw new Error('The filesystem target does not exist')
    if (original.isSymbolicLink()) throw new Error('Symbolic-link filesystem targets are not permitted')
    const resolved = fs.realpathSync.native(normalized)
    const finalStat = fs.lstatSync(resolved, { bigint: true, throwIfNoEntry: false })
    if (!finalStat || finalStat.isSymbolicLink()) throw new Error('Symbolic-link filesystem targets are not permitted')
    const kind = finalStat.isDirectory() ? 'directory' : finalStat.isFile() ? 'file' : ''
    if (!kind) throw new Error('The filesystem target type is not permitted')
    if (options.kind && String(options.kind) !== kind) throw new Error(`The filesystem target is not a ${options.kind}`)
    this.prune()
    if (this.references.size >= this.maximumCapabilities) throw new Error('The filesystem capability quota was exceeded')
    const rendererId = rendererIdFrom(options.context || options)
    if (rendererId <= 0) throw new Error('Filesystem capabilities must be bound to a live renderer')
    const handle = referenceId(kind)
    const now = Date.now()
    const record = {
      handle,
      path: resolved,
      kind,
      identity: statIdentity(finalStat),
      rendererId,
      issuerEndpoint: endpointFrom(options.context || options) || String(options.issuerEndpoint || 'system'),
      createdAt: now,
      expiresAt: now + this.lifetimeMs,
      childConstraint: kind === 'directory' ? {
        allowChildren: Boolean(options.childConstraint?.allowChildren),
        maximumDepth: Math.max(1, Math.min(16, Number(options.childConstraint?.maximumDepth) || 1)),
        maximumChildren: Math.max(1, Math.min(100000, Number(options.childConstraint?.maximumChildren) || 4096)),
        createdChildren: 0
      } : null,
      tags: new Set()
    }
    this.references.set(handle, record)
    try {
      const rights = normalizeRights(options.rights || options.right || 'read')
      for (const right of rights) {
        const endpoints = Array.isArray(options.endpointsByRight?.[right])
          ? options.endpointsByRight[right]
          : defaultEndpoints[right]
        if (!Array.isArray(endpoints) || !endpoints.length) throw new Error(`No endpoint binding was declared for ${right} filesystem access`)
        for (const endpoint of [...new Set(endpoints.map(item => String(item || '')).filter(Boolean))]) {
          const id = grantId()
          const maximumUses = boundedUses(options.usesByRight?.[right], right)
          this.grants.set(id, {
            id,
            reference: handle,
            right,
            kind,
            rendererId,
            endpoint,
            maximumUses,
            remainingUses: maximumUses,
            createdAt: now,
            expiresAt: now + this.lifetimeMs,
            tags: new Set()
          })
          this.audit({ capabilityId: id, operation: 'issue', endpoint, rendererId, kind, right, remainingUses: maximumUses, outcome: 'allowed' })
        }
      }
      return handle
    } catch (error) {
      this.revoke(handle)
      throw error
    }
  }

  assertRegistryAccess(options, right, kind) {
    const definition = options.context?.definition
    if (!definition) throw new Error('Filesystem capability use requires a registered IPC definition')
    const policies = Array.isArray(definition.fileAccess?.request) ? definition.fileAccess.request : []
    const field = String(options.field || '')
    const policy = policies.find(item => item.right === right && item.kind === kind && (!field || item.field === field || item.field === '**'))
    if (!policy) throw new Error(`The IPC registry does not authorize ${right} access to a ${kind} target for ${field || 'this field'}`)
    return policy
  }

  getReference(handleValue) {
    const handle = String(handleValue || '')
    if (!filePattern.test(handle) && !directoryPattern.test(handle)) throw new Error('A valid filesystem capability is required')
    const record = this.references.get(handle)
    if (!record || record.expiresAt <= Date.now()) {
      this.revoke(handle)
      throw new Error('The filesystem capability is unavailable or expired')
    }
    return record
  }

  verifyIdentity(record) {
    const finalStat = fs.lstatSync(record.path, { bigint: true, throwIfNoEntry: false })
    if (!finalStat || finalStat.isSymbolicLink()) throw new Error('The filesystem target was replaced or removed')
    const kind = finalStat.isDirectory() ? 'directory' : finalStat.isFile() ? 'file' : ''
    if (kind !== record.kind || !identityMatches(record.identity, statIdentity(finalStat))) throw new Error('The filesystem target identity changed after the capability was granted')
    return finalStat
  }

  verifyIdentityForGrant(record, grant, options = {}) {
    try {
      return this.verifyIdentity(record)
    } catch (error) {
      this.audit({ capabilityId: grant?.id || record.handle, operation: 'identity-check', endpoint: endpointFrom(options.context || options), rendererId: rendererIdFrom(options.context || options), kind: record.kind, right: String(options.right || ''), remainingUses: grant?.registryRemainingUses ?? grant?.remainingUses ?? 0, outcome: 'denied' })
      throw error
    }
  }

  consumeGrant(record, options = {}) {
    const right = String(options.right || '')
    const kind = String(options.kind || record.kind)
    if (!allowedRights.has(right)) throw new Error('A specific filesystem capability right is required')
    if (kind !== record.kind) throw new Error(`A ${kind} capability is required`)
    const rendererId = rendererIdFrom(options.context || options)
    const endpoint = endpointFrom(options.context || options)
    if (!endpoint) throw new Error('Filesystem capability use must be bound to an IPC endpoint')
    if (rendererId !== record.rendererId) {
      this.audit({ capabilityId: record.handle, operation: right, endpoint, rendererId, kind, right, remainingUses: 0, outcome: 'denied' })
      throw new Error('The filesystem capability belongs to a different renderer')
    }
    let policy
    try {
      policy = this.assertRegistryAccess(options, right, kind)
    } catch (error) {
      this.audit({ capabilityId: record.handle, operation: right, endpoint, rendererId, kind, right, remainingUses: 0, outcome: 'denied' })
      throw error
    }
    const grant = [...this.grants.values()].find(item => item.reference === record.handle && item.right === right && item.kind === kind && item.rendererId === rendererId && item.endpoint === endpoint && item.expiresAt > Date.now() && item.remainingUses > 0)
    if (!grant) {
      this.audit({ capabilityId: record.handle, operation: right, endpoint, rendererId, kind, right, remainingUses: 0, outcome: 'denied' })
      throw new Error(`The filesystem capability does not grant ${right} access for ${endpoint}`)
    }
    if (policy) {
      const registryLimit = boundedUses(policy.maximumUses, right)
      if (grant.registryMaximumUses == null) {
        grant.registryMaximumUses = Math.min(grant.maximumUses, registryLimit)
        grant.registryRemainingUses = grant.registryMaximumUses
      }
      if (grant.registryRemainingUses <= 0) {
        this.audit({ capabilityId: grant.id, operation: right, endpoint, rendererId, kind, right, remainingUses: 0, outcome: 'denied' })
        throw new Error(`The filesystem capability exhausted its ${right} use limit for ${endpoint}`)
      }
      grant.registryRemainingUses -= 1
    }
    grant.remainingUses -= 1
    record.expiresAt = Date.now() + this.lifetimeMs
    this.audit({ capabilityId: grant.id, operation: right, endpoint, rendererId, kind, right, remainingUses: policy ? Math.min(grant.remainingUses, grant.registryRemainingUses) : grant.remainingUses, outcome: 'allowed' })
    if (grant.remainingUses <= 0) this.grants.delete(grant.id)
    return grant
  }

  resolve(handleValue, options = {}) {
    const record = this.getReference(handleValue)
    const grant = this.consumeGrant(record, options)
    this.verifyIdentityForGrant(record, grant, options)
    return record.path
  }

  openLease(handleValue, options = {}) {
    const record = this.getReference(handleValue)
    const grant = this.consumeGrant(record, options)
    this.verifyIdentityForGrant(record, grant, options)
    if (record.kind !== 'file') throw new Error('Only file capabilities may be opened as descriptors')
    const constants = fs.constants
    const right = String(options.right || '')
    const accessFlags = right === 'write' ? constants.O_WRONLY : constants.O_RDONLY
    const flags = accessFlags | (constants.O_CLOEXEC || 0) | (constants.O_NOFOLLOW || 0)
    let fd
    try {
      fd = fs.openSync(record.path, flags)
      const openedIdentity = statIdentity(fs.fstatSync(fd, { bigint: true }))
      if (!identityMatches(record.identity, openedIdentity)) throw new Error('The opened descriptor does not match the granted file identity')
    } catch (error) {
      if (fd != null) {
        try { fs.closeSync(fd) } catch {}
      }
      this.audit({ capabilityId: grant.id, operation: 'open-descriptor', endpoint: endpointFrom(options.context || options), rendererId: record.rendererId, kind: record.kind, right: String(options.right || ''), remainingUses: grant.registryRemainingUses ?? grant.remainingUses, outcome: 'denied' })
      throw error
    }
    const leaseId = grantId()
    const descriptorPath = process.platform === 'linux' ? `/proc/${process.pid}/fd/${fd}` : process.platform === 'darwin' ? `/dev/fd/${fd}` : record.path
    const lease = {
      id: leaseId,
      capabilityId: grant.id,
      reference: record.handle,
      fd,
      path: descriptorPath,
      nativePath: record.path,
      kind: record.kind,
      endpoint: endpointFrom(options.context || options),
      rendererId: record.rendererId,
      right,
      tags: new Set(),
      released: false
    }
    this.leases.set(leaseId, lease)
    this.audit({ capabilityId: grant.id, operation: 'open-descriptor', endpoint: lease.endpoint, rendererId: lease.rendererId, kind: lease.kind, right: String(options.right || ''), remainingUses: grant.registryRemainingUses ?? grant.remainingUses, outcome: 'allowed' })
    return Object.freeze({
      id: leaseId,
      capabilityId: grant.id,
      path: descriptorPath,
      nativePath: record.path,
      fd,
      release: () => this.releaseLease(leaseId)
    })
  }

  async withOpenFile(handleValue, options, operation) {
    if (typeof operation !== 'function') throw new TypeError('A filesystem descriptor operation is required')
    const lease = this.openLease(handleValue, options)
    try {
      return await operation(lease)
    } finally {
      lease.release()
    }
  }

  releaseLease(leaseIdValue) {
    const leaseId = String(leaseIdValue || '')
    const lease = this.leases.get(leaseId)
    if (!lease || lease.released) return false
    lease.released = true
    this.leases.delete(leaseId)
    try { fs.closeSync(lease.fd) } catch {}
    this.audit({ capabilityId: lease.capabilityId, operation: 'close-descriptor', endpoint: lease.endpoint, rendererId: lease.rendererId, kind: lease.kind, right: lease.right, remainingUses: 0, outcome: 'allowed' })
    return true
  }

  pin(handleValue, options = {}) {
    return this.openLease(handleValue, options)
  }

  describe(handleValue) {
    const handle = String(handleValue || '')
    const record = this.references.get(handle)
    if (!record) return null
    const grants = [...this.grants.values()].filter(item => item.reference === handle).map(item => ({
      capabilityId: item.id,
      right: item.right,
      endpoint: item.endpoint,
      remainingUses: item.registryRemainingUses ?? item.remainingUses,
      expiresAt: item.expiresAt
    }))
    return {
      handle,
      kind: record.kind,
      name: path.basename(record.path) || record.kind,
      rendererId: record.rendererId,
      issuerEndpoint: record.issuerEndpoint,
      expiresAt: record.expiresAt,
      grants
    }
  }

  expose(value, options = {}, seen = new WeakSet()) {
    if (value == null || typeof value !== 'object') return value
    if (Buffer.isBuffer(value) || value instanceof Uint8Array) return value
    if (seen.has(value)) throw new Error('Circular values cannot cross the IPC boundary')
    seen.add(value)
    if (Array.isArray(value)) {
      const result = value.map(item => this.expose(item, options, seen))
      seen.delete(value)
      return result
    }
    const output = {}
    for (const [key, item] of Object.entries(value)) {
      if (typeof item === 'string' && pathBearingKey(key) && path.isAbsolute(item)) {
        const normalized = path.normalize(item)
        const original = fs.lstatSync(normalized, { throwIfNoEntry: false })
        if (!original) {
          if (options.allowMissingPaths === true) {
            output[key] = ''
            continue
          }
          throw new Error('A response filesystem target is unavailable or unsafe')
        }
        if (original.isSymbolicLink()) throw new Error('A response filesystem target is unavailable or unsafe')
        let resolved
        try {
          resolved = fs.realpathSync.native(normalized)
        } catch (error) {
          if (options.allowMissingPaths === true && error?.code === 'ENOENT') {
            output[key] = ''
            continue
          }
          throw error
        }
        const targetStat = fs.lstatSync(resolved, { throwIfNoEntry: false })
        if (!targetStat) {
          if (options.allowMissingPaths === true) {
            output[key] = ''
            continue
          }
          throw new Error('A response filesystem target is unavailable or unsafe')
        }
        if (targetStat.isSymbolicLink()) throw new Error('A response filesystem target is unavailable or unsafe')
        const kind = targetStat.isDirectory() ? 'directory' : targetStat.isFile() ? 'file' : ''
        if (!kind) throw new Error('A response filesystem target type is not permitted')
        const defaultRights = kind === 'directory' ? ['read', 'write'] : ['read', 'open', 'reveal', 'scan', 'delete', 'export']
        const rights = options.rightsByKey?.[key] || options.rights || defaultRights
        output[key] = this.register(item, { ...options, kind, rights })
        if (options.addLabels === true && !Object.hasOwn(value, `${key}Label`)) {
          const description = this.describe(output[key])
          if (description) output[`${key}Label`] = description.name
        }
      } else {
        output[key] = this.expose(item, options, seen)
      }
    }
    seen.delete(value)
    return output
  }

  resolveCapabilities(value, options = {}, seen = new WeakSet(), fieldPath = '') {
    if (typeof value === 'string') {
      if (filePattern.test(value) || directoryPattern.test(value)) {
        const kind = filePattern.test(value) ? 'file' : 'directory'
        const field = options.field === '**' ? '**' : fieldPath || options.field || '**'
        return this.resolve(value, { ...options, field, kind })
      }
      return value
    }
    if (value == null || typeof value !== 'object' || Buffer.isBuffer(value) || value instanceof Uint8Array) return value
    if (seen.has(value)) throw new Error('Circular values cannot cross the IPC boundary')
    seen.add(value)
    if (Array.isArray(value)) {
      const arrayField = fieldPath ? `${fieldPath}[]` : options.field === '**' ? '**' : '[]'
      const result = value.map(item => this.resolveCapabilities(item, options, seen, arrayField))
      seen.delete(value)
      return result
    }
    const output = {}
    for (const [key, item] of Object.entries(value)) {
      if (key.endsWith('Label') && pathBearingKey(key.slice(0, -5))) continue
      const nextField = fieldPath ? `${fieldPath}.${key}` : key
      output[key] = this.resolveCapabilities(item, options, seen, nextField)
    }
    seen.delete(value)
    return output
  }

  createChild(directoryHandle, childNameValue, options = {}) {
    const directory = this.getReference(directoryHandle)
    if (directory.kind !== 'directory') throw new Error('A directory capability is required')
    if (!directory.childConstraint?.allowChildren) throw new Error('The directory capability does not permit child creation')
    if (directory.childConstraint.createdChildren >= directory.childConstraint.maximumChildren) throw new Error('The directory child quota was exceeded')
    const grant = this.consumeGrant(directory, { ...options, kind: 'directory', right: 'write' })
    this.verifyIdentityForGrant(directory, grant, { ...options, kind: 'directory', right: 'write' })
    const childName = String(childNameValue || '').normalize('NFC')
    if (!childName || childName.length > 255 || childName === '.' || childName === '..' || childName.includes('\0') || childName.includes('/') || childName.includes('\\')) throw new Error('The directory child name is invalid')
    const target = path.join(directory.path, childName)
    if (path.dirname(target) !== directory.path) throw new Error('The directory child escaped its capability boundary')
    const flags = fs.constants.O_CREAT | fs.constants.O_EXCL | fs.constants.O_WRONLY | (fs.constants.O_CLOEXEC || 0) | (fs.constants.O_NOFOLLOW || 0)
    const fd = fs.openSync(target, flags, 0o600)
    fs.closeSync(fd)
    directory.childConstraint.createdChildren += 1
    return this.register(target, {
      ...options,
      kind: 'file',
      rights: options.childRights || ['read', 'write', 'delete', 'scan', 'open', 'reveal', 'export']
    })
  }

  async exportCopy(sourceHandle, destinationDirectoryHandle, childName, options = {}) {
    const sourceLease = this.openLease(sourceHandle, { ...options, kind: 'file', right: 'export', field: 'source' })
    let destinationHandle = ''
    let destinationLease = null
    try {
      destinationHandle = this.createChild(destinationDirectoryHandle, childName, { ...options, field: 'destination', childRights: ['read', 'write', 'delete', 'scan', 'open', 'reveal', 'export'] })
      destinationLease = this.openLease(destinationHandle, { ...options, kind: 'file', right: 'write', field: 'destinationFile' })
      fs.ftruncateSync(destinationLease.fd, 0)
      const buffer = Buffer.allocUnsafe(1024 * 1024)
      let position = 0
      while (true) {
        const count = fs.readSync(sourceLease.fd, buffer, 0, buffer.length, position)
        if (count <= 0) break
        let written = 0
        while (written < count) written += fs.writeSync(destinationLease.fd, buffer, written, count - written, position + written)
        position += count
      }
      fs.fsyncSync(destinationLease.fd)
      const destinationRecord = this.getReference(destinationHandle)
      destinationRecord.identity = statIdentity(fs.fstatSync(destinationLease.fd, { bigint: true }))
      this.audit({ capabilityId: sourceLease.capabilityId, operation: 'export-copy', endpoint: endpointFrom(options.context || options), rendererId: rendererIdFrom(options.context || options), kind: 'file', right: 'export', remainingUses: 0, outcome: 'allowed' })
      return destinationHandle
    } catch (error) {
      if (destinationHandle) this.revoke(destinationHandle)
      throw error
    } finally {
      if (destinationLease) destinationLease.release()
      sourceLease.release()
    }
  }

  tag(handleValue, tagValue) {
    const handle = String(handleValue || '')
    const tag = String(tagValue || '').slice(0, 192)
    const record = this.references.get(handle)
    if (!record || !tag) return false
    record.tags.add(tag)
    for (const grant of this.grants.values()) if (grant.reference === handle) grant.tags.add(tag)
    for (const lease of this.leases.values()) if (lease.reference === handle) lease.tags.add(tag)
    return true
  }

  revokeTag(tagValue) {
    const tag = String(tagValue || '').slice(0, 192)
    if (!tag) return 0
    const handles = [...this.references.values()].filter(record => record.tags.has(tag)).map(record => record.handle)
    for (const handle of handles) this.revoke(handle)
    for (const [leaseId, lease] of this.leases) if (lease.tags.has(tag)) this.releaseLease(leaseId)
    return handles.length
  }

  revoke(handleValue) {
    const handle = String(handleValue || '')
    const record = this.references.get(handle)
    if (!record) return false
    this.references.delete(handle)
    for (const [id, grant] of this.grants) if (grant.reference === handle) this.grants.delete(id)
    for (const [leaseId, lease] of this.leases) if (lease.reference === handle) this.releaseLease(leaseId)
    this.audit({ capabilityId: handle, operation: 'revoke', endpoint: record.issuerEndpoint, rendererId: record.rendererId, kind: record.kind, right: '', remainingUses: 0, outcome: 'allowed' })
    return true
  }

  audit(entry) {
    const record = Object.freeze({
      timestamp: new Date().toISOString(),
      capabilityId: grantPattern.test(String(entry.capabilityId || '')) || filePattern.test(String(entry.capabilityId || '')) || directoryPattern.test(String(entry.capabilityId || '')) ? String(entry.capabilityId) : '',
      operation: String(entry.operation || '').slice(0, 64),
      endpoint: String(entry.endpoint || '').slice(0, 128),
      rendererId: rendererIdFrom(entry.rendererId),
      kind: String(entry.kind || '').slice(0, 16),
      right: String(entry.right || '').slice(0, 16),
      remainingUses: Math.max(0, Number(entry.remainingUses) || 0),
      outcome: entry.outcome === 'denied' ? 'denied' : 'allowed'
    })
    this.auditLog.push(record)
    if (this.auditLog.length > this.maximumAuditRecords) this.auditLog.splice(0, this.auditLog.length - this.maximumAuditRecords)
    if (this.auditSink) {
      try { this.auditSink(record) } catch {}
    }
    return record
  }

  auditRecords(limit = 200) {
    const count = Math.max(1, Math.min(this.maximumAuditRecords, Number(limit) || 200))
    return this.auditLog.slice(-count).map(item => ({ ...item }))
  }

  prune() {
    const now = Date.now()
    for (const [handle, record] of this.references) if (record.expiresAt <= now) this.revoke(handle)
    for (const [id, grant] of this.grants) if (grant.expiresAt <= now || grant.remainingUses <= 0) this.grants.delete(id)
  }

  clear() {
    for (const leaseId of [...this.leases.keys()]) this.releaseLease(leaseId)
    this.references.clear()
    this.grants.clear()
  }

  clone(value) {
    return cloneValue(value)
  }
}

export const fileCapabilityPatterns = Object.freeze({ filePattern, directoryPattern, grantPattern })
