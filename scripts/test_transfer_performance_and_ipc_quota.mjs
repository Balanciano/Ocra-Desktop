import { readFileSync } from 'node:fs'
import { createRateLimitedSnapshotScheduler } from '../ui/src/features/app/transferQueuePersistence.js'

const source = readFileSync(new URL('../backend/src/PeerSession.hpp', import.meta.url), 'utf8')
const match = source.match(/SeedBlockBytes\s*=\s*(\d+)LL\s*\*\s*(\d+)LL/)
if (!match) throw new Error('Native file block size is not explicitly declared')
const blockSize = Number(match[1]) * Number(match[2])
if (blockSize !== 256 * 1024) throw new Error('Native file blocks must be 256 KiB')
const fileSize = 2542725
const legacyFrames = Math.ceil(fileSize / (12 * 1024))
const currentFrames = Math.ceil(fileSize / blockSize)
if (currentFrames >= legacyFrames / 10) throw new Error('Maximum-padding transfer amplification has not been reduced enough')
if (currentFrames * 1048576 > 12 * 1048576) throw new Error('A 2.54 MB maximum-padding file requires too many cells')

const hook = readFileSync(new URL('../ui/src/features/app/hooks/useNativeEventBridge.js', import.meta.url), 'utf8')
if (!hook.includes('rendererReadySignaled.current = true') || !hook.includes('if (!rendererReadySignaled.current)')) throw new Error('Renderer readiness is not protected from repeated component effects')
const app = readFileSync(new URL('../ui/src/features/app/AppContainer.jsx', import.meta.url), 'utf8')
if (!app.includes('createRateLimitedSnapshotScheduler') || !app.includes('historyPersistence.schedule')) throw new Error('Volatile history updates are not rate limited')

const calls = []
const scheduler = createRateLimitedSnapshotScheduler(async value => { calls.push({ value, time: Date.now() }); return value }, 45)
const first = scheduler.schedule({ value: 1 })
for (let i = 2; i <= 100; i++) scheduler.schedule({ value: i })
await first
await scheduler.flush()
if (calls.length !== 2 || calls[0].value.value !== 1 || calls[1].value.value !== 100) throw new Error('Rapid persistence updates were not coalesced')
if (calls[1].time - calls[0].time < 40) throw new Error('Rapid persistence writes were not paced')
await scheduler.schedule({ value: 100 })
if (calls.length !== 2) throw new Error('Unchanged persisted data was written again')
const next = scheduler.schedule({ value: 101 })
await next
if (calls.length !== 3 || calls[2].time - calls[1].time < 40) throw new Error('Later writes bypassed the rate limiter')
console.log('Ocra transfer performance: 256 KiB native frames, reduced 1 MiB padding amplification, guarded readiness, and coalesced IPC persistence passed')
