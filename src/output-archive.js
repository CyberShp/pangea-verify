// Keep the gateway's bounded response contract. Capture device bytes before
// transport limits, and publish only complete files behind a receipt ID.
import { randomUUID } from 'node:crypto'
import { constants } from 'node:fs'
import { copyFile, lstat, mkdir, open, rename, unlink } from 'node:fs/promises'
import path from 'node:path'

async function ensureDirectory(dir) {
  try { await mkdir(dir, { mode: 0o700 }) }
  catch (err) { if (err.code !== 'EEXIST') throw err }
  if (!(await lstat(dir)).isDirectory()) throw new Error('Invalid output directory')
}

class Spool {
  bytes = 0
  buffered = 0
  queued = 0
  chunks = []
  queue = Promise.resolve()

  constructor(dir) {
    this.dir = dir
    this.temp = path.join(dir, '.' + randomUUID() + '.part')
  }

  append(chunk, source) {
    const data = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk)
    this.bytes += data.length
    if (this.failed) return
    this.chunks.push(data)
    this.buffered += data.length
    if (this.buffered >= 128 * 1024) this.flush()
    if (this.queued >= 1024 * 1024 && source?.pause && !this.paused) {
      this.paused = true
      source.pause()
      this.queue.then(() => { this.paused = false; source.resume() })
    }
  }

  flush() {
    if (!this.buffered) return
    const batch = Buffer.concat(this.chunks, this.buffered)
    this.buffered = 0
    this.chunks = []
    this.queued += batch.length
    this.queue = this.queue.then(async () => {
      if (this.failed) return
      if (!this.file) {
        await ensureDirectory(this.dir)
        this.file = await open(this.temp, 'wx', 0o600)
      }
      await this.file.writeFile(batch)
    }).catch(() => { this.failed = true }).finally(() => { this.queued -= batch.length })
  }

  // Each background read has its own immutable snapshot. Serialize it with
  // appends, so later bytes cannot appear in a previous replay frame.
  store(filename, background) {
    const info = { bytes: this.bytes, state: 'unavailable' }
    this.flush()
    this.queue = this.queue.then(async () => {
      if (this.failed || !this.file) return
      const temp = background ? this.temp + '.' + randomUUID() : this.temp
      try {
        await ensureDirectory(this.dir)
        if (background) {
          await copyFile(this.temp, temp, constants.COPYFILE_EXCL | constants.COPYFILE_FICLONE)
        } else {
          await this.file.close()
          this.file = null
        }
        await rename(temp, path.join(this.dir, filename))
        info.state = 'stored'
      } catch {
        await unlink(temp).catch(() => {})
      }
    })
    return this.queue.then(() => info)
  }

  async dispose() {
    await this.queue
    this.chunks = []
    if (this.file) {
      await this.file.close().catch(() => {})
      await unlink(this.temp).catch(() => {})
      this.file = null
    }
  }
}

export class OutputArchive {
  jobs = new Map()
  active = new Set()

  constructor(transcriptPath, observe) {
    this.dir = path.join(path.dirname(transcriptPath), 'output')
    this.observe = observe
  }

  // Internal probes and recovery don't go through the worker's HTTP route.
  // Bind their live preview to the exact command being sent, never to a
  // guessed device or a previous operation. A thrown transport error can
  // still have emitted output before the channel closed.
  async execute(operation, entry, send, append) {
    const host = !operation && ['preflight', 'cleanup', 'post_check'].includes(entry.phase)
      ? this.observe?.('/' + entry.kind, entry, entry.phase) : null
    const observer = operation || host
    const capture = this.capture(observer?.onData)
    try {
      return { capture, result: await send(capture) }
    } catch (error) {
      if (observer) {
        const { stdout = '', stderr = '', body = '' } = observer.preview?.() || {}
        const fields = entry.kind === 'http' ? { body } : { stdout, stderr }
        await append({ ...observer.metadata, ...entry, ...fields, blocked: false,
          success: false, exit_code: null, error: error?.message || String(error) }, {}, capture)
      }
      throw error
    } finally {
      host?.finish()
    }
  }

  capture(onData) {
    const capture = (field, chunk, source) => {
      if (!this.active.has(capture)) return
      capture.unread = true
      const spool = capture.streams[field] ??= new Spool(this.dir)
      spool.append(chunk, source)
      // The UI is an observer, never a consumer of the SSH channel. A broken
      // preview must not interrupt capture, backpressure or receipt delivery.
      try { onData?.(field, chunk) } catch {}
    }
    capture.streams = {}
    this.active.add(capture)
    return capture
  }

  async save(receipt, result, capture) {
    if (!result) return
    const job = result.job_id
    if (job && capture) this.jobs.set(job, capture)
    if (job) capture = this.jobs.get(job)
    if (capture) capture.unread = false
    if (!job) this.active.delete(capture)
    const files = {}
    await Promise.all(['stdout', 'stderr', 'body'].map(async field => {
      if (!Object.hasOwn(receipt, field)) return
      let spool = capture?.streams[field]
      // Alternative transports may return complete strings without streaming.
      if (!spool && typeof result[field] === 'string' && result[field] !== receipt[field]) {
        spool = new Spool(this.dir)
        spool.append(result[field])
      }
      if (!spool) return
      if (spool.bytes !== Buffer.byteLength(receipt[field]) || result[field] !== receipt[field]) {
        files[field] = await spool.store(receipt.command_id + '.' + field + '.txt', !!job && !!capture)
      }
      if (!job || !capture) await spool.dispose()
    }))
    if (Object.keys(files).length) receipt.full_output = files
  }

  // Only actual unread bytes warrant another background snapshot at teardown.
  *unreadJobs() {
    for (const [id, capture] of this.jobs) {
      if (capture.unread) yield id
    }
  }

  async close() {
    const pending = [...this.active].flatMap(c => Object.values(c.streams))
    this.active.clear()
    this.jobs.clear()
    await Promise.all(pending.map(s => s.dispose()))
  }
}
