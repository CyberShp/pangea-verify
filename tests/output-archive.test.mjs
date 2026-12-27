import test from 'node:test'
import assert from 'node:assert/strict'
import { generateKeyPairSync } from 'node:crypto'
import { once } from 'node:events'
import { mkdtemp, readFile, readdir, rm, writeFile } from 'node:fs/promises'
import { createServer } from 'node:http'
import { tmpdir } from 'node:os'
import path from 'node:path'
import ssh2 from 'ssh2'
import { startGatewaySession } from '../src/harness.js'
import { OutputArchive } from '../src/output-archive.js'

const big = 'begin🧪' + 'abc汉字\n'.repeat(380000) + 'endΩ'
const errorText = '警告'.repeat(26_000)
async function temp(t) {
  const dir = await mkdtemp(path.join(tmpdir(), 'verify-output-'))
  t.after(() => rm(dir, { force: true, recursive: true }))
  return dir
}

async function verify(dir, row, key, expected) {
  assert.deepEqual(row.full_output[key], { state: 'stored', bytes: Buffer.byteLength(expected) })
  assert.ok(row[key].length <= 16000)
  assert.equal(await readFile(path.join(dir, 'output', row.command_id + '.' + key + '.txt'), 'utf8'), expected)
}

test('SSH loopback captures split UTF-8, both channels, interactive and background reads beyond the transport cap', { timeout: 25_000 }, async t => {
  const dir = await temp(t)
  const { privateKey } = generateKeyPairSync('rsa', {
    modulusLength: 2048, privateKeyEncoding: { type: 'pkcs1', format: 'pem' },
  })
  const server = new ssh2.Server({ hostKeys: [privateKey] }, client => {
    client.on('error', () => {})
    client.on('authentication', ctx => ctx.accept())
    client.on('ready', () => client.on('session', accept => {
      const session = accept()
      session.on('pty', accept => accept())
      session.on('exec', (accept, _, { command }) => {
        const stream = accept()
        if (command === 'echo tiny') {
          const buf = Buffer.from('回显🌐')
          stream.write(buf.subarray(0, 2))
          stream.write(buf.subarray(2))
          stream.exit(0)
          stream.end()
          return
        }
        if (command === 'echo detached') {
          stream.write(errorText)
          stream.exit(0)
          stream.end()
          return
        }
        const data = command === 'echo stderr' ? stream.stderr : stream
        data.write(big, () => {
          if (data === stream) stream.stderr.write(errorText)
          stream.exit(0)
          stream.end()
        })
      })
      session.on('shell', accept => {
        const stream = accept()
        stream.once('data', () => stream.write(big))
      })
    }))
  })
  server.listen(0, '127.0.0.1')
  await once(server, 'listening')
  const transcriptPath = path.join(dir, 'transcript.jsonl')
  const gw = await startGatewaySession({ sessionId: 'demo', transcriptPath,
    resolvedTopology: { nodes: { host: { id: 'host', ssh: { ip: '127.0.0.1', port: server.address().port,
      username: 'demo', auth_kind: 'password', password: 'fixture' } } } } })
  t.after(async () => { await gw.close(); server.close() })
  const post = async (endpoint, body) => {
    const reply = await fetch(gw.gatewayUrl + endpoint, {
      method: 'POST', headers: { Authorization: 'Bearer ' + gw.token },
      body: JSON.stringify({ target: 'host', ...body }),
    })
    const payload = await reply.json()
    assert.ok(reply.ok, payload.error)
    return payload
  }
  const tiny = await post('/exec', { command: 'echo tiny' })
  assert.equal(tiny.stdout, '回显🌐')
  assert.equal(tiny.full_output, undefined)
  const result = await post('/exec', { command: 'echo long' })
  await verify(dir, result, 'stdout', big)
  await verify(dir, result, 'stderr', errorText)
  const stderr = await post('/exec', { command: 'echo stderr' })
  await verify(dir, stderr, 'stderr', big)
  const interactive = await post('/interactive', { exchanges: [{ send: 'echo done', expect: 'endΩ', timeout_seconds: 5 }] })
  assert.equal(interactive.success, true)
  const started = await post('/bg-start', { command: 'echo long' })
  const read = await post('/bg-read', { job_id: started.job_id, wait_ms: 2500 })
  assert.equal(read.running, false)
  const stopped = await post('/bg-stop', { job_id: started.job_id })
  const detached = await post('/bg-start', { command: 'echo detached' })
  // A subsequent exec allows the detached job to emit its result without a
  // bg-read request. Teardown must archive only the unread job.
  await post('/exec', { command: 'echo tiny' })
  await gw.close()
  const rows = (await readFile(transcriptPath, 'utf8')).trim().split('\n').map(line => JSON.parse(line))
  assert.deepEqual(rows.map(row => row.seq), [1, 2, 3, 4, 5, 6, 7, 8, 9, 10])
  assert.equal(rows.at(-1).job_id, detached.job_id)
  assert.equal(rows.at(-1).phase, 'cleanup')
  assert.equal(rows.at(-1).kind, 'bg-read')
  await verify(dir, rows.at(-1), 'stdout', errorText)
  for (const id of [interactive.command_id, read.command_id, stopped.command_id]) {
    await verify(dir, rows.find(r => r.command_id === id), 'stdout', big)
  }
  assert.ok((await readdir(path.join(dir, 'output'))).every(name => name.endsWith('.txt')))
})

test('HTTP archives all response bytes and reports unavailable storage without changing status', async t => {
  const dir = await temp(t)
  const server = createServer((req, res) => { res.writeHead(200); res.end(big) })
  server.listen(0, '127.0.0.1')
  await once(server, 'listening')
  t.after(() => server.close())
  const gw = await startGatewaySession({
    transcriptPath: path.join(dir, 'transcript.jsonl'),
    resolvedTopology: { nodes: { host: { id: 'host', http: { base_url: 'http://127.0.0.1:' + server.address().port } } } },
  })
  t.after(() => gw.close())
  const row = await gw.execInternalHttp('host', { method: 'GET', path: '/output' })
  await verify(dir, row, 'body', big)
  await rm(path.join(dir, 'output'), { recursive: true })
  await writeFile(path.join(dir, 'output'), 'another file')
  const missing = await gw.execInternalHttp('host', { method: 'GET', path: '/output' })
  assert.equal(missing.status_code, 200)
  assert.equal(missing.success, true)
  assert.equal(missing.full_output.body.state, 'unavailable')
  assert.equal(await readFile(path.join(dir, 'output'), 'utf8'), 'another file')
})

test('background receipt snapshots remain immutable across interleaved reads and writes', async t => {
  const dir = await temp(t)
  const archive = new OutputArchive(path.join(dir, 'transcript.jsonl'))
  const capture = archive.capture()
  const receipt = { command_id: 'cmd-0001', stdout: 'partial' }
  const next = { command_id: 'cmd-0002', stdout: 'partial' }
  capture('stdout', Buffer.from(errorText))
  const one = archive.save(receipt, { job_id: 'job', stdout: errorText }, capture)
  capture('stdout', Buffer.from('new data'))
  await archive.save(next, { job_id: 'job', stdout: errorText + 'new data' })
  await one
  await archive.close()
  await verify(dir, receipt, 'stdout', errorText)
  await verify(dir, next, 'stdout', errorText + 'new data')
})
