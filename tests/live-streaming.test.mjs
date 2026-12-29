import test from 'node:test'
import assert from 'node:assert/strict'
import { once } from 'node:events'
import { createServer } from 'node:http'
import { mkdtemp, readFile, rm } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import path from 'node:path'
import { startGatewaySession } from '../src/harness.js'

test('HTTP body is observable before the response closes and receipt context comes only from the host', { timeout: 8000 }, async t => {
  const dir = await mkdtemp(path.join(tmpdir(), 'stream-http-'))
  const transcriptPath = path.join(dir, 'transcript.jsonl')
  const first = Promise.withResolvers()
  const release = Promise.withResolvers()
  const server = createServer(async (req, res) => {
    res.writeHead(200)
    res.write('started')
    await release.promise
    res.end(' ended')
  })
  server.listen(0, '127.0.0.1')
  await once(server, 'listening')
  const chunks = []
  let finished
  const gw = await startGatewaySession({
    transcriptPath, sessionId: 'test',
    resolvedTopology: { nodes: { host: { id: 'host', http: { base_url: 'http://127.0.0.1:' + server.address().port } } } },
    onWorkerOperation: (route, request) => {
      assert.equal(route, '/http')
      assert.equal(request.case_key, 'untrusted')
      return {
        metadata: { case_key: 'verified', step: 2 },
        onData(field, chunk) {
          chunks.push([field, chunk.toString()])
          first.resolve()
        },
        finish: receipt => { finished = receipt },
      }
    },
  })
  t.after(async () => {
    release.resolve()
    await gw.close()
    server.close()
    await rm(dir, { recursive: true, force: true })
  })
  const result = fetch(gw.gatewayUrl + '/http', {
    method: 'POST', headers: { Authorization: 'Bearer ' + gw.token },
    body: JSON.stringify({ target: 'host', path: '/state', case_key: 'untrusted', step: 123 }),
  }).then(response => response.json())
  await Promise.race([first.promise, result.then(reply => assert.fail(reply.error || 'no in-flight observation'))])
  assert.deepEqual(chunks, [['body', 'started']])
  assert.equal(finished, undefined)
  release.resolve()
  const row = await result
  assert.equal(finished.command_id, row.command_id)
  assert.equal(row.body, 'started ended')
  const saved = JSON.parse(await readFile(transcriptPath, 'utf8'))
  assert.equal(saved.case_key, 'verified')
  assert.equal(saved.step, 2)
  assert.equal(saved.command_id, row.command_id)
})
