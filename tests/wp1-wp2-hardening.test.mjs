import test from 'node:test'
import assert from 'node:assert/strict'
import { execFile } from 'node:child_process'
import { generateKeyPairSync } from 'node:crypto'
import { mkdtemp, readdir, readFile, rm } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import path from 'node:path'
import { fileURLToPath } from 'node:url'
import ssh2 from 'ssh2'
import { normalizeTopology, resolveTopologySecrets, startGatewaySession } from '../src/index.js'

const { Server: SshServer } = ssh2
const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..')
const CLI_PATH = path.join(ROOT, 'bin', 'cli.mjs')
const PACK_SCRIPT = path.join(ROOT, 'scripts', 'pack-skill.mjs')

function runNode(scriptPath, args) {
  return new Promise(resolve => {
    execFile(process.execPath, [scriptPath, ...args], { timeout: 20_000 }, (error, stdout, stderr) => {
      resolve({
        ok: !error,
        code: error?.code ?? 0,
        stdout: String(stdout || '').trim(),
        stderr: String(stderr || '').trim(),
      })
    })
  })
}

async function startSimpleSsh({ onExec }) {
  const { privateKey } = generateKeyPairSync('rsa', {
    modulusLength: 2048,
    privateKeyEncoding: { type: 'pkcs1', format: 'pem' },
    publicKeyEncoding: { type: 'pkcs1', format: 'pem' },
  })
  const server = new SshServer({ hostKeys: [privateKey] }, client => {
    client.on('error', () => {})
    client.on('authentication', ctx => ctx.accept())
    client.on('ready', () => {
      client.on('session', accept => {
        const session = accept()
        session.on('pty', acceptPty => { acceptPty?.() })
        session.on('exec', (acceptExec, _reject, info) => {
          const stream = acceptExec()
          const res = onExec ? onExec(info.command) : { code: 0, stdout: 'ok\n' }
          if (res.stdout) stream.write(res.stdout)
          if (res.stderr) stream.stderr.write(res.stderr)
          stream.exit(res.code ?? 0)
          stream.end()
        })
      })
    })
  })
  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve))
  return {
    port: server.address().port,
    close: () => new Promise(resolve => server.close(() => resolve())),
  }
}

test('package exports gateway, ACP and indexing APIs without the retired store', async () => {
  const engine = await import('pangea-verify')
  for (const key of ['VerificationMcpServer', 'createAcpWorkerAdapter', 'indexPythonAutomation', 'scanSourceCli']) {
    assert.equal(typeof engine[key], 'function', key)
  }
  for (const key of ['KnowledgePack', 'buildBatchKnowledgeContext', 'saveCodeMap', 'lookupCodeCliHints', 'TrainerMcpServer']) {
    assert.equal(Object.hasOwn(engine, key), false, key)
  }
  await assert.rejects(import('pangea-verify/knowledge'), { code: 'ERR_PACKAGE_PATH_NOT_EXPORTED' })
})

test('CLI rejects retired commands without creating storage', async t => {
  const tempDir = await mkdtemp(path.join(tmpdir(), 'pv-cli-'))
  t.after(() => rm(tempDir, { recursive: true, force: true }))
  for (const command of ['kp-catalog', 'kp-draft', 'kp-feedback']) {
    const result = await runNode(CLI_PATH, [command, '--pack', tempDir])
    assert.equal(result.ok, false)
    assert.match(result.stderr, /unknown command/)
  }
  for (const command of ['index-cli', 'mcp']) {
    const result = await runNode(CLI_PATH, [command, '--pack', tempDir])
    assert.equal(result.ok, false)
    assert.match(result.stderr, /unexpected argument/)
  }
  assert.deepEqual(await readdir(tempDir), [])
})

test('detached CLI session enforces the phase lock, cleans up and records evidence, and the bundled CLI lists topology', async () => {
  const tempDir = await mkdtemp(path.join(tmpdir(), 'pv-wp2-'))
  const actions = []
  const sshSrv = await startSimpleSsh({
    onExec: cmd => {
      actions.push(cmd)
      return { code: 0, stdout: `ran:${cmd}\n` }
    },
  })

  try {
    const storePath = path.join(tempDir, 'topos.json')
    const dataRoot = path.join(tempDir, 'data')

    // 1. Save topology via CLI
    const saveTopoRes = await runNode(CLI_PATH, [
      'topo-save',
      '--store', storePath,
      '--topo', JSON.stringify({
        id: 'daemon-lab-01',
        name: 'Daemon Lab',
        nodes: {
          host_0: {
            role: 'host',
            ssh: { ip: '127.0.0.1', port: sshSrv.port, username: 'root', auth_kind: 'password', password: 'pw' },
            protected: { mgmt_nics: ['eth0'] },
            test_resources: { data_nics: ['ens6f0'] },
          },
        },
      }),
    ])
    assert.equal(saveTopoRes.ok, true, saveTopoRes.stderr)

    // 2. Start detached MCP-free gateway session
    const startedRes = await runNode(CLI_PATH, [
      'session-start',
      '--store', storePath,
      '--topo-id', 'daemon-lab-01',
      '--data-root', dataRoot,
      '--idle-timeout-ms', '60000',
    ])
    assert.equal(startedRes.ok, true, startedRes.stderr)
    const session = JSON.parse(startedRes.stdout)
    assert.equal(session.phase, 'probe_readonly')
    assert.ok(session.config_path)

    // 3. Read-only probe passes, mutating blocked before register-cleanup
    const roRes = await runNode(CLI_PATH, ['exec', '--config', session.config_path, '--target', 'host_0', '--cmd', 'ip -br link show ens6f0'])
    assert.equal(roRes.ok, true, roRes.stderr)
    const preCmd = JSON.parse(roRes.stdout)

    const blockedRes = await runNode(CLI_PATH, ['exec', '--config', session.config_path, '--target', 'host_0', '--cmd', 'ip link set ens6f0 down'])
    assert.equal(blockedRes.ok, false)
    assert.match(blockedRes.stderr, /PROBE_READONLY/)

    // 4. Unlock via register-cleanup, execute mutation, then session-close automatically runs cleanup
    const regRes = await runNode(CLI_PATH, [
      'register-cleanup', '--config', session.config_path,
      '--target', 'host_0', '--cmd', 'ip link set ens6f0 up', '--desc', 'restore ens6f0',
    ])
    assert.equal(regRes.ok, true, regRes.stderr)

    const mutRes = await runNode(CLI_PATH, ['exec', '--config', session.config_path, '--target', 'host_0', '--cmd', 'ip link set ens6f0 down'])
    assert.equal(mutRes.ok, true, mutRes.stderr)
    const mutCmd = JSON.parse(mutRes.stdout)

    const closeRes = await runNode(CLI_PATH, ['session-close', '--config', session.config_path])
    assert.equal(closeRes.ok, true, closeRes.stderr)
    const closed = JSON.parse(closeRes.stdout)
    assert.equal(closed.cleanup.status, 'ok')
    assert.ok(actions.includes('ip link set ens6f0 up'))
    const cleanupCmdId = closed.cleanup.steps[0].command_id

    const audit = await readFile(session.transcript_path, 'utf8')
    const commands = audit.trim().split('\n').map(line => JSON.parse(line).command_id)
    for (const id of [preCmd.command_id, mutCmd.command_id, cleanupCmdId]) {
      assert.ok(id && commands.includes(id))
    }

    // 5. Verify the bundled CLI can load the existing topology store.
    const packOut = await runNode(PACK_SCRIPT, [])
    assert.equal(packOut.ok, true, packOut.stderr)
    const bundledCli = path.join(ROOT, 'dist', 'live-test-expert', 'bin', 'cli.mjs')
    const listed = await runNode(bundledCli, ['topo-list', '--store', storePath])
    assert.equal(listed.ok, true, listed.stderr)
    assert.deepEqual(JSON.parse(listed.stdout).topologies.map(item => item.id), ['daemon-lab-01'])
  } finally {
    await sshSrv.close()
    await rm(tempDir, { recursive: true, force: true })
  }
})

test('CLI supports background SSH job lifecycle', async () => {
  const execCli = async args => {
    const result = await runNode(CLI_PATH, args)
    assert.equal(result.ok, true, result.stderr)
    return JSON.parse(result.stdout)
  }

  const tempDir = await mkdtemp(path.join(tmpdir(), 'pv-cli-'))
  const sshSrv = await startSimpleSsh({ onExec: cmd => ({ code: 0, stdout: `ok:${cmd}\n` }) })
  try {
    // Test bg-start -> bg-read -> bg-stop over CLI gateway
    const rawTopo = await normalizeTopology({
      id: 'bg-topo',
      name: 'BG Lab',
      nodes: {
        host_0: {
          role: 'host',
          ssh: { ip: '127.0.0.1', port: sshSrv.port, username: 'root', auth_kind: 'password', password: 'pw' },
        },
      },
    }, { keyDir: tempDir, platform: 'linux' })
    const resolved = await resolveTopologySecrets(rawTopo, { keyDir: tempDir, platform: 'linux' })
    const cfgPath = path.join(tempDir, '.gw.json')
    const gw = await startGatewaySession({
      sessionId: 'bg-01',
      resolvedTopology: resolved,
      transcriptPath: path.join(tempDir, 'transcript.jsonl'),
      gatewayConfigPath: cfgPath,
    })
    try {
      const started = await execCli(['bg-start', '--config', cfgPath, '--target', 'host_0', '--cmd', 'iostat -x 1'])
      assert.ok(started.job_id)
      const readRes = await execCli(['bg-read', '--config', cfgPath, '--job-id', started.job_id, '--wait-ms', '100'])
      assert.match(readRes.stdout, /ok:iostat -x 1/)
      const stopped = await execCli(['bg-stop', '--config', cfgPath, '--job-id', started.job_id])
      assert.equal(stopped.running, false)
    } finally {
      await gw.close()
    }
  } finally {
    await sshSrv.close()
    await rm(tempDir, { recursive: true, force: true })
  }
})
