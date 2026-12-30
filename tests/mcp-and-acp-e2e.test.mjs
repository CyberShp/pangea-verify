import test from 'node:test'
import assert from 'node:assert/strict'
import { generateKeyPairSync } from 'node:crypto'
import { spawn } from 'node:child_process'
import { mkdir, mkdtemp, readFile, rm, writeFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import path from 'node:path'
import { fileURLToPath } from 'node:url'
import ssh2 from 'ssh2'
import {
  TopologyStore,
  VerificationHarness,
  createAcpWorkerAdapter,
  runAutonomousVerification,
  validateVerificationResult,
} from '../src/index.js'

const { Server: SshServer } = ssh2
const CLI_PATH = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', 'bin', 'cli.mjs')

async function startLabNode({ onExec }) {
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
          const res = onExec(info.command)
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

function createMcpClient(args) {
  const child = spawn(process.execPath, [CLI_PATH, ...args], { stdio: ['pipe', 'pipe', 'pipe'] })
  let nextId = 1
  let buf = ''
  const pending = new Map()

  child.stdout.on('data', chunk => {
    buf += chunk.toString('utf8')
    let idx
    while ((idx = buf.indexOf('\n')) !== -1) {
      const line = buf.slice(0, idx).trim()
      buf = buf.slice(idx + 1)
      if (!line) continue
      const msg = JSON.parse(line)
      const resolver = pending.get(msg.id)
      if (resolver) {
        pending.delete(msg.id)
        resolver(msg)
      }
    }
  })

  const rpc = (method, params = {}) => new Promise((resolve, reject) => {
    const id = nextId
    nextId += 1
    const timer = setTimeout(() => {
      pending.delete(id)
      reject(new Error(`MCP RPC timeout: ${method}`))
    }, 15_000)
    pending.set(id, msg => {
      clearTimeout(timer)
      resolve(msg)
    })
    child.stdin.write(`${JSON.stringify({ jsonrpc: '2.0', id, method, params })}\n`)
  })

  const callTool = async (name, toolArgs = {}) => {
    const resp = await rpc('tools/call', { name, arguments: toolArgs })
    assert.ok(resp.result, `MCP tool ${name} missing result: ${JSON.stringify(resp)}`)
    const text = resp.result.content?.[0]?.text || '{}'
    return { isError: Boolean(resp.result.isError), data: JSON.parse(text) }
  }

  return {
    rpc,
    callTool,
    async close() {
      child.stdin.end()
      await new Promise(resolve => child.once('close', resolve))
    },
  }
}

test('ACP returns only the validated result even if a worker writes legacy feedback', async t => {
  const dir = await mkdtemp(path.join(tmpdir(), 'pv-acp-output-'))
  t.after(() => rm(dir, { recursive: true, force: true }))
  const adapter = createAcpWorkerAdapter({
    launchSession: ({ outputPath }) => ({
      result: writeFile(outputPath, JSON.stringify({
        items: [{ target_key: 'case-1', verdict: 'blocked' }],
        card_feedback: [{ card_id: 'obsolete-card', error_summary: 'ignore' }],
      })),
    }),
  })
  const result = await adapter({
    outputPath: path.join(dir, 'result.json'),
    validateOutput: validateVerificationResult,
  })
  assert.deepEqual(Object.keys(result).sort(), ['items', 'summary'])
  assert.equal(result.items[0].verdict, 'blocked')
})

test('MCP indexes source and adapts XML topology, then ACP verifies a fresh topology and repairs evidence', async () => {
  const tempDir = await mkdtemp(path.join(tmpdir(), 'pv-phase2-e2e-'))
  const storePath = path.join(tempDir, 'topos.json')
  const dataRoot = path.join(tempDir, 'runtime-data')

  const labA = await startLabNode({
    onExec: cmd => ({ code: 0, stdout: `labA:${cmd}\n` }),
  })
  const labB = await startLabNode({
    onExec: cmd => {
      if (cmd.includes('PANGEA_PREFLIGHT_OK')) return { code: 0, stdout: 'PANGEA_PREFLIGHT_OK\n' }
      return { code: 0, stdout: `labB:${cmd}\n` }
    },
  })

  try {
    // 1. Prepare sanitized legacy Python repo, C source repo, raw XML topo, and deterministic topo-adapter
    const legacyPyDir = path.join(tempDir, 'legacy_py')
    const targetSrcDir = path.join(tempDir, 'target_src')
    await mkdir(legacyPyDir, { recursive: true })
    await mkdir(path.join(targetSrcDir, 'src', 'multipath'), { recursive: true })

    await writeFile(path.join(legacyPyDir, 'mp_helper.py'), [
      'import xml.etree.ElementTree as ET',
      'class MultipathHelper:',
      '    def down_data_port(self, nic):',
      '        return f"ip link set {nic} down"',
    ].join('\n'), 'utf8')

    await writeFile(path.join(targetSrcDir, 'src', 'multipath', 'mp_cli.c'), 'REGISTER_CLI("mp show paths");\n', 'utf8')

    const rawTopoXmlPath = path.join(tempDir, 'lab-a-topo.xml')
    await writeFile(rawTopoXmlPath, `<topo id="lab-a" host_ip="127.0.0.1" host_port="${labA.port}" mgmt_nic="eth0" data_nic="ens4f0"/>`, 'utf8')

    const adapterPath = path.join(tempDir, 'xml-lab-adapter.mjs')
    await writeFile(adapterPath, [
      'export function adaptTopology(raw) {',
      '  const attr = name => (new RegExp(`${name}="([^"]+)"`).exec(raw) || [])[1]',
      '  return {',
      '    id: attr("id"),',
      '    name: `XML Lab ${attr("id")}`,',
      '    nodes: {',
      '      host_0: {',
      '        role: "host",',
      '        ssh: { ip: attr("host_ip"), port: Number(attr("host_port")), username: "root", auth_kind: "password", password: "pw" },',
      '        protected: { mgmt_nics: [attr("mgmt_nic")] },',
      '        test_resources: { data_nics: [attr("data_nic")] },',
      '      },',
      '    },',
      '  }',
      '}',
    ].join('\n'), 'utf8')

    // 2. Exercise the stdio MCP server without a separate source of reference data
    const mcp = createMcpClient(['mcp', '--store', storePath, '--data-root', dataRoot])
    try {
      const initRes = await mcp.rpc('initialize', {})
      assert.equal(initRes.result.serverInfo.name, 'pangea-verify')

      const toolsRes = await mcp.rpc('tools/list', {})
      const tools = toolsRes.result.tools
      assert.deepEqual(tools.map(tool => tool.name).sort(), [
        'code_index_python', 'code_scan_cli', 'gateway_exec', 'gateway_http', 'gateway_interactive',
        'gateway_register_cleanup', 'gateway_run_cleanups', 'session_close', 'session_start',
        'session_status', 'topology_adapt', 'topology_get', 'topology_list',
      ])
      assert.deepEqual(Object.keys(tools.find(tool => tool.name === 'code_scan_cli').inputSchema.properties).sort(),
        ['max_files', 'root_dir'])
      const retired = await mcp.callTool('knowledge_catalog')
      assert.equal(retired.isError, true)
      assert.match(retired.data.error, /未知 MCP 工具/)

      const pyIdx = await mcp.callTool('code_index_python', { root_dir: legacyPyDir, topo_only: true })
      assert.equal(pyIdx.isError, false)
      assert.equal(pyIdx.data.matched_files, 1)

      const cliScan = await mcp.callTool('code_scan_cli', { root_dir: targetSrcDir })
      assert.equal(cliScan.isError, false)
      assert.equal(cliScan.data.total_entries, 1)
      assert.equal(cliScan.data.modules['src/multipath'][0].command, 'mp show paths')
      assert.equal(Object.hasOwn(cliScan.data, 'saved_path'), false)

      const adapted = await mcp.callTool('topology_adapt', {
        adapter_path: adapterPath,
        raw_file_path: rawTopoXmlPath,
        save: true,
      })
      assert.equal(adapted.isError, false)
      assert.equal(adapted.data.saved, true)

      // Live trial on Lab A through phase-gated MCP gateway
      const started = await mcp.callTool('session_start', { topology_id: 'lab-a' })
      assert.equal(started.isError, false)
      const sessionId = started.data.session_id
      assert.equal(started.data.phase, 'probe_readonly')

      const preCmd = await mcp.callTool('gateway_exec', { session_id: sessionId, target: 'host_0', command: 'ip -br link show ens4f0' })
      assert.equal(preCmd.isError, false)

      const regClean = await mcp.callTool('gateway_register_cleanup', {
        session_id: sessionId,
        target: 'host_0',
        command: 'ip link set ens4f0 up',
        description: 'restore ens4f0',
      })
      assert.equal(regClean.isError, false)
      assert.equal(regClean.data.phase, 'armed')

      const execCmd = await mcp.callTool('gateway_exec', { session_id: sessionId, target: 'host_0', command: 'ip link set ens4f0 down' })
      assert.equal(execCmd.isError, false)

      const cleaned = await mcp.callTool('gateway_run_cleanups', { session_id: sessionId })
      assert.equal(cleaned.isError, false)
      const cleanupCmdId = cleaned.data.steps[0].command_id

      const audit = await readFile(started.data.transcript_path, 'utf8')
      const commands = audit.trim().split('\n').map(line => JSON.parse(line).command_id)
      for (const id of [preCmd.data.command_id, execCmd.data.command_id, cleanupCmdId]) {
        assert.ok(id && commands.includes(id))
      }

      const closed = await mcp.callTool('session_close', { session_id: sessionId })
      assert.equal(closed.isError, false)
    } finally {
      await mcp.close()
    }

    // 3. Autonomous ACP batch verification on a BRAND-NEW topology B (different port & NIC name)
    const store = new TopologyStore(storePath, { platform: 'linux' })
    await store.save({
      id: 'lab-b-fresh',
      name: 'Brand New Lab B',
      nodes: {
        host_0: {
          role: 'host',
          ssh: { ip: '127.0.0.1', port: labB.port, username: 'root', auth_kind: 'password', password: 'pw' },
          protected: { mgmt_nics: ['eno1'] },
          test_resources: { data_nics: ['ens9f1'] },
        },
      },
    })

    const harness = new VerificationHarness({ topologies: store })
    let seenInputJson = null
    let repairTurnCount = 0

    const workerAdapter = createAcpWorkerAdapter({
      maxRepairTurns: 1,
      launchSession: async ({ inputPath, outputPath, gatewayUrl, gatewayToken }) => {
        seenInputJson = JSON.parse(await readFile(inputPath, 'utf8'))

        // Execute real gateway calls on Lab B
        const callGw = async (route, body) => {
          const r = await fetch(`${gatewayUrl}${route}`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${gatewayToken}` },
            body: JSON.stringify(body),
          })
          return await r.json()
        }
        const gwStatus = await callGw('/status', {})
        assert.equal(gwStatus.max_calls, null)
        await callGw('/register-cleanup', { target: 'host_0', command: 'ip link set ens9f1 up', description: 'restore ens9f1' })
        const execOut = await callGw('/exec', { target: 'host_0', command: 'ip link set ens9f1 down' })

        // First write intentionally uses a forged command_id to test single-worker repair continuation
        await writeFile(outputPath, JSON.stringify({
          summary: 'draft bad',
          items: [{ target_key: 'CASE-MP-01', verdict: 'excluded', evidence_command_ids: ['cmd-9999'] }],
        }), 'utf8')

        return {
          result: Promise.resolve(),
          continuePrompt: async repairPrompt => {
            repairTurnCount += 1
            assert.match(repairPrompt, /cmd-9999/)
            await writeFile(outputPath, JSON.stringify({
              summary: 'Lab B 实测链路切换正常',
              items: [{
                target_key: 'CASE-MP-01',
                verdict: 'excluded',
                evidence_command_ids: [execOut.command_id],
                observed_behavior: 'ens9f1 闪断后多路径切换正常',
                cleanup_verified: true,
              }],
            }), 'utf8')
          },
          dispose: async () => {},
        }
      },
    })

    const result = await runAutonomousVerification({
      harness,
      workerAdapter,
      taskInput: {
        dataRoot,
        topology_id: 'lab-b-fresh',
        knowledge_catalog: { cards: [{ id: 'obsolete-card' }] },
        targets: [{
          target_key: 'CASE-MP-01',
          title: '多路径闪断容错核验',
          source_evidence: ['repo:src/multipath/switchover.c:88'],
        }],
      },
    })

    assert.deepEqual(Object.keys(result), ['record'])
    const { record } = result
    assert.equal(record.status, 'completed')
    assert.equal(record.max_gateway_calls, null)
    assert.equal(repairTurnCount, 1)
    assert.equal(record.draft_verdicts[0].verdict, 'excluded')
    assert.equal(Object.hasOwn(seenInputJson, 'knowledge_catalog'), false)
    assert.deepEqual(seenInputJson.targets[0].source_evidence, ['repo:src/multipath/switchover.c:88'])
  } finally {
    await Promise.all([labA.close(), labB.close()])
    await rm(tempDir, { recursive: true, force: true })
  }
})
