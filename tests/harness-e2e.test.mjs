import test from 'node:test'
import assert from 'node:assert/strict'
import { generateKeyPairSync } from 'node:crypto'
import { execFile } from 'node:child_process'
import { createServer as createHttpServer } from 'node:http'
import net from 'node:net'
import { mkdtemp, rm, writeFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import path from 'node:path'
import ssh2 from 'ssh2'
import {
  TopologyStore,
  VerificationHarness,
  buildVerificationPrompt,
} from '../src/index.js'

const { Server: SshServer } = ssh2

function generateTestHostKey() {
  const { privateKey } = generateKeyPairSync('rsa', {
    modulusLength: 2048,
    privateKeyEncoding: { type: 'pkcs1', format: 'pem' },
    publicKeyEncoding: { type: 'pkcs1', format: 'pem' },
  })
  return privateKey
}

function runCli(cliPath, args) {
  return new Promise(resolve => {
    execFile(process.execPath, [cliPath, ...args], { timeout: 15_000 }, (error, stdout, stderr) => {
      resolve({
        ok: !error,
        code: error?.code ?? 0,
        stdout: String(stdout || '').trim(),
        stderr: String(stderr || '').trim(),
      })
    })
  })
}

async function startMockSshNode({ password, allowTcpForward = false, onExec, onShellLines }) {
  const hostKey = generateTestHostKey()
  const sockets = new Set()
  const server = new SshServer({ hostKeys: [hostKey] }, client => {
    client.on('error', () => {})
    client.on('authentication', ctx => {
      if (ctx.method === 'password' && ctx.password === password) ctx.accept()
      else ctx.reject()
    })
    client.on('ready', () => {
      if (allowTcpForward) {
        client.on('tcpip', (accept, reject, info) => {
          const upstream = net.connect(info.destPort, info.destIP, () => {
            const ch = accept()
            sockets.add(upstream)
            upstream.pipe(ch).pipe(upstream)
            ch.on('close', () => upstream.destroy())
            upstream.on('close', () => { sockets.delete(upstream); try { ch.close() } catch {} })
          })
          upstream.on('error', () => reject())
        })
      }
      client.on('session', accept => {
        const session = accept()
        session.on('pty', acceptPty => { acceptPty?.() })
        session.on('exec', (acceptExec, _rejectExec, info) => {
          const stream = acceptExec()
          void Promise.resolve(onExec ? onExec(info.command) : { code: 0, stdout: 'OK\n', stderr: '' }).then(result => {
            if (result.stdout) stream.write(result.stdout)
            if (result.stderr) stream.stderr.write(result.stderr)
            stream.exit(result.code ?? 0)
            stream.end()
          })
        })
        session.on('shell', acceptShell => {
          const stream = acceptShell()
          stream.write('diagnose> ')
          let buffer = ''
          stream.on('data', chunk => {
            buffer += chunk.toString('utf8')
            const lines = buffer.split(/\r?\n/)
            buffer = lines.pop() ?? ''
            for (const line of lines) {
              const reply = onShellLines ? onShellLines(line.trim()) : `echo:${line}\ndiagnose> `
              stream.write(reply)
            }
          })
        })
      })
    })
  })
  await new Promise((resolve, reject) => {
    server.once('error', reject)
    server.listen(0, '127.0.0.1', resolve)
  })
  return {
    port: server.address().port,
    async close() {
      for (const s of sockets) s.destroy()
      await new Promise(resolve => server.close(() => resolve()))
    },
  }
}

test('VerificationHarness runs multi-node SSH (with jump_via tunnel) + controlled HTTP REST + phase lock + reverse cleanup', async () => {
  const tempDir = await mkdtemp(path.join(tmpdir(), 'pv-e2e-'))
  const state = {
    nicDown: false,
    daemonPid: '4242',
    luns: new Set(),
    actionLog: [],
    authHeadersSeen: [],
  }

  const jumpSsh = await startMockSshNode({
    password: 'jump-pw',
    allowTcpForward: true,
    onExec: cmd => {
      if (cmd.includes('PANGEA_PREFLIGHT_OK')) return { code: 0, stdout: 'PANGEA_PREFLIGHT_OK\n' }
      return { code: 0, stdout: 'jump-ok\n' }
    },
  })

  const hostSsh = await startMockSshNode({
    password: 'host-pw',
    onExec: cmd => {
      state.actionLog.push(`host:${cmd}`)
      if (cmd.includes('PANGEA_PREFLIGHT_OK')) return { code: 0, stdout: 'PANGEA_PREFLIGHT_OK\n' }
      if (cmd === 'ip link set ens2f0 down') {
        state.nicDown = true
        state.daemonPid = '4299' // simulate failover/respawn
        return { code: 0, stdout: 'ens2f0 down\n' }
      }
      if (cmd === 'ip link set ens2f0 up') {
        state.nicDown = false
        return { code: 0, stdout: 'ens2f0 up\n' }
      }
      return { code: 0, stdout: `ran:${cmd}\n` }
    },
  })

  const ctrlSsh = await startMockSshNode({
    password: 'ctrl-pw',
    onExec: cmd => {
      state.actionLog.push(`ctrl:${cmd}`)
      if (cmd.includes('PANGEA_PREFLIGHT_OK')) return { code: 0, stdout: 'PANGEA_PREFLIGHT_OK\n' }
      if (cmd.includes('pidof')) return { code: 0, stdout: `${state.daemonPid}\n` }
      if (cmd.startsWith('grep -aFq --')) {
        return cmd.includes('FI_MARKER_001') ? { code: 0, stdout: '' } : { code: 1, stdout: '' }
      }
      return { code: 0, stdout: 'ctrl-ok\n' }
    },
    onShellLines: line => {
      state.actionLog.push(`ctrl-pty:${line}`)
      if (line === 'inject show INJ-001') return 'INJ-001 hits=2\ndiagnose> '
      return 'ok\ndiagnose> '
    },
  })

  const apiServer = createHttpServer((req, res) => {
    state.authHeadersSeen.push(req.headers.authorization || '')
    let raw = ''
    req.on('data', c => { raw += c.toString('utf8') })
    req.on('end', () => {
      state.actionLog.push(`http:${req.method}:${req.url}`)
      if (req.headers.authorization !== 'Bearer secret-mgmt-token-999') {
        res.writeHead(401, { 'Content-Type': 'application/json' })
        res.end(JSON.stringify({ error: 'bad-token' }))
        return
      }
      if (req.method === 'GET' && req.url === '/api/v1/luns') {
        res.writeHead(200, { 'Content-Type': 'application/json' })
        res.end(JSON.stringify({ luns: [...state.luns] }))
        return
      }
      if (req.method === 'POST' && req.url === '/api/v1/luns') {
        const body = JSON.parse(raw || '{}')
        state.luns.add(body.id || 'lun-test-1')
        res.writeHead(201, { 'Content-Type': 'application/json' })
        res.end(JSON.stringify({ created: body.id || 'lun-test-1' }))
        return
      }
      if (req.method === 'DELETE' && req.url === '/api/v1/luns/lun-test-1') {
        state.luns.delete('lun-test-1')
        res.writeHead(200, { 'Content-Type': 'application/json' })
        res.end(JSON.stringify({ deleted: 'lun-test-1' }))
        return
      }
      res.writeHead(404, { 'Content-Type': 'application/json' })
      res.end(JSON.stringify({ error: 'not-found' }))
    })
  })
  await new Promise(resolve => apiServer.listen(0, '127.0.0.1', resolve))
  const apiPort = apiServer.address().port

  try {
    const store = new TopologyStore(path.join(tempDir, 'topos.json'), { platform: 'linux' })
    await store.save({
      id: 'lab-tunneled-01',
      name: 'Tunneled Dual-Node Lab',
      nodes: {
        jump_0: {
          role: 'jump',
          ssh: { ip: '127.0.0.1', port: jumpSsh.port, username: 'jumper', auth_kind: 'password', password: 'jump-pw' },
        },
        host_0: {
          role: 'host',
          ssh: { ip: '127.0.0.1', port: hostSsh.port, username: 'root', auth_kind: 'password', password: 'host-pw' },
          protected: { mgmt_nics: ['eth0'] },
          test_resources: { data_nics: ['ens2f0'] },
        },
        ctrl_a: {
          role: 'controller',
          jump_via: 'jump_0',
          ssh: { ip: '127.0.0.1', port: ctrlSsh.port, username: 'root', auth_kind: 'password', password: 'ctrl-pw', default_process: 'san_tgt' },
          http: { base_url: `http://127.0.0.1:${apiPort}`, auth_kind: 'bearer', token: 'secret-mgmt-token-999' },
          protected: { mgmt_nics: ['mgmt0'] },
          test_resources: { processes: ['san_tgt'] },
        },
      },
    })

    const harness = new VerificationHarness({ topologies: store })
    const dataRoot = path.join(tempDir, 'data')

    const record = await harness.runTask({
      dataRoot,
      mode: 'fault_injection',
      topology_id: 'lab-tunneled-01',
      target_node: 'ctrl_a',
      target_binary: '/opt/san/bin/san_tgt',
      marker_strings: ['FI_MARKER_001'],
      points: [{ id: 'INJ-001' }],
      targets: [{ target_key: 'RISK-HA-01', title: '链路闪断并发控制风险', kind: 'risk' }],
      runWorker: async ({ cliPath, gatewayConfigPath, scratchDirectory, validateOutput }) => {
        // 1. Check initial PROBE_READONLY status
        const st1 = JSON.parse((await runCli(cliPath, ['status', '--config', gatewayConfigPath])).stdout)
        assert.equal(st1.phase, 'probe_readonly')

        // 2. Read-only HTTP GET succeeds in PROBE_READONLY (gateway injects Bearer token)
        const roGet = await runCli(cliPath, ['http', '--config', gatewayConfigPath, '--target', 'ctrl_a', '--method', 'GET', '--path', '/api/v1/luns'])
        assert.equal(roGet.ok, true)
        const roGetJson = JSON.parse(roGet.stdout)
        assert.equal(roGetJson.status_code, 200)

        // 3. Mutating SSH & HTTP POST are physically rejected before register-cleanup
        const prematureSsh = await runCli(cliPath, ['exec', '--config', gatewayConfigPath, '--target', 'host_0', '--cmd', 'ip link set ens2f0 down'])
        assert.equal(prematureSsh.ok, false)
        assert.match(prematureSsh.stderr, /PROBE_READONLY/)

        const prematurePost = await runCli(cliPath, ['http', '--config', gatewayConfigPath, '--target', 'ctrl_a', '--method', 'POST', '--path', '/api/v1/luns', '--json', '{"id":"lun-test-1"}'])
        assert.equal(prematurePost.ok, false)
        assert.match(prematurePost.stderr, /PROBE_READONLY/)

        // 4. Register SSH cleanup first, then HTTP cleanup -> unlocks ARMED
        const reg1 = await runCli(cliPath, ['register-cleanup', '--config', gatewayConfigPath, '--target', 'host_0', '--cmd', 'ip link set ens2f0 up', '--desc', '恢复业务网口'])
        assert.equal(reg1.ok, true)
        assert.equal(JSON.parse(reg1.stdout).phase, 'armed')

        const reg2 = await runCli(cliPath, ['register-cleanup', '--config', gatewayConfigPath, '--kind', 'http', '--target', 'ctrl_a', '--method', 'DELETE', '--path', '/api/v1/luns/lun-test-1', '--desc', '删除测试 LUN'])
        assert.equal(reg2.ok, true)

        // 5. Execute HTTP provisioning + SSH data NIC flap + interactive PTY hit check over jump_via tunnel
        const createLun = JSON.parse((await runCli(cliPath, ['http', '--config', gatewayConfigPath, '--target', 'ctrl_a', '--method', 'POST', '--path', '/api/v1/luns', '--json', '{"id":"lun-test-1"}'])).stdout)
        assert.equal(createLun.status_code, 201)
        assert.equal(state.luns.has('lun-test-1'), true)

        const flapNic = JSON.parse((await runCli(cliPath, ['exec', '--config', gatewayConfigPath, '--target', 'host_0', '--cmd', 'ip link set ens2f0 down'])).stdout)
        assert.equal(flapNic.success, true)
        assert.equal(state.nicDown, true)

        const exFile = path.join(scratchDirectory, 'ex.json')
        await writeFile(exFile, JSON.stringify([
          { expect: 'diagnose>' },
          { send: 'inject show INJ-001', expect: 'INJ-001 hits=2' },
        ]), 'utf8')
        const ptyRes = JSON.parse((await runCli(cliPath, ['interactive', '--config', gatewayConfigPath, '--target', 'ctrl_a', '--exchanges-file', exFile])).stdout)
        assert.equal(ptyRes.success, true)

        // 6. Verify deterministic output gate allows zero hits (e.g. crash before counter flush) while catching forged command_id
        assert.equal(validateOutput({
          summary: 'crash-before-counter',
          items: [{ target_key: 'RISK-HA-01', verdict: 'confirmed', hits: 'INJ-001=0', evidence_command_ids: [flapNic.command_id] }],
        }).ok, true)
        assert.equal(validateOutput({
          summary: 'forged',
          items: [{ target_key: 'RISK-HA-01', verdict: 'confirmed', hits: 'INJ-001=2', evidence_command_ids: ['cmd-9999'] }],
        }).ok, false)

        return {
          summary: '链路闪断触发守护进程重启，风险实锤',
          items: [{
            target_key: 'RISK-HA-01',
            verdict: 'confirmed',
            hits: 'INJ-001=2',
            evidence_command_ids: [createLun.command_id, flapNic.command_id, ptyRes.command_id],
            observed_behavior: 'ens2f0 down 后观测到 INJ-001 命中 2 次且守护进程 PID 发生变更',
            cleanup_verified: true,
          }],
        }
      },
    })

    assert.equal(record.status, 'completed')
    assert.equal(record.draft_verdicts[0].verdict, 'confirmed')
    assert.equal(record.cleanup.status, 'ok')
    assert.equal(record.cleanup.steps.length, 2)
    // Reverse order cleanup: HTTP DELETE (registered 2nd) ran before SSH ens2f0 up (registered 1st)
    assert.equal(record.cleanup.steps[0].kind, 'http')
    assert.equal(record.cleanup.steps[1].kind, 'ssh')
    assert.equal(state.luns.size, 0)
    assert.equal(state.nicDown, false)
    // Post-check detected PID respawn (4242 -> 4299)
    assert.equal(record.cleanup.post_check.baseline_pid, '4242')
    assert.equal(record.cleanup.post_check.pid_changed, true)
    assert.equal(record.cleanup.post_check.process_alive, true)
    assert.deepEqual(harness.getLocks(), {})
  } finally {
    await new Promise(resolve => apiServer.close(() => resolve()))
    await Promise.all([ctrlSsh.close(), hostSsh.close(), jumpSsh.close()])
    await rm(tempDir, { recursive: true, force: true })
  }
})

test('VerificationHarness runs parallel Stage-0 snapshot preflight, single-exec multi-marker check, live runtime protection, and batch register-cleanup', async () => {
  const tempDir = await mkdtemp(path.join(tmpdir(), 'pv-fast-e2e-'))
  const execLog = { host: [], ctrlA: [], ctrlB: [] }
  let inFlightPreflights = 0
  let maxConcurrentPreflights = 0

  const trackPreflight = async snapshotBody => {
    inFlightPreflights += 1
    if (inFlightPreflights > maxConcurrentPreflights) maxConcurrentPreflights = inFlightPreflights
    await new Promise(resolve => setTimeout(resolve, 80))
    inFlightPreflights -= 1
    return {
      code: 0,
      stdout: `PANGEA_PREFLIGHT_OK\n---PANGEA_SNAP_BEGIN---\n${snapshotBody}\n---PANGEA_SNAP_END---\n`,
    }
  }

  const hostSsh = await startMockSshNode({
    password: 'host-pw',
    onExec: async cmd => {
      execLog.host.push(cmd)
      if (cmd.includes('PANGEA_PREFLIGHT_OK')) {
        return await trackPreflight([
          'SSH_CONN:10.10.0.1 50001 10.10.1.11 22',
          'DEF_DEV:eno1',
          'ADDR:eno1 inet 10.10.1.11/24',
          'ADDR:ens2f0 inet 192.168.100.11/24',
          'ADDR:eth_prod inet 172.25.0.88/24',
          'LINK:eno1 UP',
          'LINK:ens2f0 UP',
          'LINK:eth_prod UP',
          'LINK:eth9 DOWN',
          'TOOLS:ip ethtool tc nvme dd ',
        ].join('\n'))
      }
      return { code: 0, stdout: `host-ran:${cmd}\n` }
    },
  })

  const ctrlASsh = await startMockSshNode({
    password: 'ctrl-a-pw',
    onExec: async cmd => {
      execLog.ctrlA.push(cmd)
      if (cmd.includes('PANGEA_PREFLIGHT_OK')) {
        return await trackPreflight([
          'SSH_CONN:10.10.0.1 50002 172.16.0.101 22',
          'DEF_DEV:mgmt0',
          'ADDR:mgmt0 inet 172.16.0.101/24',
          'ADDR:port_p0 inet 192.168.100.101/24',
          'LINK:mgmt0 UP',
          'LINK:port_p0 UP',
          'TOOLS:ip ethtool ',
        ].join('\n'))
      }
      if (cmd.includes('pidof')) return { code: 0, stdout: '7777\n' }
      if (cmd.includes('grep -aFq --')) {
        const lines = []
        for (const m of ['M1', 'M2', 'M3', 'M_MISSING']) {
          if (!cmd.includes(`'${m}'`)) continue
          lines.push(m === 'M_MISSING' ? `MISS:${m}` : `OK:${m}`)
        }
        return { code: 0, stdout: `${lines.join('\n')}\n` }
      }
      return { code: 0, stdout: `ctrlA-ran:${cmd}\n` }
    },
  })

  const ctrlBSsh = await startMockSshNode({
    password: 'ctrl-b-pw',
    onExec: async cmd => {
      execLog.ctrlB.push(cmd)
      if (cmd.includes('PANGEA_PREFLIGHT_OK')) {
        return await trackPreflight([
          'SSH_CONN:10.10.0.1 50003 172.16.0.102 22',
          'DEF_DEV:mgmt0',
          'ADDR:mgmt0 inet 172.16.0.102/24',
          'LINK:mgmt0 UP',
          'TOOLS:ip ',
        ].join('\n'))
      }
      return { code: 0, stdout: `ctrlB-ran:${cmd}\n` }
    },
  })

  try {
    const promptSample = buildVerificationPrompt({
      inputPath: '/tmp/in.json',
      outputPath: '/tmp/out.json',
      configPath: '/tmp/gw.json',
      maxGatewayCalls: 40,
      preflight: {
        baseline: { target_node: 'ctrl_a', process: 'san_tgt', pid: '7777', binary_path: '/opt/san/bin/san_tgt' },
        snapshots: {
          host_0: {
            available_data_nics: ['ens2f0'],
            available_data_ips: ['192.168.100.11'],
            tool_paths: { nvme: '/usr/sbin/nvme' },
          },
          ctrl_a: {
            available_data_nics: ['port_p0'],
            available_data_ips: ['192.168.100.101'],
            resolved_ports: [{ id: 'CTE0.IOM1.P0', nic: 'port_p0', ips: ['192.168.100.101'] }],
            tool_paths: { pgd: '/OSM/bin/pgd' },
          },
        },
      },
      knowledgeCatalog: {
        cards: [{ id: 'setup.nas.share' }],
        command_references: { matched_entries: [{ command: 'pgd show' }] },
      },
    })
    assert.match(promptSample, /--items-file/)
    assert.match(promptSample, /preflight\.snapshots/)
    assert.match(promptSample, /--cmd-file/)
    assert.match(promptSample, /192\.168\.100\.11/)
    assert.match(promptSample, /ens2f0/)
    assert.match(promptSample, /pgd=\/OSM\/bin\/pgd/)
    assert.match(promptSample, /setup\.nas\.share/)
    assert.match(promptSample, /乐观直达执行纪律/)

    const store = new TopologyStore(path.join(tempDir, 'topos.json'), { platform: 'linux' })
    await store.save({
      id: 'lab-fast-01',
      name: 'Fast 3-Node Lab',
      nodes: {
        host_0: {
          role: 'host',
          ssh: { ip: '127.0.0.1', port: hostSsh.port, username: 'root', auth_kind: 'password', password: 'host-pw' },
          protected: {}, // auto-detected from Stage-0 snapshot
          test_resources: { data_nics: ['ens2f0'], data_ips: ['192.168.100.11'] },
        },
        ctrl_a: {
          role: 'controller',
          ssh: { ip: '127.0.0.1', port: ctrlASsh.port, username: 'root', auth_kind: 'password', password: 'ctrl-a-pw', default_process: 'san_tgt' },
          protected: { mgmt_ips: ['172.16.0.101'] },
          test_resources: { data_nics: ['port_p0'], data_ips: ['192.168.100.101'], processes: ['san_tgt'] },
        },
        ctrl_b: {
          role: 'controller',
          ssh: { ip: '127.0.0.1', port: ctrlBSsh.port, username: 'root', auth_kind: 'password', password: 'ctrl-b-pw' },
          protected: { mgmt_ips: ['172.16.0.102'] },
        },
      },
    })

    const harness = new VerificationHarness({ topologies: store })
    const dataRoot = path.join(tempDir, 'data')

    const record = await harness.runTask({
      dataRoot,
      mode: 'fault_injection',
      topology_id: 'lab-fast-01',
      target_node: 'ctrl_a',
      target_binary: '/opt/san/bin/san_tgt',
      marker_strings: ['M1', 'M2', 'M3'],
      points: [{ id: 'INJ-FAST' }],
      targets: [{ target_key: 'CASE-FAST-01', title: '多桩点并发预检与隔离验证', kind: 'case' }],
      runWorker: async ({ record: liveRec, cliPath, gatewayConfigPath, scratchDirectory }) => {
        // Verify parallel SSH preflight happened concurrently & preserved node order
        assert.equal(maxConcurrentPreflights >= 2, true)
        const sshTargets = liveRec.preflight.checks.filter(c => c.kind === 'ssh').map(c => c.target)
        assert.deepEqual(sshTargets, ['host_0', 'ctrl_a', 'ctrl_b'])
        assert.deepEqual(liveRec.preflight.snapshots.host_0.mgmt_nics, ['eno1'])
        assert.deepEqual(liveRec.preflight.snapshots.host_0.unlisted_in_use_nics, ['eth_prod'])

        // Verify 3 markers only issued 1 single grep SSH command on ctrl_a
        const grepExecs = execLog.ctrlA.filter(c => c.includes('grep -aFq --'))
        assert.equal(grepExecs.length, 1)
        const markerChecks = liveRec.preflight.checks.filter(c => c.kind === 'marker')
        assert.equal(markerChecks.length, 3)
        assert.equal(new Set(markerChecks.map(c => c.command_id)).size, 1)

        // Atomic batch register-cleanup: if one item targets auto-detected mgmt NIC eno1, 0 items are added
        const badBatchFile = path.join(scratchDirectory, 'bad-cleanups.json')
        await writeFile(badBatchFile, JSON.stringify([
          { target: 'host_0', command: 'ip link set ens2f0 up', description: 'ok item' },
          { target: 'host_0', command: 'ip link set eno1 up', description: 'blocked mgmt nic' },
        ]), 'utf8')
        const badBatchRes = await runCli(cliPath, ['register-cleanup', '--config', gatewayConfigPath, '--items-file', badBatchFile])
        assert.equal(badBatchRes.ok, false)
        const stStillRo = JSON.parse((await runCli(cliPath, ['status', '--config', gatewayConfigPath])).stdout)
        assert.equal(stStillRo.phase, 'probe_readonly')
        assert.equal(stStillRo.registered_cleanups_count, 0)

        // Valid batch register-cleanup unlocks ARMED in a single CLI call
        const goodBatchFile = path.join(scratchDirectory, 'good-cleanups.json')
        await writeFile(goodBatchFile, JSON.stringify([
          { target: 'host_0', command: 'ip link set ens2f0 up', description: 'restore ens2f0' },
          { target: 'ctrl_a', command: 'rm -f /dev/shm/inj_fast', description: 'remove inject flag' },
        ]), 'utf8')
        const goodBatchRes = JSON.parse((await runCli(cliPath, ['register-cleanup', '--config', gatewayConfigPath, '--items-file', goodBatchFile])).stdout)
        assert.equal(goodBatchRes.ok, true)
        assert.equal(goodBatchRes.phase, 'armed')
        assert.equal(goodBatchRes.added, 2)
        assert.equal(goodBatchRes.count, 2)

        // Live runtime protection blocks unlisted in-use NIC (eth_prod) and cross-node mgmt IP (172.16.0.101)
        const blkInUse = await runCli(cliPath, ['exec', '--config', gatewayConfigPath, '--target', 'host_0', '--cmd', 'ip link set eth_prod down'])
        assert.equal(blkInUse.ok, false)
        assert.match(blkInUse.stderr, /PROTECTED_IN_USE_INTERFACE/)

        const blkCrossMgmt = await runCli(cliPath, ['exec', '--config', gatewayConfigPath, '--target', 'host_0', '--cmd', 'nvme connect -t tcp -a 172.16.0.101 -s 4420 -n nqn.test'])
        assert.equal(blkCrossMgmt.ok, false)
        assert.match(blkCrossMgmt.stderr, /PROTECTED_MGMT_IP/)

        // Dedicated data_ips (192.168.100.101) and data_nics (ens2f0) succeed
        const okBiz = JSON.parse((await runCli(cliPath, ['exec', '--config', gatewayConfigPath, '--target', 'host_0', '--cmd', 'nvme connect -t tcp -a 192.168.100.101 -s 4420 -n nqn.test'])).stdout)
        assert.equal(okBiz.success, true)

        return {
          summary: '并发预检与隔离保护验证通过',
          items: [{
            target_key: 'CASE-FAST-01',
            verdict: 'excluded',
            hits: 'INJ-FAST=1',
            evidence_command_ids: [okBiz.command_id],
            observed_behavior: '业务口正常建链，管理面与在用非测试口受控拦截',
            cleanup_verified: true,
          }],
        }
      },
    })

    assert.equal(record.status, 'completed')
    assert.equal(record.cleanup.status, 'ok')
    assert.equal(record.cleanup.steps.length, 2)
    assert.equal(record.cleanup.steps[0].target, 'ctrl_a')
    assert.equal(record.cleanup.steps[1].target, 'host_0')

    // Also verify missing marker in multi-marker batch reports missing_markers cleanly in 1 grep exec
    execLog.ctrlA.length = 0
    const blockedRec = await harness.runTask({
      dataRoot,
      mode: 'fault_injection',
      topology_id: 'lab-fast-01',
      target_node: 'ctrl_a',
      target_binary: '/opt/san/bin/san_tgt',
      marker_strings: ['M1', 'M_MISSING', 'M3'],
      targets: [{ target_key: 'CASE-MISS-01', title: '缺失标记预检阻断', kind: 'case' }],
      runWorker: async () => { throw new Error('should not enter worker when marker is missing') },
    })
    assert.equal(blockedRec.status, 'blocked')
    assert.deepEqual(blockedRec.preflight.missing_markers, ['M_MISSING'])
    assert.equal(execLog.ctrlA.filter(c => c.includes('grep -aFq --')).length, 1)
  } finally {
    await Promise.all([hostSsh.close(), ctrlASsh.close(), ctrlBSsh.close()])
    await rm(tempDir, { recursive: true, force: true })
  }
})

test('SshTransport.interactive supports (?i)/(?ims) expect patterns and rejects unsupported inline flags', async () => {
  const { SshTransport, compileExpectRegex } = await import('../src/transport-ssh.js')

  assert.equal(compileExpectRegex('(?i)ready').test('READY'), true)
  assert.equal(compileExpectRegex('(?im)^status:\\s+ok$').test('header\nSTATUS: OK\nfooter'), true)
  assert.equal(compileExpectRegex('(?ims)^start.*end$').test('START\nmid\nEND'), true)
  assert.throws(() => compileExpectRegex('(?x)abc'), /不支持的内联修饰符/)
  assert.throws(() => compileExpectRegex('(?i)'), /不能为空/)

  const hostKey = generateTestHostKey()
  const server = new SshServer({ hostKeys: [hostKey] }, client => {
    client.on('authentication', ctx => ctx.accept())
    client.on('ready', () => {
      client.on('session', accept => {
        const session = accept()
        session.on('pty', open => open())
        session.on('shell', open => {
          const stream = open()
          stream.write('Welcome\nPROMPT> ')
          stream.on('data', chunk => {
            if (chunk.toString('utf8').includes('check')) {
              stream.write('STATUS: OK\nLINE2: DONE\n')
            }
          })
        })
      })
    })
  })
  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve))
  let transport
  try {
    const port = server.address().port
    transport = new SshTransport({
      nodes: {
        node_a: {
          id: 'node_a',
          ssh: { ip: '127.0.0.1', port, username: 'tester', auth_kind: 'password', password: 'p' },
        },
      },
    })
    const okRes = await transport.interactive('node_a', [
      { expect: '(?i)prompt>', timeout_seconds: 5 },
      { send: 'check', expect: '(?ims)^status:\\s+ok.*done$', timeout_seconds: 5 },
    ])
    assert.equal(okRes.success, true, okRes.error)
    assert.match(okRes.stdout, /LINE2: DONE/)

    const badRes = await transport.interactive('node_a', [
      { expect: '(?x)unsupported', timeout_seconds: 5 },
    ])
    assert.equal(badRes.success, false)
    assert.match(badRes.error, /不支持的内联修饰符/)
  } finally {
    await transport?.closeAll()
    await new Promise(resolve => server.close(resolve))
  }
})

