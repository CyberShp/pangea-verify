import test from 'node:test'
import assert from 'node:assert/strict'
import { mkdtemp, readFile, rm, writeFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import path from 'node:path'
import { execFile } from 'node:child_process'
import {
  TopologyStore,
  adaptTopologyFile,
  buildStage0ProbeCommand,
  evaluateCommandSafety,
  evaluateHttpSafety,
  normalizeTopology,
  parseStage0Snapshot,
  startGatewaySession,
} from '../src/index.js'

function sampleTopologyInput() {
  return {
    id: 'san-dual-ctrl-01',
    name: '双控 SAN 靶场 01',
    vars: { iscsi_port: 3260 },
    nodes: {
      jump_0: {
        role: 'jump',
        ssh: { ip: '10.10.0.1', port: 22, username: 'jumper', auth_kind: 'password', password: 'jump-secret-value' },
        protected: { mgmt_nics: ['eth0'] },
      },
      host_0: {
        role: 'host',
        ssh: { ip: '10.10.1.11', port: 22, username: 'root', auth_kind: 'password', password: 'host-secret-value' },
        protected: { mgmt_nics: ['eno1'], boot_disks: ['/dev/sda'] },
        test_resources: {
          data_nics: ['ens2f0', 'ens2f1'],
          data_ips: ['192.168.100.11'],
          block_devices: ['/dev/disk/by-id/wwn-0x600507680c800001'],
          processes: ['multipathd'],
          paths: ['/dev/shm', '/tmp/pangea'],
        },
      },
      ctrl_a: {
        role: 'controller',
        jump_via: 'jump_0',
        ssh: { ip: '172.16.0.101', port: 22, username: 'root', auth_kind: 'password', password: 'ctrl-secret-value', default_process: 'san_tgt' },
        http: {
          base_url: 'https://10.10.2.101:8443',
          verify_tls: false,
          auth_kind: 'bearer',
          token: 'array-bearer-secret-token',
          allow_readonly_post_paths: ['/api/v1/graphql-query'],
        },
        protected: { mgmt_nics: ['mgmt0'] },
        test_resources: {
          data_nics: ['port_p0'],
          processes: ['san_tgt'],
          paths: ['/dev/shm'],
        },
      },
    },
  }
}

test('TopologyStore encrypts secrets at rest, redacts listings, and resolves secrets in memory', async () => {
  const tempDir = await mkdtemp(path.join(tmpdir(), 'pv-topo-'))
  try {
    const storeFile = path.join(tempDir, 'topologies.json')
    const store = new TopologyStore(storeFile, { platform: 'linux' })
    const saved = await store.save(sampleTopologyInput())

    assert.equal(saved.id, 'san-dual-ctrl-01')
    assert.equal(saved.nodes.host_0.ssh.has_password, true)
    assert.equal(saved.nodes.host_0.ssh.password, undefined)
    assert.equal(saved.nodes.ctrl_a.http.has_secret, true)
    assert.equal(saved.nodes.ctrl_a.http.secret, undefined)
    assert.ok(saved.nodes.ctrl_a.protected.mgmt_ips.includes('172.16.0.101'))
    assert.ok(saved.nodes.ctrl_a.protected.mgmt_ips.includes('10.10.2.101'))

    const rawOnDisk = await readFile(storeFile, 'utf8')
    assert.equal(rawOnDisk.includes('host-secret-value'), false)
    assert.equal(rawOnDisk.includes('array-bearer-secret-token'), false)

    const resolved = await store.getResolved('san-dual-ctrl-01')
    assert.equal(resolved.nodes.host_0.ssh.password, 'host-secret-value')
    assert.equal(resolved.nodes.ctrl_a.http.secret, 'array-bearer-secret-token')
  } finally {
    await rm(tempDir, { recursive: true, force: true })
  }
})

test('normalizeTopology rejects volatile bare disks, mgmt/test conflicts, and jump_via cycles', async () => {
  const tempDir = await mkdtemp(path.join(tmpdir(), 'pv-topo-invalid-'))
  try {
    const badDisk = sampleTopologyInput()
    badDisk.nodes.host_0.test_resources.block_devices = ['/dev/sdb']
    await assert.rejects(
      () => normalizeTopology(badDisk, { keyDir: tempDir, platform: 'linux' }),
      /不允许使用易漂移裸盘符/,
    )

    const nicConflict = sampleTopologyInput()
    nicConflict.nodes.host_0.test_resources.data_nics = ['eno1']
    await assert.rejects(
      () => normalizeTopology(nicConflict, { keyDir: tempDir, platform: 'linux' }),
      /与 protected\.mgmt_nics 管理网口冲突/,
    )

    const jumpCycle = sampleTopologyInput()
    jumpCycle.nodes.jump_0.jump_via = 'ctrl_a'
    await assert.rejects(
      () => normalizeTopology(jumpCycle, { keyDir: tempDir, platform: 'linux' }),
      /jump_via 跳板链路存在环路/,
    )
  } finally {
    await rm(tempDir, { recursive: true, force: true })
  }
})

test('adaptTopologyFile deterministically transforms legacy lab config with 0 LLM involvement', async () => {
  const tempDir = await mkdtemp(path.join(tmpdir(), 'pv-adapter-'))
  try {
    const adapterFile = path.join(tempDir, 'legacy-adapter.mjs')
    await writeFile(adapterFile, [
      'export function adaptTopology(raw) {',
      '  const data = JSON.parse(raw)',
      '  return {',
      '    id: data.envCode,',
      '    name: `Adapted ${data.envCode}`,',
      '    nodes: {',
      '      host_0: {',
      '        role: "host",',
      '        ssh: { ip: data.initiatorIp, username: "root", auth_kind: "password", password: data.pw },',
      '        protected: { mgmt_nics: [data.mgmtNic] },',
      '        test_resources: { data_nics: data.bizNics, block_devices: [data.lunById] },',
      '      },',
      '    },',
      '  }',
      '}',
    ].join('\n'), 'utf8')

    const adapted = await adaptTopologyFile(adapterFile, JSON.stringify({
      envCode: 'lab-09',
      initiatorIp: '10.90.1.5',
      pw: 'sec-09',
      mgmtNic: 'eth0',
      bizNics: ['eth2', 'eth3'],
      lunById: '/dev/disk/by-id/wwn-0x6000000000000009',
    }))
    const normalized = await normalizeTopology(adapted, { keyDir: tempDir, platform: 'linux' })
    assert.equal(normalized.id, 'lab-09')
    assert.deepEqual(normalized.nodes.host_0.test_resources.data_nics, ['eth2', 'eth3'])
  } finally {
    await rm(tempDir, { recursive: true, force: true })
  }
})

test('safety-policy enforces PROBE_READONLY physical lock and ARMED resource whitelists', async () => {
  const tempDir = await mkdtemp(path.join(tmpdir(), 'pv-safety-'))
  try {
    const topo = await normalizeTopology(sampleTopologyInput(), { keyDir: tempDir, platform: 'linux' })
    const hostNode = topo.nodes.host_0
    const ctrlNode = topo.nodes.ctrl_a

    // Safe read-only commands (including 2>/dev/null redirects and ethtool -S/-k) pass in probe_readonly
    assert.equal(evaluateCommandSafety('pidof san_tgt 2>/dev/null || pgrep -x san_tgt 2>/dev/null', { phase: 'probe_readonly', node: ctrlNode }).blocked, false)
    assert.equal(evaluateCommandSafety('multipath -ll && ip -br link show && ethtool -S ens2f0', { phase: 'probe_readonly', node: hostNode }).blocked, false)
    assert.equal(evaluateHttpSafety({ method: 'GET', path: '/api/v1/luns' }, { phase: 'probe_readonly', node: ctrlNode }).blocked, false)
    assert.equal(evaluateHttpSafety({ method: 'POST', path: '/api/v1/graphql-query' }, { phase: 'probe_readonly', node: ctrlNode }).blocked, false)

    // Mutating network/HTTP operations are locked in probe_readonly; /tmp and /dev/shm scratch files pass
    for (const roCmd of [
      'ip link set ens2f0 down',
      'nmcli dev disconnect ens2f0',
      'ethtool -r ens2f0',
      'ethtool -s ens2f0 speed 1000',
      'tc qdisc add dev ens2f0 root netem loss 5%',
      'ip addr change 192.168.100.11/24 dev ens2f0',
    ]) {
      const roNic = evaluateCommandSafety(roCmd, { phase: 'probe_readonly', node: hostNode })
      assert.equal(roNic.blocked, true, `expected blocked in probe_readonly: ${roCmd}`)
      assert.equal(roNic.code, 'PHASE_READONLY_LOCKED')
    }

    assert.equal(evaluateCommandSafety('echo 1 > /dev/shm/inject_once', { phase: 'probe_readonly', node: ctrlNode }).blocked, false)
    assert.equal(evaluateCommandSafety('mkdir -p /tmp/pangea-test && rm -f /tmp/pangea-test/flag', { phase: 'probe_readonly', node: ctrlNode }).blocked, false)

    const roWriteEtc = evaluateCommandSafety('echo 1 > /etc/custom.conf', { phase: 'probe_readonly', node: ctrlNode })
    assert.equal(roWriteEtc.blocked, true)
    assert.equal(roWriteEtc.code, 'PHASE_READONLY_LOCKED')

    const roHttp = evaluateHttpSafety({ method: 'POST', path: '/api/v1/luns' }, { phase: 'probe_readonly', node: ctrlNode })
    assert.equal(roHttp.blocked, true)
    assert.equal(roHttp.code, 'PHASE_READONLY_LOCKED')

    // Once ARMED, non-protected NICs, block devices, processes, scratch files, and HTTP POST are allowed
    assert.equal(evaluateCommandSafety('ip link set ens2f0 down', { phase: 'armed', node: hostNode }).blocked, false)
    assert.equal(evaluateCommandSafety('ip link set eth9 down', { phase: 'armed', node: hostNode }).blocked, false)
    assert.equal(evaluateCommandSafety('tc qdisc add dev ens2f0 root netem delay 10ms', { phase: 'armed', node: hostNode }).blocked, false)
    assert.equal(evaluateCommandSafety('dd if=/dev/zero of=/dev/disk/by-id/wwn-0x600507680c800001 bs=4k count=4 oflag=direct', { phase: 'armed', node: hostNode }).blocked, false)
    assert.equal(evaluateCommandSafety('echo 1 > /dev/shm/inject_once', { phase: 'armed', node: ctrlNode }).blocked, false)
    assert.equal(evaluateCommandSafety('pkill san_tgt', { phase: 'armed', node: ctrlNode }).blocked, false)
    assert.equal(evaluateCommandSafety('pkill custom_worker', { phase: 'armed', node: hostNode }).blocked, false)
    assert.equal(evaluateHttpSafety({ method: 'POST', path: '/api/v1/luns' }, { phase: 'armed', node: ctrlNode }).blocked, false)

    // Protected management NICs (including nmcli / ethtool / tc / ip addr replace), boot disks, and unauthorized reboot remain strictly blocked even when ARMED
    for (const mgmtCmd of [
      'ip link set eno1 down',
      'ip addr replace 10.10.1.99/24 dev eno1',
      'nmcli device down eno1',
      'ethtool --reset eno1 flags all',
      'ethtool -K eno1 tso off',
      'tc qdisc add dev eno1@if2 root netem loss 50%',
    ]) {
      const mgmtNicRes = evaluateCommandSafety(mgmtCmd, { phase: 'armed', node: hostNode })
      assert.equal(mgmtNicRes.blocked, true, `expected PROTECTED_MGMT_NIC for: ${mgmtCmd}`)
      assert.equal(mgmtNicRes.code, 'PROTECTED_MGMT_NIC')
    }

    const bootDiskRes = evaluateCommandSafety('dd if=/dev/zero of=/dev/sda bs=1M count=1', { phase: 'armed', node: hostNode })
    assert.equal(bootDiskRes.blocked, true)
    assert.equal(bootDiskRes.code, 'PROTECTED_BOOT_DISK')

    const rebootRes = evaluateCommandSafety('sudo reboot', { phase: 'armed', node: hostNode })
    assert.equal(rebootRes.blocked, true)
    assert.equal(rebootRes.code, 'REBOOT_NOT_AUTHORIZED')
  } finally {
    await rm(tempDir, { recursive: true, force: true })
  }
})

test('safety-policy blocks cross-node management IP data-plane/stress/drop traffic while allowing dedicated data_ips', async () => {
  const tempDir = await mkdtemp(path.join(tmpdir(), 'pv-xnode-mgmt-'))
  try {
    const topo = await normalizeTopology(sampleTopologyInput(), { keyDir: tempDir, platform: 'linux' })
    const hostNode = topo.nodes.host_0

    // Commands from host_0 targeting ctrl_a management IPs (172.16.0.101 or 10.10.2.101) must be blocked
    for (const badCmd of [
      'nvme connect -t tcp -a 172.16.0.101 -s 4420 -n nqn.2026-01.example:subsys1',
      'nvme discover -t tcp -a 10.10.2.101 -s 8009',
      'iscsiadm -m discovery -t sendtargets -p 172.16.0.101:3260',
      'iperf3 -c 172.16.0.101 -t 10',
      'ping -f 10.10.2.101',
      'iptables -A OUTPUT -d 172.16.0.101 -j DROP',
      'nft add rule inet filter input ip saddr 10.10.2.101 reject',
      'ip route replace 172.16.0.101 via 10.10.1.1',
    ]) {
      const res = evaluateCommandSafety(badCmd, { phase: 'armed', node: hostNode, topology: topo })
      assert.equal(res.blocked, true, `expected PROTECTED_MGMT_IP for: ${badCmd}`)
      assert.equal(res.code, 'PROTECTED_MGMT_IP')
    }

    // Dedicated data_ips (192.168.100.11 / target business portal 192.168.100.101) and benign read-only ping -c 1 are allowed
    assert.equal(
      evaluateCommandSafety('nvme connect -t tcp -a 192.168.100.11 -s 4420 -n nqn.2026-01.example:subsys1', {
        phase: 'armed',
        node: hostNode,
        topology: topo,
      }).blocked,
      false,
    )
    assert.equal(
      evaluateCommandSafety('iscsiadm -m discovery -t st -p 192.168.100.11:3260 && iperf3 -c 192.168.100.11 -t 3', {
        phase: 'armed',
        node: hostNode,
        topology: topo,
      }).blocked,
      false,
    )
    assert.equal(
      evaluateCommandSafety('ping -c 1 172.16.0.101', { phase: 'armed', node: hostNode, topology: topo }).blocked,
      false,
    )
  } finally {
    await rm(tempDir, { recursive: true, force: true })
  }
})

test('parseStage0Snapshot + applyRuntimeNodeProtection auto-detect mgmt NICs and protect unlisted in-use NICs/IPs while allowing data_nics and unconfigured_nics', async () => {
  const tempDir = await mkdtemp(path.join(tmpdir(), 'pv-snap-'))
  let session = null
  try {
    // 1. Verify buildStage0ProbeCommand runs cleanly on local POSIX sh
    const probeCmd = buildStage0ProbeCommand()
    assert.equal(probeCmd.startsWith('echo PANGEA_PREFLIGHT_OK'), true)
    const localOut = await new Promise((resolve, reject) => {
      execFile('sh', ['-c', probeCmd], { env: { ...process.env, SSH_CONNECTION: '10.10.0.1 54000 10.10.1.11 22' } }, (err, stdout) => {
        if (err) reject(err)
        else resolve(stdout)
      })
    })
    assert.match(localOut, /^PANGEA_PREFLIGHT_OK\r?\n---PANGEA_SNAP_BEGIN---/)
    assert.match(localOut, /---PANGEA_SNAP_END---/)

    // 2. Returning plain preflight without snapshot returns null
    assert.equal(parseStage0Snapshot('PANGEA_PREFLIGHT_OK\n'), null)

    // 3. Parse synthetic multi-NIC Stage-0 output
    const syntheticOut = [
      'PANGEA_PREFLIGHT_OK',
      '---PANGEA_SNAP_BEGIN---',
      'SSH_CONN:10.10.0.1 51922 ::ffff:10.10.1.11 22',
      'DEF_DEV:eth_mgmt@if2',
      'ADDR:lo inet 127.0.0.1/8',
      'ADDR:eth_mgmt@if2 inet 10.10.1.11/24',
      'ADDR:eth_mgmt@if2 inet6 fe80::1111/64',
      'ADDR:ens2f0 inet 192.168.100.11/24',
      'ADDR:bond_storage inet 172.20.30.40/24',
      'LINK:lo UNKNOWN',
      'LINK:eth_mgmt@if2 UP',
      'LINK:ens2f0 UP',
      'LINK:bond_storage UP',
      'LINK:eth9 DOWN',
      'TOOLS:ip ethtool tc nvme fio dd ',
      '---PANGEA_SNAP_END---',
    ].join('\n')

    const snap = parseStage0Snapshot(syntheticOut, {
      sshIp: '10.10.1.11',
      configuredMgmtIps: [],
      configuredMgmtNics: [],
      dataNics: ['ens2f0'],
      dataIps: ['192.168.100.11'],
    })

    assert.deepEqual(snap.mgmt_nics, ['eth_mgmt'])
    assert.deepEqual(snap.mgmt_ips, ['10.10.1.11'])
    assert.deepEqual(snap.whitelisted_data_nics, ['ens2f0'])
    assert.deepEqual(snap.whitelisted_data_ips, ['192.168.100.11'])
    assert.deepEqual(snap.unlisted_in_use_nics, ['bond_storage'])
    assert.deepEqual(snap.unlisted_in_use_ips, ['172.20.30.40'])
    assert.deepEqual(snap.unconfigured_nics, ['eth9'])
    assert.equal(snap.link_states.eth9, 'DOWN')
    assert.deepEqual(snap.available_tools, ['ip', 'ethtool', 'tc', 'nvme', 'fio', 'dd'])

    // 4. Apply runtime node protection on gateway session without mutating caller's input topology
    const store = new TopologyStore(path.join(tempDir, 'topos.json'), { platform: 'linux' })
    const rawTopo = sampleTopologyInput()
    rawTopo.nodes.host_0.protected = {} // intentionally omit mgmt_nics to prove auto-detection
    await store.save(rawTopo)
    const resolved = await store.getResolved('san-dual-ctrl-01')
    const origMgmtNics = [...resolved.nodes.host_0.protected.mgmt_nics]

    session = await startGatewaySession({
      resolvedTopology: resolved,
      transcriptPath: path.join(tempDir, 'transcript.jsonl'),
      initialPhase: 'armed',
    })
    const updatedProtected = session.applyRuntimeNodeProtection('host_0', {
      mgmt_nics: snap.mgmt_nics,
      mgmt_ips: snap.mgmt_ips,
      in_use_nics: snap.unlisted_in_use_nics,
      in_use_ips: snap.unlisted_in_use_ips,
    })

    assert.deepEqual(resolved.nodes.host_0.protected.mgmt_nics, origMgmtNics)
    assert.ok(updatedProtected.mgmt_nics.includes('eth_mgmt'))
    assert.deepEqual(updatedProtected.in_use_nics, ['bond_storage'])
    assert.deepEqual(updatedProtected.in_use_ips, ['172.20.30.40'])

    const hostWithRuntime = { ...resolved.nodes.host_0, protected: updatedProtected }
    // Auto-detected mgmt NIC is blocked
    const rMgmt = evaluateCommandSafety('ip link set eth_mgmt down', { phase: 'armed', node: hostWithRuntime, topology: resolved })
    assert.equal(rMgmt.blocked, true)
    assert.equal(rMgmt.code, 'PROTECTED_MGMT_NIC')

    // Unlisted in-use NIC & existing IP are blocked
    const rInUseNic = evaluateCommandSafety('nmcli dev disconnect bond_storage', { phase: 'armed', node: hostWithRuntime, topology: resolved })
    assert.equal(rInUseNic.blocked, true)
    assert.equal(rInUseNic.code, 'PROTECTED_IN_USE_INTERFACE')

    const rInUseIp = evaluateCommandSafety('ip addr del 172.20.30.40/24 dev eth9', { phase: 'armed', node: hostWithRuntime, topology: resolved })
    assert.equal(rInUseIp.blocked, true)
    assert.equal(rInUseIp.code, 'PROTECTED_EXISTING_IP')

    // Whitelisted data NIC and unconfigured NIC remain allowed!
    assert.equal(evaluateCommandSafety('ip link set ens2f0 down', { phase: 'armed', node: hostWithRuntime, topology: resolved }).blocked, false)
    assert.equal(evaluateCommandSafety('ip link set eth9 down', { phase: 'armed', node: hostWithRuntime, topology: resolved }).blocked, false)
  } finally {
    await session?.close({ runCleanups: false })
    await rm(tempDir, { recursive: true, force: true })
  }
})
