#!/usr/bin/env node
import { readFile } from 'node:fs/promises'
import path from 'node:path'
import { indexPythonAutomation, scanSourceCli } from '../src/code-index.js'
import { TopologyStore, adaptTopologyFile, normalizeTopology } from '../src/topology.js'

function parseArgs(argv) {
  const [command, ...rest] = argv
  const flags = {}
  for (let i = 0; i < rest.length; i += 1) {
    const token = rest[i]
    if (!token.startsWith('--')) throw new Error(`unexpected argument: ${token}`)
    const key = token.slice(2)
    const next = rest[i + 1]
    if (next === undefined || next.startsWith('--')) {
      flags[key] = 'true'
    } else {
      flags[key] = next
      i += 1
    }
  }
  const options = command === 'mcp' ? ['store', 'data-root']
    : command === 'index-cli' ? ['root', 'max-files'] : null
  if (options) {
    const unknown = Object.keys(flags).find(key => !options.includes(key))
    if (unknown) throw new Error(`unexpected argument for ${command}: --${unknown}`)
  }
  return { command, flags }
}

async function callGateway(endpoint, body, configPath) {
  let baseUrl = process.env.PANGEA_VERIFY_GATEWAY_URL
  let token = process.env.PANGEA_VERIFY_GATEWAY_TOKEN
  if (configPath) {
    const cfg = JSON.parse(await readFile(configPath, 'utf8'))
    baseUrl = cfg.url || baseUrl
    token = cfg.token || token
  }
  if (!baseUrl || !token) {
    throw new Error('missing gateway url or token (pass --config or set PANGEA_VERIFY_GATEWAY_URL/PANGEA_VERIFY_GATEWAY_TOKEN)')
  }
  const response = await fetch(`${baseUrl.replace(/\/$/, '')}${endpoint}`, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      Authorization: `Bearer ${token}`,
    },
    body: JSON.stringify(body),
  })
  const text = await response.text()
  let data
  try { data = JSON.parse(text) } catch { data = { error: text } }
  if (!response.ok) {
    const err = new Error(data?.error || `gateway HTTP ${response.status}`)
    err.payload = data
    if (typeof data?.outcome === 'string') err.outcome = data.outcome
    throw err
  }
  return data
}

async function readCmdFlag(flags) {
  if (flags['cmd-file']) return (await readFile(flags['cmd-file'], 'utf8')).replace(/\r?\n$/, '')
  return flags.cmd
}

async function readJsonFlag(flags, fileKey, inlineKey) {
  if (flags[fileKey]) return JSON.parse(await readFile(flags[fileKey], 'utf8'))
  if (flags[inlineKey]) return JSON.parse(flags[inlineKey])
  return undefined
}

async function main() {
  const { command, flags } = parseArgs(process.argv.slice(2))
  if (!command) {
    throw new Error('usage: pangea-verify <learn-precision|run-precision|rehearse-precision|status|exec|bg-start|bg-read|bg-stop|interactive|http|register-cleanup|run-cleanups|topo-list|topo-save|topo-adapt|session-start|session-close|index-py|index-cli|mcp> ...')
  }

  const cfg = flags.config
  let result

  if (command === 'rehearse-precision') {
    if (process.argv.length !== 3) throw new Error('rehearse-precision accepts only JSON on stdin')
    const { rehearsalCommand } = await import('../src/precision-rehearsal.js')
    result = await rehearsalCommand(process.stdin)
  } else if (command === 'learn-precision' || command === 'run-precision') {
    if ((command === 'run-precision') !== Boolean(flags.operation)) throw new Error('run-precision requires --operation')
    const { precisionCommand } = await import('../src/precision.js')
    result = await precisionCommand(flags, (route,body)=>callGateway(route,body,cfg))
  } else if (command === 'status') {
    result = await callGateway('/status', {}, cfg)
  } else if (command === 'exec') {
    result = await callGateway('/exec', {
      target: flags.target,
      command: await readCmdFlag(flags),
      ...(flags['timeout-ms'] ? { timeout_ms: Number(flags['timeout-ms']) } : {}),
    }, cfg)
  } else if (command === 'bg-start') {
    result = await callGateway('/bg-start', {
      target: flags.target,
      command: await readCmdFlag(flags),
    }, cfg)
  } else if (command === 'bg-read') {
    result = await callGateway('/bg-read', {
      job_id: flags['job-id'],
      ...(flags['wait-ms'] ? { wait_ms: Number(flags['wait-ms']) } : {}),
    }, cfg)
  } else if (command === 'bg-stop') {
    result = await callGateway('/bg-stop', { job_id: flags['job-id'] }, cfg)
  } else if (command === 'interactive') {
    const exchanges = await readJsonFlag(flags, 'exchanges-file', 'exchanges')
    result = await callGateway('/interactive', { target: flags.target, exchanges }, cfg)
  } else if (command === 'http') {
    const jsonPayload = await readJsonFlag(flags, 'json-file', 'json')
    const queryPayload = await readJsonFlag(flags, 'query-file', 'query')
    result = await callGateway('/http', {
      target: flags.target,
      method: flags.method || 'GET',
      path: flags.path || '/',
      ...(queryPayload !== undefined ? { query: queryPayload } : {}),
      ...(jsonPayload !== undefined ? { json: jsonPayload } : {}),
      ...(flags.body !== undefined ? { body: flags.body } : {}),
      ...(flags['timeout-ms'] ? { timeout_ms: Number(flags['timeout-ms']) } : {}),
    }, cfg)
  } else if (command === 'register-cleanup') {
    const itemsPayload = await readJsonFlag(flags, 'items-file', 'items')
    if (itemsPayload !== undefined) {
      const items = Array.isArray(itemsPayload) ? itemsPayload : itemsPayload?.items
      result = await callGateway('/register-cleanup', { items }, cfg)
    } else if (flags.kind === 'noop') {
      result = await callGateway('/register-cleanup', {
        kind: 'noop',
        target: flags.target,
        description: flags.desc || '',
      }, cfg)
    } else if (flags.kind === 'http') {
      const jsonPayload = await readJsonFlag(flags, 'json-file', 'json')
      result = await callGateway('/register-cleanup', {
        kind: 'http',
        target: flags.target,
        method: flags.method || 'DELETE',
        path: flags.path,
        ...(jsonPayload !== undefined ? { json: jsonPayload } : {}),
        description: flags.desc || '',
      }, cfg)
    } else {
      result = await callGateway('/register-cleanup', {
        kind: 'ssh',
        target: flags.target,
        command: await readCmdFlag(flags),
        description: flags.desc || '',
      }, cfg)
    }
  } else if (command === 'run-cleanups') {
    result = await callGateway('/run-cleanups', {}, cfg)
  } else if (command === 'topo-list') {
    const store = new TopologyStore(flags.store)
    result = { topologies: await store.list() }
  } else if (command === 'topo-save') {
    const store = new TopologyStore(flags.store)
    const profile = await readJsonFlag(flags, 'topo-file', 'topo')
    result = await store.save(profile)
  } else if (command === 'topo-adapt') {
    const store = new TopologyStore(flags.store)
    const raw = await readFile(path.resolve(flags['raw-file']), 'utf8')
    const adapted = await adaptTopologyFile(flags.adapter, raw, { rawFilePath: flags['raw-file'] })
    const withSource = { ...adapted, source_adapter: path.basename(flags.adapter) }
    if (flags.save === 'true') {
      result = { saved: true, topology: await store.save(withSource) }
    } else {
      const normalized = await normalizeTopology(withSource, { keyDir: store.keyDir, platform: store.platform })
      result = { saved: false, topology_id: normalized.id, nodes: Object.keys(normalized.nodes) }
    }
  } else if (command === 'session-start') {
    const { startDetachedGatewaySession } = await import('../src/session-daemon.js')
    result = await startDetachedGatewaySession({
      storePath: flags.store,
      topologyId: flags['topo-id'] || flags.topo,
      dataRoot: flags['data-root'] || process.cwd(),
      maxCalls: flags['max-calls'] ? Number(flags['max-calls']) : 80,
      idleTimeoutMs: flags['idle-timeout-ms'] ? Number(flags['idle-timeout-ms']) : 30 * 60 * 1000,
    })
  } else if (command === 'session-close') {
    result = await callGateway('/shutdown', {
      run_cleanups: flags['run-cleanups'] !== 'false',
    }, cfg)
  } else if (command === '__session-daemon') {
    const { runGatewayDaemon } = await import('../src/session-daemon.js')
    await runGatewayDaemon({
      storePath: flags.store,
      topologyId: flags['topo-id'],
      sessionId: flags['session-id'],
      configPath: flags.config,
      transcriptPath: flags.transcript,
      maxCalls: flags['max-calls'] ? Number(flags['max-calls']) : 80,
      idleTimeoutMs: flags['idle-timeout-ms'] ? Number(flags['idle-timeout-ms']) : 30 * 60 * 1000,
    })
    return
  } else if (command === 'index-py') {
    result = await indexPythonAutomation(flags.root, {
      query: flags.q || flags.query || '',
      topoOnly: flags['topo-only'] === 'true',
      maxFiles: flags['max-files'] ? Number(flags['max-files']) : 200,
    })
  } else if (command === 'index-cli') {
    result = await scanSourceCli(flags.root, {
      maxFiles: flags['max-files'] ? Number(flags['max-files']) : 500,
    })
  } else if (command === 'mcp') {
    const { VerificationMcpServer, serveMcpStdio } = await import('../src/mcp-server.js')
    const server = new VerificationMcpServer({
      storePath: flags.store,
      dataRoot: flags['data-root'] || process.cwd(),
    })
    serveMcpStdio(server)
    return
  } else {
    throw new Error(`unknown command: ${command}`)
  }

  process.stdout.write(`${JSON.stringify(result, null, 2)}\n`)
}

main().catch(error => {
  process.stderr.write(`${JSON.stringify({
    ok: false,
    error: error instanceof Error ? error.message : String(error),
    ...(error?.outcome==='recovery'&&error?.cause ? {prior_error:error.cause.message}:{}),
    ...(error?.outcome ? {outcome:error.outcome}:{}),
    ...(error?.payload ? { details: error.payload } : {}),
  })}\n`)
  process.exit(1)
})
