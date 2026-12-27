// Every read gets a fresh compute-only sandbox. No action channel, topology,
// request, recovery arguments, environment or business worker is available.
import {isDeepStrictEqual as same} from 'node:util'
import {referenceInput} from './precision-observer-sequence.js'
import {runWorker,validateModule,PY_ABI} from './precision-worker.js'

function need(ok,message){
  if(!ok)throw Object.assign(new Error('Observer parser: '+message),{outcome:'policy'})
}
export function inspectParser(source){
  validateModule(source)
  need(Buffer.byteLength(source)<=16384&&/^def[ \t]+compute[ \t]*\(/m.test(source),
    'expected a bounded compute(stdout) module')
}

export async function parseObservation(source,stdout){
  inspectParser(source)
  const rows=Array.isArray(stdout)?stdout:[stdout]
  need(rows.length>0&&rows.length<=7&&rows.every(row=>typeof row==='string'&&row.length<=65536&&!row.includes('\0'))&&
    rows.reduce((n,s)=>n+s.length,0)<=65536,'incomplete input')
  const result=await runWorker({source,mode:'compute',inputs:stdout})
  // Mirror the reference ABI for lists and Python tuples. Never select a
  // single "interesting" row and silently discard other objects or users.
  const value=Array.isArray(result)?{value:result}:result
  need(value&&typeof value==='object'&&JSON.stringify(value).length<=32768,
    'expected a bounded result dictionary, list or tuple')
  return value
}

export async function parseTemplates(source,before,after){
  const parse=async raw=>JSON.stringify(await parseObservation(source,raw))
  return {abi:PY_ABI,before:await parse(before),after:await parse(after)}
}

// The gateway, not the client, verifies both reference values before a write
// or takeover. Live data is never memoized or replaced by a template.
export async function verifyParserTemplates(g){
  if(!g.parser)return
  const checked=await parseTemplates(g.parser,referenceInput(g,false),referenceInput(g,true))
  need(checked.abi===g.parsed.abi&&['before','after'].every(k=>same(JSON.parse(checked[k]),JSON.parse(g.parsed[k]))),
    'inconsistent reference values')
}
