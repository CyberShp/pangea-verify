import { inspectOperation, runOperation } from '../../../src/precise-runtime.js'

// Construct test INPUTS only. A separate process captures the expected targets,
// wire commands, decisions and outputs from the original program.
export async function synthesizeVectors(plan, topo) {
  const info = inspectOperation(plan)
  const {steps} = plan
  const vectors = []
  for (const seed of [3,7]) {
    const request = Object.create(null)
    const site = Object.create(null)
    for (const key of info.inputs) {
      const [kind,name] = key.split('.')
      if (kind==='request') request[name]='Demo'+Object.keys(request).length+'0'+seed
      else site[name]=topo[name]
    }
    site.deployment = plan.deployment
    const replies = new Map()
    for (const [i,s] of steps.entries()) if (s.op==='send') replies.set(i,{value:'OK'})
    function trace(e, depth=0) {
      if (!Array.isArray(e) || depth>64) return
      const [op,a,b] = e
      if (op==='ref') return steps[a].op==='send'?{slot:replies.get(a),keys:[]}:trace(steps[a].parser,depth+1)
      if (op==='request' && e.length===2) return {request:a}
      if (!['strip','int','get','split','json'].includes(op)) return
      const src = trace(a,depth+1)
      if (!src?.slot) return src
      if (op==='split' || op==='json') {
        if (!src.slot.kind) {
          src.slot.kind=op
          src.slot.value=op==='json'?Object.create(null):[]
          src.slot.sep=b
        }
      }
      if (op==='get') src.keys.push(b)
      return src
    }
    function storage(src) {
      if (src.request) return [request,src.request]
      if (!src.keys.length) return [src.slot,'value']
      let obj=src.slot.value
      for (const key of src.keys.slice(0,-1)) {
        if (!Object.hasOwn(obj,key)) obj[key]=Object.create(null)
        obj=obj[key]
      }
      const key=src.keys.at(-1)
      if (!Object.hasOwn(obj,key)) obj[key]='X00'+seed
      return [obj,key]
    }
    function value(e) {
      if (!Array.isArray(e)) return e
      const [op,a] = e
      if (op==='topo') return e.slice(1).reduce((o,k)=>o[k],site)
      if (op==='upper'||op==='lower') {
        const v=String(value(a))
        return op==='upper'?v.toUpperCase():v.toLowerCase()
      }
      const src=trace(e)
      if (src) {
        const [obj,k]=storage(src)
        return obj[k]
      }
      if (op==='ref') return value(steps[a].parser)
      throw new Error('无法反推输入')
    }
    const assign = (e,v) => {
      const src=trace(e)
      if (!src) return
      const [obj,k]=storage(src)
      obj[k]=v
    }
    function visit(e) {
      if (!Array.isArray(e)) return
      if (e[0]==='get') value(e)
      if (e[0]==='int') {
        const src=trace(e[1])
        assign(e[1],src?.request?seed:String(seed*11))
      }
      for (const child of e.slice(1)) visit(child)
    }
    for (const s of steps) {
      visit(s.parser)
      visit(s.test)
      if (!s.test) continue
      const negate=s.test[0]==='not'
      const [op,l,r]=negate?s.test[1]:s.test
      if (op===(negate?'ne':'eq')) {
        if (trace(l)?.slot) assign(l,value(r))
        else if (trace(r)?.slot) assign(r,value(l))
      } else if (['ge','gt','lt','le'].includes(op) && trace(r)?.request) assign(r,seed)
    }
    const raw = [...replies.values()].map(({kind,value,sep})=>
      kind==='json'?JSON.stringify(value):kind==='split'?value.join(sep):String(value))
    // Deliberately damage each reply once, respecting early exit and finally.
    for (let broken=-1;broken<(seed===3?raw.length:0);broken++) {
      let cleanup = []
      const sample = {id:'auto-'+seed+'-'+(broken<0?'ok':'reply-'+(broken+1)),topo:site,request,replies:[]}
      const transport = {
        arm:async items=>{cleanup=items},
        send:async ()=>{
          const i=sample.replies.length
          const stdout=i===broken?'INVALID':raw[i]
          sample.replies.push(stdout)
          return {stdout}
        },
        cleanup:async ()=>{for (const _ of cleanup) sample.replies.push('OK')},
      }
      try {await runOperation(plan,{topo:site,request,transport})}
      catch (error) {
        if (broken<0 || !['condition','parse'].includes(error.outcome)) throw error
      }
      vectors.push(sample)
    }
  }
  return vectors
}
