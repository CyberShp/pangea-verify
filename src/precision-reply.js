// Wire records retain the distinction between an empty result, an exit status,
// a parser error and a transport that lost its response entirely.
export function validReply(r) {
  const text = x => typeof x === 'string' && x.length <= 8192
  return text(r) || Boolean(r && typeof r === 'object' && !Array.isArray(r) &&
    Object.keys(r).every(k=>['stdout','stderr','exit_code'].includes(k)) &&
    text(r.stdout) && (r.stderr===undefined || text(r.stderr)) &&
    Number.isInteger(r.exit_code) && r.exit_code>=0 && r.exit_code<=255)
}
export function wire(r) {
  if(!validReply(r))throw Object.assign(Error('Missing or invalid wire reply'),{outcome:'transport'})
  return typeof r==='string'?{stdout:r,stderr:'',exit_code:0}:{stderr:'',...r}
}
export const replaceBody=(r,stdout)=>typeof r==='string'?stdout:{...r,stdout}
export function receive(record,options,undo,release) {
  const reply=wire(record)
  if(reply.exit_code!==0){
    if(undo?.skipOnExit?.includes(reply.exit_code)){
      release()
      reply.cleanup_skipped=true
    }
    if(!options?.raw)throw Object.assign(Error('Nonzero device exit'),{outcome:'transport'})
  }
  return reply
}
