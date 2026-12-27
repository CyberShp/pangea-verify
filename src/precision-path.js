export const dataKey=k=>typeof k==='string'&&k.length>0&&k.length<=512&&
  !/[\x00-\x1f\x7f]/.test(k)&&!['constructor','prototype','__proto__'].includes(k)
export const dataPart=k=>typeof k==='number'||/^[A-Za-z_][\w-]*$/.test(k)&&!k.startsWith('__')?'.'+k:'['+JSON.stringify(k)+']'

// A field path is data. No evaluation of Python, JS or user-provided functions.
export function pathParts(text, aliases={}, stack=[]) {
  if (typeof text!=='string'||text.length>800||stack.length>8) throw Error('Invalid or cyclic input path')
  const s=text.replace(/^\$/,'')
  const atoms=[]
  let i=0
  const fail=()=>{throw Error('Invalid path '+s+' use topo.list[topo.index].field or topo.list[id=topo.key].field')}
  const read=()=>{
    const match=/^([A-Za-z_][\w-]*|[0-9]+)/.exec(s.slice(i))
    if (!match||['constructor','prototype'].includes(match[0])||match[0].startsWith('__')) fail()
    i+=match[0].length
    return /^\d+$/.test(match[0])?Number(match[0]):match[0]
  }
  const first=read()
  if(first==='topo'||first==='request')atoms.push(first)
  else if(Object.hasOwn(aliases,first)&&!stack.includes(first))atoms.push(...pathParts(aliases[first],aliases,[...stack,first]))
  else fail()
  while(i<s.length){
    const sep=s[i++]
    if(sep==='.'){atoms.push(read());continue}
    if(sep!=='[')fail()
    if(s[i]==='"'){
      const matched=/^"(?:[^"\\]|\\.)*"\]/.exec(s.slice(i))
      if(!matched)fail()
      const key=JSON.parse(matched[0].slice(0,-1))
      if(!dataKey(key))fail()
      atoms.push(key)
      i+=matched[0].length
      continue
    }
    const start=i
    let level=1,quoted=false
    while(level&&i<s.length){
      const c=s[i++]
      if(quoted&&c==='\\'){i++;continue}
      if(c==='"')quoted=!quoted
      if(quoted)continue
      if(c==='[')level++
      if(c===']')level--
    }
    if(level)fail()
    const body=s.slice(start,i-1)
    const lookup=/^([A-Za-z_][\w-]*)=(.+)$/.exec(body)
    const inner=v=>pathParts(v,aliases,[...stack,''])
    atoms.push(lookup?['find',lookup[1],inner(lookup[2])]:/^\d+$/.test(body)?Number(body):inner(body))
  }
  return atoms
}
