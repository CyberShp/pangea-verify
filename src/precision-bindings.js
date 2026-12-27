import { pathParts, dataKey, dataPart } from './precision-path.js'
import { resolveInput } from './precise-runtime.js'

// Offer possible runtime paths, never guess which one the application uses.
// Only the original script and subsequent differential checks decide that.
export function bindingOptions(topo) {
  const collections=[], values=new Map(), paths=new Set()
  let budget=8000
  const available=v=>typeof v==='string'&&v.length<=128||Number.isSafeInteger(v)
  function walk(node,path,depth,stable) {
    if(--budget<0||depth>12)return
    if(available(node)&&stable){
      if(!values.has(node))values.set(node,[])
      if(values.get(node).length<10)values.get(node).push(path)
    }
    if(!node||typeof node!=='object')return
    if(depth&&collections.length<128)collections.push([path,node])
    for(const [key,v] of Object.entries(node)) {
      if(budget<0)break
      if(Array.isArray(node)||dataKey(key))walk(v,path+dataPart(Array.isArray(node)?Number(key):key),depth+1,stable&&!Array.isArray(node))
    }
  }
  walk(topo,'topo',0,true)
  let probes=1200,bytes=0
  function propose(prefix,marker,key,expected){
    for(const by of values.get(key)||[]){
      if(by.startsWith(prefix+'.')||probes<=0||paths.size>=80||bytes>5200)continue
      const expr=prefix+'['+marker+by+']'
      probes--
      try{
        if(resolveInput(pathParts(expr),topo)===expected&&!paths.has(expr)){
          paths.add(expr)
          bytes+=expr.length
        }
      }catch{} // Ambiguous keys, invalid tokens or names are never suggested.
    }
  }
  for(const [prefix,c] of collections){
    if(probes<=0||paths.size>=80)break
    if(Array.isArray(c)){
      if(c.length>256)continue
      for(const [ix,row] of c.entries()){
        propose(prefix,'',ix,row)
        if(row&&typeof row==='object'&&!Array.isArray(row)){
          for(const [column,value] of Object.entries(row).slice(0,128))
            if(available(value))propose(prefix,column+'=',value,row)
        }
      }
    }else for(const [k,v] of Object.entries(c).slice(0,256))propose(prefix,'',k,v)
  }
  return [...paths]
}

export const contract=[
  'Reference grammar (metavariables in uppercase, choose their actual names from Python):',
  'PATH := topo(.FIELD | .NUMBER | [PATH] | [FIELD=PATH])+ . FIELD means any actual record key. No reserved column names. A field match must select EXACTLY ONE row. Dictionary and list lookups can nest. Use a JSON quoted literal for a non-identifier key, e.g. topo["column.key"]. Include every dynamic choice in the rule, even when only one choice is observed.',
  'runtimePathOptions lists possible expressions validated on the selected input by the runtime. They can include coincidences and can omit valid expressions. Never use one without checking its meaning in the source. Use the same selected record everywhere the source does. Do not invent fixed indices.',
  'Read the original entry and terminal via OpenCode tools before deciding feasibility. Tool definitions remain available across turns. If a read fails, check the actual error, use glob or grep and try the correct path.',
].join('\n')

