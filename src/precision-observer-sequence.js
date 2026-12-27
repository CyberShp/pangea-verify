// The journal stores precursor reads as signed watch entries. Their order
// belongs to the native query. Independent protected reads follow that query.
export const preReads=g=>(g.watch??[]).filter(w=>w.prepare)
export function orderedQueries(g) {
  const preceding=[],following=[]
  for(const [index,q] of g.watch.entries()){
    const row={command:q.command,index:index+1}
    if(q.prepare)preceding.push(row)
    else following.push(row)
  }
  return [...preceding,{command:g.probe,index:0},...following]
}
export function nativeReplies(preceding,raw,applied) {
  return [...preceding.map(w=>applied?w.expectAfter??w.expectBefore:w.expectBefore),raw]
}
export const parserInput=parts=>parts.length>1?parts:parts[0]
export function referenceInput(g,applied){
  return parserInput(nativeReplies(preReads(g),applied?g.after:g.expectBefore,applied))
}
export function liveInput(g,raw,rows){
  return parserInput([...g.watch.flatMap((w,i)=>w.prepare?[rows[i]?.stdout]:[]),raw])
}

