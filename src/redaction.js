import {ipMatches,canonicalIP} from './ip-matches.js';
import {utf8ByteLength,normalizeWithMap,mapNormalizedSpan} from './utf8.js';

export const REDACTION_NOTICE='[Agent Safeguard] Sensitive IP addresses were replaced with instance-local labels. Labels are not real addresses; do not use them for connections or configuration.';
export const GENERAL_REDACTION_NOTICE='[Agent Safeguard] Sensitive values were replaced with instance-local labels (e.g. [IP_1], [SECRET_1], [DEVICE_1], [HOST_1], [DOMAIN_1]). Labels are placeholders, not real values; never write them back to files or use them for connections.';

const LABEL_CATEGORIES=['IP','SECRET','PRIVATE_KEY','DEVICE','HOST','DOMAIN','IDENTITY','CUSTOM'];
const PLACEHOLDER_RE=/\[(IP|SECRET|PRIVATE_KEY|DEVICE|HOST|DOMAIN|IDENTITY|CUSTOM)_([1-9]\d*)\]/g;

// No disk, no stable hashes, no reverse-resolution API. Entries live only in this
// engine instance and are bounded. Raw values already exist in the input buffer.
export function createRedactionLabels(limit=4096){
  const byCategory=new Map(LABEL_CATEGORIES.map(c=>[c,new Map()]));
  let total=0;
  function issue(category,canonicalKey){
    const map=byCategory.get(category);
    if(!map)throw Error('redaction.failed');
    if(!map.has(canonicalKey)){
      if(total>=limit)throw Error('redaction.capacity');
      total++;
      map.set(canonicalKey,`[${category}_${map.size+1}]`);
    }
    return map.get(canonicalKey);
  }
  return {
    get(ip){return issue('IP',canonicalIP(ip));},
    label(category,rawKey){return issue(category,String(rawKey));},
    size:()=>total,
    categorySize:cat=>byCategory.get(cat)?.size??0,
    isAllocated(token){
      const m=/^\[(IP|SECRET|PRIVATE_KEY|DEVICE|HOST|DOMAIN|IDENTITY|CUSTOM)_([1-9]\d*)\]$/.exec(token);
      if(!m)return false;
      const count=byCategory.get(m[1])?.size??0;
      return Number(m[2])<=count;
    },
    findAllocatedInText(text){
      if(total===0||!text.includes('[')||!text.includes('_'))return null;
      PLACEHOLDER_RE.lastIndex=0;
      for(const m of text.matchAll(PLACEHOLDER_RE)){
        const cat=m[1],num=Number(m[2]);
        if(num<=(byCategory.get(cat)?.size??0))return cat;
      }
      return null;
    },
  };
}

export function createIPLabels(limit=4096){
  return createRedactionLabels(limit);
}

const sourceLine=/(?:const|let|var|function|class|import|export|return|def|pub|fn|SELECT|INSERT|UPDATE|diff|@@|[+-]{3})\b/;
const sourceExpression=/=>|\b(?:curl|wget|ssh)\s|\$\(|[`;]/;
const sourceLike=new RegExp('^[ \\t]*(?:\\d{1,10}[:-][ \\t]*)?'+sourceLine.source+'|'+sourceExpression.source+'|[{}]','m');
const diagnosticWords=/\b(?:peer|local|remote|address|addr|endpoint|connect(?:ed|ion)?|listen(?:ing)?|dial|network|src|dst|server|client|from|to)\b/i;
const sourcePosition=/[ \t]*[^\s:=][^:=\r\n]*:\d{1,10}:/y;
const logValue=/(?:"(?:[^"\\\r\n]|\\[^\r\n])*"|[^\s"'=;{}`]+)/;
const logField='[ \\t]+[A-Za-z_][\\w.-]*='+logValue.source;
const logFields='(?:'+logField+')*';
const logHeader=/^(?:\d{1,10}[:-])?[ \t]*time=\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d{1,9})?(?:Z|[+-]\d\d:\d\d)[ \t]+level=(?:DEBUG|INFO|WARN|ERROR)[ \t]+msg=/;
const logAddressPrefix=new RegExp(logHeader.source+logValue.source+logFields+'[ \\t]+(?:addr|address|local|remote|peer|endpoint)=(\\[?)$');
const bareAddressEnd=new RegExp('^(?::\\d{1,5})?'+logFields+'[ \\t]*\\r?$');
const bracketAddressEnd=new RegExp('^\\](?::\\d{1,5})?'+logFields+'[ \\t]*\\r?$');
const runtimeLogLine=/^[ \t]*(?:\d{4}[/-]\d\d[/-]\d\d[ T]\d\d:\d\d:\d\d(?:\.\d{1,9})?(?:Z|[+-]\d\d:?\d\d)?[ \t]+|(?:DEBUG|INFO|WARN(?:ING)?|ERROR):[\w.-]+:)/;

// Schema v2 narrow diagnostic-only IP eligibility.
function redactableText(text,spans,structured,budget){
  const code=sourceLike.test(text);
  if(structured)return !code;
  const plainDiagnostic=!code&&diagnosticWords.test(text);
  let lineStart=0,lineEnd=-1,plainLine=false;
  for(const {start,end} of spans){
    budget();
    if(start>=lineEnd){
      lineStart=text.lastIndexOf('\n',start-1)+1;
      const nextLine=text.indexOf('\n',start);
      lineEnd=nextLine===-1?text.length:nextLine;
      sourcePosition.lastIndex=lineStart;
      const hasPos=sourcePosition.test(text);
      const line=text.slice(lineStart,lineEnd);
      const isRuntimeLog=line.length<=2048&&runtimeLogLine.test(line)&&!sourceLike.test(line)&&diagnosticWords.test(line);
      plainLine=isRuntimeLog||(!hasPos&&plainDiagnostic);
    }
    if(plainLine)continue;
    if(lineEnd-lineStart>2048)return false;
    const prefix=logAddressPrefix.exec(text.slice(lineStart,start));
    if(!prefix)return false;
    const addressEnd=prefix[1]?bracketAddressEnd:bareAddressEnd;
    if(!addressEnd.test(text.slice(end,lineEnd)))return false;
  }
  return true;
}

// JSON.parse alone silently discards duplicate keys. Refuse these before parse.
function duplicateKeys(s){
  const stack=[];let i=0;
  while(i<s.length){
    const c=s[i];
    if(c==='{'||c==='['){stack.push(c==='{'?new Set():null);i++;continue;}
    if(c==='}'||c===']'){stack.pop();i++;continue;}
    if(c==='"'){
      let end=i+1;
      for(;end<s.length;end++){if(s[end]==='\\'){end++;continue;}if(s[end]==='"')break;}
      let next=end+1;while(/\s/.test(s[next]||'x'))next++;
      if(s[next]===':'&&stack.at(-1) instanceof Set){
        const key=JSON.parse(s.slice(i,end+1));
        if(stack.at(-1).has(key))return true;
        stack.at(-1).add(key);
      }
      i=end+1;
    }else i++;
  }
  return false;
}

const malformedJson=/^\s*(?:\{|\[\s*(?:["{\[]|-?\d+(?:\.\d+)?\s*(?:,|\]|$)|(?:true|false|null)\b))/;

// Merge overlapping/duplicate spans in normalized text. Earlier start wins; on
// equal start, longer span wins so full matches (e.g. "Host.local" vs "Host",
// or full PEM/token vs sub-atom) replace cleanly as a single unit.
export function mergeRedactionSpans(spans){
  if(spans.length<=1)return spans;
  spans.sort((a,b)=>a.start-b.start||(b.end-b.start)-(a.end-a.start));
  const merged=[];
  for(const span of spans){
    if(span.end<=span.start)continue;
    const prev=merged.at(-1);
    if(!prev||span.start>=prev.end){
      merged.push(span);
    }else if(span.end>prev.end){
      // Overlapping partial span: extend to cover union so zero secret chars leak.
      prev.end=span.end;
    }
  }
  return merged;
}

// General multi-category redaction transformer (supports both v2 strict IP mode
// and v3 full-detector redaction mode).
export function transformValue(value,{collectSpans,limits,deadline,labels,strictDiagnosticIP=false}){
  let bytes=0,nodes=0,count=0;
  const seen=new Set();
  const memo=new Map();
  const budget=()=>{if(Date.now()>deadline)throw Error('inspection.timeout');};

  function text(s,depth,decode,parentKey='',isKey=false,structured=false,simExempt=false){
    budget();
    bytes+=utf8ByteLength(s);
    if(bytes>limits.maxTextBytes)throw Error('inspection.text-limit');

    const memoKey=!isKey&&!simExempt&&s.length>=128?`${decode}\0${ structured?1:0 }\0${parentKey}\0${s}`:null;
    if(memoKey&&memo.has(memoKey)){
      const cached=memo.get(memoKey);
      count+=cached.hits;
      return cached.out;
    }

    if(decode<limits.maxNestedJsonDecodes&&/^\s*[\[{"]/.test(s)){
      let parsed,valid=false;
      try{parsed=JSON.parse(s);valid=true;}catch{}
      if(valid){
        if(duplicateKeys(s))throw Error('redaction.ambiguous-json');
        const before=count;
        const result=visit(parsed,depth+1,decode+1,parentKey,isKey,true);
        const out=count===before?s:JSON.stringify(result);
        if(memoKey&&memo.size<64)memo.set(memoKey,{out,hits:count-before});
        return out;
      }
    }

    const {text:normText,segments}=normalizeWithMap(s);
    const rawSpans=collectSpans(normText,parentKey,simExempt,budget);
    if(!rawSpans.length){
      if(memoKey&&memo.size<64)memo.set(memoKey,{out:s,hits:0});
      return s;
    }
    if(isKey)throw Error('redaction.sensitive-key');
    if(rawSpans.length>10000)throw Error('redaction.match-limit');
    if(strictDiagnosticIP&&decode<limits.maxNestedJsonDecodes&&malformedJson.test(s))throw Error('redaction.unsupported');
    const spans=mergeRedactionSpans(rawSpans);
    if(!strictDiagnosticIP){
      for(const sp of spans){
        if(/(?:[{,]\s*)"[^"]*$/.test(normText.slice(0,sp.start))&&/^[^"]*"\s*:/.test(normText.slice(sp.end))){
          throw Error('redaction.sensitive-key');
        }
      }
    }
    if(strictDiagnosticIP&&!redactableText(normText,spans,structured,budget)){
      throw Error('redaction.unsupported');
    }

    const mappedSpans=[];
    for(const sp of spans){
      budget();
      const mapped=mapNormalizedSpan(segments,sp.start,sp.end);
      if(!mapped||mapped.end<=mapped.start)throw Error('redaction.unsupported');
      mappedSpans.push({...sp,rawStart:mapped.start,rawEnd:mapped.end});
    }
    const mergedRaw=[];
    mappedSpans.sort((a,b)=>a.rawStart-b.rawStart||(b.rawEnd-b.rawStart)-(a.rawEnd-a.rawStart));
    for(const sp of mappedSpans){
      const prev=mergedRaw.at(-1);
      if(!prev||sp.rawStart>=prev.rawEnd)mergedRaw.push(sp);
      else if(sp.rawEnd>prev.rawEnd)prev.rawEnd=sp.rawEnd;
    }

    let out='',at=0;
    for(const sp of mergedRaw){
      budget();
      const replacement=sp.ip?labels.get(sp.ip):labels.label(sp.category,sp.canonicalKey??normText.slice(sp.start,sp.end));
      out+=s.slice(at,sp.rawStart)+replacement;
      at=sp.rawEnd;
    }
    out+=s.slice(at);
    count+=mergedRaw.length;
    if(memoKey&&memo.size<64)memo.set(memoKey,{out,hits:mergedRaw.length});
    return out;
  }

  function visit(v,depth=0,decode=0,inheritedKey='',isKey=false,structured=false,simExempt=false){
    budget();
    if(++nodes>limits.maxNodes||depth>limits.maxDepth)throw Error('inspection.structure-limit');
    if(typeof v==='string')return text(v,depth,decode,inheritedKey,isKey,structured,simExempt);
    if(typeof v==='number'&&inheritedKey){
      const asText=String(v);
      const before=count;
      const changed=text(asText,depth,decode,inheritedKey,false,structured,false);
      return count===before?v:changed;
    }
    if(v===null||['boolean','number','undefined'].includes(typeof v))return v;
    if(typeof v!=='object'||seen.has(v))throw Error('redaction.unsupported');
    seen.add(v);
    const mime=v.mimeType||v.media_type;
    const binary=['image','audio','video','document','base64','resource_link'].includes(v.type)||
      (typeof mime==='string'&&!mime.startsWith('text/')&&mime!=='application/json')||
      v.base64!==undefined;
    if(binary&&strictDiagnosticIP)throw Error('redaction.unsupported');
    const out=Array.isArray(v)?[]:{};
    for(const [k,x] of Object.entries(v)){
      if(binary&&['data','base64','bytes','buffer'].includes(k)){
        Object.defineProperty(out,k,{value:x,enumerable:true,writable:true,configurable:true});
        continue;
      }
      text(k,depth,decode,'',true,true,false);
      const childKey=Array.isArray(v)?inheritedKey:k;
      const data=structured||!['stdout','stderr','text','result','content','context','originalFile'].includes(k);
      const isSim=!Array.isArray(v)&&typeof x==='string'&&typeof limits.simulatorCheck==='function'&&limits.simulatorCheck(v,k,x);
      Object.defineProperty(out,k,{
        value:visit(x,depth+1,decode,childKey,false,data,isSim),
        enumerable:true,
        writable:true,
        configurable:true,
      });
    }
    seen.delete(v);
    return out;
  }

  const result=visit(value);
  budget();
  return {value:result,count};
}

// Backward-compatible direct IP transformer entrypoint.
export function transformIPs(value,{matches,limits,deadline,labels}){
  return transformValue(value,{
    limits,
    deadline,
    labels,
    strictDiagnosticIP:true,
    collectSpans(normText,_parentKey,_simExempt,budget){
      const spans=[];
      for(const m of ipMatches(normText)){
        budget();
        if(matches(m.ip)){
          spans.push({start:m.start,end:m.end,ip:m.ip,category:'IP'});
          if(spans.length>10001)break;
        }
      }
      return spans;
    },
  });
}
