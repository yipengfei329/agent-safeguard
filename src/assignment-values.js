import {placeholder,readQuoted,readSourceQuoted,sourceQuotedBounds} from './value-syntax.js';
import {typeFieldOffsets} from './type-context.js';
// Every field-based rule uses this extractor. Policies receive only values
// admitted by the same syntax checks; no identity-specific arbitrary-text path.
const fields='(?:[A-Za-z_$][\\w$-]*)';
const types='(?:(?:Swift\\.)?(?:Bool|String|Int|Int32|Int64|UInt|UInt32|UInt64|Double|Float)|(?:Foundation\\.)?Data|boolean|string|number|bool|str|bytes)';
const field = new RegExp('(?<![\\w$.-])(?:--)?(?:(?:[A-Za-z_$][\\w$]*\\.)*(?:'+fields+')|(["\\\'])'+fields+'\\1)(?![\\w$.-])[ \\t]*\\??[ \\t]*(:=|:|=(?!=|>))', 'gi');
export function assignmentMatchers(names=fields,marker=null) {
  return {field:new RegExp(field.source.replaceAll(fields,names),'gi'),key:new RegExp('^'+names+'$','i'),marker};
}
const nullValue = /^(?:true|false|null|nil|undefined|None|True|False)(?=$|[\s,;})])/;
const typePrefix = new RegExp('^'+types+'(?:\\?|\\[\\])?(?:[ \\t]*\\|[ \\t]*null)?(?=[ \\t]*(?:[=;,})\\r\\n]|$))', 'i');
const codeRHS = /^(?:[A-Za-z_$][\w$]*(?:[?.][A-Za-z_$][\w$]*)*(?:\([^\r\n]*|(?:\[[^\r\n]*))?|[A-Za-z_$][\w$]*[ \t]*(?:===?|!==?|&&|\|\||\?)[^\r\n]*)/;
const expressionStart=/^(?:(?:await|try|new|yield|lambda|async|return|throw)[ \t]+\S|[A-Za-z_$][\w$]*(?:[?.][A-Za-z_$][\w$]*)*\s*[([])/;
const memberReference=/^[A-Za-z_$][\w$]*(?:\??\.[A-Za-z_$][\w$]*)+(?=$|[\s,;})])/;
const dynamicTail=/^[ \t]*(?:[+?]|\?\.|\.(?:[A-Za-z_]\w*)\s*\(|(?:if|and|or)\b)/;
const interpolation=/\$\{|\{\{|\\\(/;

function literalArgument(rhs, rhsOffset, isValue, onSpan) {
  // Transparent value containers only; getSecret("ENV_NAME") is not a secret.
  let offset=rhsOffset;
  for(let depth=0;depth<4;depth++){
    const m=rhs.match(/^(?:Data\([ \t]*base64Encoded[ \t]*:|Buffer\.from\(|(?:(?:[A-Za-z_]\w*\.)*string|\.string|\.some|String::from|String|bytes|Some|Ok|SecretString::new|Secret::new|Cow::Borrowed|Arc::new)\()[ \t]*/);
    if(!m)return false;
    rhs=rhs.slice(m[0].length);
    offset+=m[0].length;
    const value=readSourceQuoted(rhs);
    if(value!==null){
      const ok=isValue(value.value);
      if(ok&&onSpan){
        const b=sourceQuotedBounds(rhs,value);
        onSpan({start:offset+b.innerStart,end:offset+b.innerEnd,value:value.value});
      }
      return ok;
    }
  }
  return false;
}

// Positive recognition of a complete unquoted configuration/log scalar. Do not
// slice a token out of an arbitrary expression and measure its punctuation as
// entropy. Quoted strings, structured fields and explicit formats have their
// own paths, so unknown syntax can safely abstain here without skipping later
// fields in the same result. Restricted alphabet intentionally trades coverage
// of exotic unquoted passwords for fewer false positives.
function bareScalarValue(rhs){
  const match=rhs.match(/^((?=[A-Za-z0-9_#]|\$\{|\{\{)(?:[A-Za-z0-9_+/.!@#%=-]|\$\{[A-Za-z_][\w.:-]*\}|\{\{[ \t]*[\w.]+[ \t]*\}\})+)(?=$|[\s,;}])/);
  if(!match)return null;
  const tail=rhs.slice(match[0].length);
  if(!/^[ \t]+\*\//.test(tail)&&/^[ \t]+(?:[?!&|+*/=<>.\[(]|->|(?:as|instanceof|if|else|and|or|is|in|not)\b)/.test(tail))return null;
  return match[1];
}

// Bounded recognition of type annotations, including Rust generics, lifetimes,
// references and qualified types. Only skip the annotation, never an initializer
// or adjacent field; this is not a whole-file exemption.
const typeRun=/[\w$ \t&*?|.]+/y;
function annotationEnd(rhs, allowString=false){
  if(!/^(?:[A-Za-z_$&]|\[|\()/.test(rhs)&&!(allowString&&/^["'`]/.test(rhs)))return null;
  const stack=[];let i=0;
  for(;i<rhs.length&&i<512;i++){
    typeRun.lastIndex=i;const run=typeRun.exec(rhs);
    if(run){i+=run[0].length-1;continue;}
    const c=rhs[i];
    const lifetime=c==="'"&&/^'[A-Za-z_]\w*(?=[\s,>+])/.test(rhs.slice(i));
    if(allowString&&!lifetime&&/["'`]/.test(c)){
      const quoted=readQuoted(rhs.slice(i));if(!quoted?.complete)return null;
      i+=quoted.length-1;continue;
    }
    if(!stack.length&&/[=,;})\r\n]/.test(c))break;
    if('(<['.includes(c))stack.push(c);
    else if(')>]'.includes(c)){if(stack.pop()!=={')':'(',']':'[','>':'<'}[c])return null;}
    else if(c===':'&&rhs[i+1]===':')i++;
    else if(c==="'"){const lifetime=rhs.slice(i).match(/^'[A-Za-z_]\w*(?![\w'])/);if(!lifetime)return null;i+=lifetime[0].length-1;}
    else if(!/[\s,;]/.test(c))return null;
  }
  if(stack.length||i>=512||!/[A-Za-z_]/.test(rhs.slice(0,i)))return null;
  return i;
}


const unifiedFields='(?:serial number|hardware +uuid|device +id|[A-Za-z_$][\\w$-]*)';
const unifiedFieldMatcher=new RegExp(field.source.replaceAll(fields,unifiedFields),'gi');
const unifiedMarker=/password|passwd|token|secret|authorization|key|serial|udid|hardware|device|hostname|computername|localhostname/i;

export function unifiedBuiltinFieldScan(text,key,entries,budget=()=>{},syntax){
  const results=new Map();
  if(!entries.length)return results;
  for(const entry of entries){
    if(entry.keyRe.test(key)){
      const role=entry.classify(key);
      if(role&&entry.accept(text,role,budget)){
        results.set(entry.id,{
          reason:'structured-value',
          match:syntax?.recordLocation?{offset:0,field:role}:null,
        });
      }
    }
  }
  if(results.size===entries.length||!unifiedMarker.test(text))return results;
  unifiedFieldMatcher.lastIndex=0;
  if(!unifiedFieldMatcher.test(text))return results;
  const typeFields=typeFieldOffsets(text,budget,syntax);
  const fieldKinds=new Map(),prefixContexts=new Map(),negativeValues=new Map();
  const negativeCandidates=new Set();let cacheMisses=0,cacheEnabled=true;

  function evalCandidate(m,rawStart,rhsOffset,prefix,getBefore,rawRHS,alreadyTrimmed,entry,fieldName){
    if(/\bcase[ \t]+$/.test(prefix))return null;
    const valuePresent=val=>{
      let cache=negativeValues.get(entry.id+':'+fieldName);
      if(!cache){cache=new Set();negativeValues.set(entry.id+':'+fieldName,cache);}
      if(val.length<=256&&cache.has(val))return false;
      const ok=entry.accept(val,fieldName,budget);
      if(!ok&&val.length<=256&&cache.size<128)cache.add(val);
      return ok;
    };
    const literalPresent=val=>(entry.allowDynamic!==false||!interpolation.test(val))?valuePresent(val):false;
    const checkQuoted=r=>{
      const quoted=readSourceQuoted(r);
      if(quoted!==null){
        const rest=r.slice(quoted.length);
        if(/^(?:Bearer|Basic) $/.test(quoted.value)&&/^[ \t]*\+[ \t]*[A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*)*[ \t]*(?:;|$)/.test(rest))return null;
        if(/^(?:Bearer|Basic) \$\{[A-Za-z_$][\w$.]*\}$/.test(quoted.value))return null;
        let combined=quoted.value,tail=rest;
        for(let i=0;i<8;i++){
          const join=tail.match(/^[ \t]*\+[ \t]*(?=["'`])/);if(!join)break;
          const afterJoin=tail.slice(join[0].length);
          const part=readQuoted(afterJoin);if(part===null)break;
          combined+=part.value;tail=afterJoin.slice(part.length);
        }
        if(entry.allowDynamic===false&&dynamicTail.test(tail))return null;
        if(literalPresent(combined)||(/^(?:Bearer|Basic) /.test(combined)&&literalPresent(combined.replace(/^(?:Bearer|Basic) /,''))))return 'literal-value';
        return null;
      }
      return undefined;
    };
    let rhs=rawRHS;
    if(!alreadyTrimmed){
      let leadWS=0;
      while(leadWS<rawRHS.length&&(rawRHS.charCodeAt(leadWS)===32||rawRHS.charCodeAt(leadWS)===9))leadWS++;
      if(leadWS){rhs=rawRHS.slice(leadWS);rhsOffset+=leadWS;}
    }
    if(/^\r?\n/.test(rhs)){
      const next=rhs.match(/^\r?\n([ \t]*)([^\r\n]*)/);
      if(!next||(!next[1]&&!/^["'`]/.test(next[2])))return null;
      rhs=rhs.replace(/^\r?\n[ \t]*/,'');
      if(/^(?:[^\s:]+[\/\\][^\s:]*|[^\s:]+\.[A-Za-z]+):\d+[:\-]/.test(rhs))return null;
    }
    if(!rhs||/^[\r\n;,}]/.test(rhs))return null;
    if(m[2]==='='&&!m[1]&&/\S=$/.test(m[0])&&/^\s/.test(text[rawStart]||'')&&/^[A-Za-z_][\w]*=(?!=)/.test(rhs))return null;
    if(m[2]===':'&&/^[|>][+-]?[ \t]*(?:\r?\n|$)/.test(rhs)){
      const block=rhs.match(/^([|>][+-]?[ \t]*\r?\n)((?:[ \t]+[^\r\n]*(?:\r?\n|$))+)/);
      if(block&&valuePresent(block[2]))return 'block-scalar';
      return null;
    }
    if(m[2]==='='&&/^["'`rRuUbB]/.test(rhs)){
      const qr=checkQuoted(rhs);
      if(qr!==undefined)return qr||null;
    }
    if(m[2]==='='&&/^[ \t]*(?:const|let|var|val)[ \t]+$/.test(prefix)&&memberReference.test(rhs))return null;
    if(expressionStart.test(rhs)){
      if(literalArgument(rhs,rhsOffset,literalPresent,null))return 'encoded-literal';
      return null;
    }
    let context=prefixContexts.get(prefix);
    if(!context){
      const inComment=/\/\/[^\r\n]*$|\/\*[^\r\n]*$|(?:^|[ \t])#[^\r\n]*$|^[ \t]*\*/.test(prefix);
      const explicitType=/\b(?:var|let|const|val)[ \t]+$/.test(prefix)||/\b(?:fn|function|func|def)\b[^\r\n]*\([^)]*$/.test(prefix);
      context={inComment,explicitType,code:explicitType||/(?:\{|,)[ \t]*$/.test(prefix)||
        /\b(?:pub(?:\([^()\r\n]*\))?|public|private|protected|readonly|static)[ \t]+$/.test(prefix)||
        /\.(?:go|swift|[cm]?[jt]sx?|py|rs):\d+:/.test(prefix)};
      if(prefixContexts.size<128)prefixContexts.set(prefix,context);
    }
    const {inComment,explicitType}=context;
    const indentedAssignment=m[2]==='='&&/^[+-]?[ \t]+$/.test(prefix);
    const spacedAssignment=m[2]==='='&&/[ \t]=$/.test(m[0])&&/^[ \t]/.test(text[rawStart]||'');
    const isCode=!inComment&&(context.code||indentedAssignment||m[2]===':='||
      /\./.test(m[0].split(/[:=]/,1)[0])||
      /\b(?:struct|interface|class|enum|trait)\b[^{}]{0,120}\{[^{}]*$/.test(getBefore()));
    if(isCode&&/^[A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*)*[ \t]*(?:[,;}]|$|===?|!==?)/.test(rhs))return null;
    const end=m[2]===':'&&!m[1]&&isCode?annotationEnd(rhs,explicitType):null;
    if(end!==null){
      const rest=rhs.slice(end).trimStart();
      if(!/^=(?!=|>)/.test(rest))return null;
      rhs=rest.slice(1).trimStart();
    }
    const annotation=rhs.match(typePrefix);
    if(m[2]===':'&&annotation&&(isCode||/^[ \t]*;/.test(rhs.slice(annotation[0].length)))){
      const rest=rhs.slice(annotation[0].length).trimStart();
      if(!/^=(?!=|>)/.test(rest))return null;
      rhs=rest.slice(1).trimStart();
    }
    if((isCode||m[2]===':')&&/^(?:#|\/\/)/.test(rhs))return null;
    const qr=checkQuoted(rhs);
    if(qr!==undefined)return qr||null;
    const newline=rhs.indexOf('\n');
    let firstLine=newline<0?rhs:rhs.slice(0,newline);
    if(firstLine.endsWith('\r'))firstLine=firstLine.slice(0,-1);
    if(nullValue.test(firstLine)||/^(?:String|Bool|string|boolean|number|bool|str|bytes)(?=$|[\s,;})])/.test(firstLine))return null;
    if(/^[\[{]/.test(firstLine))return null;
    if(/^(?:\$\{[A-Za-z_][\w.:-]*\}|\$[A-Za-z_][\w]*|\{\{[ \t]*[\w.]+[ \t]*\}\})(?=$|[\s,;}])/.test(firstLine))return null;
    const val=firstLine.match(/^[^\s,;}]+/)?.[0]??'';
    if(placeholder(val))return null;
    if(/^(?:Bearer|Basic)[ \t]+/i.test(firstLine)){
      const remainder=firstLine.replace(/^(?:Bearer|Basic)[ \t]+/i,'').trim();
      if(placeholder(remainder))return null;
      const auth=remainder.split(/[\s,;}"'`]/,1)[0];
      if(valuePresent(auth))return 'authorization-value';
      return null;
    }
    const expression=/^[A-Za-z_$][\w$]*[ \t]*(?:===?|!==?|&&|\|\|)/.test(firstLine);
    if(literalArgument(firstLine,rhsOffset,literalPresent,null))return 'encoded-literal';
    if(expressionStart.test(rhs)||(!inComment&&(isCode||spacedAssignment)&&memberReference.test(firstLine)))return null;
    if((isCode||expression)&&codeRHS.test(firstLine))return null;
    const concrete=bareScalarValue(firstLine);
    if(concrete!==null&&valuePresent(concrete))return 'unquoted-value';
    return null;
  }

  unifiedFieldMatcher.lastIndex=0;
  let m;
  while((m=unifiedFieldMatcher.exec(text))!==null){
    budget();
    if(m[2]===':'&&typeFields.has(m.index))continue;
    let info=fieldKinds.get(m[0]);
    if(info===undefined){
      const name=m[0].slice(0,m[0].lastIndexOf(m[2])).trim();
      info=null;
      for(let idx=0;idx<entries.length;idx++){
        const role=entries[idx].classifyToken(name);
        if(role){info={entry:entries[idx],role};break;}
      }
      if(m[0].length<=256&&fieldKinds.size<256)fieldKinds.set(m[0],info);
    }
    if(!info||results.has(info.entry.id))continue;
    const start=m.index+m[0].length;
    if(cacheEnabled&&m[0].length<=256){
      const before=text.slice(Math.max(0,m.index-256),m.index);
      const rawRHS=text.slice(start,start+1024);
      const cacheKey=m[0].length+':'+m[0]+before.length+':'+before+rawRHS;
      if(negativeCandidates.has(cacheKey))continue;
      const prefix=before.slice(before.lastIndexOf('\n')+1);
      const reason=evalCandidate(m,start,start,prefix,()=>before,rawRHS,false,info.entry,info.role);
      if(reason){
        results.set(info.entry.id,{
          reason,
          match:syntax?.recordLocation?{offset:m.index,field:info.role}:null,
        });
        if(results.size===entries.length)break;
        continue;
      }
      if(negativeCandidates.size<128)negativeCandidates.add(cacheKey);
      else if(++cacheMisses>=128)cacheEnabled=false;
      continue;
    }
    const lineStart=Math.max(m.index-256,text.lastIndexOf('\n',m.index-1)+1);
    const prefix=text.slice(lineStart,m.index);
    let p=start;
    while(p<text.length&&(text.charCodeAt(p)===32||text.charCodeAt(p)===9))p++;
    let rhsSlice,rhsStart=p,trimmed=true;
    if(p<text.length){
      const ch=text.charCodeAt(p);
      if(ch!==10&&ch!==13&&ch!==124&&ch!==62&&ch!==96){
        const nl=text.indexOf('\n',p);
        const endPos=nl<0?Math.min(text.length,p+1024):Math.min(nl,p+1024);
        if(ch!==34&&ch!==39&&ch!==114&&ch!==82){
          rhsSlice=text.slice(p,endPos);
        }else{
          const line=text.slice(p,endPos);
          if((ch===34||ch===39)&&line.length>=2&&!line.startsWith('"""')&&!line.startsWith("'''")){
            const closeIdx=line.indexOf(ch===34?'"':"'",1);
            if(closeIdx>0&&line.indexOf('\\',1)===-1&&!/^[ \t]*\+/.test(line.slice(closeIdx+1))){
              rhsSlice=line;
            }
          }
        }
      }
    }
    if(rhsSlice===undefined){
      rhsSlice=text.slice(start,start+1024);
      rhsStart=start;
      trimmed=false;
    }
    let lazyBefore;
    const getBefore=()=>(lazyBefore??=text.slice(Math.max(0,m.index-256),m.index));
    const reason=evalCandidate(m,start,rhsStart,prefix,getBefore,rhsSlice,trimmed,info.entry,info.role);
    if(reason){
      results.set(info.entry.id,{
        reason,
        match:syntax?.recordLocation?{offset:m.index,field:info.role}:null,
      });
      if(results.size===entries.length)break;
    }
  }
  return results;
}

export function assignmentReason(text,key,policy,budget=()=>{},syntax) {
  const {field:fieldMatcher,key:keyMatcher,marker}=policy.matchers;
  const collect=syntax?.collectSpans===true;
  const excluded=syntax?.excluded||policy.excluded||null;
  let fieldName=keyMatcher.test(key)?policy.classify(key):null;
  const negativeValues=new Map();
  const fieldKinds=new Map(),prefixContexts=new Map();
  let candidateSpan=null;
  const isExcluded=value=>{
    if(!excluded)return false;
    const trimmed=value.trim();
    return excluded.exact.has(trimmed)||excluded.lower.has(trimmed.toLowerCase());
  };
  const valuePresent=value=>{
    if(isExcluded(value))return false;
    let cache=negativeValues.get(fieldName);
    if(!cache){cache=new Set();negativeValues.set(fieldName,cache);}
    if(value.length<=256&&cache.has(value))return false;
    const result=policy.accept(value,fieldName,budget);
    if(!result&&value.length<=256&&cache.size<128)cache.add(value);
    return result;
  };
  const literalPresent=value=>(policy.allowDynamic!==false||!interpolation.test(value))?valuePresent(value):false;
  function quotedReason(rhs,rhsOffset) {
    const quoted=readSourceQuoted(rhs);
    if (quoted!==null) {
      const rest=rhs.slice(quoted.length);
      if (/^(?:Bearer|Basic) $/.test(quoted.value) && /^[ \t]*\+[ \t]*[A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*)*[ \t]*(?:;|$)/.test(rest)) return null;
      if (/^(?:Bearer|Basic) \$\{[A-Za-z_$][\w$.]*\}$/.test(quoted.value)) return null;
      let combined=quoted.value,tail=rest,parts=1,consumed=quoted.length,lastPart=quoted,lastText=rhs;
      for(let i=0;i<8;i++){
        const join=tail.match(/^[ \t]*\+[ \t]*(?=["'`])/);if(!join)break;
        const afterJoin=tail.slice(join[0].length);
        const part=readQuoted(afterJoin);if(part===null)break;
        combined+=part.value;
        consumed+=join[0].length+part.length;
        tail=afterJoin.slice(part.length);
        parts++;
        lastPart=part;
        lastText=afterJoin;
      }
      if(policy.allowDynamic===false&&dynamicTail.test(tail))return null;
      if(!collect){
        if(literalPresent(combined)||(/^(?:Bearer|Basic) /.test(combined)&&literalPresent(combined.replace(/^(?:Bearer|Basic) /,''))))return 'literal-value';
        return null;
      }
      const directHit=literalPresent(combined);
      const bearerPrefix=!directHit&&/^(?:Bearer|Basic) /.test(combined)?combined.match(/^(?:Bearer|Basic) /)[0]:null;
      const bearerHit=bearerPrefix?literalPresent(combined.slice(bearerPrefix.length)):false;
      if(directHit||bearerHit){
        const firstB=sourceQuotedBounds(rhs,quoted);
        const lastB=sourceQuotedBounds(lastText,lastPart);
        let spanStart,spanEnd;
        if(parts===1){
          spanStart=rhsOffset+firstB.innerStart;
          spanEnd=rhsOffset+firstB.innerEnd;
          const rawInner=rhs.slice(firstB.innerStart,firstB.innerEnd);
          const rawBearer=/^(?:Bearer|Basic) /.exec(rawInner);
          if(rawBearer&&(bearerHit||literalPresent(combined.slice(rawBearer[0].length)))){
            spanStart+=rawBearer[0].length;
          }
        }else if(firstB.delimiter===lastB.delimiter&&lastPart.complete&&(firstB.delimiter==='"'||firstB.delimiter==="'"||firstB.delimiter==='`')){
          spanStart=rhsOffset+firstB.innerStart;
          spanEnd=rhsOffset+consumed-lastB.closeLength;
        }else{
          spanStart=rhsOffset;
          spanEnd=rhsOffset+consumed;
        }
        const cleanVal=(bearerHit?combined.slice(bearerPrefix.length):combined).trim();
        candidateSpan={start:spanStart,end:spanEnd,value:cleanVal};
        return 'literal-value';
      }
      return null;
    }
    return undefined;
  }
  function candidateReason(m,rawStart,rhsOffset,prefix,getBefore,rawRHS,alreadyTrimmed=false) {
    candidateSpan=null;
    // A quoted switch label is not a field. Exact boundaries already exclude ask-secret.
    if (/\bcase[ \t]+$/.test(prefix)) return null;
    let rhs=rawRHS;
    if(!alreadyTrimmed){
      let leadWS=0;
      while(leadWS<rawRHS.length&&(rawRHS.charCodeAt(leadWS)===32||rawRHS.charCodeAt(leadWS)===9))leadWS++;
      if(leadWS){rhs=rawRHS.slice(leadWS);rhsOffset+=leadWS;}
    }
    if (/^\r?\n/.test(rhs)) {
      // Multiline assignments/YAML values require an indented or explicitly quoted
      // next line. Never join a grep filename/line-number prefix into a value.
      const next=rhs.match(/^\r?\n([ \t]*)([^\r\n]*)/);
      if (!next || (!next[1] && !/^["'`]/.test(next[2]))) return null;
      const nlMatch=rhs.match(/^\r?\n[ \t]*/)[0];
      rhs=rhs.slice(nlMatch.length);
      rhsOffset+=nlMatch.length;
      if (/^(?:[^\s:]+[\/\\][^\s:]*|[^\s:]+\.[A-Za-z]+):\d+[:\-]/.test(rhs)) return null;
    }
    if (!rhs || /^[\r\n;,}]/.test(rhs)) return null;
    // In shell/config assignments, whitespace followed by NAME= starts a new
    // field, not the previous field's value. Do not consume that next match.
    // Quotes retain their literal meaning: PASSWORD="NAME=value" is a value.
    if(m[2]==='='&&!m[1]&&/\S=$/.test(m[0])&&/^\s/.test(input[rawStart]||'')&&/^[A-Za-z_][\w]*=(?!=)/.test(rhs))return null;
    if (m[2]===':' && /^[|>][+-]?[ \t]*(?:\r?\n|$)/.test(rhs)) {
      const block=rhs.match(/^([|>][+-]?[ \t]*\r?\n)((?:[ \t]+[^\r\n]*(?:\r?\n|$))+)/);
      if (block && valuePresent(block[2])) {
        if(collect){
          const indentLen=block[2].match(/^[ \t]*/)?.[0].length??0;
          const trailNL=block[2].match(/\r?\n$/)?.[0].length??0;
          candidateSpan={
            start:rhsOffset+block[1].length+indentLen,
            end:rhsOffset+block[0].length-trailNL,
            value:block[2].trim(),
          };
        }
        return 'block-scalar';
      }
      return null;
    }
    // Explicit assignment plus a literal cannot be a type annotation. Evaluate
    // its complete value/concatenation before constructing code-prefix context.
    // The same parser handles the slower annotated/colon path below.
    if(m[2]==='='&&/^["'`rRuUbB]/.test(rhs)){
      const result=quotedReason(rhs,rhsOffset);
      if(result!==undefined){if(result)return result;return null;}
    }
    // An explicit declaration assigning a member reference contains no literal
    // value. Restrict this shortcut to a clean declaration prefix so dotted
    // hostnames in configuration and comments still reach the value policy.
    if(m[2]==='='&&/^[ \t]*(?:const|let|var|val)[ \t]+$/.test(prefix)&&memberReference.test(rhs))return null;
    // A call / await / constructor expression is explicit even in an isolated
    // Python line with no declaration keyword. Only transparent literal
    // containers can provide a value; nested fields are matched separately.
    if(expressionStart.test(rhs)){
      if(literalArgument(rhs,rhsOffset,literalPresent,collect?sp=>{candidateSpan=sp;}:null))return 'encoded-literal';
      return null;
    }
    // Memoize only prefix syntax, never a value or an allow/block decision.
    // Qualified names and multiline struct context still use this occurrence.
    let context=prefixContexts.get(prefix);
    if(!context){
      const inComment=/\/\/[^\r\n]*$|\/\*[^\r\n]*$|(?:^|[ \t])#[^\r\n]*$|^[ \t]*\*/.test(prefix);
      const explicitType=/\b(?:var|let|const|val)[ \t]+$/.test(prefix)||/\b(?:fn|function|func|def)\b[^\r\n]*\([^)]*$/.test(prefix);
      context={inComment,explicitType,code:explicitType||/(?:\{|,)[ \t]*$/.test(prefix)||
        /\b(?:pub(?:\([^()\r\n]*\))?|public|private|protected|readonly|static)[ \t]+$/.test(prefix)||
        /\.(?:go|swift|[cm]?[jt]sx?|py|rs):\d+:/.test(prefix)};
      if(prefixContexts.size<128)prefixContexts.set(prefix,context);
    }
    const {inComment,explicitType}=context;
    const indentedAssignment=m[2]==='='&&/^[+-]?[ \t]+$/.test(prefix);
    const spacedAssignment=m[2]==='='&&/[ \t]=$/.test(m[0])&&/^[ \t]/.test(input[rawStart]||'');
    const isCode=!inComment&&(context.code || indentedAssignment || m[2]===':=' ||
      /\./.test(m[0].split(/[:=]/,1)[0]) ||
      /\b(?:struct|interface|class|enum|trait)\b[^{}]{0,120}\{[^{}]*$/.test(getBefore()));
    // Common generated-code members need no quoted-value/type parsing. This
    // excludes calls, string initializers and typed assignments with a single =.
    if (isCode && /^[A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*)*[ \t]*(?:[,;}]|$|===?|!==?)/.test(rhs)) return null;
    const end=m[2]===':'&&!m[1]&&isCode?annotationEnd(rhs,explicitType):null;
    if(end!==null){
      const afterType=rhs.slice(end);
      const ws1=afterType.length-afterType.trimStart().length;
      const rest=afterType.slice(ws1);
      if(!/^=(?!=|>)/.test(rest))return null;
      const afterEq=rest.slice(1);
      const ws2=afterEq.length-afterEq.trimStart().length;
      rhs=afterEq.slice(ws2);
      rhsOffset+=end+ws1+1+ws2;
    }
    const annotation=rhs.match(typePrefix);
    if (m[2]===':' && annotation && (isCode || /^[ \t]*;/.test(rhs.slice(annotation[0].length)))) {
      const afterType=rhs.slice(annotation[0].length);
      const ws1=afterType.length-afterType.trimStart().length;
      const rest=afterType.slice(ws1);
      if (!/^=(?!=|>)/.test(rest)) return null;
      const afterEq=rest.slice(1);
      const ws2=afterEq.length-afterEq.trimStart().length;
      rhs=afterEq.slice(ws2);
      rhsOffset+=annotation[0].length+ws1+1+ws2;
    }
    if ((isCode || m[2]===':') && /^(?:#|\/\/)/.test(rhs)) return null;
    const quotedResult=quotedReason(rhs,rhsOffset);
    if(quotedResult!==undefined){if(quotedResult)return quotedResult;return null;}
    const newline=rhs.indexOf('\n');
    let firstLine=newline<0?rhs:rhs.slice(0,newline);
    if(firstLine.endsWith('\r'))firstLine=firstLine.slice(0,-1);
    if (nullValue.test(firstLine)||/^(?:String|Bool|string|boolean|number|bool|str|bytes)(?=$|[\s,;})])/.test(firstLine)) return null;
    // An object is not an opaque value. Nested credential fields are matched
    // independently, and JSON/structured values are traversed by the core.
    if (/^[\[{]/.test(firstLine)) return null;
    if (/^(?:\$\{[A-Za-z_][\w.:-]*\}|\$[A-Za-z_][\w]*|\{\{[ \t]*[\w.]+[ \t]*\}\})(?=$|[\s,;}])/.test(firstLine)) return null;
    const value=firstLine.match(/^[^\s,;}]+/)?.[0] ?? '';
    if (placeholder(value)) return null;
    if (/^(?:Bearer|Basic)[ \t]+/i.test(firstLine)) {
      const prefixMatch=firstLine.match(/^(?:Bearer|Basic)[ \t]+/i)[0];
      const afterPrefix=firstLine.slice(prefixMatch.length);
      const trimLead=afterPrefix.length-afterPrefix.trimStart().length;
      const remainder=afterPrefix.trim();
      if(placeholder(remainder))return null;
      const auth=remainder.split(/[\s,;}"'`]/,1)[0];
      if (valuePresent(auth)) {
        if(collect){
          const authStart=rhsOffset+prefixMatch.length+trimLead;
          candidateSpan={start:authStart,end:authStart+auth.length,value:auth};
        }
        return 'authorization-value';
      }
      return null;
    }
    // Recognize an expression, not an unquoted arbitrary value in an env/log file.
    // Dotted references, calls and comparisons are unambiguous enough on their own.
    const expression=/^[A-Za-z_$][\w$]*[ \t]*(?:===?|!==?|&&|\|\|)/.test(firstLine);
    if (literalArgument(firstLine,rhsOffset,literalPresent,collect?sp=>{candidateSpan=sp;}:null)) return 'encoded-literal';
    if(expressionStart.test(rhs)||!inComment&&(isCode||spacedAssignment)&&memberReference.test(firstLine))return null;
    if ((isCode || expression) && codeRHS.test(firstLine)) return null;
    const concrete=bareScalarValue(firstLine);
    if (concrete!==null&&valuePresent(concrete)) {
      if(collect)candidateSpan={start:rhsOffset,end:rhsOffset+concrete.length,value:concrete};
      return 'unquoted-value';
    }
    return null;
  }
  // Structured strings are actual data. Do not reinterpret them as source code.
  if(fieldName&&valuePresent(text)){
    if(syntax?.recordLocation)syntax.match={offset:0,field:fieldName};
    if(collect){
      let s=0,e=text.length;
      while(s<e&&/\s/.test(text[s]))s++;
      while(e>s&&/\s/.test(text[e-1]))e--;
      syntax.spans.push({start:s,end:e>s?e:text.length,field:fieldName,reason:'structured-value',value:text.trim()});
    }
    return 'structured-value';
  }
  if(marker&&!marker.test(text))return null;
  // Interpret annotations at the field itself. Rewriting every declaration
  // first duplicated a full scan and changed offsets in large source output.
  const input=text;
  const negativeCandidates=new Set();let cacheMisses=0,cacheEnabled=!collect;
  fieldMatcher.lastIndex=0;
  if(!fieldMatcher.test(input))return null;
  const typeFields=typeFieldOffsets(input,budget,syntax);
  fieldMatcher.lastIndex=0;
  let firstReason=null;
  let m;
  while ((m = fieldMatcher.exec(input)) !== null) {
    budget();
    if(m[2]===':'&&typeFields.has(m.index))continue;
    let field=null;
    if(fieldKinds.has(m[0]))field=fieldKinds.get(m[0]);
    else{
      const name=m[0].slice(0,m[0].lastIndexOf(m[2])).trim();
      field=policy.classify(name);
      if(m[0].length<=256&&fieldKinds.size<128)fieldKinds.set(m[0],field);
    }
    if(!field)continue;
    fieldName=field;
    const start=m.index+m[0].length;
    if(cacheEnabled&&m[0].length<=256){
      const before=input.slice(Math.max(0,m.index-256),m.index);
      const rawRHS=input.slice(start,start+1024);
      const cacheKey=m[0].length+':'+m[0]+before.length+':'+before+rawRHS;
      if(negativeCandidates.has(cacheKey))continue;
      const prefix=before.slice(before.lastIndexOf('\n')+1);
      const result=candidateReason(m,start,start,prefix,()=>before,rawRHS,false);
      if(result){
        if(!firstReason){
          firstReason=result;
          if(syntax?.recordLocation)syntax.match={offset:m.index,field:fieldName};
        }
        if(!collect)return result;
        if(candidateSpan&&candidateSpan.end>candidateSpan.start){
          syntax.spans.push({...candidateSpan,field:fieldName,reason:result});
        }
        continue;
      }
      if(negativeCandidates.size<128)negativeCandidates.add(cacheKey);
      else if(++cacheMisses>=128)cacheEnabled=false;
      continue;
    }
    // Zero-waste slice path when repeating-candidate cache is full/disabled or collecting spans:
    // slice only the current line prefix and single-line RHS whenever the line cannot span multiple lines.
    const lineStart=Math.max(m.index-256,input.lastIndexOf('\n',m.index-1)+1);
    const prefix=input.slice(lineStart,m.index);
    let p=start;
    while(p<input.length&&(input.charCodeAt(p)===32||input.charCodeAt(p)===9))p++;
    let rhsSlice,rhsStart=p,trimmed=true;
    if(!collect&&p<input.length){
      const ch=input.charCodeAt(p);
      // Plain single-line identifier/call/number/simple-quote line that ends with ; , } before \n
      if(ch!==10&&ch!==13&&ch!==124&&ch!==62&&ch!==96){
        const nl=input.indexOf('\n',p);
        const endPos=nl<0?Math.min(input.length,p+1024):Math.min(nl,p+1024);
        if(ch!==34&&ch!==39&&ch!==114&&ch!==82){
          rhsSlice=input.slice(p,endPos);
        }else{
          // Quoted literal: single-line slice is exact if closed on this line with no trailing '+'
          const line=input.slice(p,endPos);
          if((ch===34||ch===39)&&line.length>=2&&!line.startsWith('"""')&&!line.startsWith("'''")){
            const closeIdx=line.indexOf(ch===34?'"':"'",1);
            if(closeIdx>0&&line.indexOf('\\',1)===-1&&!/^[ \t]*\+/.test(line.slice(closeIdx+1))){
              rhsSlice=line;
            }
          }
        }
      }
    }
    if(rhsSlice===undefined){
      rhsSlice=collect?input.slice(start):input.slice(start,start+1024);
      rhsStart=start;
      trimmed=false;
    }
    let lazyBefore;
    const getBefore=()=>(lazyBefore??=input.slice(Math.max(0,m.index-256),m.index));
    const result=candidateReason(m,start,rhsStart,prefix,getBefore,rhsSlice,trimmed);
    if(result){
      if(!firstReason){
        firstReason=result;
        if(syntax?.recordLocation)syntax.match={offset:m.index,field:fieldName};
      }
      if(!collect)return result;
      if(candidateSpan&&candidateSpan.end>candidateSpan.start){
        syntax.spans.push({...candidateSpan,field:fieldName,reason:result});
      }
    }
  }
  return firstReason;
}
