import {ipMatches} from './ip-matches.js';
import {
  createIPLabels,
  createRedactionLabels,
  transformValue,
  REDACTION_NOTICE,
  GENERAL_REDACTION_NOTICE,
} from './redaction.js';
import {utf8ByteLength} from './utf8.js';
import {compileRulePattern,createChunkedRuleIndex,validDomainBoundary,expandDomainSpan} from './pattern-matcher.js';
import {compileCidrs,matchesCompiledCidrs} from './cidr-table.js';
export {createSessionState} from './session-state.js';
export {safeRule,safeReason,safeLocation,diagnosticCause,nextAction,actionText,refusal} from './diagnostics.js';
export {migrateRules,migrateToDualMode,setProtectionMode} from './migration.js';
import {bundledGeoIP} from './geoip.js';
import {credentialReason,credentialPreReason} from './credentials.js';
import {createAssignmentDetector,unifiedFieldEntries} from './identity-values.js';
import {simulatorIdentifier,maskSimulatorIdentifiers} from './simulator.js';
import validate from '../dist/validate.js';
import defaults from '../config/rules.example.json' with {type:'json'};
import dualModeDefaults from '../config/dual-mode.json' with {type:'json'};
export {defaults,dualModeDefaults};

const failure=(reason='inspection.limit-or-error')=>({blocked:true,rule:'inspection.failed',reason});

function addresses(text){
  return Array.from(ipMatches(text),m=>m.ip);
}

const identityDetectors={
  'device-identifiers':createAssignmentDetector('(?:serial(?:number| number)?|udid|hardware[ _]*uuid|device[_ -]?id)',6),
  'personal-environment':createAssignmentDetector('(?:hostname|computername|localhostname)',1,'environment'),
};

const macQuick=/(?<![\w:-])[a-f0-9]{2}([:-])(?:[a-f0-9]{2}\1){4}[a-f0-9]{2}(?![\w:-])/i;
const macPattern=/(?<![\w:-])[a-f0-9]{2}([:-])(?:[a-f0-9]{2}\1){4}[a-f0-9]{2}(?![\w:-])/gi;
const reservedMac=/^(?:00(?::00){5}|ff(?::ff){5}|01:00:5e(?::[0-9a-f]{2}){3}|33:33(?::[0-9a-f]{2}){4}|00:00:5e:00:53:[0-9a-f]{2})$/;

function isMacExcluded(excluded,raw,colon){
  if(!excluded)return false;
  return excluded.exact.has(raw)||excluded.lower.has(raw.toLowerCase())||excluded.lower.has(colon);
}

function hasPersonalMac(text,excluded){
  if(!macQuick.test(text))return false;
  macPattern.lastIndex=0;
  for(const m of text.matchAll(macPattern)){
    const colon=m[0].toLowerCase().replaceAll('-',':');
    if(!reservedMac.test(colon)&&!isMacExcluded(excluded,m[0],colon))return true;
  }
  return false;
}

function collectPersonalMacSpans(text,excluded,out){
  if(!macQuick.test(text))return;
  macPattern.lastIndex=0;
  for(const m of text.matchAll(macPattern)){
    const colon=m[0].toLowerCase().replaceAll('-',':');
    if(!reservedMac.test(colon)&&!isMacExcluded(excluded,m[0],colon)){
      out.push({start:m.index,end:m.index+m[0].length,category:'DEVICE',canonicalKey:colon});
    }
  }
}

function identity(text,key,name,budget,syntax){
  if(name==='device-identifiers'&&!syntax?.collectSpans&&hasPersonalMac(text,syntax?.excluded))return 'mac-format';
  return identityDetectors[name](text,key,budget,syntax);
}

const DOMAIN_RE=/^[a-z0-9](?:[a-z0-9.-]*[a-z0-9])?\.[a-z]{2,}$/i;

function isDomainExcluded(excludeSuffixesLower,rawText,start,end){
  if(!excludeSuffixesLower?.length)return false;
  const full=expandDomainSpan(rawText,start,end);
  const host=rawText.slice(full.start,full.end).replace(/\.$/,'').toLowerCase();
  return excludeSuffixesLower.some(ex=>host===ex||host.endsWith('.'+ex));
}

export function compile(config=defaults,options={}){
  config=JSON.parse(JSON.stringify(config));
  if(utf8ByteLength(JSON.stringify(config))>1048576||!validate(config))throw Error('INVALID_RULE_CONFIG');
  const schemaVersion=config.schemaVersion;
  const isV3=schemaVersion===3;
  const globalMode=isV3?config.policy.mode:'block';
  const ids=new Set();
  let count=0;
  if(config.rules.length>config.limits.maxRules)throw Error('RULE_LIMIT');

  const rules=config.rules.filter(r=>{
    if(ids.has(r.id))throw Error('DUPLICATE_RULE');
    ids.add(r.id);
    if(r.tools&&r.sources.some(s=>!s.startsWith('tool.')))throw Error('INVALID_TOOL_SCOPE');
    return true;
  }).map(r=>{
    const d=r.detector;
    if(!isV3&&r.action==='inherit')throw Error('INVALID_RULE_CONFIG');
    if(!isV3&&r.action==='redact'&&(schemaVersion!==2||d.kind!=='ip'||r.sources.length!==1||r.sources[0]!=='tool.result')){
      throw Error('INVALID_REDACTION_SCOPE');
    }
    count+=(d.values||d.cidrs||d.suffixes||[]).length+
      (d.excludeCidrs||[]).length+
      (d.excludeValues||[]).length+
      (d.excludeSuffixes||[]).length;
    if(d.kind==='domain'){
      if(d.suffixes.some(s=>!DOMAIN_RE.test(s)))throw Error('INVALID_DOMAIN');
      if((d.excludeSuffixes||[]).some(s=>!DOMAIN_RE.test(s)))throw Error('INVALID_DOMAIN');
    }
    const compiledRanges=d.kind==='ip'&&d.mode==='cidr'?compileCidrs(d.cidrs):null;
    const compiledExclusions=d.kind==='ip'&&d.excludeCidrs?.length?compileCidrs(d.excludeCidrs):null;
    const excludedSet=d.excludeValues?.length
      ?{exact:new Set(d.excludeValues),lower:new Set(d.excludeValues.map(v=>v.toLowerCase()))}
      :null;
    const excludeSuffixesLower=d.excludeSuffixes?.length
      ?d.excludeSuffixes.map(s=>s.toLowerCase())
      :null;
    const compiledPattern=d.kind==='exact'
      ?compileRulePattern(d.values,d.caseSensitive)
      :d.kind==='domain'
        ?compileRulePattern(d.suffixes,false)
        :null;
    const resolvedMode=r.action==='inherit'?globalMode:r.action;
    const explicitBlock=r.action==='block';
    return {
      ...r,
      detector:{...d},
      resolvedMode,
      explicitBlock,
      compiledRanges,
      compiledExclusions,
      excludedSet,
      excludeSuffixesLower,
      compiledPattern,
    };
  }).filter(r=>r.enabled);

  if(count>config.limits.maxMatchValues)throw Error('VALUE_LIMIT');

  // Precompile native SIMD chunked RegExp indices once per immutable snapshot.
  const exactCSIndex=createChunkedRuleIndex(
    rules.filter(r=>r.detector.kind==='exact'&&r.detector.caseSensitive),
    r=>r.detector.values.filter(v=>!r.excludedSet?.exact.has(v)),
    true,
  );
  const exactCIIndex=createChunkedRuleIndex(
    rules.filter(r=>r.detector.kind==='exact'&&!r.detector.caseSensitive),
    r=>r.detector.values.filter(v=>!r.excludedSet?.lower.has(v.toLowerCase())),
    false,
  );
  const domainIndex=createChunkedRuleIndex(
    rules.filter(r=>r.detector.kind==='domain'),
    r=>r.detector.suffixes,
    false,
  );

  const geo=rules.some(r=>r.detector.kind==='ip'&&r.detector.mode==='country')?(options.geoip??bundledGeoIP()):null;
  const limits={...config.limits,simulatorCheck:simulatorIdentifier};
  const version=config.ruleSetVersion;
  const labels=isV3?createRedactionLabels():createIPLabels();
  const effectiveAction=(r,source)=>{
    if(r.resolvedMode==='observe')return 'observe';
    if(r.resolvedMode==='redact'&&source==='tool.result')return 'redact';
    return 'block';
  };
  const hasAnyRedactRule=rules.some(r=>r.resolvedMode==='redact'&&r.sources.includes('tool.result'));
  const selected=(r,source,tool)=>r.sources.includes(source)&&(!r.tools||r.tools.includes(tool));
  const ipRuleMatches=(r,ip,budget)=>
    !matchesCompiledCidrs(ip,r.compiledExclusions,budget)&&
    (r.detector.mode==='any'||(r.detector.mode==='country'?geo.lookup(ip)===1:matchesCompiledCidrs(ip,r.compiledRanges,budget)));

  const INSPECTION_BUDGET_MS=200;

  function scan(value,source='tool.result',tool='',deadline=Date.now()+INSPECTION_BUDGET_MS,deferRedact=false,allowAllocatedLabels=false){
    try{
      const observed=new Set();
      let operations=0;
      const budget=()=>{if((++operations&31)===0&&Date.now()>deadline)throw Error('inspection.timeout');};
      let bytes=0,nodes=0,textCount=0,deferred=null;
      const seen=new Set();
      const cleanMemo=new Set();
      const active=rules.filter(r=>selected(r,source,tool));
      const activeExactCS=exactCSIndex?new Set(active.filter(r=>r.detector.kind==='exact'&&r.detector.caseSensitive)):null;
      const activeExactCI=exactCIIndex?new Set(active.filter(r=>r.detector.kind==='exact'&&!r.detector.caseSensitive)):null;
      const activeDomain=domainIndex?new Set(active.filter(r=>r.detector.kind==='domain')):null;

      function verifyExactRule(r,txt){
        if(!r.excludedSet)return r.compiledPattern.testRe.test(txt);
        r.compiledPattern.allRe.lastIndex=0;
        for(const m of txt.matchAll(r.compiledPattern.allRe)){
          budget();
          if(r.detector.caseSensitive?!r.excludedSet.exact.has(m[0]):!r.excludedSet.lower.has(m[0].toLowerCase()))return true;
        }
        return false;
      }

      function verifyDomainRule(r,txt){
        if(!r.compiledPattern.testRe.test(txt))return false;
        r.compiledPattern.allRe.lastIndex=0;
        for(const m of txt.matchAll(r.compiledPattern.allRe)){
          budget();
          const s=m.index,e=s+m[0].length;
          if(validDomainBoundary(txt,s,e)&&!isDomainExcluded(r.excludeSuffixesLower,txt,s,e))return true;
        }
        return false;
      }

      function text(s,decode=0,key='',simulator=false){
        const textIndex=++textCount;
        bytes+=utf8ByteLength(s);
        if(bytes>limits.maxTextBytes)throw Error('inspection.text-limit');

        let decoded,hasDecoded=false;
        if(decode<limits.maxNestedJsonDecodes&&/^\s*[\[{"]/.test(s)){
          try{decoded=JSON.parse(s);hasDecoded=true;}catch{}
        }

        const memoKey=!hasDecoded&&!simulator&&!options.diagnostics&&s.length>=128?`${decode}\0${key}\0${s}`:null;
        if(memoKey&&cleanMemo.has(memoKey))return null;

        const normalized=/\\u[0-9a-f]{4}|\x1b\[/i.test(s)
          ?s.replace(/\\u([0-9a-f]{4})/gi,(_,v)=>String.fromCharCode(parseInt(v,16))).replace(/\x1b\[[0-?]*[ -/]*[@-~]/g,'')
          :s;
        let ips,deviceText;
        let exactCSHits=null,exactCIHits=null,domainHits=null;

        const checkExactCS=rule=>{
          if(!exactCSHits){
            exactCSHits=activeExactCS?.size
              ?exactCSIndex.matchingRules(normalized,activeExactCS,verifyExactRule,budget)
              :new Set();
          }
          return exactCSHits.has(rule);
        };

        const checkExactCI=rule=>{
          if(!exactCIHits){
            exactCIHits=activeExactCI?.size
              ?exactCIIndex.matchingRules(normalized,activeExactCI,verifyExactRule,budget)
              :new Set();
          }
          return exactCIHits.has(rule);
        };

        const checkDomain=rule=>{
          if(!domainHits){
            domainHits=activeDomain?.size
              ?domainIndex.matchingRules(normalized,activeDomain,verifyDomainRule,budget)
              :new Set();
          }
          return domainHits.has(rule);
        };

        const syntax={
          recordLocation:options.diagnostics===true,
          isAllocatedLabel:allowAllocatedLabels?tok=>labels.isAllocated(tok):null,
        };

        // Shared single-pass lexical field scan when multiple builtin field rules
        // are active without per-rule exclusions or embedded simulator records.
        let sharedFields=null;
        const canUnifyBuiltins=!simulator&&
          active.filter(r=>r.detector.kind==='builtin'&&!r.excludedSet).length>=2&&
          !(normalized.includes('Simulator')&&/(?:device[_ -]?id|udid)/i.test(normalized));
        const getSharedFields=()=>{
          if(!sharedFields){
            const wanted=new Set();
            for(const r of active){
              if(r.detector.kind!=='builtin'||r.excludedSet)continue;
              if(hasDecoded&&r.detector.name!=='personal-environment')continue;
              wanted.add(r.detector.name);
            }
            sharedFields=unifiedFieldEntries(wanted,normalized,key,budget,syntax);
          }
          return sharedFields;
        };

        for(const r of active){
          const act=effectiveAction(r,source);
          if(deferRedact&&deferred&&act==='redact')continue;
          budget();
          syntax.match=null;
          syntax.excluded=r.excludedSet;
          const d=r.detector;
          let hit=false,reason=null;
          if(d.kind==='ip'){
            ips??=addresses(normalized);
            hit=ips.some(ip=>ipRuleMatches(r,ip,budget));
          }else if(d.kind==='exact'){
            hit=d.caseSensitive?checkExactCS(r):checkExactCI(r);
          }else if(d.kind==='domain'){
            hit=checkDomain(r);
          }else if(d.kind==='builtin'){
            if(canUnifyBuiltins&&!r.excludedSet){
              if(d.name==='credentials'){
                if(!hasDecoded){
                  reason=credentialPreReason(normalized,budget,syntax);
                  if(!reason){
                    const f=getSharedFields().get('credentials');
                    if(f){reason=f.reason;syntax.match=f.match;}
                  }
                }
                hit=reason!==null;
              }else if(d.name==='device-identifiers'){
                if(!hasDecoded){
                  if(hasPersonalMac(normalized,null))reason='mac-format';
                  else{
                    const f=getSharedFields().get('device-identifiers');
                    if(f){reason=f.reason;syntax.match=f.match;}
                  }
                }
                hit=reason!==null;
              }else{
                const f=getSharedFields().get('personal-environment');
                if(f){reason=f.reason;syntax.match=f.match;}
                hit=reason!==null;
              }
            }else if(d.name==='credentials'){
              if(!hasDecoded)reason=credentialReason(normalized,key,budget,syntax);
              hit=reason!==null;
            }else if(d.name==='device-identifiers'){
              if(!hasDecoded&&!simulator){
                deviceText??=maskSimulatorIdentifiers(normalized,budget);
                reason=identity(deviceText,key,d.name,budget,syntax);
                hit=reason!==null;
              }
            }else{
              reason=identity(normalized,key,d.name,budget,syntax);
              hit=reason!==null;
            }
          }
          if(hit&&act!=='observe'){
            let location;
            if(syntax.match){
              let line=1,at=-1;
              while((at=normalized.indexOf('\n',at+1))>=0&&at<syntax.match.offset){budget();line++;}
              location={textIndex,line,field:syntax.match.field};
            }
            const match={
              blocked:true,
              rule:r.id,
              ...(r.explicitBlock?{explicitBlock:true}:{}),
              ...(reason?{reason}:{}),
              ...(location?{location}:{}),
            };
            if(deferRedact&&act==='redact'){deferred=match;continue;}
            return match;
          }
          if(hit)observed.add(r.id);
        }

        if(source==='tool.input'&&hasAnyRedactRule&&labels.size()>0){
          const cat=labels.findAllocatedInText(normalized);
          if(cat){
            const ruleByCat={
              IP:'network.address',
              SECRET:'security.credentials',
              PRIVATE_KEY:'security.credentials',
              DEVICE:'identity.device',
              HOST:'identity.environment',
              DOMAIN:'custom.rule',
              IDENTITY:'custom.rule',
              CUSTOM:'custom.rule',
            };
            return {blocked:true,rule:ruleByCat[cat]||'custom.rule',reason:'redaction.placeholder-input'};
          }
        }
        if(hasDecoded)return visit(decoded,1,decode+1,key);
        if(memoKey&&!deferred&&cleanMemo.size<128)cleanMemo.add(memoKey);
        return null;
      }

      function visit(v,depth=0,decode=0,inheritedKey=''){
        budget();
        if(++nodes>limits.maxNodes)throw Error('inspection.node-limit');
        if(depth>limits.maxDepth)throw Error('inspection.depth-limit');
        if(typeof v==='string')return text(v,decode,inheritedKey);
        if(typeof v==='number'&&inheritedKey)return text(String(v),decode,inheritedKey);
        if(v===null||v===undefined||typeof v==='boolean'||typeof v==='number')return null;
        if(typeof v!=='object'||seen.has(v))throw Error('inspection.invalid-structure');
        seen.add(v);
        const mime=v.mimeType||v.media_type;
        const unsupported=['image','audio','video','document','resource_link','base64'].includes(v.type)||
          (typeof mime==='string'&&!mime.startsWith('text/')&&mime!=='application/json')||
          v.base64!==undefined;
        if(unsupported&&config.policy.onUnsupportedContent==='block')throw Error('inspection.unsupported');
        for(const [k,x] of Object.entries(v)){
          if(unsupported&&['data','base64','bytes','buffer'].includes(k))continue;
          const a=text(k,decode);if(a)return a;
          if(typeof x==='string'){
            if(++nodes>limits.maxNodes)throw Error('inspection.node-limit');
            const a=text(x,decode,Array.isArray(v)?inheritedKey:k,simulatorIdentifier(v,k,x));
            if(a)return a;
          }else{
            const b=visit(x,depth+1,decode,Array.isArray(v)?inheritedKey:k);
            if(b)return b;
          }
        }
        seen.delete(v);
        return null;
      }

      const result=visit(value);
      if(Date.now()>deadline)return failure('inspection.timeout');
      if(result)return result;
      if(deferred)return {...deferred,redact:true,observed:[...observed]};
      return {blocked:false,observed:[...observed]};
    }catch(error){
      return failure(
        ['inspection.timeout','inspection.text-limit','inspection.node-limit','inspection.depth-limit','inspection.invalid-structure','inspection.unsupported'].includes(error?.message)
          ?error.message
          :'inspection.exception'
      );
    }
  }

  function collectSpansForRules(activeRedact,normText,parentKey,simExempt,budget){
    const spans=[];
    const redactIPRules=activeRedact.filter(r=>r.detector.kind==='ip');
    if(redactIPRules.length){
      for(const m of ipMatches(normText)){
        budget();
        if(redactIPRules.some(r=>ipRuleMatches(r,m.ip,budget))){
          spans.push({start:m.start,end:m.end,ip:m.ip,category:'IP'});
          if(spans.length>10001)return spans;
        }
      }
    }
    const emitExactSpans=(r,txt)=>{
      r.compiledPattern.allRe.lastIndex=0;
      const cat=r.id==='personal.local-identity'?'IDENTITY':'CUSTOM';
      for(const m of txt.matchAll(r.compiledPattern.allRe)){
        budget();
        const raw=m[0];
        if(r.detector.caseSensitive?r.excludedSet?.exact.has(raw):r.excludedSet?.lower.has(raw.toLowerCase()))continue;
        spans.push({
          start:m.index,
          end:m.index+raw.length,
          category:cat,
          canonicalKey:r.detector.caseSensitive?raw:raw.toLowerCase(),
        });
        if(spans.length>10001)return true;
      }
      return false;
    };
    if(exactCSIndex){
      const set=new Set(activeRedact.filter(r=>r.detector.kind==='exact'&&r.detector.caseSensitive));
      if(set.size)exactCSIndex.collectSpans(normText,set,emitExactSpans,budget);
      if(spans.length>10001)return spans;
    }
    if(exactCIIndex){
      const set=new Set(activeRedact.filter(r=>r.detector.kind==='exact'&&!r.detector.caseSensitive));
      if(set.size)exactCIIndex.collectSpans(normText,set,emitExactSpans,budget);
      if(spans.length>10001)return spans;
    }
    if(domainIndex){
      const set=new Set(activeRedact.filter(r=>r.detector.kind==='domain'));
      if(set.size){
        domainIndex.collectSpans(normText,set,(r,txt)=>{
          r.compiledPattern.allRe.lastIndex=0;
          for(const m of txt.matchAll(r.compiledPattern.allRe)){
            budget();
            const s=m.index,e=s+m[0].length;
            if(!validDomainBoundary(txt,s,e))continue;
            if(isDomainExcluded(r.excludeSuffixesLower,txt,s,e))continue;
            const full=expandDomainSpan(txt,s,e);
            const host=txt.slice(full.start,full.end).replace(/\.$/,'').toLowerCase();
            spans.push({start:full.start,end:full.end,category:'DOMAIN',canonicalKey:host});
            if(spans.length>10001)return true;
          }
          return false;
        },budget);
        if(spans.length>10001)return spans;
      }
    }
    let sharedTypeCtx=null;
    let maskedDeviceText=null;
    for(const r of activeRedact){
      const d=r.detector;
      if(d.kind!=='builtin')continue;
      if(d.name==='credentials'){
        const credSpans=[];
        const ctx=sharedTypeCtx||{};
        credentialReason(normText,parentKey,budget,{...ctx,collectSpans:true,spans:credSpans,excluded:r.excludedSet});
        if(!sharedTypeCtx&&ctx.text===normText)sharedTypeCtx={text:ctx.text,fields:ctx.fields};
        for(const sp of credSpans){
          spans.push({start:sp.start,end:sp.end,category:sp.category||'SECRET',canonicalKey:sp.value??normText.slice(sp.start,sp.end)});
          if(spans.length>10001)return spans;
        }
      }else if(d.name==='device-identifiers'){
        collectPersonalMacSpans(normText,r.excludedSet,spans);
        if(spans.length>10001)return spans;
        if(!simExempt){
          maskedDeviceText??=maskSimulatorIdentifiers(normText,budget);
          const devSpans=[];
          identityDetectors['device-identifiers'](maskedDeviceText,parentKey,budget,{collectSpans:true,spans:devSpans,excluded:r.excludedSet});
          for(const sp of devSpans){
            spans.push({start:sp.start,end:sp.end,category:'DEVICE',canonicalKey:sp.value??normText.slice(sp.start,sp.end)});
            if(spans.length>10001)return spans;
          }
        }
      }else if(d.name==='personal-environment'){
        const envSpans=[];
        const ctx=sharedTypeCtx||{};
        identityDetectors['personal-environment'](normText,parentKey,budget,{...ctx,collectSpans:true,spans:envSpans,excluded:r.excludedSet});
        if(!sharedTypeCtx&&ctx.text===normText)sharedTypeCtx={text:ctx.text,fields:ctx.fields};
        for(const sp of envSpans){
          spans.push({start:sp.start,end:sp.end,category:'HOST',canonicalKey:(sp.value??normText.slice(sp.start,sp.end)).toLowerCase()});
          if(spans.length>10001)return spans;
        }
      }
    }
    return spans;
  }

  return {
    version,
    schemaVersion,
    mode:globalMode,
    onMatch:config.policy.onMatch,
    geoip:geo?.metadata??null,
    recovery:schemaVersion>=2?config.policy.recovery:'session-lock',
    hasSource(source){return rules.some(r=>r.sources.includes(source));},
    scan,
    inspectAndTransform(value,source='tool.result',tool=''){
      const deadline=Date.now()+INSPECTION_BUDGET_MS;
      const activeRedact=rules.filter(r=>selected(r,source,tool)&&effectiveAction(r,source)==='redact');
      if(!activeRedact.length){
        const r=scan(value,source,tool,deadline);
        return r.blocked?{kind:'withhold',...r}:{kind:'pass',observed:r.observed};
      }
      // Every blocking rule sees the original, before any value is replaced.
      // Single pass: blocking rules short-circuit immediately while redact hits
      // are deferred until all blocking rules finish inspecting the original.
      const probe=scan(value,source,tool,deadline,true);
      if(!probe.blocked)return {kind:'pass',observed:probe.observed};
      if(!probe.redact)return {kind:'withhold',...probe};
      try{
        const strictDiagnosticIP=!isV3;
        const notice=isV3?GENERAL_REDACTION_NOTICE:REDACTION_NOTICE;
        const changed=transformValue(value,{
          limits,
          deadline,
          labels,
          strictDiagnosticIP,
          collectSpans:(normText,parentKey,simExempt,budget)=>
            collectSpansForRules(activeRedact,normText,parentKey,simExempt,budget),
        });
        if(!changed.count)return {kind:'withhold',blocked:true,rule:probe.rule,reason:'redaction.unsupported'};
        const checked=scan([changed.value,notice],source,tool,deadline,false,true);
        if(checked.blocked)return {kind:'withhold',...checked,reason:checked.reason||'redaction.residual'};
        return {kind:'redacted',value:changed.value,notice,count:changed.count,rule:probe.rule,observed:probe.observed};
      }catch(error){
        const fallback=['redaction.ambiguous-json','redaction.sensitive-key','redaction.unsupported'];
        const faults=['redaction.capacity','redaction.match-limit','inspection.timeout','inspection.text-limit','inspection.structure-limit'];
        const reason=[...fallback,...faults].includes(error?.message)?error.message:'redaction.failed';
        return {kind:'withhold',blocked:true,rule:fallback.includes(reason)?probe.rule:'inspection.failed',reason};
      }
    },
  };
}
