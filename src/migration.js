// Pure migrations: callers validate both input and output and explicitly save.

// Schema v2 migration preserved for backward compatibility with existing CLI/tests.
export function migrateRules(config,{redactIds=[]}={}){
  const out=JSON.parse(JSON.stringify(config));
  out.schemaVersion=2;
  delete out.policy.mode;
  out.policy.onMatch='withhold-and-stop-turn';
  out.policy.recovery='next-safe-user-prompt';
  const requested=new Set(redactIds),ids=new Set(out.rules.map(r=>r.id));
  out.rules=out.rules.flatMap(r=>{
    const base=r.action==='inherit'?{...r,action:'block'}:r;
    if(!requested.has(base.id))return [base];
    requested.delete(base.id);
    if(base.action!=='block'||base.detector.kind!=='ip'||!base.sources.includes('tool.result'))throw Error('INVALID_MIGRATION_SELECTION');
    const sources=base.sources.filter(s=>s!=='tool.result');
    if(!sources.length)return [{...base,action:'redact'}];
    const outputId=base.id+'.output';
    if(outputId.length>80||ids.has(outputId))throw Error('MIGRATION_ID_CONFLICT');
    ids.add(outputId);
    return [{...base,sources},{...base,id:outputId,sources:['tool.result'],action:'redact'}];
  });
  if(requested.size)throw Error('MIGRATION_RULE_MISSING');
  out.ruleSetVersion='v2-'+out.ruleSetVersion.slice(0,77);
  return out;
}

// Upgrade v1/v2/v3 rules to Schema v3 Dual-Mode ('redact' vs 'block').
// Consolidates split '*.output' IP rules back into their parent rule and sets
// non-observe rules to 'inherit' so global mode switches work in one click.
export function migrateToDualMode(config,{mode='redact'}={}){
  if(mode!=='redact'&&mode!=='block')throw Error('INVALID_PROTECTION_MODE');
  const out=JSON.parse(JSON.stringify(config));
  out.schemaVersion=3;
  out.policy.mode=mode;
  out.policy.onMatch=mode==='redact'?'redact-or-withhold':'withhold-and-stop-turn';
  out.policy.recovery=out.policy.recovery||'next-safe-user-prompt';

  // Re-unify v2 split '<id>' + '<id>.output' rules when detectors match.
  const outputMap=new Map();
  for(const r of out.rules){
    if(r.id.endsWith('.output')&&r.detector?.kind==='ip'&&r.sources.length===1&&r.sources[0]==='tool.result'){
      const baseId=r.id.slice(0,-7);
      const base=out.rules.find(x=>x.id===baseId&&x.detector?.kind==='ip');
      if(base&&JSON.stringify(base.detector)===JSON.stringify(r.detector)){
        outputMap.set(baseId,r);
      }
    }
  }

  const merged=[];
  for(const r of out.rules){
    if(r.id.endsWith('.output')&&outputMap.has(r.id.slice(0,-7)))continue;
    const companion=outputMap.get(r.id);
    const next={...r};
    if(companion){
      const union=[...new Set([...next.sources,...companion.sources])];
      next.sources=union;
      next.enabled=Boolean(next.enabled||companion.enabled);
    }
    if(next.action!=='observe')next.action='inherit';
    merged.push(next);
  }
  out.rules=merged;
  const stem=out.ruleSetVersion.replace(/^v[23]-/,'');
  out.ruleSetVersion=('v3-'+stem).slice(0,80);
  return out;
}

export function setProtectionMode(config,mode){
  if(mode!=='redact'&&mode!=='block')throw Error('INVALID_PROTECTION_MODE');
  if(config.schemaVersion!==3)return migrateToDualMode(config,{mode});
  const out=JSON.parse(JSON.stringify(config));
  out.policy.mode=mode;
  out.policy.onMatch=mode==='redact'?'redact-or-withhold':'withhold-and-stop-turn';
  return out;
}
