import {placeholder,secretValue} from './credential-values.js';
import {labelEvidence,providerPrefixRe,syntheticSequence} from './credential-shape.js';
import {credentialFieldKind} from './credential-fields.js';
import {assignmentMatchers,assignmentReason} from './assignment-values.js';
const policy={matchers:assignmentMatchers(undefined,/password|passwd|token|secret|authorization|key/i),classify:credentialFieldKind,accept:secretValue};
const privateKey = /-----BEGIN (?:(?:RSA |EC |OPENSSH |DSA |ENCRYPTED )?PRIVATE KEY|PGP PRIVATE KEY BLOCK)-----/;
const privateKeyBlocks = /-----BEGIN ((?:RSA |EC |OPENSSH |DSA |ENCRYPTED )?PRIVATE KEY|PGP PRIVATE KEY BLOCK)-----(?:[\s\S]*?-----END \1-----|(?:\\n|[A-Za-z0-9+/= \t\r\n:.,_-])*)/g;
const credentialURL = /\b[a-z][a-z0-9+.-]*:\/\/[^\s/:@?#"'<>]*:([^\s/@?#"'<>]+)@/gi;
// High-specificity provider formats checked independently of field context.
const signatureSource = String.raw`\b(?:sk-ant-(?:api|admin)\d{2}-[A-Za-z0-9_-]{20,}|sk-(?:proj|svcacct|admin)-[A-Za-z0-9_-]{20,}|gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{40,}|glpat-[A-Za-z0-9_-]{20,}|xox[baprs]-[A-Za-z0-9-]{20,}|(?!(?:AKIA|ASIA)[0-9A-Z]{9}EXAMPLE\b)(?:AKIA|ASIA)[0-9A-Z]{16}|AIza[0-9A-Za-z_-]{35}|(?:sk|rk)_live_[0-9A-Za-z]{20,}|whsec_[0-9A-Za-z]{24,}|hf_[A-Za-z0-9]{30,}|npm_[A-Za-z0-9]{30,}|pypi-[A-Za-z0-9_-]{40,}|SG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{20,}|eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{20,})\b`;
const signature = new RegExp(signatureSource);
const signatureAll = new RegExp(signatureSource, 'g');

function syntheticProviderToken(token) {
  if(syntheticSequence(token))return true;
  if(token.startsWith('eyJ')){
    const sig=token.split('.')[2]||'';
    return syntheticSequence(sig)||/^(?:signature|fake|mock|test|dummy|example|placeholder|invalid|unsigned)[-_a-z0-9]*$/i.test(sig);
  }
  const body=token.replace(providerPrefixRe,'');
  return /[-_]/.test(body)&&labelEvidence(body,false);
}

function isExcluded(excluded,value){
  if(!excluded)return false;
  const trimmed=value.trim();
  return excluded.exact.has(trimmed)||excluded.lower.has(trimmed.toLowerCase());
}

export function credentialPreReason(text,budget=()=>{},syntax){
  const isAllocatedLabel=syntax?.isAllocatedLabel||null;
  if(privateKey.test(text))return 'private-key';
  if(signature.test(text)){
    signatureAll.lastIndex=0;
    for(const m of text.matchAll(signatureAll)){
      budget();
      if(!syntheticProviderToken(m[0]))return 'token-format';
    }
  }
  credentialURL.lastIndex=0;
  for(const m of text.matchAll(credentialURL)){
    const pw=m[1];
    if(!placeholder(pw)&&!(isAllocatedLabel&&isAllocatedLabel(pw)))return 'url-password';
  }
  return null;
}

export function credentialReason(text,key='',budget=()=>{},syntax) {
  const collect=syntax?.collectSpans===true;
  const excluded=syntax?.excluded||null;
  const isAllocatedLabel=syntax?.isAllocatedLabel||null;
  let firstReason=null;
  if(privateKey.test(text)){
    if(!collect)return 'private-key';
    privateKeyBlocks.lastIndex=0;
    for(const m of text.matchAll(privateKeyBlocks)){
      budget();
      if(isExcluded(excluded,m[0]))continue;
      firstReason??='private-key';
      syntax.spans.push({start:m.index,end:m.index+m[0].length,value:m[0],category:'PRIVATE_KEY',reason:'private-key'});
    }
  }
  if(signature.test(text)){
    signatureAll.lastIndex=0;
    for(const m of text.matchAll(signatureAll)){
      budget();
      if(!syntheticProviderToken(m[0])&&!isExcluded(excluded,m[0])){
        if(!collect)return 'token-format';
        firstReason??='token-format';
        syntax.spans.push({start:m.index,end:m.index+m[0].length,value:m[0],category:'SECRET',reason:'token-format'});
      }
    }
  }
  credentialURL.lastIndex=0;
  for(const m of text.matchAll(credentialURL)){
    const pw=m[1];
    if(!placeholder(pw)&&!(isAllocatedLabel&&isAllocatedLabel(pw))&&!isExcluded(excluded,pw)){
      if(!collect)return 'url-password';
      firstReason??='url-password';
      const end=m.index+m[0].length-1;
      const start=end-pw.length;
      syntax.spans.push({start,end,value:pw,category:'SECRET',reason:'url-password'});
    }
  }
  const fieldReason=assignmentReason(text,key,policy,budget,syntax);
  return firstReason||fieldReason;
}
export function hasCredentials(text,key='',budget) {
  return credentialReason(text,key,budget)!==null;
}
