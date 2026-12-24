// Precompiled native SIMD chunked RegExp multi-pattern matcher for exact values
// and domain suffixes. Delegates clean-text scanning to the JS engine's native
// C++/JIT regex engine (avoiding per-character JS loops and avoiding 1 MiB
// toLowerCase() allocations on clean payloads) while bounding regex chunk size
// for QuickJS compatibility and preserving exact rule-overlap and longest-match
// redaction span semantics.

export function escapeRegExp(str) {
  return str.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

export function compileRulePattern(values, caseSensitive) {
  const sorted = [...values].sort((a, b) => b.length - a.length);
  const source = sorted.map(escapeRegExp).join('|');
  const flags = caseSensitive ? '' : 'i';
  return {
    testRe: new RegExp(source, flags),
    allRe: new RegExp(source, flags + 'g'),
  };
}

// Group rules into bounded chunks (<= 128 patterns per native RegExp) so both
// 6-rule workloads and 1,000-rule workloads scan 1 MiB in ~0.05-1.5ms natively.
export function createChunkedRuleIndex(rules, getPatterns, caseSensitive) {
  if (!rules.length) return null;
  const chunks = [];
  let currentRules = [];
  let currentParts = [];
  const flags = caseSensitive ? '' : 'i';

  for (const rule of rules) {
    const pats = getPatterns(rule);
    if (!pats.length) continue;
    if (currentParts.length > 0 && currentParts.length + pats.length > 128) {
      chunks.push({
        guard: new RegExp(currentParts.join('|'), flags),
        rules: currentRules,
      });
      currentRules = [];
      currentParts = [];
    }
    currentRules.push(rule);
    for (const p of pats) currentParts.push(escapeRegExp(p));
  }
  if (currentParts.length > 0) {
    chunks.push({
      guard: new RegExp(currentParts.join('|'), flags),
      rules: currentRules,
    });
  }
  if (!chunks.length) return null;

  return {
    matchingRules(text, activeSet, verifyRule, budget) {
      const hits = new Set();
      for (const chunk of chunks) {
        budget();
        if (!chunk.guard.test(text)) continue;
        for (const r of chunk.rules) {
          if (!activeSet.has(r)) continue;
          budget();
          if (verifyRule(r, text)) hits.add(r);
        }
      }
      return hits;
    },
    collectSpans(text, activeSet, emitRuleSpans, budget) {
      for (const chunk of chunks) {
        budget();
        if (!chunk.guard.test(text)) continue;
        for (const r of chunk.rules) {
          if (!activeSet.has(r)) continue;
          budget();
          if (emitRuleSpans(r, text) === true) return;
        }
      }
    },
  };
}

function isDomainWordChar(code) {
  return (
    (code >= 97 && code <= 122) ||
    (code >= 65 && code <= 90) ||
    (code >= 48 && code <= 57) ||
    code === 95 || // _
    code === 45 // -
  );
}

function isDomainTailChar(code) {
  return isDomainWordChar(code) || code === 46; // .
}

export function validDomainBoundary(text, start, end) {
  const before = start > 0 ? text.charCodeAt(start - 1) : 0;
  if (isDomainWordChar(before)) return false;
  const after = end < text.length ? text.charCodeAt(end) : 0;
  if (!isDomainTailChar(after)) return true;
  if (after === 46) {
    const afterDot = end + 1 < text.length ? text.charCodeAt(end + 1) : 0;
    return !isDomainTailChar(afterDot);
  }
  return false;
}

// Expand a matched domain suffix leftwards to include any attached subdomain
// labels (e.g. "api.internal.corp.example.com") and optional trailing dot.
export function expandDomainSpan(text, start, end) {
  let fullStart = start;
  while (fullStart >= 2 && text.charCodeAt(fullStart - 1) === 46) {
    const labelEnd = fullStart - 1;
    let labelStart = labelEnd;
    while (labelStart > 0 && isDomainWordChar(text.charCodeAt(labelStart - 1))) {
      labelStart--;
    }
    if (labelStart === labelEnd) break;
    const prev = labelStart > 0 ? text.charCodeAt(labelStart - 1) : 0;
    if (isDomainWordChar(prev)) break;
    fullStart = labelStart;
  }
  let fullEnd = end;
  if (
    fullEnd < text.length &&
    text.charCodeAt(fullEnd) === 46 &&
    !(fullEnd + 1 < text.length && isDomainTailChar(text.charCodeAt(fullEnd + 1)))
  ) {
    fullEnd++;
  }
  return {start: fullStart, end: fullEnd};
}
