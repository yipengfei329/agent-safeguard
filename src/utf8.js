// Fast UTF-8 byte counting (ASCII SIMD regex fast-path + zero-alloc fallback)
// and sparse offset normalization. Portable to Node, Claude Mods, and QuickJS.

const nonAsciiRe = /[^\x00-\x7f]/;
const sharedEncoder = typeof TextEncoder !== 'undefined' ? new TextEncoder() : null;

export function utf8ByteLength(str) {
  const len = str.length;
  if (len === 0 || !nonAsciiRe.test(str)) return len;
  if (len <= 4096) {
    let bytes = len;
    for (let i = 0; i < len; i++) {
      const code = str.charCodeAt(i);
      if (code < 0x80) continue;
      if (code < 0x800) {
        bytes += 1;
      } else if (code >= 0xd800 && code <= 0xdbff && i + 1 < len) {
        const next = str.charCodeAt(i + 1);
        if (next >= 0xdc00 && next <= 0xdfff) {
          bytes += 2;
          i++;
        } else {
          bytes += 2;
        }
      } else {
        bytes += 2;
      }
    }
    return bytes;
  }
  return sharedEncoder ? sharedEncoder.encode(str).length : len * 3;
}

const escapeOrAnsiQuick = /\\u[0-9a-f]{4}|\x1b\[/i;
const escapeOrAnsiRe = /\\u([0-9a-f]{4})|\x1b\[[0-?]*[ -/]*[@-~]/gi;

// Build normalized text and a sparse segment table only when Unicode escapes
// or ANSI sequences exist. Ordinary strings incur zero copies and zero arrays.
export function normalizeWithMap(text) {
  if (!escapeOrAnsiQuick.test(text)) return {text, segments: null};
  escapeOrAnsiRe.lastIndex = 0;
  const parts = [];
  const segments = [];
  let rawAt = 0;
  let normAt = 0;
  for (const m of text.matchAll(escapeOrAnsiRe)) {
    const matchStart = m.index;
    const matchEnd = matchStart + m[0].length;
    if (matchStart > rawAt) {
      const chunk = text.slice(rawAt, matchStart);
      parts.push(chunk);
      segments.push({
        plain: true,
        normStart: normAt,
        normEnd: normAt + chunk.length,
        rawStart: rawAt,
        rawEnd: matchStart,
      });
      normAt += chunk.length;
    }
    if (m[1]) {
      const ch = String.fromCharCode(parseInt(m[1], 16));
      parts.push(ch);
      segments.push({
        plain: false,
        normStart: normAt,
        normEnd: normAt + 1,
        rawStart: matchStart,
        rawEnd: matchEnd,
      });
      normAt += 1;
    }
    rawAt = matchEnd;
  }
  if (rawAt < text.length) {
    const tail = text.slice(rawAt);
    parts.push(tail);
    segments.push({
      plain: true,
      normStart: normAt,
      normEnd: normAt + tail.length,
      rawStart: rawAt,
      rawEnd: text.length,
    });
  }
  return {text: parts.join(''), segments};
}

function findSegmentIndex(segments, normPos) {
  let lo = 0;
  let hi = segments.length - 1;
  while (lo <= hi) {
    const mid = (lo + hi) >>> 1;
    const seg = segments[mid];
    if (normPos < seg.normStart) hi = mid - 1;
    else if (normPos >= seg.normEnd) lo = mid + 1;
    else return mid;
  }
  return -1;
}

// Map a non-empty [normStart, normEnd) span back to exact raw [rawStart, rawEnd).
export function mapNormalizedSpan(segments, normStart, normEnd) {
  if (!segments) return {start: normStart, end: normEnd};
  if (normEnd <= normStart) return null;
  const firstIdx = findSegmentIndex(segments, normStart);
  const lastIdx = findSegmentIndex(segments, normEnd - 1);
  if (firstIdx < 0 || lastIdx < 0) return null;
  const first = segments[firstIdx];
  const last = segments[lastIdx];
  const start = first.plain
    ? first.rawStart + (normStart - first.normStart)
    : first.rawStart;
  const end = last.plain
    ? last.rawStart + (normEnd - last.normStart)
    : last.rawEnd;
  return end >= start ? {start, end} : null;
}
