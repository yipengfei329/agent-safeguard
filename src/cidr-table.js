import ipaddr from 'ipaddr.js';

function ipv4ToU32(ip) {
  const b = ip.octets;
  return (((b[0] << 24) | (b[1] << 16) | (b[2] << 8) | b[3]) >>> 0);
}

function ipv6ToWords(ip) {
  const parts = ip.parts;
  return [
    (((parts[0] << 16) | parts[1]) >>> 0),
    (((parts[2] << 16) | parts[3]) >>> 0),
    (((parts[4] << 16) | parts[5]) >>> 0),
    (((parts[6] << 16) | parts[7]) >>> 0),
  ];
}

function compareWords4(a, aOff, b, bOff) {
  for (let i = 0; i < 4; i++) {
    if (a[aOff + i] < b[bOff + i]) return -1;
    if (a[aOff + i] > b[bOff + i]) return 1;
  }
  return 0;
}

function plusOneWords4(w) {
  const out = [w[0], w[1], w[2], w[3]];
  for (let i = 3; i >= 0; i--) {
    if (out[i] < 0xffffffff) {
      out[i] = (out[i] + 1) >>> 0;
      return out;
    }
    out[i] = 0;
  }
  return null;
}

// Precompile CIDR strings into merged, sorted Uint32Array interval tables
// (O(log N) lookup with zero per-lookup allocations).
export function compileCidrs(cidrs = []) {
  if (!cidrs.length) return null;
  const v4 = [];
  const v6 = [];
  for (const raw of cidrs) {
    const [net, prefix] = ipaddr.parseCIDR(raw);
    if (net.kind() === 'ipv4') {
      const addr = ipv4ToU32(net);
      let start, end;
      if (prefix === 0) {
        start = 0;
        end = 0xffffffff;
      } else {
        const mask = (0xffffffff << (32 - prefix)) >>> 0;
        start = (addr & mask) >>> 0;
        end = (start | (~mask >>> 0)) >>> 0;
      }
      v4.push([start, end]);
    } else {
      const words = ipv6ToWords(net);
      const s = [0, 0, 0, 0];
      const e = [0, 0, 0, 0];
      for (let k = 0; k < 4; k++) {
        const bits = Math.min(32, Math.max(0, prefix - k * 32));
        if (bits === 0) {
          s[k] = 0;
          e[k] = 0xffffffff;
        } else if (bits === 32) {
          s[k] = words[k];
          e[k] = words[k];
        } else {
          const mask = (0xffffffff << (32 - bits)) >>> 0;
          s[k] = (words[k] & mask) >>> 0;
          e[k] = (s[k] | (~mask >>> 0)) >>> 0;
        }
      }
      v6.push([s, e]);
    }
  }

  v4.sort((a, b) => a[0] - b[0] || a[1] - b[1]);
  const merged4 = [];
  for (const range of v4) {
    const last = merged4.at(-1);
    if (!last || range[0] > (last[1] === 0xffffffff ? 0xffffffff : last[1] + 1)) {
      merged4.push(range);
    } else if (range[1] > last[1]) {
      last[1] = range[1];
    }
  }
  const table4 = new Uint32Array(merged4.length * 2);
  for (let i = 0; i < merged4.length; i++) {
    table4[i * 2] = merged4[i][0];
    table4[i * 2 + 1] = merged4[i][1];
  }

  v6.sort((a, b) => compareWords4(a[0], 0, b[0], 0) || compareWords4(a[1], 0, b[1], 0));
  const merged6 = [];
  for (const range of v6) {
    const last = merged6.at(-1);
    if (!last) {
      merged6.push(range);
      continue;
    }
    const nextStart = plusOneWords4(last[1]);
    if (nextStart !== null && compareWords4(range[0], 0, nextStart, 0) > 0) {
      merged6.push(range);
    } else if (compareWords4(range[1], 0, last[1], 0) > 0) {
      last[1] = range[1];
    }
  }
  const table6 = new Uint32Array(merged6.length * 8);
  for (let i = 0; i < merged6.length; i++) {
    for (let k = 0; k < 4; k++) {
      table6[i * 8 + k] = merged6[i][0][k];
      table6[i * 8 + 4 + k] = merged6[i][1][k];
    }
  }

  return {table4, table6};
}

function lookupV4(table4, val) {
  let lo = 0;
  let hi = (table4.length >>> 1) - 1;
  while (lo <= hi) {
    const mid = (lo + hi) >>> 1;
    const off = mid * 2;
    if (val < table4[off]) hi = mid - 1;
    else if (val > table4[off + 1]) lo = mid + 1;
    else return true;
  }
  return false;
}

function lookupV6(table6, words) {
  let lo = 0;
  let hi = (table6.length >>> 3) - 1;
  while (lo <= hi) {
    const mid = (lo + hi) >>> 1;
    const off = mid * 8;
    if (compareWords4(words, 0, table6, off) < 0) hi = mid - 1;
    else if (compareWords4(words, 0, table6, off + 4) > 0) lo = mid + 1;
    else return true;
  }
  return false;
}

export function matchesCompiledCidrs(ip, table, budget) {
  if (!table) return false;
  budget?.();
  if (ip.kind() === 'ipv4') {
    return table.table4.length > 0 && lookupV4(table.table4, ipv4ToU32(ip));
  }
  if (table.table6.length > 0 && lookupV6(table.table6, ipv6ToWords(ip))) {
    return true;
  }
  if (table.table4.length > 0 && ip.isIPv4MappedAddress()) {
    return lookupV4(table.table4, ipv4ToU32(ip.toIPv4Address()));
  }
  return false;
}
