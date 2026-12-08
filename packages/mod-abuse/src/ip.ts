import { isIP } from "node:net";

/** An IPv6 subscriber is given a whole /64: 2^64 addresses, each a fresh rate-limit key if keyed on the address. */
const IPV6_PREFIX_GROUPS = 4;

function parseV6(address: string): number[] | undefined {
  let text = address;
  // An embedded IPv4 tail (::ffff:1.2.3.4) is two more groups.
  const dot = text.lastIndexOf(".");
  if (dot !== -1) {
    const colon = text.lastIndexOf(":");
    const octets = text.slice(colon + 1).split(".").map(Number);
    if (octets.length !== 4 || octets.some((octet) => !Number.isInteger(octet) || octet < 0 || octet > 255)) return undefined;
    const [a = 0, b = 0, c = 0, d = 0] = octets;
    text = `${text.slice(0, colon + 1)}${((a << 8) | b).toString(16)}:${((c << 8) | d).toString(16)}`;
  }
  const halves = text.split("::");
  if (halves.length > 2) return undefined;
  const head = halves[0] ? halves[0].split(":") : [];
  const tail = halves[1] ? halves[1].split(":") : [];
  const groups = halves.length === 1 ? head : [...head, ...Array<string>(Math.max(0, 8 - head.length - tail.length)).fill("0"), ...tail];
  const numbers = groups.map((group) => (/^[0-9a-f]{1,4}$/.test(group) ? Number.parseInt(group, 16) : Number.NaN));
  return numbers.length === 8 && numbers.every((number) => Number.isInteger(number)) ? numbers : undefined;
}

const V4_WITH_PORT = /^(\d{1,3}(?:\.\d{1,3}){3}):\d{1,5}$/;
const V6_IN_BRACKETS = /^\[([0-9a-f:.]+)\](?::\d{1,5})?$/;

/**
 * The key a client address is rate limited under.
 *
 * Two spellings of one address must share a bucket (`2001:db8::1` and
 * `2001:0DB8:0:0:0:0:0:1`, or `::ffff:1.2.3.4` and `1.2.3.4`), or a client
 * could multiply its allowance by choosing how to write its own address. The
 * same goes for a port: a host that passes `1.2.3.4:51234` would otherwise give
 * a client a new allowance for every source port it opens. And an IPv6 client
 * holds a whole /64, so addresses are grouped by that prefix.
 *
 * Anything that is not an address is kept as it is (lower-cased): the host may
 * pass a label for a source it has no address for.
 */
export function normalizeIp(raw: string): string {
  let text = raw.trim().toLowerCase();
  text = V4_WITH_PORT.exec(text)?.[1] ?? V6_IN_BRACKETS.exec(text)?.[1] ?? text;
  const zone = text.indexOf("%");
  const address = zone === -1 ? text : text.slice(0, zone);
  const family = isIP(address);
  if (family === 4) return address;
  if (family !== 6) return text;

  const groups = parseV6(address);
  if (!groups) return text;
  const [g0 = 0, g1 = 0, g2 = 0, g3 = 0, g4 = 0, g5 = 0, g6 = 0, g7 = 0] = groups;
  if (g0 === 0 && g1 === 0 && g2 === 0 && g3 === 0 && g4 === 0 && g5 === 0xffff) {
    return `${g6 >> 8}.${g6 & 255}.${g7 >> 8}.${g7 & 255}`;
  }
  return `${groups.slice(0, IPV6_PREFIX_GROUPS).map((group) => group.toString(16)).join(":")}::/64`;
}
