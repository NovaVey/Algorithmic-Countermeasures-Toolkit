import fc from "fast-check";
import { describe, expect, it } from "vitest";
import { normalizeIp } from "../src";

describe("normalizeIp", () => {
  it("keeps an IPv4 address as it is", () => {
    expect(normalizeIp("203.0.113.7")).toBe("203.0.113.7");
  });

  it("gives an IPv4-mapped IPv6 address the key of the IPv4 address", () => {
    expect(normalizeIp("::ffff:203.0.113.7")).toBe("203.0.113.7");
    expect(normalizeIp("::FFFF:cb00:7107")).toBe("203.0.113.7");
    expect(normalizeIp("0:0:0:0:0:ffff:203.0.113.7")).toBe("203.0.113.7");
  });

  it("gives every spelling of one IPv6 address one key", () => {
    const spellings = ["2001:db8::1", "2001:0db8:0:0:0:0:0:1", "2001:DB8:0000:0000:0000:0000:0000:0001", "2001:db8:0:0::1", " 2001:db8::1 ", "2001:db8::1%eth0"];
    expect(new Set(spellings.map(normalizeIp)).size).toBe(1);
  });

  it("groups the addresses of one /64 under one key, and separates different /64s", () => {
    const key = normalizeIp("2001:db8:1:2::1");
    expect(normalizeIp("2001:db8:1:2:ffff:ffff:ffff:ffff")).toBe(key);
    expect(normalizeIp("2001:db8:1:2:abcd::9")).toBe(key);
    expect(normalizeIp("2001:db8:1:3::1")).not.toBe(key);
    expect(normalizeIp("2001:db9:1:2::1")).not.toBe(key);
  });

  it("is not fooled by a /64 that begins with zeros", () => {
    expect(normalizeIp("::1")).toBe(normalizeIp("0:0:0:0:0:0:0:1"));
    expect(normalizeIp("::1")).not.toBe(normalizeIp("1::1"));
  });

  it("ignores a port, so that opening a new source port is not a new client", () => {
    expect(normalizeIp("203.0.113.7:51234")).toBe("203.0.113.7");
    expect(normalizeIp("203.0.113.7:80")).toBe(normalizeIp("203.0.113.7"));
    expect(normalizeIp("[2001:db8::1]:443")).toBe(normalizeIp("2001:db8::1"));
    expect(normalizeIp("[2001:DB8:0:0:0:0:0:1]")).toBe(normalizeIp("2001:db8::1"));
    expect(normalizeIp("[::ffff:203.0.113.7]:8080")).toBe("203.0.113.7");
  });

  it("does not mistake something else for a port", () => {
    expect(normalizeIp("203.0.113.7:")).toBe("203.0.113.7:");
    expect(normalizeIp("203.0.113.7:abc")).toBe("203.0.113.7:abc");
    expect(normalizeIp("203.0.113.7:123456")).toBe("203.0.113.7:123456");
    expect(normalizeIp("host:80")).toBe("host:80");
  });

  it("keeps anything that is not an address, in lower case, so a host can pass a label", () => {
    expect(normalizeIp("Unknown")).toBe("unknown");
    expect(normalizeIp("::::")).toBe("::::");
    expect(normalizeIp("1.2.3")).toBe("1.2.3");
    expect(normalizeIp("01.2.3.4")).toBe("01.2.3.4"); // not a canonical address, so no address's key
  });

  it("agrees across spellings for any address", () => {
    const groups = fc.array(fc.integer({ min: 0, max: 0xffff }), { minLength: 8, maxLength: 8 });
    fc.assert(
      fc.property(groups, fc.boolean(), (values, upper) => {
        const plain = values.map((value) => value.toString(16)).join(":");
        const padded = values.map((value) => value.toString(16).padStart(4, "0")).join(":");
        const spelled = upper ? padded.toUpperCase() : padded;
        expect(normalizeIp(spelled)).toBe(normalizeIp(plain));
      }),
    );
  });

  it("never throws, whatever it is given", () => {
    fc.assert(fc.property(fc.string({ unit: "binary", maxLength: 80 }), (text) => typeof normalizeIp(text) === "string"));
  });
});
