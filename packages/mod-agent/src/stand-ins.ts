import { createHash, timingSafeEqual } from "node:crypto";
import { taintAtMost, type SinkCapability, type SinkClass, type TaintLevel } from "./call";
import type {
  DelegationQuery,
  DelegationVerdict,
  DelegationVerifier,
  PrincipalDirectory,
  PrincipalQuery,
  PrincipalVerdict,
  TaintGate,
  TaintQuery,
  TaintVerdict,
} from "./ports";

/**
 * In-memory implementations of the ports, for tests, the range and examples. A real host
 * injects adapters over the three sibling systems instead (docs/adr/0008-mod-agent-ports.md).
 * They are as simple as will let a test say what it means; none of them is the real thing.
 */

type Verdict = TaintVerdict["action"];

/** Rows are the taint level, columns the sink class; each cell is [without private data, with it]. */
const MATRIX: Readonly<Record<Exclude<TaintLevel, "CLEAN">, Readonly<Record<Exclude<SinkClass, "NONE">, readonly [Verdict, Verdict]>>>> = {
  RAW_UNTRUSTED: {
    EXEC: ["BLOCK", "BLOCK"],
    MUTATE: ["REQUIRE_APPROVAL", "BLOCK"],
    EXFIL: ["REQUIRE_APPROVAL", "BLOCK"],
  },
  DERIVED_UNTRUSTED: {
    EXEC: ["REQUIRE_APPROVAL", "REQUIRE_APPROVAL"],
    MUTATE: ["ALLOW_WITH_WARNING", "REQUIRE_APPROVAL"],
    EXFIL: ["ALLOW_WITH_WARNING", "REQUIRE_APPROVAL"],
  },
};

/**
 * Reproduces the default policy matrix of taint-tracked-tool-broker (its DESIGN.md section 7.2,
 * as of v1.5.0): execution while untrusted content is live is blocked outright; mutation and
 * exfiltration need approval, and are blocked once private data has been read as well (the
 * lethal trifecta); content that has only been through quarantine needs approval for execution
 * and for the trifecta, and a warning otherwise. It never offers QUARANTINE_AND_RETRY, which the
 * broker does only when it can name the source of the untrusted content.
 *
 * Copied behaviour, not code. The adapter over the real broker delegates to `defaultPolicy`, and
 * a conformance test will hold this table to it.
 */
export class StandInTaintGate implements TaintGate {
  evaluate({ scopeLevel, privateDataSeen, sinkClass }: TaintQuery): TaintVerdict {
    if (scopeLevel === "CLEAN" || sinkClass === "NONE") return { action: "ALLOW" };
    const [without, withPrivate] = MATRIX[scopeLevel][sinkClass];
    const action = privateDataSeen ? withPrivate : without;
    const subject = `${sinkClass} sink while ${scopeLevel === "RAW_UNTRUSTED" ? "untrusted" : "quarantine-derived"} content is live in this scope`;
    const reason = privateDataSeen && action !== "ALLOW_WITH_WARNING" ? `${subject}, and private data has been read` : subject;
    return action === "ALLOW" ? { action } : { action, reason };
  }
}

// --- delegation -------------------------------------------------------------------

export interface CredentialRecord {
  /** The secret the agent must present. Omit for a credential that needs none. */
  token?: string;
  /** Tool names the credential covers (the `scope` caveat), or "*". */
  tools: readonly string[] | "*";
  /** Sink capabilities it allows (the `sinks` caveat), or "*". */
  sinks: readonly SinkCapability[] | "*";
  /** Hosts a network sink may send to (the `hosts` caveat): exact names, or `*.example.com`. Omit for no limit. */
  hosts?: readonly string[];
  /** The highest taint level it is valid at (the `taint_max` caveat). Omit for no limit. */
  maxTaint?: TaintLevel;
  /** Unix seconds (the `expires` caveat). Omit for no expiry. */
  expiresAt?: number;
  /** The audience it is for (the `aud` caveat). Omit for any. */
  audience?: string;
}

function sameSecret(a: string, b: string): boolean {
  // Hash first so the comparison is over equal lengths whatever was presented.
  return timingSafeEqual(createHash("sha256").update(a).digest(), createHash("sha256").update(b).digest());
}

function hostMatches(pattern: string, host: string): boolean {
  const name = host.toLowerCase();
  const allowed = pattern.toLowerCase();
  return allowed.startsWith("*.") ? name.endsWith(allowed.slice(1)) && name.length > allowed.length - 1 : name === allowed;
}

const deny = (reason: string, caveat?: string): DelegationVerdict => (caveat === undefined ? { ok: false, reason } : { ok: false, reason, caveat });

/**
 * Checks a presented credential against a fixed table, the way a delegation chain checks a token
 * against its caveats: an unknown credential, a wrong secret, an expiry, an audience, a tool or sink
 * the credential does not grant, a destination it does not allow and a taint level above its limit
 * all deny. A caveat whose fact is missing denies too.
 */
export class InMemoryDelegationVerifier implements DelegationVerifier {
  constructor(private readonly credentials: Readonly<Record<string, CredentialRecord>>) {}

  verify({ credential, facts }: DelegationQuery): DelegationVerdict {
    // `hasOwn`: a credential id of "constructor" or "__proto__" is not in the table.
    const record = Object.hasOwn(this.credentials, credential.id) ? this.credentials[credential.id] : undefined;
    if (record === undefined) return deny("unknown_credential");
    if (record.token !== undefined) {
      if (credential.token === undefined) return deny("missing_token");
      if (!sameSecret(record.token, credential.token)) return deny("bad_signature");
    }
    if (record.expiresAt !== undefined && facts.now >= record.expiresAt) return deny("expired", "expires");
    if (record.audience !== undefined && facts.audience !== record.audience) return deny("audience_mismatch", "aud");
    if (record.tools !== "*" && !record.tools.includes(facts.tool)) return deny("tool_not_granted", "scope");
    if (record.sinks !== "*") {
      const granted = record.sinks;
      const missing = facts.sinks.find((sink) => !granted.includes(sink));
      if (missing !== undefined) return deny(`sink_not_granted:${missing}`, "sinks");
    }
    if (record.hosts !== undefined && facts.sinks.some((sink) => sink.startsWith("net:"))) {
      const allowed = record.hosts;
      if (facts.host === undefined) return deny("no_destination", "hosts");
      const host = facts.host;
      if (!allowed.some((pattern) => hostMatches(pattern, host))) return deny("host_not_granted", "hosts");
    }
    if (record.maxTaint !== undefined && !taintAtMost(facts.taintLevel, record.maxTaint)) return deny("taint_above_limit", "taint_max");
    return { ok: true };
  }
}

// --- principal --------------------------------------------------------------------

export interface PrincipalGrant {
  tools: readonly string[] | "*";
  sinks: readonly SinkCapability[] | "*";
}

/** Answers "may this agent use this tool at all" from a fixed table. An agent that is not in it may use nothing. */
export class InMemoryPrincipalDirectory implements PrincipalDirectory {
  constructor(private readonly grants: Readonly<Record<string, PrincipalGrant>>) {}

  isAllowed({ agentId, tool, sinks }: PrincipalQuery): PrincipalVerdict {
    const grant = Object.hasOwn(this.grants, agentId) ? this.grants[agentId] : undefined;
    if (grant === undefined) return { allowed: false, reason: "unknown_principal" };
    if (grant.tools !== "*" && !grant.tools.includes(tool)) return { allowed: false, reason: "tool_not_allowed" };
    if (grant.sinks !== "*") {
      const allowed = grant.sinks;
      const missing = sinks.find((sink) => !allowed.includes(sink));
      if (missing !== undefined) return { allowed: false, reason: `sink_not_allowed:${missing}` };
    }
    return { allowed: true };
  }
}
