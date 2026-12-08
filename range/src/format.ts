import type { GateResult, Report } from "./report";

const SYMBOL: Record<string, string> = { caught: "caught", partial: "partial", missed: "missed", not_applicable: "-" };

function table(rows: string[][]): string[] {
  const widths = rows[0]?.map((_, column) => Math.max(...rows.map((row) => (row[column] ?? "").length))) ?? [];
  return rows.map((row) => row.map((cell, column) => cell.padEnd(widths[column] ?? 0)).join("  ").trimEnd());
}

/** The coverage matrix, scenario verdicts and uncovered techniques, as plain text. */
export function formatReport(report: Report): string {
  const lines: string[] = [];
  const modules = [...new Set(report.cells.map((cell) => cell.module))].sort();
  const techniques = [...new Set(report.cells.map((cell) => cell.technique))].sort();

  lines.push(`Coverage matrix: technique x module (policy ${report.policyVersion}, commit ${report.commit.slice(0, 12)})`, "");
  if (techniques.length === 0) {
    lines.push("(no attack scenarios)");
  } else {
    const rows: string[][] = [["technique", ...modules]];
    for (const technique of techniques) {
      rows.push([
        technique,
        ...modules.map((module) => {
          const cell = report.cells.find((candidate) => candidate.technique === technique && candidate.module === module);
          if (!cell) return "-";
          return `${SYMBOL[cell.result] ?? cell.result}${cell.knownGap ? "*" : ""}`;
        }),
      ]);
    }
    lines.push(...table(rows));
  }
  lines.push(
    "",
    "caught: the module's own signals reach the required action. partial: it signalled, but too weakly or too slowly.",
    "missed: no usable signal. -: not expected to cover the technique. *: documented known gap.",
    "",
  );

  const { attacks, benign } = report.summary;
  lines.push(
    `Attack scenarios: ${attacks.total} (${attacks.passed} pass, ${attacks.failed} fail, ${attacks.knownGaps} known gaps, ${attacks.staleKnownGaps} stale known gaps)`,
  );
  for (const result of report.scenarios) {
    if (result.kind !== "attack") continue;
    const label = result.knownGap ? (result.pass ? "STALE" : "GAP") : result.pass ? "PASS" : "FAIL";
    const detail = result.cells.map((cell) => `${cell.module} ${cell.outcome}: ${cell.note}`).join("; ");
    lines.push(`  ${label.padEnd(5)} ${result.id}  ${detail}`);
  }

  lines.push("", `Benign controls: ${benign.total} (${benign.passed} pass, ${benign.failed} fail)`);
  for (const result of report.scenarios) {
    if (result.kind !== "benign") continue;
    const detail = result.pass
      ? `strongest action ${result.strongest}`
      : result.offenders.length > 0
        ? `request ${result.offenders[0]?.request} got ${result.offenders[0]?.action} from ${result.offenders[0]?.modules.join(", ") || "the stack"}`
        : `module failures: ${result.failures.map((failure) => `${failure.module}/${failure.kind} x${failure.count}`).join(", ")}`;
    lines.push(`  ${result.pass ? "PASS" : "FAIL"}  ${result.id}  ${detail}`);
  }

  lines.push("", `Uncovered techniques: ${report.uncovered.length}`);
  for (const technique of report.uncovered) lines.push(`  ${technique}`);
  lines.push("", `Regressions vs baseline: ${report.regressions.length}`);
  for (const regression of report.regressions) lines.push(`  ${regression}`);
  return `${lines.join("\n")}\n`;
}

export function formatGate(gate: GateResult): string {
  const lines = [`Gate${gate.strict ? " (strict)" : ""}: ${gate.ok ? "PASS" : "FAIL"}`];
  for (const failure of gate.failures) lines.push(`  fail  ${failure}`);
  for (const warning of gate.warnings) lines.push(`  warn  ${warning}`);
  return `${lines.join("\n")}\n`;
}
