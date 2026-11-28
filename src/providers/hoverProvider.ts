/**
 * Hover Provider
 * Shows rich security information when hovering over a flagged code region.
 */

import * as vscode from 'vscode';
import { Scanner } from '../scanner/scanner';
import { Finding } from '../rules/securityRules';

export class SecurityHoverProvider implements vscode.HoverProvider {
  constructor(private scanner: Scanner) {}

  public provideHover(
    document: vscode.TextDocument,
    position: vscode.Position
  ): vscode.Hover | undefined {
    const findings = this.scanner.getAllFindings().get(document.uri.toString());
    if (!findings) { return undefined; }

    // Find findings that overlap the hover position
    const matches = findings.filter(
      (f) =>
        f.lineNumber === position.line &&
        position.character >= f.columnStart &&
        position.character <= f.columnEnd
    );

    if (matches.length === 0) { return undefined; }

    const md = new vscode.MarkdownString('', true);
    md.isTrusted = true;

    for (const f of matches) {
      md.appendMarkdown(`### 🔴 VibeZic — ${f.rule.id}: ${f.rule.name}\n\n`);
      md.appendMarkdown(`**Severity:** ${f.rule.severity.toUpperCase()}  \n`);
      md.appendMarkdown(`**Category:** ${f.rule.category}  \n`);
      md.appendMarkdown(`**Standard:** ${f.rule.cwe} · ${f.rule.owasp}  \n\n`);
      md.appendMarkdown(`**What's wrong:** ${f.rule.description}\n\n`);
      md.appendMarkdown(`**How to fix:** ${f.rule.remediation}\n\n`);
      md.appendMarkdown(`[Learn more about ${f.rule.cwe}](https://cwe.mitre.org/data/definitions/${f.rule.cwe.replace('CWE-', '')}.html)  \n`);
      md.appendMarkdown(`[OWASP ${f.rule.owasp}](https://owasp.org/Top10/)\n\n`);
      md.appendMarkdown('---\n');
    }

    return new vscode.Hover(md);
  }
}
