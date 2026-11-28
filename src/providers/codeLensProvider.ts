/**
 * CodeLens Provider
 * Shows an inline "🔴 N issues" / "✅ Clean" lens above each function
 * that has findings reported by VibeZic.
 */

import * as vscode from 'vscode';
import { Scanner } from '../scanner/scanner';

export class SecurityCodeLensProvider implements vscode.CodeLensProvider {
  private _onDidChangeCodeLenses = new vscode.EventEmitter<void>();
  public readonly onDidChangeCodeLenses = this._onDidChangeCodeLenses.event;

  constructor(private scanner: Scanner) {}

  public refresh(): void {
    this._onDidChangeCodeLenses.fire();
  }

  public provideCodeLenses(document: vscode.TextDocument): vscode.CodeLens[] {
    const findings = this.scanner.getAllFindings().get(document.uri.toString());
    if (!findings || findings.length === 0) {
      return [
        new vscode.CodeLens(
          new vscode.Range(0, 0, 0, 0),
          {
            title: '✅ VibeZic: No security issues detected',
            command: '',
          }
        ),
      ];
    }

    // Group findings by line, show one lens per affected line
    const byLine = new Map<number, typeof findings>();
    for (const f of findings) {
      const existing = byLine.get(f.lineNumber) ?? [];
      existing.push(f);
      byLine.set(f.lineNumber, existing);
    }

    const lenses: vscode.CodeLens[] = [];
    for (const [line, fs] of byLine) {
      const range = new vscode.Range(line, 0, line, 0);
      const ids = fs.map((f) => f.rule.id).join(', ');
      lenses.push(
        new vscode.CodeLens(range, {
          title: `🔴 VibeZic: ${fs.length} issue(s) — ${ids}`,
          command: 'vibezic.showReport',
          tooltip: fs.map((f) => `${f.rule.id}: ${f.rule.description}`).join('\n'),
        })
      );
    }

    return lenses;
  }
}
