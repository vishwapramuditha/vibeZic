/**
 * VibeZic Scanner Engine
 * 
 * Multi-pass scanner:
 *  Pass 1 — Regex pattern matching (fast, low-level)
 *  Pass 2 — Context filter (heuristic false-positive reduction)
 * 
 * Zero external API calls. All analysis runs locally in the VS Code host process.
 */

import * as vscode from 'vscode';
import { SECURITY_RULES, SecurityRule, Finding, RuleCategory } from '../rules/securityRules';

export class Scanner {
  private diagnosticCollection: vscode.DiagnosticCollection;
  private findingsMap: Map<string, Finding[]> = new Map();

  constructor(diagnosticCollection: vscode.DiagnosticCollection) {
    this.diagnosticCollection = diagnosticCollection;
  }

  /**
   * Returns the set of enabled rule categories from user config.
   */
  private getEnabledCategories(): Set<RuleCategory> {
    const cfg = vscode.workspace.getConfiguration('vibezic');
    const enabled: RuleCategory[] = cfg.get<RuleCategory[]>('enabledRulesets') ?? [];
    return new Set(enabled);
  }

  /**
   * Scans a single TextDocument and updates VS Code diagnostics.
   */
  public scanDocument(document: vscode.TextDocument): Finding[] {
    const cfg = vscode.workspace.getConfiguration('vibezic');
    const maxSizeKB: number = cfg.get<number>('maxFileSizeKB') ?? 500;

    // Skip files that are too large
    if (document.getText().length > maxSizeKB * 1024) {
      return [];
    }

    const enabledCategories = this.getEnabledCategories();
    const langId = document.languageId;
    const lines = document.getText().split('\n');
    const findings: Finding[] = [];

    // Determine applicable rules for this language
    const applicableRules = SECURITY_RULES.filter(
      (rule) =>
        rule.languages.includes(langId) &&
        enabledCategories.has(rule.category)
    );

    for (let lineIdx = 0; lineIdx < lines.length; lineIdx++) {
      const line = lines[lineIdx];

      // Skip obvious comment-only lines
      const trimmed = line.trimStart();
      if (
        trimmed.startsWith('//') ||
        trimmed.startsWith('#') ||
        trimmed.startsWith('*') ||
        trimmed.startsWith('/*')
      ) {
        continue;
      }

      for (const rule of applicableRules) {
        const match = line.match(rule.pattern);
        if (!match) { continue; }
        if (match.index === undefined) { continue; }

        // Apply optional false-positive filter
        if (rule.filter && !rule.filter(line, match)) { continue; }

        const colStart = match.index;
        const colEnd = colStart + match[0].length;

        findings.push({
          rule,
          lineNumber: lineIdx,
          columnStart: colStart,
          columnEnd: colEnd,
          matchedText: match[0],
          line: line.trimEnd(),
        });
      }
    }

    // Store findings and push diagnostics
    const uri = document.uri;
    this.findingsMap.set(uri.toString(), findings);
    this.publishDiagnostics(uri, findings);
    return findings;
  }

  /**
   * Scans all files in the workspace respecting exclude patterns.
   */
  public async scanWorkspace(): Promise<Map<string, Finding[]>> {
    const cfg = vscode.workspace.getConfiguration('vibezic');
    const excludePatterns: string[] = cfg.get<string[]>('excludePatterns') ?? [
      '**/node_modules/**',
      '**/dist/**',
      '**/build/**',
    ];

    const exclude = `{${excludePatterns.join(',')}}`;
    const supportedExtensions = [
      '**/*.js', '**/*.jsx', '**/*.ts', '**/*.tsx',
      '**/*.py', '**/*.java', '**/*.php', '**/*.go',
      '**/*.rb', '**/*.cs',
    ];

    const include = `{${supportedExtensions.join(',')}}`;
    const uris = await vscode.workspace.findFiles(include, exclude, 2000);

    const allFindings: Map<string, Finding[]> = new Map();
    let scanned = 0;

    await vscode.window.withProgress(
      {
        location: vscode.ProgressLocation.Notification,
        title: 'VibeZic: Scanning workspace for security issues…',
        cancellable: true,
      },
      async (progress, token) => {
        for (const uri of uris) {
          if (token.isCancellationRequested) { break; }

          progress.report({
            increment: (1 / uris.length) * 100,
            message: `${uri.fsPath.split(/[\\/]/).pop()} (${++scanned}/${uris.length})`,
          });

          try {
            const doc = await vscode.workspace.openTextDocument(uri);
            const findings = this.scanDocument(doc);
            if (findings.length > 0) {
              allFindings.set(uri.toString(), findings);
            }
          } catch {
            // Skip unreadable files
          }
        }
      }
    );

    return allFindings;
  }

  /**
   * Convert findings to VS Code Diagnostics and push to the Problems panel.
   */
  private publishDiagnostics(uri: vscode.Uri, findings: Finding[]): void {
    const diagnostics: vscode.Diagnostic[] = findings.map((f) => {
      const range = new vscode.Range(
        f.lineNumber, f.columnStart,
        f.lineNumber, f.columnEnd
      );
      const severity = this.mapSeverity(f.rule.severity);
      const diag = new vscode.Diagnostic(
        range,
        `[${f.rule.id}] ${f.rule.name} (${f.rule.cwe} · ${f.rule.owasp})`,
        severity
      );
      diag.source = 'VibeZic';
      diag.code = {
        value: f.rule.id,
        target: vscode.Uri.parse(`https://cwe.mitre.org/data/definitions/${f.rule.cwe.replace('CWE-', '')}.html`),
      };
      return diag;
    });

    this.diagnosticCollection.set(uri, diagnostics);
  }

  private mapSeverity(s: string): vscode.DiagnosticSeverity {
    switch (s) {
      case 'critical': return vscode.DiagnosticSeverity.Error;
      case 'high': return vscode.DiagnosticSeverity.Error;
      case 'medium': return vscode.DiagnosticSeverity.Warning;
      case 'low': return vscode.DiagnosticSeverity.Information;
      default: return vscode.DiagnosticSeverity.Hint;
    }
  }

  public clearAll(): void {
    this.diagnosticCollection.clear();
    this.findingsMap.clear();
  }

  public getAllFindings(): Map<string, Finding[]> {
    return this.findingsMap;
  }
}
