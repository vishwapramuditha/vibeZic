/**
 * Report Panel — WebView
 * Renders an interactive HTML security report inside VS Code.
 * Uses VS Code's webview API — no external network required.
 */

import * as vscode from 'vscode';
import { Scanner } from '../scanner/scanner';
import { Finding } from '../rules/securityRules';

export class ReportPanel {
  private static currentPanel: ReportPanel | undefined;
  private readonly _panel: vscode.WebviewPanel;
  private _disposables: vscode.Disposable[] = [];

  private constructor(panel: vscode.WebviewPanel, private scanner: Scanner) {
    this._panel = panel;
    this._update();
    this._panel.onDidDispose(() => this.dispose(), null, this._disposables);
  }

  public static createOrShow(extensionUri: vscode.Uri, scanner: Scanner): void {
    if (ReportPanel.currentPanel) {
      ReportPanel.currentPanel._panel.reveal(vscode.ViewColumn.Two);
      ReportPanel.currentPanel._update();
      return;
    }

    const panel = vscode.window.createWebviewPanel(
      'vibezicReport',
      'VibeZic Security Report',
      vscode.ViewColumn.Two,
      {
        enableScripts: true,
        retainContextWhenHidden: true,
      }
    );

    ReportPanel.currentPanel = new ReportPanel(panel, scanner);
  }

  private _update(): void {
    this._panel.webview.html = this._buildHtml();
  }

  private _buildHtml(): string {
    const allFindings = this.scanner.getAllFindings();
    const total = [...allFindings.values()].reduce((s, f) => s + f.length, 0);

    const severityCounts = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
    const categoryCounts: Record<string, number> = {};

    const fileRows: string[] = [];

    for (const [uriStr, findings] of allFindings) {
      if (findings.length === 0) { continue; }

      const fileName = uriStr.split('/').pop() ?? uriStr;

      for (const f of findings) {
        severityCounts[f.rule.severity] = (severityCounts[f.rule.severity] ?? 0) + 1;
        categoryCounts[f.rule.category] = (categoryCounts[f.rule.category] ?? 0) + 1;

        const severityClass = f.rule.severity === 'critical' || f.rule.severity === 'high'
          ? 'sev-high' : f.rule.severity === 'medium' ? 'sev-med' : 'sev-low';

        fileRows.push(`
          <tr>
            <td><span class="badge ${severityClass}">${f.rule.severity.toUpperCase()}</span></td>
            <td><code>${f.rule.id}</code></td>
            <td>${escapeHtml(f.rule.name)}</td>
            <td><code>${escapeHtml(fileName)}</code></td>
            <td>L${f.lineNumber + 1}</td>
            <td><a href="https://cwe.mitre.org/data/definitions/${f.rule.cwe.replace('CWE-', '')}.html" target="_blank">${f.rule.cwe}</a></td>
            <td>${f.rule.owasp}</td>
            <td class="remediation">${escapeHtml(f.rule.remediation)}</td>
          </tr>`);
      }
    }

    const riskScore = Math.min(100,
      severityCounts.critical * 25 +
      severityCounts.high * 10 +
      severityCounts.medium * 3 +
      severityCounts.low
    );

    const riskColour = riskScore >= 70 ? '#e53935' : riskScore >= 30 ? '#fb8c00' : '#43a047';
    const riskLabel = riskScore >= 70 ? 'HIGH RISK' : riskScore >= 30 ? 'MEDIUM RISK' : 'LOW RISK';

    return /* html */ `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>VibeZic Security Report</title>
<style>
  :root {
    --bg: var(--vscode-editor-background);
    --fg: var(--vscode-editor-foreground);
    --border: var(--vscode-panel-border);
    --accent: #7c4dff;
  }
  * { box-sizing: border-box; margin: 0; padding: 0; }
  body { font-family: var(--vscode-font-family); color: var(--fg); background: var(--bg); padding: 20px; }
  h1 { font-size: 1.6rem; margin-bottom: 4px; }
  .subtitle { opacity: .6; margin-bottom: 24px; font-size: .85rem; }
  .summary-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(140px, 1fr)); gap: 12px; margin-bottom: 28px; }
  .card { border: 1px solid var(--border); border-radius: 8px; padding: 16px; text-align: center; }
  .card .num { font-size: 2rem; font-weight: 700; }
  .card .label { font-size: .75rem; opacity: .7; margin-top: 4px; }
  .crit { color: #e53935; } .high { color: #fb8c00; } .med { color: #f9a825; } .low { color: #43a047; }
  .risk-score { border: 2px solid; border-radius: 8px; padding: 16px; display: flex; align-items: center; gap: 16px; margin-bottom: 28px; }
  .risk-num { font-size: 3rem; font-weight: 800; }
  table { width: 100%; border-collapse: collapse; font-size: .82rem; }
  th { background: var(--vscode-sideBarSectionHeader-background); padding: 8px 10px; text-align: left; }
  td { padding: 7px 10px; border-bottom: 1px solid var(--border); vertical-align: top; }
  tr:hover td { background: var(--vscode-list-hoverBackground); }
  .badge { border-radius: 4px; padding: 2px 7px; font-size: .72rem; font-weight: 700; color: #fff; }
  .sev-high { background: #e53935; }
  .sev-med { background: #fb8c00; }
  .sev-low { background: #43a047; }
  .remediation { max-width: 280px; word-break: break-word; }
  a { color: var(--vscode-textLink-foreground); }
  code { background: var(--vscode-textCodeBlock-background); border-radius: 3px; padding: 1px 4px; font-size: .78rem; }
  .empty { text-align: center; padding: 60px; opacity: .5; }
  h2 { font-size: 1.1rem; margin: 24px 0 10px; }
</style>
</head>
<body>

<h1>🛡️ VibeZic Security Report</h1>
<p class="subtitle">Generated ${new Date().toLocaleString()} — 100% offline analysis · OWASP Top 10 · CWE/SANS Top 25</p>

<div class="risk-score" style="border-color: ${riskColour}; color: ${riskColour}">
  <div class="risk-num">${riskScore}</div>
  <div>
    <strong style="font-size:1.1rem">${riskLabel}</strong><br>
    <small style="opacity:.7">Risk score based on ${total} finding(s) across your project</small>
  </div>
</div>

<div class="summary-grid">
  <div class="card"><div class="num">${total}</div><div class="label">Total Findings</div></div>
  <div class="card"><div class="num crit">${severityCounts.critical}</div><div class="label">Critical</div></div>
  <div class="card"><div class="num high">${severityCounts.high}</div><div class="label">High</div></div>
  <div class="card"><div class="num med">${severityCounts.medium}</div><div class="label">Medium</div></div>
  <div class="card"><div class="num low">${severityCounts.low}</div><div class="label">Low / Info</div></div>
  <div class="card"><div class="num">${allFindings.size}</div><div class="label">Files Affected</div></div>
</div>

<h2>📋 All Findings</h2>

${fileRows.length === 0
  ? '<div class="empty"><h2>✅ No security issues detected</h2><p>Your project looks clean — keep it that way!</p></div>'
  : `<table>
      <thead><tr>
        <th>Severity</th><th>ID</th><th>Issue</th><th>File</th><th>Line</th><th>CWE</th><th>OWASP</th><th>Remediation</th>
      </tr></thead>
      <tbody>${fileRows.join('')}</tbody>
    </table>`}

<p style="opacity:.4; font-size:.75rem; margin-top:28px;">
  VibeZic is open source (MIT) · Rules based on OWASP 2021, CWE, NIST SP 800-53 · No data leaves your machine
</p>
</body>
</html>`;
  }

  public dispose(): void {
    ReportPanel.currentPanel = undefined;
    this._panel.dispose();
    this._disposables.forEach((d) => d.dispose());
  }
}

function escapeHtml(str: string): string {
  return str
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');
}
