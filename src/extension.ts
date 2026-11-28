/**
 * vibeZik — VS Code Security Extension
 * Entry point: extension.ts
 * 
 * Activated on supported language files. Provides:
 *  - Real-time scanning on save / open
 *  - Workspace-wide scan command
 *  - Webview security report panel
 *  - CodeLens and hover details (via providers)
 */

import * as vscode from 'vscode';
import { Scanner } from './scanner/scanner';
import { ReportPanel } from './providers/reportPanel';
import { SecurityCodeLensProvider } from './providers/codeLensProvider';
import { SecurityHoverProvider } from './providers/hoverProvider';
import { FindingsTreeProvider } from './providers/findingsTreeProvider';

export function activate(context: vscode.ExtensionContext): void {
  console.log('[vibeZik] Extension activating…');

  // Core diagnostic collection (shows in Problems panel)
  const diagnosticCollection = vscode.languages.createDiagnosticCollection('vibezic');
  context.subscriptions.push(diagnosticCollection);

  // Scanner instance
  const scanner = new Scanner(diagnosticCollection);

  // ── Findings Tree View ─────────────────────────────────────────────────
  const treeProvider = new FindingsTreeProvider(scanner);
  const treeView = vscode.window.createTreeView('vibezicFindings', {
    treeDataProvider: treeProvider,
    showCollapseAll: true,
  });
  context.subscriptions.push(treeView);

  // ── CodeLens Provider ──────────────────────────────────────────────────
  const codeLensProvider = new SecurityCodeLensProvider(scanner);
  const supportedLanguages = [
    { language: 'javascript' },
    { language: 'javascriptreact' },
    { language: 'typescript' },
    { language: 'typescriptreact' },
    { language: 'python' },
    { language: 'java' },
    { language: 'php' },
    { language: 'go' },
    { language: 'ruby' },
    { language: 'csharp' },
  ];
  for (const selector of supportedLanguages) {
    context.subscriptions.push(
      vscode.languages.registerCodeLensProvider(selector, codeLensProvider)
    );
    context.subscriptions.push(
      vscode.languages.registerHoverProvider(selector, new SecurityHoverProvider(scanner))
    );
  }

  // ── Commands ───────────────────────────────────────────────────────────

  // Scan current file
  context.subscriptions.push(
    vscode.commands.registerCommand('vibezic.scanFile', async () => {
      const editor = vscode.window.activeTextEditor;
      if (!editor) {
        vscode.window.showWarningMessage('vibeZik: Open a file first.');
        return;
      }
      const findings = scanner.scanDocument(editor.document);
      treeProvider.refresh();
      codeLensProvider.refresh();

      if (findings.length === 0) {
        vscode.window.showInformationMessage('✅ vibeZik: No security issues found in this file.');
      } else {
        vscode.window.showWarningMessage(
          `🔴 vibeZik: Found ${findings.length} security issue(s). Check the Problems panel.`
        );
      }
    })
  );

  // Scan workspace
  context.subscriptions.push(
    vscode.commands.registerCommand('vibezic.scanWorkspace', async () => {
      await scanner.scanWorkspace();
      treeProvider.refresh();
      codeLensProvider.refresh();
      const total = [...scanner.getAllFindings().values()].reduce((s, f) => s + f.length, 0);
      if (total === 0) {
        vscode.window.showInformationMessage('✅ vibeZik: Workspace is clean — no security issues found!');
      } else {
        const action = await vscode.window.showWarningMessage(
          `🔴 vibeZik: Found ${total} security issue(s) across the workspace.`,
          'View Report'
        );
        if (action === 'View Report') {
          vscode.commands.executeCommand('vibezic.showReport');
        }
      }
    })
  );

  // Show HTML report
  context.subscriptions.push(
    vscode.commands.registerCommand('vibezic.showReport', () => {
      ReportPanel.createOrShow(context.extensionUri, scanner);
    })
  );

  // Clear diagnostics
  context.subscriptions.push(
    vscode.commands.registerCommand('vibezic.clearDiagnostics', () => {
      scanner.clearAll();
      treeProvider.refresh();
      codeLensProvider.refresh();
      vscode.window.showInformationMessage('vibeZik: Cleared all findings.');
    })
  );

  // ── Real-time scanning on save / open ──────────────────────────────────
  const cfg = vscode.workspace.getConfiguration('vibezic');
  if (cfg.get<boolean>('enableRealTimeScan')) {
    context.subscriptions.push(
      vscode.workspace.onDidSaveTextDocument((doc) => {
        scanner.scanDocument(doc);
        treeProvider.refresh();
        codeLensProvider.refresh();
      }),
      vscode.workspace.onDidOpenTextDocument((doc) => {
        scanner.scanDocument(doc);
        treeProvider.refresh();
      })
    );

    // Scan already-open editors on startup
    vscode.workspace.textDocuments.forEach((doc) => {
      scanner.scanDocument(doc);
    });
  }

  console.log('[vibeZik] Extension activated ✓');
}

export function deactivate(): void {
  console.log('[vibeZik] Extension deactivated.');
}
