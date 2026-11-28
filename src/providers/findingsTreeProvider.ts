/**
 * Findings Tree View Provider
 * Populates the vibeZik sidebar panel with a tree of findings grouped by file.
 */

import * as vscode from 'vscode';
import * as path from 'path';
import { Scanner } from '../scanner/scanner';
import { Finding } from '../rules/securityRules';

export class FindingsTreeProvider implements vscode.TreeDataProvider<TreeNode> {
  private _onDidChangeTreeData = new vscode.EventEmitter<TreeNode | undefined | void>();
  public readonly onDidChangeTreeData = this._onDidChangeTreeData.event;

  constructor(private scanner: Scanner) {}

  public refresh(): void {
    this._onDidChangeTreeData.fire();
  }

  public getTreeItem(element: TreeNode): vscode.TreeItem {
    return element;
  }

  public getChildren(element?: TreeNode): TreeNode[] {
    const allFindings = this.scanner.getAllFindings();

    if (!element) {
      // Root: one node per file that has findings
      const nodes: TreeNode[] = [];
      for (const [uriStr, findings] of allFindings) {
        if (findings.length === 0) { continue; }
        const uri = vscode.Uri.parse(uriStr);
        const fileName = path.basename(uri.fsPath);
        const criticalCount = findings.filter(f => f.rule.severity === 'critical' || f.rule.severity === 'high').length;
        const icon = criticalCount > 0
          ? new vscode.ThemeIcon('error', new vscode.ThemeColor('errorForeground'))
          : new vscode.ThemeIcon('warning', new vscode.ThemeColor('editorWarning.foreground'));

        const node = new TreeNode(
          `${fileName} (${findings.length})`,
          vscode.TreeItemCollapsibleState.Collapsed,
          icon,
          uriStr
        );
        node.description = uri.fsPath;
        node.tooltip = `${findings.length} issue(s) in ${uri.fsPath}`;
        nodes.push(node);
      }

      if (nodes.length === 0) {
        const clean = new TreeNode(
          '✅ No security issues found',
          vscode.TreeItemCollapsibleState.None,
          new vscode.ThemeIcon('pass')
        );
        clean.tooltip = 'Run vibeZik: Scan to analyse your code.';
        return [clean];
      }

      return nodes;
    }

    // Children: individual findings for a file
    if (!element.uriStr) { return []; }
    const findings = allFindings.get(element.uriStr);
    if (!findings) { return []; }

    return findings.map((f) => {
      const icon = this.severityIcon(f.rule.severity);
      const node = new TreeNode(
        `[${f.rule.id}] ${f.rule.name}`,
        vscode.TreeItemCollapsibleState.None,
        icon
      );
      node.description = `Line ${f.lineNumber + 1}`;
      node.tooltip = `${f.rule.severity.toUpperCase()} · ${f.rule.cwe} · ${f.rule.owasp}\n\n${f.rule.description}`;
      node.command = {
        command: 'vscode.open',
        title: 'Go to finding',
        arguments: [
          vscode.Uri.parse(element.uriStr!),
          {
            selection: new vscode.Range(f.lineNumber, f.columnStart, f.lineNumber, f.columnEnd),
          },
        ],
      };
      return node;
    });
  }

  private severityIcon(severity: string): vscode.ThemeIcon {
    switch (severity) {
      case 'critical': return new vscode.ThemeIcon('error', new vscode.ThemeColor('errorForeground'));
      case 'high': return new vscode.ThemeIcon('warning', new vscode.ThemeColor('editorWarning.foreground'));
      case 'medium': return new vscode.ThemeIcon('info', new vscode.ThemeColor('editorInfo.foreground'));
      default: return new vscode.ThemeIcon('circle-outline');
    }
  }
}

class TreeNode extends vscode.TreeItem {
  constructor(
    label: string,
    collapsibleState: vscode.TreeItemCollapsibleState,
    iconPath?: vscode.ThemeIcon,
    public uriStr?: string
  ) {
    super(label, collapsibleState);
    if (iconPath) { this.iconPath = iconPath; }
  }
}
