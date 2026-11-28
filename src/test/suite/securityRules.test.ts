/**
 * VibeZic Unit Tests
 * Tests the security rules engine against known vulnerable and clean code snippets.
 */

import * as assert from 'assert';
import { SECURITY_RULES, Finding } from '../../rules/securityRules';

// Minimal stub scanner for unit tests (no VS Code APIs needed)
function scanLine(line: string, languageId: string): Finding[] {
  const findings: Finding[] = [];
  for (const rule of SECURITY_RULES) {
    if (!rule.languages.includes(languageId)) { continue; }
    const match = line.match(rule.pattern);
    if (!match || match.index === undefined) { continue; }
    if (rule.filter && !rule.filter(line, match)) { continue; }
    findings.push({
      rule,
      lineNumber: 0,
      columnStart: match.index,
      columnEnd: match.index + match[0].length,
      matchedText: match[0],
      line,
    });
  }
  return findings;
}

suite('VibeZic Security Rules — Positive Cases (must detect)', () => {

  test('VZ-001: SQL injection via template literal', () => {
    const line = "db.query(`SELECT * FROM users WHERE id = ${userId}`)";
    const findings = scanLine(line, 'javascript');
    assert.ok(findings.some(f => f.rule.id === 'VZ-001'), 'Should detect SQL injection');
  });

  test('VZ-003: Python shell=True with dynamic input', () => {
    const line = 'subprocess.run(cmd, shell=True)';
    const findings = scanLine(line, 'python');
    assert.ok(findings.some(f => f.rule.id === 'VZ-003'), 'Should detect shell=True injection risk');
  });

  test('VZ-010: dangerouslySetInnerHTML with variable', () => {
    const line = '<div dangerouslySetInnerHTML={{ __html: userData }} />';
    const findings = scanLine(line, 'javascriptreact');
    assert.ok(findings.some(f => f.rule.id === 'VZ-010'), 'Should detect dangerouslySetInnerHTML');
  });

  test('VZ-020: Hardcoded API key', () => {
    const line = 'const apiKey = "sk-prod-abcdefghijklmnop1234";';
    const findings = scanLine(line, 'javascript');
    assert.ok(findings.some(f => f.rule.id === 'VZ-020'), 'Should detect hardcoded API key');
  });

  test('VZ-021: Private key in source', () => {
    const line = '-----BEGIN RSA PRIVATE KEY-----';
    const findings = scanLine(line, 'javascript');
    assert.ok(findings.some(f => f.rule.id === 'VZ-021'), 'Should detect private key');
  });

  test('VZ-022: AWS access key', () => {
    const line = 'const awsKey = "AKIAIOSFODNN7EXAMPLE";';
    const findings = scanLine(line, 'typescript');
    assert.ok(findings.some(f => f.rule.id === 'VZ-022'), 'Should detect AWS access key');
  });

  test('VZ-030: MD5 usage', () => {
    const line = 'const hash = crypto.createHash("md5").update(password).digest("hex");';
    const findings = scanLine(line, 'javascript');
    assert.ok(findings.some(f => f.rule.id === 'VZ-030'), 'Should detect MD5');
  });

  test('VZ-033: JWT algorithm none', () => {
    const line = 'jwt.sign(payload, secret, { algorithm: "none" });';
    const findings = scanLine(line, 'javascript');
    assert.ok(findings.some(f => f.rule.id === 'VZ-033'), 'Should detect JWT none algorithm');
  });

  test('VZ-040: pickle.loads in Python', () => {
    const line = 'data = pickle.loads(raw_bytes)';
    const findings = scanLine(line, 'python');
    assert.ok(findings.some(f => f.rule.id === 'VZ-040'), 'Should detect pickle.loads');
  });

  test('VZ-041: yaml.load without SafeLoader', () => {
    const line = 'config = yaml.load(user_input)';
    const findings = scanLine(line, 'python');
    assert.ok(findings.some(f => f.rule.id === 'VZ-041'), 'Should detect unsafe yaml.load');
  });

  test('VZ-042: eval with variable', () => {
    const line = 'const result = eval(userInput);';
    const findings = scanLine(line, 'javascript');
    assert.ok(findings.some(f => f.rule.id === 'VZ-042'), 'Should detect eval');
  });

  test('VZ-083: Trivial JWT secret', () => {
    const line = 'const jwtSecret = "secret";';
    const findings = scanLine(line, 'javascript');
    assert.ok(findings.some(f => f.rule.id === 'VZ-083'), 'Should detect trivial JWT secret');
  });
});

suite('VibeZic Security Rules — Negative Cases (must not detect)', () => {

  test('VZ-041: yaml.safe_load is safe', () => {
    const line = 'config = yaml.safe_load(user_input)';
    const findings = scanLine(line, 'python');
    assert.ok(!findings.some(f => f.rule.id === 'VZ-041'), 'yaml.safe_load should not trigger');
  });

  test('VZ-020: Placeholder value should not trigger', () => {
    const line = 'const apiKey = "your_api_key_here";';
    const findings = scanLine(line, 'javascript');
    assert.ok(!findings.some(f => f.rule.id === 'VZ-020'), 'Placeholder should be filtered');
  });
});
