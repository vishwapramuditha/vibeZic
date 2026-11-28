# Contributing to VibeZic

Thank you for helping make vibe-coded projects more secure! 🛡️

## Ways to Contribute

1. **Add a new security rule** — the most impactful contribution
2. **Improve false-positive filters** for existing rules
3. **Add language support** (Rust, Swift, Kotlin, …)
4. **Report bugs** or false positives via GitHub Issues
5. **Improve the HTML report** design

## Adding a New Rule

1. Open `src/rules/securityRules.ts`
2. Add your rule object to the `SECURITY_RULES` array
3. Use the next available `VZ-NNN` ID
4. Add a test case in `src/test/suite/securityRules.test.ts`
5. Run `npm test` to confirm all tests pass
6. Open a Pull Request with a description of the vulnerability and a link to CWE/OWASP

### Rule Template

```typescript
{
  id: 'VZ-NNN',
  name: 'Short human-readable name',
  category: 'injection',      // see RuleCategory type
  severity: 'high',           // critical | high | medium | low | info
  languages: ['javascript'],  // VS Code languageId values
  cwe: 'CWE-XX',
  owasp: 'AXX:2021',
  description: 'What is wrong and why it matters.',
  remediation: 'Specific actionable fix.',
  pattern: /your-regex/i,
  filter: (line, match) => {  // optional false-positive suppression
    return !line.includes('safe_alternative');
  },
}
```

## Development Setup

```bash
git clone https://github.com/VishwaPramuditha/vibeZic
cd vibeZic
npm install
npm run watch          # TypeScript watch mode
# Press F5 in VS Code to open the Extension Development Host
```

## Code of Conduct

Be respectful. This is an open, inclusive project.
