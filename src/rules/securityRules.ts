/**
 * VibeZic Security Rules Engine
 * 
 * Based on real-world security frameworks:
 *   - OWASP Top 10 (2021)
 *   - CWE/SANS Top 25
 *   - NIST SP 800-53
 *   - PCI DSS v4 requirements
 * 
 * All analysis is 100% offline / no API keys required.
 * Uses multi-pass: regex patterns + AST-aware heuristics.
 */

export type Severity = 'critical' | 'high' | 'medium' | 'low' | 'info';

export type RuleCategory =
  | 'injection'
  | 'xss'
  | 'secrets'
  | 'crypto'
  | 'auth'
  | 'deserialization'
  | 'pathTraversal'
  | 'ssrf'
  | 'insecureConfig'
  | 'deprecated';

export interface SecurityRule {
  id: string;             // e.g. VZ-001
  name: string;
  category: RuleCategory;
  severity: Severity;
  languages: string[];    // vscode languageId values
  cwe: string;            // CWE-xx
  owasp: string;          // OWASP A0x:2021
  description: string;
  remediation: string;
  pattern: RegExp;
  /**
   * Optional: a function that receives the full line and the regex match
   * and returns false to suppress a false positive.
   */
  filter?: (line: string, match: RegExpMatchArray) => boolean;
}

export interface Finding {
  rule: SecurityRule;
  lineNumber: number;   // 0-based
  columnStart: number;
  columnEnd: number;
  matchedText: string;
  line: string;
}

// ---------------------------------------------------------------------------
// Rule Definitions
// ---------------------------------------------------------------------------
export const SECURITY_RULES: SecurityRule[] = [

  // ── INJECTION (CWE-89 SQL, CWE-78 OS Cmd) ──────────────────────────────

  {
    id: 'VZ-001',
    name: 'SQL Injection via string concatenation',
    category: 'injection',
    severity: 'critical',
    languages: ['javascript', 'javascriptreact', 'typescript', 'typescriptreact'],
    cwe: 'CWE-89',
    owasp: 'A03:2021',
    description: 'Raw user input concatenated directly into an SQL query string without parameterisation.',
    remediation: 'Use parameterised queries or prepared statements. Never build SQL strings with user-controlled data.',
    pattern: /\b(pool|db|connection|client|sequelize|knex|mongoose)\.(query|execute|raw)\s*\(\s*(`[^`]*\$\{[^}]*\}[^`]*`|['"][^'"]*['"\s]*\+)/i,
  },

  {
    id: 'VZ-002',
    name: 'SQL Injection — Python cursor.execute with f-string or %',
    category: 'injection',
    severity: 'critical',
    languages: ['python'],
    cwe: 'CWE-89',
    owasp: 'A03:2021',
    description: 'cursor.execute() called with an f-string or % format, allowing SQL injection.',
    remediation: 'Pass a parameterised query tuple: cursor.execute("SELECT … WHERE id = %s", (user_id,))',
    pattern: /\b(cursor|db|conn|session)\.(execute|executemany)\s*\(\s*(f['"]|['"][^'"]*%s[^'"]*['"].*?%\s*[^,\)])/i,
  },

  {
    id: 'VZ-003',
    name: 'OS Command Injection — shell=True with variable',
    category: 'injection',
    severity: 'critical',
    languages: ['python'],
    cwe: 'CWE-78',
    owasp: 'A03:2021',
    description: 'subprocess called with shell=True and a dynamic string, enabling command injection.',
    remediation: 'Pass a list of arguments and avoid shell=True. Sanitise/validate all input if shell=True is unavoidable.',
    pattern: /\b(subprocess\.(Popen|call|run|check_output)|os\.(system|popen))\s*\(.*?shell\s*=\s*True/i,
  },

  {
    id: 'VZ-004',
    name: 'OS Command Injection — Node.js exec with template literal',
    category: 'injection',
    severity: 'critical',
    languages: ['javascript', 'javascriptreact', 'typescript', 'typescriptreact'],
    cwe: 'CWE-78',
    owasp: 'A03:2021',
    description: 'exec/execSync called with a template literal or concatenated string, enabling command injection.',
    remediation: 'Use execFile() with an argument array instead of exec(). Never interpolate user input into shell commands.',
    pattern: /\b(exec|execSync|spawn|spawnSync)\s*\(\s*(`[^`]*\$\{|['"][^'"]*['"]\s*\+)/i,
  },

  // ── XSS (CWE-79) ───────────────────────────────────────────────────────

  {
    id: 'VZ-010',
    name: 'XSS — dangerouslySetInnerHTML with variable',
    category: 'xss',
    severity: 'high',
    languages: ['javascript', 'javascriptreact', 'typescript', 'typescriptreact'],
    cwe: 'CWE-79',
    owasp: 'A03:2021',
    description: 'dangerouslySetInnerHTML is set with a dynamic value. Unescaped HTML from user input leads to XSS.',
    remediation: 'Sanitise HTML using DOMPurify before passing to dangerouslySetInnerHTML, or avoid it entirely.',
    pattern: /dangerouslySetInnerHTML\s*=\s*\{\s*\{\s*__html\s*:\s*[a-zA-Z_$][a-zA-Z0-9_.[\]$]*\s*\}\s*\}/,
  },

  {
    id: 'VZ-011',
    name: 'XSS — innerHTML assignment with variable',
    category: 'xss',
    severity: 'high',
    languages: ['javascript', 'javascriptreact', 'typescript', 'typescriptreact'],
    cwe: 'CWE-79',
    owasp: 'A03:2021',
    description: 'Direct assignment to innerHTML with a non-literal value may introduce XSS.',
    remediation: 'Use textContent for plain text. If HTML is required, sanitise with DOMPurify.',
    pattern: /\.innerHTML\s*=\s*(?!['"`])/,
    filter: (line) => !line.trim().startsWith('//') && !line.trim().startsWith('*'),
  },

  {
    id: 'VZ-012',
    name: 'XSS — document.write with variable',
    category: 'xss',
    severity: 'high',
    languages: ['javascript', 'javascriptreact', 'typescript', 'typescriptreact'],
    cwe: 'CWE-79',
    owasp: 'A03:2021',
    description: 'document.write() with dynamic input is a classic XSS sink.',
    remediation: 'Avoid document.write() entirely. Use DOM APIs with textContent.',
    pattern: /document\.write\s*\(\s*(?!['"`])/,
  },

  {
    id: 'VZ-013',
    name: 'XSS — Jinja2/Flask |safe filter on user data',
    category: 'xss',
    severity: 'high',
    languages: ['python', 'html'],
    cwe: 'CWE-79',
    owasp: 'A03:2021',
    description: 'Using the |safe Jinja2 filter marks content as safe without sanitisation, allowing XSS.',
    remediation: 'Remove |safe or sanitise the value with markupsafe.escape() before rendering.',
    pattern: /\|\s*safe\b/,
  },

  // ── SECRETS / HARDCODED CREDENTIALS (CWE-798) ──────────────────────────

  {
    id: 'VZ-020',
    name: 'Hardcoded secret — API key or password',
    category: 'secrets',
    severity: 'critical',
    languages: ['javascript', 'javascriptreact', 'typescript', 'typescriptreact', 'python', 'java', 'go', 'ruby', 'php', 'csharp'],
    cwe: 'CWE-798',
    owasp: 'A02:2021',
    description: 'A secret, password, or API key appears to be hardcoded in source code.',
    remediation: 'Move secrets to environment variables or a secrets manager (e.g., dotenv, Vault, AWS Secrets Manager). Never commit secrets to version control.',
    pattern: /(?:api[_\-]?key|secret[_\-]?key|password|passwd|api[_\-]?secret|auth[_\-]?token|access[_\-]?token|private[_\-]?key|client[_\-]?secret)\s*[:=]\s*['"`][a-zA-Z0-9+/=._\-]{8,}/i,
    filter: (line) => {
      const lower = line.toLowerCase();
      // Skip obvious placeholder values
      return !lower.includes('your_') && !lower.includes('xxxx') && !lower.includes('placeholder') && !lower.includes('example') && !lower.includes('changeme') && !lower.includes('*****');
    },
  },

  {
    id: 'VZ-021',
    name: 'Hardcoded private key (PEM block)',
    category: 'secrets',
    severity: 'critical',
    languages: ['javascript', 'javascriptreact', 'typescript', 'typescriptreact', 'python', 'java', 'go', 'ruby', 'php', 'csharp'],
    cwe: 'CWE-798',
    owasp: 'A02:2021',
    description: 'A PEM-encoded private key is embedded in source code.',
    remediation: 'Remove the private key immediately, rotate it, and store it securely outside source control.',
    pattern: /-----BEGIN\s+(RSA |DSA |EC |OPENSSH )?PRIVATE KEY-----/,
  },

  {
    id: 'VZ-022',
    name: 'AWS access key hardcoded',
    category: 'secrets',
    severity: 'critical',
    languages: ['javascript', 'javascriptreact', 'typescript', 'typescriptreact', 'python', 'java', 'go', 'ruby', 'php', 'csharp'],
    cwe: 'CWE-798',
    owasp: 'A02:2021',
    description: 'An AWS Access Key ID pattern was detected in source code.',
    remediation: 'Use IAM roles, instance profiles, or AWS Secrets Manager instead of hardcoded credentials.',
    pattern: /AKIA[0-9A-Z]{16}/,
  },

  // ── CRYPTOGRAPHIC FAILURES (CWE-327, CWE-328, CWE-330) ────────────────

  {
    id: 'VZ-030',
    name: 'Weak hashing algorithm — MD5',
    category: 'crypto',
    severity: 'high',
    languages: ['javascript', 'javascriptreact', 'typescript', 'typescriptreact', 'python', 'java', 'go', 'ruby', 'php', 'csharp'],
    cwe: 'CWE-328',
    owasp: 'A02:2021',
    description: 'MD5 is cryptographically broken and must not be used for security-sensitive operations.',
    remediation: 'Use SHA-256 or SHA-3 for integrity checks. For password storage, use bcrypt, argon2, or scrypt.',
    pattern: /\b(md5|createHash\s*\(\s*['"]md5['"]\s*\)|hashlib\.md5\s*\()/i,
  },

  {
    id: 'VZ-031',
    name: 'Weak hashing algorithm — SHA-1',
    category: 'crypto',
    severity: 'medium',
    languages: ['javascript', 'javascriptreact', 'typescript', 'typescriptreact', 'python', 'java', 'go', 'ruby', 'php', 'csharp'],
    cwe: 'CWE-328',
    owasp: 'A02:2021',
    description: 'SHA-1 is deprecated for security use; collision attacks are practical.',
    remediation: 'Migrate to SHA-256 or SHA-3.',
    pattern: /\b(sha1|createHash\s*\(\s*['"]sha1['"]\s*\)|hashlib\.sha1\s*\()/i,
  },

  {
    id: 'VZ-032',
    name: 'Insecure random number generator',
    category: 'crypto',
    severity: 'medium',
    languages: ['javascript', 'javascriptreact', 'typescript', 'typescriptreact', 'python'],
    cwe: 'CWE-330',
    owasp: 'A02:2021',
    description: 'Math.random() / random.random() are not cryptographically secure and must not be used for tokens, session IDs, or passwords.',
    remediation: 'Use crypto.randomBytes() (Node.js) or secrets module (Python) for security-sensitive randomness.',
    pattern: /\b(Math\.random\s*\(\s*\)|random\.random\s*\(\s*\)|random\.randint\s*\()/,
  },

  {
    id: 'VZ-033',
    name: 'JWT algorithm set to "none"',
    category: 'crypto',
    severity: 'critical',
    languages: ['javascript', 'javascriptreact', 'typescript', 'typescriptreact', 'python'],
    cwe: 'CWE-347',
    owasp: 'A02:2021',
    description: 'Setting JWT algorithm to "none" disables signature verification, allowing token forgery.',
    remediation: 'Always specify a strong algorithm (HS256, RS256, ES256). Reject tokens with alg: none.',
    pattern: /algorithm\s*[:=]\s*['"`]none['"`]/i,
  },

  // ── INSECURE DESERIALIZATION (CWE-502) ─────────────────────────────────

  {
    id: 'VZ-040',
    name: 'Insecure deserialization — Python pickle.loads',
    category: 'deserialization',
    severity: 'critical',
    languages: ['python'],
    cwe: 'CWE-502',
    owasp: 'A08:2021',
    description: 'pickle.loads() on untrusted data allows arbitrary code execution.',
    remediation: 'Never unpickle data from untrusted sources. Use json.loads() or a safe serialisation format.',
    pattern: /\bpickle\.(loads?|Unpickler)\s*\(/,
  },

  {
    id: 'VZ-041',
    name: 'Insecure deserialization — Python yaml.load without SafeLoader',
    category: 'deserialization',
    severity: 'high',
    languages: ['python'],
    cwe: 'CWE-502',
    owasp: 'A08:2021',
    description: 'yaml.load() without an explicit Loader= argument executes arbitrary Python. Use yaml.safe_load().',
    remediation: 'Replace yaml.load(data) with yaml.safe_load(data) or yaml.load(data, Loader=yaml.SafeLoader).',
    pattern: /\byaml\.load\s*\((?!.*Loader\s*=\s*yaml\.SafeLoader)/,
  },

  {
    id: 'VZ-042',
    name: 'Insecure deserialization — eval() on user data',
    category: 'deserialization',
    severity: 'critical',
    languages: ['javascript', 'javascriptreact', 'typescript', 'typescriptreact', 'python'],
    cwe: 'CWE-95',
    owasp: 'A03:2021',
    description: 'eval() executes arbitrary code. Using it on external data is a critical vulnerability.',
    remediation: 'Replace eval() with JSON.parse() for data or use safer alternatives. Never pass user input to eval().',
    pattern: /\beval\s*\(\s*(?!['"`])/,
    filter: (line) => !line.trim().startsWith('//') && !line.trim().startsWith('#'),
  },

  // ── PATH TRAVERSAL (CWE-22) ────────────────────────────────────────────

  {
    id: 'VZ-050',
    name: 'Path traversal — Node.js fs with request parameter',
    category: 'pathTraversal',
    severity: 'high',
    languages: ['javascript', 'javascriptreact', 'typescript', 'typescriptreact'],
    cwe: 'CWE-22',
    owasp: 'A01:2021',
    description: 'File system operations using unsanitised request parameters allow path traversal attacks (e.g., ../../../../etc/passwd).',
    remediation: 'Use path.resolve() and validate the resulting path is within your intended base directory.',
    pattern: /\bfs\.(readFile|readFileSync|writeFile|writeFileSync|existsSync|createReadStream|createWriteStream)\s*\(\s*(req\.|request\.|params\.|query\.)/,
  },

  {
    id: 'VZ-051',
    name: 'Path traversal — Python open() with user input',
    category: 'pathTraversal',
    severity: 'high',
    languages: ['python'],
    cwe: 'CWE-22',
    owasp: 'A01:2021',
    description: 'open() called directly with request/input data allows path traversal.',
    remediation: 'Use os.path.realpath() and verify the path is under the allowed base directory.',
    pattern: /\bopen\s*\(\s*(request\.(args|form|values|files)|input\s*\()/,
  },

  // ── SERVER-SIDE REQUEST FORGERY (CWE-918) ──────────────────────────────

  {
    id: 'VZ-060',
    name: 'SSRF — HTTP request to user-controlled URL',
    category: 'ssrf',
    severity: 'high',
    languages: ['javascript', 'javascriptreact', 'typescript', 'typescriptreact'],
    cwe: 'CWE-918',
    owasp: 'A10:2021',
    description: 'Making HTTP requests to a URL derived from user input allows Server-Side Request Forgery, which can expose internal services.',
    remediation: 'Validate and allowlist URLs. Block private IP ranges (127.0.0.0/8, 10.0.0.0/8, 192.168.0.0/16, 169.254.0.0/16).',
    pattern: /\b(fetch|axios\.get|axios\.post|axios|http\.get|https\.get|request\.get)\s*\(\s*(req\.|request\.|params\.|query\.|body\.)/,
  },

  {
    id: 'VZ-061',
    name: 'SSRF — Python requests to user-controlled URL',
    category: 'ssrf',
    severity: 'high',
    languages: ['python'],
    cwe: 'CWE-918',
    owasp: 'A10:2021',
    description: 'requests.get/post called with a URL from user input enables SSRF.',
    remediation: 'Validate the URL against an allowlist and block requests to private/internal addresses.',
    pattern: /\b(requests\.(get|post|put|delete|head|patch)|urllib\.request\.urlopen)\s*\(\s*(request\.(args|form|values)|input\s*\()/,
  },

  // ── AUTHENTICATION ISSUES (CWE-306, CWE-287) ───────────────────────────

  {
    id: 'VZ-070',
    name: 'Broken authentication — Express route with no middleware',
    category: 'auth',
    severity: 'medium',
    languages: ['javascript', 'javascriptreact', 'typescript', 'typescriptreact'],
    cwe: 'CWE-306',
    owasp: 'A07:2021',
    description: 'Route handler has no apparent authentication middleware. Sensitive routes should require authentication.',
    remediation: 'Add an authentication middleware (e.g., passport.authenticate, JWT verify) before the route handler.',
    pattern: /\b(app|router)\.(get|post|put|delete|patch)\s*\(\s*['"`][^'"`]*(?:admin|dashboard|profile|account|user|settings)[^'"`]*['"`]\s*,\s*(?:async\s*)?\(req/i,
  },

  {
    id: 'VZ-071',
    name: 'Weak password comparison — timing-unsafe equality',
    category: 'auth',
    severity: 'high',
    languages: ['javascript', 'javascriptreact', 'typescript', 'typescriptreact', 'python'],
    cwe: 'CWE-287',
    owasp: 'A07:2021',
    description: 'Comparing passwords with == or === is vulnerable to timing attacks.',
    remediation: 'Use a constant-time comparison function (crypto.timingSafeEqual in Node.js, hmac.compare_digest in Python).',
    pattern: /(?:password|passwd|token|secret)\s*(?:===?|!==?)\s*(?:req\.|request\.|body\.|params\.|[a-zA-Z_$][a-zA-Z0-9_$]*)/i,
  },

  // ── INSECURE CONFIGURATION (CWE-16) ────────────────────────────────────

  {
    id: 'VZ-080',
    name: 'Debug mode enabled in production config',
    category: 'insecureConfig',
    severity: 'medium',
    languages: ['javascript', 'javascriptreact', 'typescript', 'typescriptreact', 'python'],
    cwe: 'CWE-16',
    owasp: 'A05:2021',
    description: 'debug=True or DEBUG=True in what appears to be a production configuration exposes detailed error messages.',
    remediation: 'Set debug=False in production. Use environment variables to toggle debug mode.',
    pattern: /\b(?:debug|DEBUG)\s*[:=]\s*(?:True|true|1)\b/,
  },

  {
    id: 'VZ-081',
    name: 'CORS wildcard origin allowed',
    category: 'insecureConfig',
    severity: 'medium',
    languages: ['javascript', 'javascriptreact', 'typescript', 'typescriptreact', 'python'],
    cwe: 'CWE-942',
    owasp: 'A05:2021',
    description: 'CORS configured to allow any origin (*) makes the API accessible from any website.',
    remediation: 'Restrict CORS to specific trusted origins using an explicit allowlist.',
    pattern: /(?:origin|Access-Control-Allow-Origin)\s*[:=]\s*['"`]\*['"`]/i,
  },

  {
    id: 'VZ-082',
    name: 'HTTP only (not HTTPS) for sensitive operations',
    category: 'insecureConfig',
    severity: 'low',
    languages: ['javascript', 'javascriptreact', 'typescript', 'typescriptreact', 'python'],
    cwe: 'CWE-319',
    owasp: 'A02:2021',
    description: 'Using http:// (not https://) for external connections transmits data in plaintext.',
    remediation: 'Use https:// for all external connections. Enforce HSTS in production.',
    pattern: /(?:url|endpoint|baseURL|host)\s*[:=]\s*['"`]http:\/\/(?!localhost|127\.0\.0\.1)/i,
  },

  {
    id: 'VZ-083',
    name: 'JWT secret key is too short or trivial',
    category: 'insecureConfig',
    severity: 'high',
    languages: ['javascript', 'javascriptreact', 'typescript', 'typescriptreact', 'python'],
    cwe: 'CWE-521',
    owasp: 'A02:2021',
    description: 'JWT signing secret is very short or uses a common trivial value, making it brute-forceable.',
    remediation: 'Use a cryptographically random secret of at least 256 bits (32 bytes). Store it in an environment variable.',
    pattern: /(?:jwt|jwtSecret|JWT_SECRET|secret)\s*[:=]\s*['"`](?:secret|password|123456|test|key|mysecret|changeme|default|abc123)['"` ]/i,
  },

  // ── DEPRECATED / DANGEROUS APIs ────────────────────────────────────────

  {
    id: 'VZ-090',
    name: 'Use of deprecated crypto algorithm — DES/3DES/RC4',
    category: 'deprecated',
    severity: 'high',
    languages: ['javascript', 'javascriptreact', 'typescript', 'typescriptreact', 'python'],
    cwe: 'CWE-327',
    owasp: 'A02:2021',
    description: 'DES, 3DES (Triple-DES), and RC4 are cryptographically broken symmetric ciphers.',
    remediation: 'Use AES-256-GCM for symmetric encryption.',
    pattern: /\b(des|des3|3des|triple.?des|rc4|arcfour)\b/i,
  },

  {
    id: 'VZ-091',
    name: 'prototype pollution risk — user object merge',
    category: 'injection',
    severity: 'high',
    languages: ['javascript', 'javascriptreact', 'typescript', 'typescriptreact'],
    cwe: 'CWE-915',
    owasp: 'A08:2021',
    description: 'Merging user-controlled data into an object without prototype protection may allow prototype pollution.',
    remediation: 'Use Object.assign(Object.create(null), userInput) or lodash merge with proper defences. Validate JSON keys.',
    pattern: /Object\.assign\s*\(\s*(?!Object\.create\s*\(\s*null)[a-zA-Z_$][a-zA-Z0-9_$]*\s*,\s*(req\.|request\.|body\.|params\.|query\.)/,
  },
];
