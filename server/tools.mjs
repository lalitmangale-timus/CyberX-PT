// Registry of external security tools the backend can run.
// args(target) ALWAYS returns an argv array — the target is a single element,
// never interpolated into a shell string, so command injection is not possible.

import path from 'node:path';
import { fileURLToPath } from 'node:url';

const here = path.dirname(fileURLToPath(import.meta.url));
export const WORDLIST = path.join(here, 'wordlists', 'common.txt');

/**
 * inputType drives the UI field and validation:
 *   host  – hostname or IP            (nmap)
 *   url   – http(s) URL               (nuclei, sqlmap, ffuf)
 *   term  – free-text search term     (searchsploit)
 *   path  – local filesystem path     (semgrep)
 *   none  – no target needed          (docker)
 */
export const TOOLS = [
  {
    id: 'nmap',
    bin: 'nmap',
    desc: 'Network port/service scanning',
    install: 'winget install -e --id Insecure.Nmap --accept-package-agreements --accept-source-agreements --disable-interactivity',
    inputType: 'host',
    inputLabel: 'Target host or IP',
    placeholder: 'scanme.nmap.org',
    versionArgs: ['--version'],
    args: (t) => ['-Pn', '-T4', '--top-ports', '100', '-sV', t],
  },
  {
    id: 'nuclei',
    bin: 'nuclei',
    desc: 'Template-based vulnerability checks',
    install: 'go install -v github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest',
    inputType: 'url',
    inputLabel: 'Target URL',
    placeholder: 'https://example.com',
    versionArgs: ['-version'],
    args: (t) => ['-u', t, '-silent', '-nc', '-timeout', '8'],
  },
  {
    id: 'sqlmap',
    bin: 'sqlmap',
    desc: 'Automated SQL-injection exploitation proof',
    install: 'pip install --upgrade sqlmap',
    inputType: 'url',
    inputLabel: 'Target URL (with parameter)',
    placeholder: 'https://example.com/item?id=1',
    versionArgs: ['--version'],
    args: (t) => ['-u', t, '--batch', '--level=1', '--risk=1', '--crawl=0', '--flush-session', '--disable-coloring'],
  },
  {
    id: 'ffuf',
    bin: 'ffuf',
    desc: 'Content/directory fuzzing',
    install: 'go install github.com/ffuf/ffuf/v2@latest',
    inputType: 'url',
    inputLabel: 'Target URL (FUZZ marker optional)',
    placeholder: 'https://example.com/FUZZ',
    versionArgs: ['-V'],
    args: (t) => {
      const url = t.includes('FUZZ') ? t : t.replace(/\/?$/, '/FUZZ');
      return ['-u', url, '-w', WORDLIST, '-mc', '200,204,301,302,307,401,403', '-nc', '-s'];
    },
  },
  {
    id: 'searchsploit',
    bin: 'searchsploit',
    desc: 'Local Exploit-DB PoC lookup',
    install: 'git clone https://gitlab.com/exploit-database/exploitdb (add to PATH)',
    inputType: 'term',
    inputLabel: 'Search term',
    placeholder: 'apache 2.4',
    versionArgs: ['-h'],
    args: (t) => t.split(/\s+/).filter(Boolean),
  },
  {
    id: 'semgrep',
    bin: 'semgrep',
    desc: 'Static analysis (SAST)',
    install: 'pip install --upgrade semgrep',
    inputType: 'path',
    inputLabel: 'Local code path',
    placeholder: 'C:\\path\\to\\repo',
    versionArgs: ['--version'],
    args: (t) => ['--config', 'auto', '--quiet', '--error', '--no-rewrite-rule-ids', t],
  },
  {
    id: 'docker',
    bin: 'docker',
    desc: 'Container/Kubernetes recon + DVWA benchmark',
    install: 'winget install -e --id Docker.DockerDesktop',
    inputType: 'none',
    inputLabel: 'No target required',
    placeholder: '',
    versionArgs: ['--version'],
    args: () => ['ps', '--all', '--format', 'table {{.Names}}\t{{.Image}}\t{{.Status}}\t{{.Ports}}'],
  },
];

export const toolById = (id) => TOOLS.find((t) => t.id === id);

/** Validate a target for a given input type. Returns an error string, or null if OK. */
export function validateTarget(inputType, target) {
  if (inputType === 'none') return null;
  if (typeof target !== 'string' || !target.trim()) return 'A target is required.';
  const t = target.trim();
  // Block leading dash so a target can never be parsed as a CLI flag.
  if (t.startsWith('-')) return 'Target may not start with "-".';
  if (t.length > 2048) return 'Target is too long.';
  // eslint-disable-next-line no-control-regex
  if (/[\x00-\x1f]/.test(t)) return 'Target contains control characters.';
  if (inputType === 'url' && !/^https?:\/\//i.test(t)) return 'URL must start with http:// or https://';
  if (inputType === 'host' && !/^[a-zA-Z0-9]([a-zA-Z0-9.\-:]*[a-zA-Z0-9])?$/.test(t)) return 'Enter a valid hostname or IP address.';
  return null;
}
