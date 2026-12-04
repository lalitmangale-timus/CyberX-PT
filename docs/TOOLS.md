# External tools

CyberX PT only **detects** tools. It never installs or updates them, never downloads Nuclei templates, and never changes host configuration.
Detection runs one fixed version command (argv list, no shell, 20 s timeout) per tool. The result is cached for 5 minutes and refreshed when the External Tools page opens.
A detected binary is **not** evidence that a scan ran. Run status is recorded per assessment as one of these states:
`queued / running / completed / failed / cancelled / skipped / disabled / not_installed / not_applicable / analyst_only / environment_only`.

The enabled/disabled preference is separate from availability. The tool configuration is snapshotted when an assessment starts, and changes are rejected (HTTP 409) while one is active.

| Tool | Classification | What CyberX PT does | Constraints enforced |
|---|---|---|---|
| Nmap | Web discovery | `nmap -Pn -n -sV --version-light -p <approved port> --max-retries 1 --host-timeout <s> -oX - <validated IP>`. Service and version go into the activity log and feed SearchSploit. | One validated address and one approved port. No host discovery, no port ranges, no NSE scripts. |
| Nuclei | Web assessment | Before each run, templates are statically vetted (every request GET/HEAD; no payloads/fuzzing/OAST/code) and passed as `-t <list>`. Then `nuclei -u <target> -jsonl -silent -nc -duc -ni -no-stdin -or -pt http,ssl -tags misconfig,exposure,cors,ssl,tech,headers -etags dos,intrusive,fuzz,fuzzing,bruteforce,brute-force,default-login,oast,rce,sqli,xss,lfi,ssrf,ssti,cmdi,xxe -rl 20 -c 10 -timeout 10 -retries 0 -mhe 15` | No update check (`-duc`), no OAST/interactsh (`-ni`), intrusive/injection/brute-force tags excluded, no redirect following (Nuclei default). Out-of-scope `matched-at` results are discarded. Results are **candidates**. |
| SQLMap | Web assessment | **Never executed.** Shown as "Analyst only"; coverage marks injection as not tested. | Manual analyst approval and an isolated, authorized lab only. No automated extraction or destructive options. |
| FFUF | Web discovery | `ffuf -u <origin>/FUZZ -w wordlists/common-small.txt (39 entries) -mc 200,204,301,302,307,401,403 -ac -t 2 -rate 10 -timeout 10 -maxtime <s> -of json -o <tmp> -s -noninteractive` | One approved origin, 2 threads at 10 req/s, no redirect following. Sensitive hits (`.git/HEAD`, `.env`, dumps…) are re-fetched through the scoped client and raised only when a **content signature** matches. Secret values are never stored (e.g. `.env` keeps key names only). |
| SearchSploit | Reference only | `searchsploit --json --disable-colour <product> <version>` for up to 3 product/version pairs seen in headers or Nmap | Offline metadata lookup only; no exploit is copied or executed. Results are Info / Low-confidence **candidates**. The search term is reduced to `[\w .-]`. |
| Semgrep | Requires source code | Not run: "Source required". Coverage: not applicable. | A URL is insufficient. Source upload is planned, not implemented. |
| Docker | Infrastructure | Detects client version and daemon reachability. Shown as "Environment only". | Not a scanner. CyberX PT never calls the Docker API during assessments and exposes no Docker control. |

Process controls: all adapters use argv lists (`shell=False`), a per-depth time limit (Quick 120 s, Standard 300 s, Deep 600 s; Nmap ≤ 180 s, FFUF ≤ 240 s), cooperative cancellation (the process is killed on Stop) and a 5 MB output cap.
On Windows, a tool resolved to a `.cmd`/`.bat` wrapper (such as the Exploit-DB `searchsploit.CMD`) is refused any argument containing `cmd.exe` metacharacters.
Scope is re-validated (DNS re-resolved, addresses re-checked) immediately before each tool launch.

## Detected on the development machine (2026-12-02)

| Tool | Detected | Version |
|---|---|---|
| Nmap | **Not installed** | n/a |
| Nuclei | Yes (`~/heaven-tools/nuclei.exe`), templates at `~/nuclei-templates` | v3.11.1 |
| SQLMap | Yes (pip) | 1.10.11#pip |
| FFUF | Yes (`~/heaven-tools/ffuf.exe`) | 2.3.0 |
| SearchSploit | Yes (`exploitdb-bin\searchsploit.CMD` → Git Bash) | no version flag; a lookup takes roughly 60 s via the Git Bash wrapper |
| Semgrep | Yes (pip) | 1.187.0 |
| Docker | Yes, daemon reachable | 29.9.3 |

## Installing prerequisites (manual, optional)

* Nmap: https://nmap.org/download (add to PATH)
* Nuclei / FFUF: ProjectDiscovery and ffuf GitHub releases. Clone `nuclei-templates` yourself; CyberX PT will not download them.
* SearchSploit: clone the Exploit-DB repository and put `searchsploit` on PATH.
* Directories outside PATH can be listed in `WS_TOOL_DIRS`.

## Docker / DVWA lab

DVWA is a deliberately vulnerable app. Run it only on loopback, and only assess it under the lab policy:

```powershell
docker run -d --name dvwa -p 127.0.0.1:8081:80 vulnerables/web-dvwa
$env:WS_LAB_NETWORKS = "127.0.0.1/32"
```

Then assess `http://127.0.0.1:8081/`. CyberX PT does not log in to DVWA or submit its forms, so authenticated areas show up as manual-review items.
No DVWA benchmark results are claimed; see the test report.
