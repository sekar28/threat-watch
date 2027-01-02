// "What to watch" — behavioural detection guidance per CVE, derived from its weakness class (CWE) and the affected
// product family. No exploit detail: these are telemetry sources and anomalies a defender reviews. Grounded in the
// flaw class, not invented per-CVE. Usage: window.twWatchRows(story) -> [{signal, where, detail, tokens:[...]}].
// `where` is the log/telemetry source; `detail` describes the anomaly; `tokens` are literal strings shown in monospace.
(() => {
  'use strict';

  // ---- Product family, from the vendor/product string ----------------------
  function family(story) {
    const s = `${story.vendor || ''} ${story.product || ''}`.toLowerCase();
    if (/(iis|asp\.net|\.net|exchange|sharepoint|outlook)/.test(s)) return 'iis';
    if (/(windows|microsoft|azure|office|sql server)/.test(s)) return 'windows';
    if (/(fortinet|forti|f5|big-ip|cisco|ivanti|citrix|netscaler|palo alto|pan-os|sonicwall|juniper|zyxel|mikrotik|checkpoint|check point)/.test(s)) return 'appliance';
    if (/(wordpress|drupal|joomla|magento|php|apache|nginx|tomcat|struts|confluence|jenkins|gitlab|weblogic|wordpress plugin|wp )/.test(s)) return 'webapp';
    if (/(linux|kernel|debian|ubuntu|red hat|redhat|glibc|openssl|bsd|unix)/.test(s)) return 'linux';
    return 'generic';
  }

  // The worker/service process worth watching, per family.
  const PROC = { iis: 'w3wp.exe', windows: 'the service process', appliance: 'the appliance daemon', webapp: 'php-fpm / the web worker', linux: 'the service process', generic: 'the service process' };
  const WEBLOG = { iis: 'IIS logs — inetpub\\logs\\LogFiles', webapp: 'web server access logs', appliance: 'device/web admin logs', windows: 'application access logs', linux: 'service access logs', generic: 'application access logs' };
  const HOSTLOG = { windows: 'Windows Security 4688 / Sysmon 1', iis: 'Windows Security 4688 / Sysmon 1', webapp: 'auditd / Sysmon-for-Linux execve', linux: 'auditd execve', appliance: 'appliance shell/CLI audit log', generic: 'endpoint process log' };
  const SHELLS = { iis: ['cmd.exe', 'powershell.exe'], windows: ['cmd.exe', 'powershell.exe'], webapp: ['/bin/sh', 'bash', 'python'], linux: ['/bin/sh', 'bash'], appliance: ['/bin/sh', 'busybox'], generic: ['cmd.exe', 'powershell.exe', '/bin/sh'] };

  // ---- CWE class -> detection rows ----------------------------------------
  // Each builder returns rows for the family. Tokens are literal telemetry strings.
  const CWE = {
    // Code execution / injection / unsafe upload / deserialization
    rce: (f) => [
      { signal: 'Service spawns a shell', where: HOSTLOG[f], detail: `${PROC[f]} launching a command shell — it almost never should.`, tokens: f === 'iis' ? ['w3wp.exe', 'cmd.exe', 'powershell.exe'] : SHELLS[f] },
      { signal: 'New files in the app directory', where: f === 'linux' ? 'file-integrity / auditd' : 'Sysmon 11 (file create)', detail: 'Unexpected scripts written where the app serves content (web shells).', tokens: f === 'iis' ? ['.aspx', '.ashx', 'inetpub\\wwwroot'] : ['.php', '.jsp', 'web root'] },
      { signal: 'Unexpected outbound traffic', where: f === 'linux' ? 'netflow / Sysmon-for-Linux' : 'Sysmon 3 (network)', detail: `${PROC[f]} connecting out to unfamiliar hosts (command-and-control).`, tokens: [] },
      { signal: 'Anomalous requests', where: WEBLOG[f], detail: 'Odd or malformed request paths and parameters to the affected endpoint; error bursts then a success.', tokens: ['500', '200'] },
    ],
    upload: (f) => [
      { signal: 'New executable content uploaded', where: f === 'linux' ? 'file-integrity / auditd' : 'Sysmon 11 (file create)', detail: 'Freshly written script/handler files under the web root after an upload.', tokens: f === 'iis' ? ['.aspx', 'inetpub\\wwwroot'] : ['.php', '.jsp', 'web root'] },
      { signal: 'Service spawns a shell', where: HOSTLOG[f], detail: `${PROC[f]} launching a command interpreter right after an upload.`, tokens: SHELLS[f] },
      { signal: 'Upload endpoint abuse', where: WEBLOG[f], detail: 'Repeated POSTs to the upload/import endpoint, unusual content types or file names.', tokens: ['POST'] },
    ],
    // Web injection
    xss: (f) => [
      { signal: 'Suspicious request content', where: WEBLOG[f], detail: 'Script-like markup in request parameters, referers or stored fields on the affected page.', tokens: ['<script', 'onerror='] },
      { signal: 'New mail / forwarding rules', where: 'mailbox & admin audit logs', detail: 'For mail/collab products, new inbox rules, forwarders or admin grants after access.', tokens: [] },
      { signal: 'Session / token anomalies', where: 'authentication logs', detail: 'Sessions used from new locations shortly after the affected page is hit.', tokens: [] },
    ],
    ssrf: (f) => [
      { signal: 'Requests to internal / metadata IPs', where: f === 'linux' ? 'netflow / proxy logs' : 'Sysmon 3 (network)', detail: `${PROC[f]} reaching internal ranges or the cloud metadata endpoint.`, tokens: ['169.254.169.254', '127.0.0.1', '10.0.0.0/8'] },
      { signal: 'Odd outbound URLs in logs', where: WEBLOG[f], detail: 'Parameters carrying URLs/hostnames that make the server fetch attacker-chosen targets.', tokens: ['http://', 'gopher://', 'file://'] },
    ],
    traversal: (f) => [
      { signal: 'Path-traversal patterns', where: WEBLOG[f], detail: 'Requests containing directory-climbing or encoded separators aimed at files outside the web root.', tokens: ['../', '..%2f', '%2e%2e'] },
      { signal: 'Reads of sensitive files', where: f === 'linux' ? 'auditd file access' : 'file access / Sysmon 11', detail: 'Access to config, key or password files by the web/service account.', tokens: f === 'iis' ? ['web.config'] : ['/etc/passwd', '.env'] },
    ],
    sqli: (f) => [
      { signal: 'SQL meta-characters in requests', where: WEBLOG[f], detail: 'Query/parameter values carrying SQL syntax against the affected endpoint.', tokens: ["' OR", 'UNION SELECT', '--'] },
      { signal: 'Database error / query spikes', where: 'database & app error logs', detail: 'Bursts of SQL errors or unusually heavy/odd queries from the app account.', tokens: [] },
    ],
    authbypass: (f) => [
      { signal: 'Access without a prior login', where: 'authentication & app logs', detail: 'Privileged actions or admin pages reached with no matching successful-auth event.', tokens: [] },
      { signal: 'New or changed accounts', where: f === 'appliance' ? 'device admin audit log' : 'account management (4720/4722/4724)', detail: 'Admin accounts created, enabled or re-passworded shortly after exposure.', tokens: f === 'appliance' ? [] : ['4720', '4724'] },
      { signal: 'Logins from new sources', where: 'authentication logs', detail: 'Admin/VPN logins from unfamiliar IPs or at odd hours.', tokens: [] },
    ],
    csrf: (f) => [
      { signal: 'State-changing requests, odd referer', where: WEBLOG[f], detail: 'Settings/account changes carrying a valid session but an off-site or missing referer.', tokens: ['POST'] },
    ],
    memory: (f) => [
      { signal: 'Service crashes / restarts', where: f === 'linux' ? 'kernel log / dmesg / coredumps' : 'Application & System event logs', detail: 'Repeated faults or restarts of the affected component — exploitation is often noisy before it succeeds.', tokens: f === 'linux' ? ['segfault', 'oops'] : ['Event 1000', 'Event 1001'] },
      { signal: 'Host-based detection', where: 'EDR / endpoint telemetry', detail: 'Memory-safety bugs leave little at the network edge — rely on EDR for injected code and anomalous child processes.', tokens: [] },
    ],
    perms: (f) => [
      { signal: 'Permission / ACL changes', where: f === 'linux' ? 'auditd (chmod/chown)' : 'object access (4670) / Sysmon', detail: 'Files or resources made world-writable or re-owned; privilege grants.', tokens: f === 'linux' ? ['chmod', 'chown'] : ['4670'] },
    ],
  };

  // CWE number -> class key. Several CWEs map to the same detection story.
  const MAP = {
    94: 'rce', 95: 'rce', 96: 'rce', 77: 'rce', 78: 'rce', 917: 'rce', 502: 'rce', 1336: 'rce',
    434: 'upload',
    79: 'xss', 80: 'xss', 83: 'xss',
    918: 'ssrf',
    22: 'traversal', 23: 'traversal', 36: 'traversal', 98: 'traversal',
    89: 'sqli', 564: 'sqli',
    287: 'authbypass', 288: 'authbypass', 290: 'authbypass', 306: 'authbypass', 862: 'authbypass', 863: 'authbypass', 1390: 'authbypass', 269: 'authbypass', 266: 'authbypass',
    352: 'csrf',
    119: 'memory', 120: 'memory', 121: 'memory', 122: 'memory', 125: 'memory', 787: 'memory', 416: 'memory', 476: 'memory', 190: 'memory', 362: 'memory', 415: 'memory',
    276: 'perms', 732: 'perms', 284: 'perms',
  };

  function classOf(cwe) {
    const m = /CWE-(\d+)/i.exec(cwe || '');
    return m ? MAP[Number(m[1])] : null;
  }

  // Rows everyone gets: patch state and KEV exposure.
  function baseRows(story, f) {
    return [{
      signal: 'Internet exposure of the product',
      where: 'asset inventory / external scan',
      detail: 'Confirm which instances are reachable; CISA KEV means this is being exploited in the wild now.',
      tokens: [],
    }];
  }

  window.twWatchRows = function (story) {
    const f = family(story);
    const cls = classOf(story.cwe);
    const rows = cls && CWE[cls] ? CWE[cls](f) : [
      { signal: 'Anomalous activity on the product', where: WEBLOG[f], detail: 'The weakness class is not classified here — review logs around the affected component for unusual requests and errors.', tokens: [] },
      { signal: 'Host-based detection', where: 'EDR / endpoint telemetry', detail: `Watch ${PROC[f]} for unexpected child processes, file writes and outbound connections.`, tokens: [] },
    ];
    return { family: f, cls, rows: rows.concat(baseRows(story, f)) };
  };
})();
