/*
 * Security Explorer — module registry.
 * Every module file calls SE.register({...}). See CONTRIBUTING.md for the schema.
 */
window.SE = (() => {
  const domains = [
    { id: 'protocols', name: 'Internet Protocols', short: 'Protocols', icon: 'dns',
      blurb: 'How the internet actually works: DNS, TCP, HTTP, SSH, email and more, message by message, with the security notes for each.' },
    { id: 'web', name: 'Web Application Security', short: 'Web', icon: 'browser',
      blurb: 'How web apps get broken: injection, XSS, CSRF, SSRF, access-control flaws and how to fix them.' },
    { id: 'api', name: 'API Security', short: 'API', icon: 'api',
      blurb: 'Authorization gaps, mass assignment, missing limits and webhook spoofing, based on the OWASP API Top 10.' },
    { id: 'appsec', name: 'Secure Development', short: 'AppSec', icon: 'repo',
      blurb: 'Building security in from the start: threat modelling with STRIDE, PASTA, LINDDUN and attack trees, and the OWASP ASVS and MASVS standards for verifying web and mobile apps.' },
    { id: 'devsecops', name: 'DevSecOps', short: 'DevSecOps', icon: 'container',
      blurb: 'Security built into the delivery pipeline: secure CI/CD, secret leaks, software supply chain attacks and keyless deployments.' },
    { id: 'pentest', name: 'Penetration Testing', short: 'Pentest', icon: 'shell',
      blurb: 'Ethical hacking done professionally: recon, web, API, multi-tenant SaaS, mobile and internal network testing, Burp Suite, privilege escalation and reporting. Only ever test with written permission.' },
    { id: 'network', name: 'Network Security', short: 'Network', icon: 'router',
      blurb: 'Reconnaissance, spoofing, man-in-the-middle and denial-of-service on the wire.' },
    { id: 'identity', name: 'Identity & Access', short: 'Identity', icon: 'idp',
      blurb: 'Identity and access management (IAM): OAuth, SAML, Kerberos, MFA and privileged access, and how attackers abuse weak logins.' },
    { id: 'crypto', name: 'Cryptography', short: 'Crypto', icon: 'lock',
      blurb: 'TLS, key exchange, certificates, password storage and what you approve when you sign, step by step.' },
    { id: 'cloud', name: 'Cloud Security', short: 'Cloud', icon: 'cloud',
      blurb: 'How cloud breaches really happen and how to prevent them: metadata credential theft, exposed storage, IAM privilege escalation, Kubernetes and cloud detection.' },
    { id: 'threats', name: 'Threats & Malware', short: 'Threats', icon: 'attacker',
      blurb: 'Phishing, ransomware, command-and-control and software supply-chain attacks.' },
    { id: 'defense', name: 'Defense & Blue Team', short: 'Defense', icon: 'shield',
      blurb: 'WAFs, IDS, SIEM and Zero Trust: how defenders see and stop attacks.' },
    { id: 'soc', name: 'Security Operations (SOC)', short: 'SOC', icon: 'siem',
      blurb: 'How a security operations center works: phishing triage, EDR, incident response, threat hunting and automation.' },
    { id: 'grc', name: 'Governance, Risk & Compliance', short: 'GRC', icon: 'cert',
      blurb: 'How security is governed and proven: NIST CSF 2.0, risk assessment, ISO/IEC 27001, SOC 2, GDPR breach response, PCI DSS and third-party risk.' },
    { id: 'ai', name: 'AI & LLM Security', short: 'AI', icon: 'ai',
      blurb: 'How LLM apps, agents and MCP tool connections work, how prompt injection and unsafe output break them, and how to build guardrails.' },
  ];

  // Packet colour categories used in the diagram, sequence view and table.
  const kinds = {
    req: { label: 'Request' },
    res: { label: 'Response' },
    ctl: { label: 'Handshake / control' },
    atk: { label: 'Malicious' },
    data: { label: 'Sensitive data' },
    def: { label: 'Defense / blocked' },
  };

  // Curated, ordered tracks. Module ids that don't exist yet are skipped automatically.
  const paths = [
    { id: 'networking', level: 'Beginner', title: 'Networking fundamentals',
      desc: 'What happens between typing a URL and seeing a page: switching, addressing, routing, transport, names and the web.',
      modules: ['ethernet', 'dhcp', 'ip-routing', 'icmp', 'tcp', 'udp', 'dns', 'http', 'tls13'] },
    { id: 'app-protocols', level: 'Beginner', title: 'Everyday application protocols',
      desc: 'The protocols behind email, remote access, file transfer, real-time apps, clocks and internet routing.',
      modules: ['smtp', 'imap', 'ssh', 'ftp', 'websocket', 'quic', 'ntp', 'bgp'] },
    { id: 'web-fundamentals', level: 'Beginner', title: 'Web application fundamentals',
      desc: 'The bugs behind most web breaches, from injection to broken access control. Start here if you build or test websites.',
      modules: ['sqli', 'xss-reflected', 'xss-stored', 'csrf', 'idor', 'path-traversal', 'cmdi', 'ssrf'] },
    { id: 'apis', level: 'Beginner', title: 'Securing APIs',
      desc: 'How a well-protected API call works, and the authorization and abuse problems that show up most in real APIs.',
      modules: ['api-gateway', 'idor', 'mass-assignment', 'bfla', 'api-rate-limit', 'webhook-hmac'] },
    { id: 'secure-dev', level: 'Intermediate', title: 'Secure development lifecycle',
      desc: 'Design securely with threat modelling, verify web apps against OWASP ASVS and mobile apps against OWASP MASVS, then check the bugs those standards prevent.',
      modules: ['threat-modeling', 'attack-trees', 'pasta', 'linddun', 'asvs', 'masvs', 'sqli', 'xss-stored', 'idor', 'oauth-pkce'] },
    { id: 'pentester', level: 'Intermediate', title: 'Web and mobile pen testing',
      desc: 'From the rules of ethical hacking and recon to web, API, multi-tenant SaaS, mobile and internal network testing, with Burp Suite along the way.',
      modules: ['ethical-hacking', 'recon-mapping', 'web-pentest', 'burp-proxy', 'burp-workflow', 'api-pentest', 'multitenant-pentest', 'mobile-pentest', 'network-pentest', 'linux-privesc'] },
    { id: 'cloud-security', level: 'Intermediate', title: 'Cloud security essentials',
      desc: 'How real cloud breaches happen, from stolen metadata credentials and public buckets to IAM escalation and Kubernetes, and how to detect and prevent them.',
      modules: ['public-bucket', 'imds-ssrf', 'cloud-iam-privesc', 'kubernetes-security', 'cloud-detection', 'zero-trust'] },
    { id: 'devsecops', level: 'Intermediate', title: 'DevSecOps in practice',
      desc: 'Build security into the pipeline: automated checks, secrets, the software supply chain and keyless deployments.',
      modules: ['secure-pipeline', 'secrets-leak', 'supply-chain', 'cicd-oidc', 'threat-modeling', 'asvs'] },
    { id: 'grc', level: 'Beginner', title: 'GRC and compliance foundations',
      desc: 'How security is governed, how risk is assessed and treated, and what ISO 27001, SOC 2, GDPR and PCI DSS actually require.',
      modules: ['security-governance', 'risk-assessment', 'iso27001', 'soc2', 'gdpr-breach', 'pci-dss', 'vendor-risk', 'threat-modeling'] },
    { id: 'ai-apps', level: 'Intermediate', title: 'Building secure AI apps',
      desc: 'How LLM apps, agents and MCP servers are put together, where prompt injection and unsafe output come in, and how to contain them.',
      modules: ['rag-pipeline', 'prompt-injection', 'indirect-injection', 'llm-output', 'mcp-protocol', 'mcp-tool-poisoning', 'ai-guardrails'] },
    { id: 'crypto', level: 'Beginner', title: 'Cryptography essentials',
      desc: 'What actually happens when you see the padlock, how passwords should be stored, and how to read a message before you sign it.',
      modules: ['diffie-hellman', 'tls13', 'cert-chain', 'password-storage', 'permit-spender'] },
    { id: 'network', level: 'Intermediate', title: 'Network attacks and detection',
      desc: 'Reconnaissance, spoofing and denial of service on the wire, and how a sensor picks them up.',
      modules: ['port-scan', 'arp-spoof', 'dns-spoof', 'syn-flood', 'evil-twin', 'ids'] },
    { id: 'blue-team', level: 'Intermediate', title: 'Blue team basics',
      desc: 'Controls and workflows defenders rely on every day, from the edge to the SOC.',
      modules: ['waf', 'ids', 'siem', 'zero-trust'] },
    { id: 'iam', level: 'Intermediate', title: 'Identity and access (IAM)',
      desc: 'How modern login and single sign-on work, why MFA can still be beaten, and how to lock down admin access.',
      modules: ['oauth-pkce', 'saml-sso', 'kerberos', 'mfa-fatigue', 'pam-jit', 'zero-trust'] },
    { id: 'soc-analyst', level: 'Intermediate', title: 'SOC analyst essentials',
      desc: 'A day in the SOC: from logs and alerts to investigations, containment, hunting and automation.',
      modules: ['siem', 'phishing-triage', 'edr-detection', 'incident-response', 'threat-hunting', 'soar-playbook'] },
  ];

  const modules = [];

  function register(m) {
    const ids = new Set(m.nodes.map((n) => n.id));
    m.steps.forEach((s, i) => {
      s.packets = (s.packets || []).map((p) =>
        Array.isArray(p)
          ? { f: p[0], t: p[1], proto: p[2], info: p[3], size: p[4], kind: p[5] || 'req', raw: p[6] }
          : p
      );
      s.packets.forEach((p) => {
        if (!ids.has(p.f) || !ids.has(p.t)) console.warn(`[${m.id}] step ${i + 1}: unknown node in packet`, p);
        if (!kinds[p.kind]) console.warn(`[${m.id}] step ${i + 1}: unknown packet kind "${p.kind}"`);
      });
    });
    if (modules.some((x) => x.id === m.id)) console.warn(`Duplicate module id "${m.id}"`);
    modules.push(m);
  }

  return { domains, kinds, paths, modules, register };
})();
