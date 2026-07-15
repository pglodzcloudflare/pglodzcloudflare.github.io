const VENDOR_SIGNATURES = {
    cdn: {
        cloudflare: {
            name: 'Cloudflare',
            headers: ['cf-ray', 'cf-cache-status', 'cf-connecting-ip'],
            serverContains: ['cloudflare'],
            dnsPatterns: ['cloudflare.com', 'cloudflare.net']
        },
        akamai: {
            name: 'Akamai',
            headers: ['x-akamai-transformed', 'x-cache-key', 'x-true-cache-key'],
            serverContains: ['akamai', 'akamaighost'],
            dnsPatterns: ['akamai.net', 'akamaized.net', 'edgekey.net']
        },
        fastly: {
            name: 'Fastly',
            headers: ['x-fastly-request-id', 'x-served-by', 'fastly-debug-digest', 'x-cache'],
            serverContains: ['varnish', 'fastly'],
            dnsPatterns: ['fastly.net', 'fastlylb.net']
        },
        cloudfront: {
            name: 'AWS CloudFront',
            headers: ['x-amz-cf-id', 'x-amz-cf-pop', 'x-amz-request-id'],
            serverContains: ['cloudfront'],
            viaContains: ['cloudfront'],
            dnsPatterns: ['cloudfront.net']
        },
        cdn77: {
            name: 'CDN77',
            headers: ['x-cdn'],
            serverContains: ['cdn77'],
            dnsPatterns: ['cdn77.org']
        },
        keycdn: {
            name: 'KeyCDN',
            serverContains: ['keycdn-engine'],
            dnsPatterns: ['kxcdn.com', 'keycdn.com']
        },
       stackpath: {
            name: 'StackPath',
            serverContains: ['netdna', 'stackpath', 'highwinds'],
            dnsPatterns: ['stackpathdns.com', 'hwcdn.net']
        },
        googleCdn: {
            name: 'Google Cloud CDN',
            headers: ['via'],
            serverContains: ['gse', 'gws'],
            viaContains: ['1.1 google'],
            dnsPatterns: ['googleusercontent.com', 'googleapis.com']
        },
        azureCdn: {
            name: 'Azure CDN',
            headers: ['x-msedge-ref'],
            dnsPatterns: ['azureedge.net', 'trafficmanager.net']
        }
    },
    cloud: {
        aws: {
            name: 'Amazon Web Services',
            dnsPatterns: ['amazonaws.com', 'cloudfront.net', 'elasticbeanstalk.com', 's3.amazonaws.com'],
            headerPatterns: ['x-amz-', 'x-aws-']
        },
        azure: {
            name: 'Microsoft Azure',
            dnsPatterns: ['azurewebsites.net', 'cloudapp.net', 'azure.com', 'trafficmanager.net', 'azureedge.net']
        },
        gcp: {
            name: 'Google Cloud Platform',
            dnsPatterns: ['googleusercontent.com', 'googleapis.com', 'gcp.com', 'appspot.com']
        },
        digitalocean: {
            name: 'DigitalOcean',
            dnsPatterns: ['digitalocean.com', 'droplet.cloud']
        },
        heroku: {
            name: 'Heroku',
            headers: ['via'],
            viaContains: ['vegur'],
            serverContains: ['cowboy'],
            dnsPatterns: ['herokuapp.com', 'herokudns.com']
        },
        alibaba: {
            name: 'Alibaba Cloud',
            dnsPatterns: ['alicdn.com', 'aliyun.com', 'alibabacloud.com']
        },
        oracle: {
            name: 'Oracle Cloud',
            dnsPatterns: ['oraclecloud.com', 'oracle.com']
        }
    },
    waf: {
        imperva: {
            name: 'Imperva / Incapsula',
            headers: ['x-iinfo', 'x-cdn'],
            serverContains: ['imperva', 'incapsula'],
            dnsPatterns: ['impervadns.net', 'incapsula.com']
        },
        f5: {
            name: 'F5 BIG-IP',
            headers: ['x-wa-info', 'x-cnection'],
            serverContains: ['bigip'],
            cookiePatterns: ['BIGipServer', 'TS0']
        },
        awsWaf: {
            name: 'AWS WAF',
            headers: ['x-amzn-waf-action', 'x-amzn-waf-id', 'x-amzn-waf-rule-id'],
            dnsPatterns: ['awswaf.com']
        },
        cloudflareWaf: {
            name: 'Cloudflare WAF',
            headers: ['cf-ray', 'cf-chl-bypass'],
            serverContains: ['cloudflare']
        },
        sucuri: {
            name: 'Sucuri',
            headers: ['x-sucuri-id', 'x-sucuri-cache'],
            serverContains: ['sucuri']
        },
        denyAll: {
            name: 'DenyAll / Rohde & Schwarz',
            headers: ['x-denyall'],
            serverContains: ['denyall']
        }
    }
};

let scanResults = {
    cdn: [],
    cloud: [],
    waf: [],
    dns: [],
    certs: [],
    headers: [],
    raw: {}
};

async function startScan() {
    const domain = document.getElementById('domain-input').value.trim();
    if (!domain) {
        alert('Please enter a domain');
        return;
    }

    const cleanDomain = domain.replace(/^https?:\/\//, '').replace(/\/.*$/, '');

    document.getElementById('loading').classList.remove('hidden');
    document.getElementById('results').classList.add('hidden');
    document.getElementById('scan-btn').disabled = true;

    scanResults = { cdn: [], cloud: [], waf: [], dns: [], certs: [], headers: [], raw: {} };

    try {
        await Promise.all([
            scanDns(cleanDomain),
            scanCertificate(cleanDomain)
        ]);

        displayResults(cleanDomain);
    } catch (error) {
        console.error('Scan error:', error);
    } finally {
        document.getElementById('loading').classList.add('hidden');
        document.getElementById('scan-btn').disabled = false;
    }
}

async function scanDns(domain) {
    const dohEndpoints = [
        'https://cloudflare-dns.com/dns-query',
        'https://dns.google/resolve'
    ];

    const queries = ['A', 'AAAA', 'CNAME', 'MX', 'TXT', 'NS'];

    for (const endpoint of dohEndpoints) {
        for (const type of queries) {
            try {
                const response = await fetch(`${endpoint}?name=${domain}&type=${type}`, {
                    headers: { 'Accept': 'application/dns-json' }
                });
                const data = await response.json();

                if (data.Answer) {
                    scanResults.dns.push(...data.Answer.map(a => ({
                        type: type,
                        name: a.name,
                        data: a.data,
                        ttl: a.TTL
                    })));
                }
            } catch (e) {
                console.log(`DNS query failed for ${type}:`, e);
            }
        }
    }

    analyzeDnsRecords();
}

function analyzeDnsRecords() {
    const allDnsData = scanResults.dns.map(r => r.data.toLowerCase()).join(' ');
    
    for (const [key, vendor] of Object.entries(VENDOR_SIGNATURES.cdn)) {
        for (const pattern of vendor.dnsPatterns) {
            if (allDnsData.includes(pattern)) {
                addFinding('cdn', vendor.name, `DNS resolves through ${pattern}`, 'high', `Pattern: ${pattern}`);
                break;
            }
        }
    }

    for (const [key, vendor] of Object.entries(VENDOR_SIGNATURES.cloud)) {
        for (const pattern of vendor.dnsPatterns) {
            if (allDnsData.includes(pattern)) {
                addFinding('cloud', vendor.name, `DNS records contain ${pattern}`, 'high', `Pattern: ${pattern}`);
                break;
            }
        }
    }

    const cnames = scanResults.dns.filter(r => r.type === 'CNAME');
    if (cnames.length > 0) {
        scanResults.raw.cnames = cnames.map(r => `${r.name} -> ${r.data}`).join('\n');
    }

    const txtRecords = scanResults.dns.filter(r => r.type === 'TXT');
    for (const txt of txtRecords) {
        const data = txt.data.toLowerCase();
        if (data.includes('google-site-verification')) {
            addFinding('cloud', 'Google', 'Google site verification found', 'medium');
        }
        if (data.includes('facebook-domain-verification')) {
            addFinding('cloud', 'Facebook/Meta', 'Facebook domain verification found', 'low');
        }
        if (data.includes('v=spf1') && data.includes('amazonses')) {
            addFinding('cloud', 'Amazon SES', 'SPF record references Amazon SES', 'high');
        }
    }
}

async function scanCertificate(domain) {
    try {
        const response = await fetch(`https://crt.sh/?q=${domain}&output=json`);
        if (response.ok) {
            const certs = await response.json();
            
            if (certs.length > 0) {
                const issuers = [...new Set(certs.map(c => c.issuer_name))];
                const cn = certs[0].common_name;
                const issuer = certs[0].issuer_name;
                
                scanResults.certs.push({
                    domain: domain,
                    issuer: issuer,
                    commonName: cn,
                    count: certs.length
                });

                if (issuer.includes('Let\'s Encrypt')) {
                    addFinding('certs', "Let's Encrypt", `Certificate issued by Let's Encrypt`, 'medium');
                } else if (issuer.includes('Cloudflare')) {
                    addFinding('certs', 'Cloudflare', `Certificate issued by Cloudflare`, 'high');
                } else if (issuer.includes('Amazon')) {
                    addFinding('certs', 'AWS', `Certificate issued by Amazon`, 'high');
                } else if (issuer.includes('Google')) {
                    addFinding('certs', 'Google', `Certificate issued by Google Trust Services`, 'high');
                } else if (issuer.includes('DigiCert')) {
                    addFinding('certs', 'DigiCert', `Certificate issued by DigiCert`, 'low');
                } else if (issuer.includes('GlobalSign')) {
                    addFinding('certs', 'GlobalSign', `Certificate issued by GlobalSign`, 'low');
                }
            }
        }
    } catch (e) {
        console.log('Certificate check failed:', e);
    }
}

function addFinding(category, vendor, evidence, confidence, details = '') {
    scanResults[category].push({
        vendor,
        evidence,
        confidence,
        details
    });
}

function displayResults(domain) {
    document.getElementById('scanned-domain').textContent = domain;
    document.getElementById('results').classList.remove('hidden');

    renderFindings('cdn-results', scanResults.cdn);
    renderFindings('cloud-results', scanResults.cloud);
    renderFindings('waf-results', scanResults.waf);
    renderFindings('dns-results', scanResults.dns.map(d => ({
        vendor: `${d.type}: ${d.name}`,
        evidence: d.data,
        confidence: 'low'
    })));
    renderFindings('cert-results', scanResults.certs.map(c => ({
        vendor: c.issuer,
        evidence: `Common Name: ${c.commonName}, Certificates found: ${c.count}`,
        confidence: 'medium'
    })));

    const headerNote = document.createElement('div');
    headerNote.className = 'finding-item';
    headerNote.innerHTML = `
        <div class="vendor-name">Manual Header Check Required</div>
        <div class="evidence">Due to CORS restrictions, browser-based header scanning is limited.</div>
        <div class="evidence" style="margin-top: 0.5rem;">
            <strong>Run this command for full header analysis:</strong><br>
            <code style="background: #000; padding: 0.25rem 0.5rem; border-radius: 4px; font-size: 0.8rem;">
            curl -sI https://${domain} | grep -iE "(server|x-powered|x-cdn|x-cache|x-amz|cf-ray|x-iinfo|x-sucuri|x-wa)"
            </code>
        </div>
    `;
    document.getElementById('header-results').appendChild(headerNote);

    document.getElementById('raw-output').textContent = JSON.stringify(scanResults.raw, null, 2) || 'No raw data collected';
}

function renderFindings(containerId, findings) {
    const container = document.getElementById(containerId);
    container.innerHTML = '';

    if (findings.length === 0) {
        container.innerHTML = '<div class="no-findings">No findings</div>';
        return;
    }

    const unique = [...new Map(findings.map(f => [f.vendor, f])).values()];

    unique.forEach(f => {
        const div = document.createElement('div');
        div.className = `finding-item ${f.confidence}-confidence`;
        div.innerHTML = `
            <div class="vendor-name">${f.vendor}</div>
            <div class="evidence">${f.evidence}</div>
            ${f.details ? `<div class="evidence">${f.details}</div>` : ''}
            <span class="confidence ${f.confidence}">${f.confidence} confidence</span>
        `;
        container.appendChild(div);
    });
}

function exportResults() {
    const domain = document.getElementById('scanned-domain').textContent;
    const report = generateReport(domain);
    
    const blob = new Blob([report], { type: 'text/markdown' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `vendor-report-${domain}-${new Date().toISOString().split('T')[0]}.md`;
    a.click();
    URL.revokeObjectURL(url);
}

function generateReport(domain) {
    let report = `# Vendor Detection Report\n`;
    report += `**Domain:** ${domain}\n`;
    report += `**Scan Date:** ${new Date().toISOString()}\n\n`;

    report += `## CDN / Edge\n`;
    scanResults.cdn.forEach(f => {
        report += `- **${f.vendor}** (${f.confidence}): ${f.evidence}\n`;
    });

    report += `\n## Cloud / Hosting\n`;
    scanResults.cloud.forEach(f => {
        report += `- **${f.vendor}** (${f.confidence}): ${f.evidence}\n`;
    });

    report += `\n## WAF / Security\n`;
    scanResults.waf.forEach(f => {
        report += `- **${f.vendor}** (${f.confidence}): ${f.evidence}\n`;
    });

    report += `\n## DNS Records\n`;
    scanResults.dns.forEach(d => {
        report += `- ${d.type}: ${d.name} -> ${d.data}\n`;
    });

    report += `\n## Certificate Info\n`;
    scanResults.certs.forEach(c => {
        report += `- Issuer: ${c.issuer}\n`;
        report += `- Common Name: ${c.commonName}\n`;
    });

    report += `\n## Next Steps\n`;
    report += `For complete HTTP header analysis, run:\n`;
    report += '```bash\n';
    report += `curl -sI https://${domain} | grep -iE "(server|x-powered|x-cdn|x-cache|x-amz|cf-ray|x-iinfo|x-sucuri|x-wa)"\n`;
    report += '```\n';

    return report;
}

document.getElementById('domain-input').addEventListener('keypress', function(e) {
    if (e.key === 'Enter') {
        startScan();
    }
});
