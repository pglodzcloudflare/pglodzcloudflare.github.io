# Vendor Detect

A pure frontend tool to identify CDNs, cloud providers, WAFs, and other vendors used by any domain.

## Features

- **DNS Analysis**: Check CNAME chains, MX records, and TXT records for vendor signatures
- **Certificate Transparency**: Query crt.sh for SSL certificate issuers
- **Vendor Detection**: Identify 20+ vendors across CDN, cloud, and security categories

## Detected Vendors

### CDN / Edge
- Cloudflare
- Akamai
- Fastly
- AWS CloudFront
- CDN77
- KeyCDN
- StackPath
- Google Cloud CDN
- Azure CDN

### Cloud / Hosting
- Amazon Web Services
- Microsoft Azure
- Google Cloud Platform
- DigitalOcean
- Heroku
- Alibaba Cloud
- Oracle Cloud

### WAF / Security
- Imperva / Incapsula
- F5 BIG-IP
- AWS WAF
- Cloudflare WAF
- Sucuri
- DenyAll

## Usage

1. Open `index.html` in a browser
2. Enter a domain (e.g., `example.com`)
3. Click **Scan Domain**
4. View results and export report

## Limitations

Browser-based HTTP header scanning is limited by CORS. For full header analysis, use the provided curl command or browser DevTools.

## Deployment

This is a static site that can be deployed to:
- GitHub Pages
- Netlify
- Vercel
- Any static file hosting

Simply push the files to your hosting provider.
