# Microsoft 365 Mail Flow DNS Auditor

![CI/CD Pipeline](https://github.com/YOUR_USERNAME/m365-dns-auditor/actions/workflows/m365-audit.yml/badge.svg)

A zero-cost DevOps CI/CD pipeline that audits Microsoft 365 Exchange Online DNS records and publishes a daily compliance dashboard.

## Live Report
https://YOUR_USERNAME.github.io/m365-dns-auditor/

## What It Checks
* **MX:** Confirms inbound mail routes to `mail.protection.outlook.com`.
* **SPF:** Detects missing or duplicate SPF records and checks for `spf.protection.outlook.com`.
* **DKIM:** Checks `selector1._domainkey` and `selector2._domainkey` CNAME records.
* **DMARC:** Checks `_dmarc` and flags monitoring-only (`p=none`) vs enforced (`p=quarantine`/`p=reject`) policies.
* **Autodiscover:** Confirms `autodiscover` points to `autodiscover.outlook.com`.

## DevOps Stack (100% Free)
* **Config-as-Code:** `domains.json`
* **CI:** Automated JSON validation and Python `unittest` checks in GitHub Actions
* **CD & Automation:** Daily cron job deploying a live report to GitHub Pages
