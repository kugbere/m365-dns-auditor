import html
import json
import os
import urllib.parse
import urllib.request
from datetime import datetime, timezone

DNS_TYPES = {"CNAME": 5, "MX": 15, "TXT": 16}


def query_dns(name, record_type):
    params = urllib.parse.urlencode({"name": name, "type": record_type})
    url = f"https://cloudflare-dns.com/dns-query?{params}"
    req = urllib.request.Request(
        url,
        headers={
            "Accept": "application/dns-json",
            "User-Agent": "M365DnsAuditor/1.0",
        },
    )
    try:
        with urllib.request.urlopen(req, timeout=10) as response:
            payload = json.loads(response.read().decode("utf-8"))
        expected_code = DNS_TYPES[record_type]
        return [
            item["data"].replace('"', "").strip()
            for item in payload.get("Answer", [])
            if item.get("type") == expected_code
        ]
    except Exception:
        return []


def evaluate_mx(records):
    if any("mail.protection.outlook.com" in rec.lower() for rec in records):
        return "PASS", "Points to Exchange Online"
    if records:
        return "WARN", "MX found, not Exchange Online"
    return "FAIL", "No MX record found"


def evaluate_spf(txt_records):
    spf_records = [rec for rec in txt_records if rec.lower().startswith("v=spf1")]
    if len(spf_records) == 0:
        return "FAIL", "Missing SPF record"
    if len(spf_records) > 1:
        return "FAIL", "Multiple SPF records (RFC error)"
    if "spf.protection.outlook.com" in spf_records[0].lower():
        return "PASS", "Includes Exchange Online"
    return "WARN", "SPF present, verify M365 include"


def evaluate_dmarc(txt_records):
    dmarc_records = [rec for rec in txt_records if rec.lower().startswith("v=dmarc1")]
    if not dmarc_records:
        return "FAIL", "Missing DMARC record"
    record = dmarc_records[0].lower()
    if "p=reject" in record or "p=quarantine" in record:
        return "PASS", "Enforced policy"
    if "p=none" in record:
        return "WARN", "Monitoring only (p=none)"
    return "WARN", "Check DMARC policy tag"


def evaluate_dkim(selector1_records, selector2_records):
    has_s1 = len(selector1_records) > 0
    has_s2 = len(selector2_records) > 0
    if has_s1 and has_s2:
        return "PASS", "selector1 & selector2 active"
    if has_s1 or has_s2:
        return "WARN", "Only 1 DKIM selector found"
    return "FAIL", "No M365 DKIM CNAMEs found"


def evaluate_autodiscover(cname_records):
    if any("autodiscover.outlook.com" in rec.lower() for rec in cname_records):
        return "PASS", "Points to Outlook"
    return "FAIL", "Not pointing to Outlook"


def audit_domain(domain):
    mx = evaluate_mx(query_dns(domain, "MX"))
    spf = evaluate_spf(query_dns(domain, "TXT"))
    dmarc = evaluate_dmarc(query_dns(f"_dmarc.{domain}", "TXT"))
    dkim = evaluate_dkim(
        query_dns(f"selector1._domainkey.{domain}", "CNAME"),
        query_dns(f"selector2._domainkey.{domain}", "CNAME"),
    )
    autodiscover = evaluate_autodiscover(query_dns(f"autodiscover.{domain}", "CNAME"))

    return {
        "domain": domain,
        "MX": mx,
        "SPF": spf,
        "DKIM": dkim,
        "DMARC": dmarc,
        "Autodiscover": autodiscover,
    }


def badge(status, detail):
    colors = {"PASS": "#16a34a", "WARN": "#d97706", "FAIL": "#dc2626"}
    color = colors.get(status, "#475569")
    return (
        f'<span style="color:{color}; font-weight:bold;">{html.escape(status)}</span>'
        f'<br><small style="color:#64748b;">{html.escape(detail)}</small>'
    )


def generate_html(results):
    now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    rows = ""
    for item in results:
        rows += f"""
        <tr>
            <td><strong>{html.escape(item['domain'])}</strong></td>
            <td>{badge(*item['MX'])}</td>
            <td>{badge(*item['SPF'])}</td>
            <td>{badge(*item['DKIM'])}</td>
            <td>{badge(*item['DMARC'])}</td>
            <td>{badge(*item['Autodiscover'])}</td>
        </tr>
        """

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Microsoft 365 Mail Flow DNS Auditor</title>
    <style>
        body {{ font-family: Arial, sans-serif; max-width: 1050px; margin: 40px auto; padding: 0 20px; background: #f8fafc; color: #1e293b; }}
        h1 {{ margin-bottom: 6px; }}
        p {{ color: #64748b; margin-top: 0; }}
        table {{ width: 100%; border-collapse: collapse; background: #fff; margin-top: 20px; box-shadow: 0 1px 3px rgba(0,0,0,0.1); }}
        th, td {{ padding: 12px 14px; border-bottom: 1px solid #e2e8f0; text-align: left; vertical-align: top; }}
        th {{ background: #f1f5f9; }}
    </style>
</head>
<body>
    <h1>Microsoft 365 Mail Flow DNS Auditor</h1>
    <p>Automated Exchange Online DNS compliance check | Last updated: {now}</p>
    <table>
        <thead>
            <tr>
                <th>Domain</th>
                <th>MX</th>
                <th>SPF</th>
                <th>DKIM</th>
                <th>DMARC</th>
                <th>Autodiscover</th>
            </tr>
        </thead>
        <tbody>
            {rows}
        </tbody>
    </table>
</body>
</html>
"""


def main():
    with open("domains.json", "r", encoding="utf-8") as file:
        domains = json.load(file)["domains"]

    results = [audit_domain(domain) for domain in domains]
    os.makedirs("public", exist_ok=True)
    with open("public/index.html", "w", encoding="utf-8") as file:
        file.write(generate_html(results))
    print(f"Audited {len(results)} domain(s). Report saved to public/index.html")


if __name__ == "__main__":
    main()
