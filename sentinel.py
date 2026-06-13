#!/usr/bin/env python3
import argparse, json, os, sys, time
from datetime import datetime

class C:
    RED="\033[0;31m"; GREEN="\033[0;32m"; YELLOW="\033[1;33m"
    CYAN="\033[0;36m"; BLUE="\033[0;34m"; BOLD="\033[1m"; NC="\033[0m"

def red(s):    return f"{C.RED}{s}{C.NC}"
def green(s):  return f"{C.GREEN}{s}{C.NC}"
def yellow(s): return f"{C.YELLOW}{s}{C.NC}"
def cyan(s):   return f"{C.CYAN}{s}{C.NC}"
def bold(s):   return f"{C.BOLD}{s}{C.NC}"

def banner():
    print(f"\n{C.CYAN}  CLOUD SENTINEL{C.NC}")
    print(f"{C.YELLOW}  Cloud Misconfiguration Scanner — by @dipeshxdd{C.NC}")
    print(f"{C.BLUE}  dipeshxd.me | github.com/dipeshxdd{C.NC}")
    print("  " + "─"*45 + "\n")

CRITICAL="CRITICAL"; HIGH="HIGH"; MEDIUM="MEDIUM"; LOW="LOW"; INFO="INFO"
SEV_COLORS = {CRITICAL:red, HIGH:red, MEDIUM:yellow, LOW:cyan, INFO:green}
SEV_SCORE  = {CRITICAL:40, HIGH:25, MEDIUM:10, LOW:5, INFO:0}

def sev(level, msg):
    fn = SEV_COLORS.get(level, green)
    return f"  [{fn(level):^10}] {msg}"

DEMO_BUCKETS = [
    {"name":"company-backup-2026","provider":"AWS S3","issues":[
        {"check":"Public Access Block","severity":CRITICAL,"detail":"Public Access Block DISABLED — bucket publicly readable"},
        {"check":"Bucket ACL","severity":CRITICAL,"detail":"ACL grants READ to AllUsers (public internet)"},
        {"check":"Encryption at Rest","severity":HIGH,"detail":"No default encryption — data stored in plaintext"},
        {"check":"Access Logging","severity":MEDIUM,"detail":"Logging disabled — no audit trail"},
    ]},
    {"name":"dev-assets-staging","provider":"AWS S3","issues":[
        {"check":"Encryption at Rest","severity":HIGH,"detail":"No AES256/KMS encryption configured"},
        {"check":"Versioning","severity":MEDIUM,"detail":"Versioning disabled — accidental deletion unrecoverable"},
    ]},
    {"name":"prod-logs-2026","provider":"AWS S3","issues":[
        {"check":"Access Logging","severity":MEDIUM,"detail":"Access logging not enabled"},
        {"check":"Versioning","severity":MEDIUM,"detail":"Versioning disabled"},
    ]},
    {"name":"internal-docs","provider":"AWS S3","issues":[
        {"check":"Bucket Policy","severity":CRITICAL,"detail":"Policy allows s3:GetObject to Principal: * (public)"},
    ]},
    {"name":"azure-webapp-assets","provider":"Azure Blob","issues":[
        {"check":"Public Access","severity":CRITICAL,"detail":"Container public access level: container (full public read)"},
    ]},
    {"name":"secure-payments-prod","provider":"AWS S3","issues":[]},
]

def run_demo(fix=False):
    findings = []; score = 0
    print(cyan("[*] DEMO mode — simulated AWS S3 + Azure Blob environment"))
    print(yellow("[!] Fake environment for demonstration\n"))
    print(f"  {'─'*52}")
    print(f"  {'Bucket/Container':<30} {'Provider':<12} {'Status'}")
    print(f"  {'─'*52}")
    for b in DEMO_BUCKETS:
        if not b["issues"]: status = green("✓ Clean")
        else:
            ms = max(b["issues"], key=lambda x: SEV_SCORE.get(x["severity"],0))["severity"]
            status = SEV_COLORS.get(ms,green)(f"⚠ {len(b['issues'])} issue(s) [{ms}]")
        print(f"  {b['name']:<30} {b['provider']:<12} {status}")
    print(f"  {'─'*52}\n")
    print(cyan("[*] Detailed findings:\n"))
    for b in DEMO_BUCKETS:
        print(f"  {bold('►')} {b['provider']}: {bold(b['name'])}")
        if not b["issues"]:
            print(green("    ✓ No issues found — secure"))
        else:
            for issue in b["issues"]:
                print(sev(issue["severity"], issue["detail"]))
                score += SEV_SCORE.get(issue["severity"], 0)
                if fix and issue["severity"] in (CRITICAL, HIGH):
                    time.sleep(0.2)
                    if "Public" in issue["check"] or "ACL" in issue["check"]:
                        print(green(f"    [AUTO-FIX] Blocked public access on {b['name']} ✓"))
                    elif "Encryption" in issue["check"]:
                        print(green(f"    [AUTO-FIX] Enabled AES256 encryption on {b['name']} ✓"))
                    elif "Policy" in issue["check"]:
                        print(green(f"    [AUTO-FIX] Removed public bucket policy on {b['name']} ✓"))
                f = {"resource":f"{b['provider'].lower().replace(' ','-')}://{b['name']}",
                     "check":issue["check"],"severity":issue["severity"],
                     "detail":issue["detail"],"fixed":fix and issue["severity"] in (CRITICAL,HIGH)}
                findings.append(f)
        print()
    return findings, score

def scan_aws(fix=False):
    try: import boto3; from botocore.exceptions import ClientError
    except ImportError: print(red("[-] Run: pip install boto3 --break-system-packages")); return []
    findings = []
    try:
        s3 = boto3.client("s3")
        buckets = s3.list_buckets().get("Buckets", [])
    except Exception as e:
        print(red(f"[-] AWS error: {e}"))
        print(yellow("[!] Run: aws configure")); return []
    print(cyan(f"[*] Found {len(buckets)} S3 bucket(s)"))
    for bucket in buckets:
        name = bucket["Name"]
        print(f"\n  {bold('Scanning:')} s3://{name}")
        try:
            pab = s3.get_public_access_block(Bucket=name)
            cfg = pab["PublicAccessBlockConfiguration"]
            if not all([cfg.get("BlockPublicAcls"),cfg.get("IgnorePublicAcls"),
                        cfg.get("BlockPublicPolicy"),cfg.get("RestrictPublicBuckets")]):
                f = {"resource":f"s3://{name}","check":"Public Access Block",
                     "severity":CRITICAL,"detail":"Public Access Block not fully enabled","fixed":False}
                findings.append(f); print(sev(CRITICAL,f"Public Access Block DISABLED"))
                if fix:
                    try:
                        s3.put_public_access_block(Bucket=name,PublicAccessBlockConfiguration={
                            "BlockPublicAcls":True,"IgnorePublicAcls":True,
                            "BlockPublicPolicy":True,"RestrictPublicBuckets":True})
                        f["fixed"]=True; print(green(f"  [AUTO-FIX] Public access blocked ✓"))
                    except Exception as e: print(red(f"  [FIX FAILED] {e}"))
            else: print(sev(INFO,"Public access block: OK"))
        except Exception: pass
        try:
            s3.get_bucket_encryption(Bucket=name)
            print(sev(INFO,"Encryption: enabled"))
        except Exception as e:
            if "ServerSideEncryptionConfigurationNotFoundError" in str(e):
                f = {"resource":f"s3://{name}","check":"Encryption","severity":HIGH,
                     "detail":"No default encryption","fixed":False}
                findings.append(f); print(sev(HIGH,"Encryption DISABLED"))
                if fix:
                    try:
                        s3.put_bucket_encryption(Bucket=name,ServerSideEncryptionConfiguration={
                            "Rules":[{"ApplyServerSideEncryptionByDefault":{"SSEAlgorithm":"AES256"}}]})
                        f["fixed"]=True; print(green("  [AUTO-FIX] AES256 enabled ✓"))
                    except Exception as e: print(red(f"  [FIX FAILED] {e}"))
        try:
            ver = s3.get_bucket_versioning(Bucket=name)
            if ver.get("Status") != "Enabled":
                f = {"resource":f"s3://{name}","check":"Versioning","severity":MEDIUM,
                     "detail":"Versioning disabled","fixed":False}
                findings.append(f); print(sev(MEDIUM,"Versioning disabled"))
            else: print(sev(INFO,"Versioning: enabled"))
        except Exception: pass
        try:
            log = s3.get_bucket_logging(Bucket=name)
            if "LoggingEnabled" not in log:
                f = {"resource":f"s3://{name}","check":"Logging","severity":MEDIUM,
                     "detail":"Access logging disabled","fixed":False}
                findings.append(f); print(sev(MEDIUM,"Logging disabled"))
            else: print(sev(INFO,"Logging: enabled"))
        except Exception: pass
    return findings

def print_summary(findings, score):
    sev_counts = {}
    for f in findings: sev_counts[f["severity"]] = sev_counts.get(f["severity"],0)+1
    fixed = sum(1 for f in findings if f.get("fixed"))
    risk = "CRITICAL" if score>=80 else "HIGH" if score>=50 else "MEDIUM" if score>=20 else "LOW"
    risk_fn = SEV_COLORS.get(risk, green)
    print(f"\n{'═'*55}")
    print(f"  {bold('CLOUD SENTINEL — SCAN SUMMARY')}")
    print(f"{'═'*55}")
    print(f"  Total Findings : {len(findings)}")
    print(f"  Auto-Fixed     : {fixed}")
    for s in [CRITICAL,HIGH,MEDIUM,LOW]:
        c = sev_counts.get(s,0)
        if c: print(f"  {SEV_COLORS.get(s,green)(f'{s:<10}')} : {c}")
    print(f"{'─'*55}")
    print(f"  Risk Score : {risk_fn(str(score))}")
    print(f"  Risk Level : {risk_fn(risk)}")
    print(f"{'═'*55}\n")

def generate_report(findings, out, mode="demo"):
    now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    score = sum(SEV_SCORE.get(f["severity"],0) for f in findings)
    fixed = sum(1 for f in findings if f.get("fixed"))
    sev_counts = {}
    for f in findings: sev_counts[f["severity"]] = sev_counts.get(f["severity"],0)+1
    risk = "Critical" if score>=80 else "High" if score>=50 else "Medium" if score>=20 else "Low"
    emoji = {"Critical":"🔴","High":"🟠","Medium":"🟡","Low":"🟢"}.get(risk,"⚪")
    lines = [
        "# Cloud Sentinel — Scan Report","",
        "> by [@dipeshxdd](https://github.com/dipeshxdd)","",
        f"**Date:** {now} | **Mode:** {mode.upper()} | **Risk:** {emoji} **{risk}** | **Findings:** {len(findings)} | **Fixed:** {fixed}","",
        "---","","## Summary","","| Severity | Count |","|----------|-------|",
    ]
    for s in [CRITICAL,HIGH,MEDIUM,LOW]:
        c = sev_counts.get(s,0)
        if c: lines.append(f"| {s} | {c} |")
    lines += ["","---","","## Findings","",
        "| Resource | Check | Severity | Detail | Fixed |",
        "|----------|-------|----------|--------|-------|",
    ]
    for f in findings:
        fixed_str = "✅" if f.get("fixed") else "❌"
        lines.append(f"| `{f['resource']}` | {f['check']} | **{f['severity']}** | {f['detail']} | {fixed_str} |")
    lines += ["","---","","## Recommended Actions","",
        "- [ ] Enable S3 Block Public Access on ALL buckets",
        "- [ ] Remove public ACLs and bucket policies",
        "- [ ] Enable AES256/KMS encryption at rest",
        "- [ ] Enable versioning on critical buckets",
        "- [ ] Enable access logging for audit trail",
        "- [ ] Set up CloudTrail alerts","",
        "---","","## Bug Bounty Context","",
        "| Finding | Typical Bounty |","|---------|---------------|",
        "| Public S3 bucket with PII | $5,000–$50,000 |",
        "| Public S3 bucket (empty) | $500–$2,000 |",
        "| Azure public container | $1,000–$10,000 |",
        "| Public bucket policy | $3,000–$25,000 |","",
        "---","",
        "*by [cloud-sentinel](https://github.com/dipeshxdd/cloud-sentinel) — @dipeshxdd*"
    ]
    open(out,"w").write("\n".join(lines))
    print(green(f"[+] Report saved: {out}"))

def main():
    p = argparse.ArgumentParser(description="Cloud Sentinel — by @dipeshxdd")
    p.add_argument("--demo",   action="store_true")
    p.add_argument("--aws",    action="store_true")
    p.add_argument("--fix",    action="store_true")
    p.add_argument("--report", action="store_true")
    p.add_argument("--output", default="")
    p.add_argument("--json",   action="store_true")
    args = p.parse_args()
    banner()
    if not any([args.demo, args.aws]): p.print_help(); sys.exit(0)
    findings = []; score = 0
    if args.demo:
        findings, score = run_demo(fix=args.fix)
    if args.aws:
        aws_f = scan_aws(fix=args.fix)
        for f in aws_f: score += SEV_SCORE.get(f["severity"],0)
        findings.extend(aws_f)
    if args.json: print(json.dumps(findings, indent=2))
    else: print_summary(findings, score)
    if args.report:
        out = args.output or f"cloud_report_{datetime.now().strftime('%Y%m%d_%H%M%S')}.md"
        generate_report(findings, out, "demo" if args.demo else "aws")

main()
