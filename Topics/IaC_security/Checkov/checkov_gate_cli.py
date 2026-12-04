# --- IMPORTS (LIBRARIES AND MODULES) ---
import argparse  # (dev) Standard Python library for parsing CLI arguments.
import json      # (dev) Library for parsing Terraform plan.json and exporting reports.
import re        # (dev) Regular expressions for auditing inline checkov:skip comments.
import sys       # (dev) Provides system-level functions for exit codes and error logs.
from pathlib import Path  # (dev) Modern, object-oriented filesystem path manipulation.


class CheckovPolicyGate:
    """
    (dev) Shift-Left IaC Policy Gate modeled after Checkov.
    Evaluates compiled Terraform plan JSON (post-variable interpolation) and audits
    inline checkov:skip annotations for mandatory justifications.
    """

    def audit_skip_annotations(self, hcl_text, file_label="main.tf"):
        """
        (dev) Scans raw HCL code for '# checkov:skip=CKV_...' directives and verifies
        each suppression includes a meaningful justification reason.
        """
        findings = []
        risk_count = 0

        skip_pattern = re.compile(r'#\s*checkov:skip=(CKV_[A-Z0-9_]+)(?::\s*(.*))?')
        for line_num, line in enumerate(hcl_text.splitlines(), start=1):
            match = skip_pattern.search(line)
            if not match:
                continue

            check_id, reason = match.groups()
            clean_reason = (reason or "").strip()

            if len(clean_reason) < 8:
                risk_count += 1
                findings.append({
                    "check_id": check_id,
                    "resource": f"{file_label}:line-{line_num}",
                    "severity": "MEDIUM",
                    "status": "FAIL",
                    "detail": (
                        f"UNDOCUMENTED SKIP: '{check_id}' suppressed without a valid justification comment. "
                        f"Add ': <business rationale>' after check ID."
                    )
                })
            else:
                findings.append({
                    "check_id": check_id,
                    "resource": f"{file_label}:line-{line_num}",
                    "severity": "INFO",
                    "status": "PASS",
                    "detail": f"Documented suppression accepted for '{check_id}': {clean_reason}"
                })

        return findings, risk_count

    def scan_plan_json(self, plan_data):
        """
        (dev) Evaluates resolved resource configurations inside 'terraform show -json' output.
        Catches misconfigurations introduced after variable interpolation.
        """
        findings = []
        risk_count = 0

        root_module = plan_data.get("planned_values", {}).get("root_module", {})
        resources = root_module.get("resources", [])

        for res in resources:
            address = res.get("address", "unknown_resource")
            res_type = res.get("type", "")
            values = res.get("values", {}) or {}

            # Check 1: CKV_AWS_20 - S3 Bucket Public ACL
            if res_type == "aws_s3_bucket":
                acl = values.get("acl", "private")
                if acl in ("public-read", "public-read-write", "authenticated-read"):
                    risk_count += 1
                    findings.append({
                        "check_id": "CKV_AWS_20",
                        "resource": address,
                        "severity": "CRITICAL",
                        "status": "FAIL",
                        "detail": f"S3 bucket '{address}' resolves to public ACL '{acl}' in Terraform plan."
                    })
                else:
                    findings.append({
                        "check_id": "CKV_AWS_20",
                        "resource": address,
                        "severity": "INFO",
                        "status": "PASS",
                        "detail": f"S3 bucket '{address}' enforces non-public ACL ('{acl}')."
                    })

            # Check 2: CKV_AWS_19 - S3 Server-Side Encryption
            if res_type == "aws_s3_bucket_server_side_encryption_configuration":
                rules = values.get("rule", [])
                if not rules:
                    risk_count += 1
                    findings.append({
                        "check_id": "CKV_AWS_19",
                        "resource": address,
                        "severity": "HIGH",
                        "status": "FAIL",
                        "detail": f"S3 encryption configuration '{address}' has empty encryption rules."
                    })
                else:
                    findings.append({
                        "check_id": "CKV_AWS_19",
                        "resource": address,
                        "severity": "INFO",
                        "status": "PASS",
                        "detail": f"S3 encryption at rest verified on '{address}'."
                    })

            # Check 3: CKV_AWS_23 - Security Group unrestricted 0.0.0.0/0 ingress
            if res_type in ("aws_security_group", "aws_security_group_rule"):
                ingress_list = values.get("ingress", []) if res_type == "aws_security_group" else [values]
                world_exposed = False
                for rule in ingress_list:
                    cidrs = rule.get("cidr_blocks") or []
                    from_port = rule.get("from_port", 0)
                    if "0.0.0.0/0" in cidrs and from_port in (22, 3389, 3306, 5432):
                        world_exposed = True
                        risk_count += 1
                        findings.append({
                            "check_id": "CKV_AWS_23",
                            "resource": address,
                            "severity": "CRITICAL",
                            "status": "FAIL",
                            "detail": (
                                f"Security Group '{address}' exposes sensitive port {from_port} to 0.0.0.0/0 "
                                f"after variable interpolation."
                            )
                        })
                if not world_exposed:
                    findings.append({
                        "check_id": "CKV_AWS_23",
                        "resource": address,
                        "severity": "INFO",
                        "status": "PASS",
                        "detail": f"No unrestricted 0.0.0.0/0 administrative ingress rules on '{address}'."
                    })

        return findings, risk_count


# --- MOCK DATA GENERATORS ---
def get_mock_terraform_plan():
    """
    (dev) Simulates 'terraform show -json tfplan' output where a CIDR variable
    interpolated to '0.0.0.0/0' on port 22.
    """
    return {
        "format_version": "1.2",
        "planned_values": {
            "root_module": {
                "resources": [
                    {
                        "address": "aws_s3_bucket.app_data",
                        "type": "aws_s3_bucket",
                        "values": {
                            "bucket": "prod-fintech-ledger-archive",
                            "acl": "private"
                        }
                    },
                    {
                        "address": "aws_security_group.bastion_sg",
                        "type": "aws_security_group",
                        "values": {
                            "name": "bastion-access",
                            "ingress": [
                                {
                                    "from_port": 22,
                                    "to_port": 22,
                                    "protocol": "tcp",
                                    "cidr_blocks": ["0.0.0.0/0"]
                                }
                            ]
                        }
                    }
                ]
            }
        }
    }


def get_mock_hcl_with_skips():
    """
    (dev) Simulates HCL code containing one documented skip and one undocumented skip.
    """
    return """
resource "aws_s3_bucket" "access_logs" {
  # checkov:skip=CKV_AWS_18:Target log bucket does not require recursive access logging
  bucket = "central-s3-access-logs"
}

resource "aws_security_group" "temp_debug" {
  # checkov:skip=CKV_AWS_24
  name = "debug-sg"
}
"""


# --- MAIN CLI LOGIC (ARGPARSE) ---
def main():
    """
    (dev) CLI entry point. Scans Terraform plan JSON and HCL skip directives,
    exports JSON reports, and returns CI/CD blocking exit codes.
    """
    parser = argparse.ArgumentParser(
        description="Checkov-IaC-Gate: Scans compiled Terraform plan JSON and audits checkov:skip governance."
    )

    parser.add_argument('action', choices=['scan'], help="Action to execute ('scan')")
    parser.add_argument('--plan', type=str, help="Path to compiled Terraform plan.json file", default=None)
    parser.add_argument('--hcl', type=str, help="Optional path to .tf file for skip-comment auditing", default=None)
    parser.add_argument('--output', type=str, help="File path to save JSON report", default=None)
    parser.add_argument('--mock', action='store_true', help="Run gate against simulated plan.json and HCL skips")

    args = parser.parse_args()

    if args.action == 'scan':
        gate = CheckovPolicyGate()
        all_findings = []
        total_risks = 0

        if args.mock:
            print("[*] MOCK mode active. Evaluating simulated Terraform plan.json and skip-check annotations...")
            plan_findings, plan_risks = gate.scan_plan_json(get_mock_terraform_plan())
            skip_findings, skip_risks = gate.audit_skip_annotations(get_mock_hcl_with_skips(), "mock_infra.tf")
            all_findings.extend(plan_findings)
            all_findings.extend(skip_findings)
            total_risks += plan_risks + skip_risks
        else:
            if not args.plan and not args.hcl:
                print("[!] Error: Provide --plan <plan.json>, --hcl <file.tf>, or use --mock.", file=sys.stderr)
                sys.exit(1)

            if args.plan:
                plan_path = Path(args.plan)
                if not plan_path.exists():
                    print(f"[!] Error: Plan file not found at {plan_path}", file=sys.stderr)
                    sys.exit(1)
                plan_data = json.loads(plan_path.read_text(encoding='utf-8'))
                p_findings, p_risks = gate.scan_plan_json(plan_data)
                all_findings.extend(p_findings)
                total_risks += p_risks

            if args.hcl:
                hcl_path = Path(args.hcl)
                if not hcl_path.exists():
                    print(f"[!] Error: HCL file not found at {hcl_path}", file=sys.stderr)
                    sys.exit(1)
                s_findings, s_risks = gate.audit_skip_annotations(
                    hcl_path.read_text(encoding='utf-8'), hcl_path.name
                )
                all_findings.extend(s_findings)
                total_risks += s_risks

        report = {
            "metadata": {
                "philosophy": (
                    "Shift-Left IaC Security (Checkov): Scan compiled Terraform plan JSON to catch "
                    "post-interpolation misconfigurations and enforce documented justifications for every skip-check."
                ),
                "soft_fail": False,
                "total_checks": len(all_findings),
                "failed_checks": total_risks
            },
            "findings": all_findings
        }

        json_output = json.dumps(report, indent=4)

        if args.output:
            output_path = Path(args.output)
            output_path.parent.mkdir(parents=True, exist_ok=True)
            output_path.write_text(json_output, encoding='utf-8')
            print(f"[+] Checkov gate report saved to: {output_path.absolute()}")
        else:
            print(json_output)

        # --- PIPELINE EXIT CODE HANDLING (BLOCKING GATE) ---
        if total_risks > 0:
            print(
                f"\n[!] CI/CD GATE BLOCKED: Detected {total_risks} IaC misconfiguration(s) or undocumented skip(s)!",
                file=sys.stderr
            )
            sys.exit(1)
        else:
            print("\n[+] CI/CD GATE PASSED: All Terraform resources and skip justifications verified.", file=sys.stderr)
            sys.exit(0)


if __name__ == "__main__":
    main()
