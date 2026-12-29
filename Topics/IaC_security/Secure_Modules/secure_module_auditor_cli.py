import argparse
import json
import re
import sys
from pathlib import Path


class SecureModuleAuditor:
    """
    Audits reusable Terraform modules for Secure-by-Default ('pit of success') patterns:
    1. No 0.0.0.0/0 default CIDRs in variables.
    2. No plaintext password/secret variables without sensitive = true.
    3. S3 modules must embed public_access_block and KMS encryption by default.
    """

    def __init__(self):
        self.findings = []
        self.failed_checks = 0

    def _add_finding(self, check_name, status, detail, severity="HIGH"):
        if status == "FAIL":
            self.failed_checks += 1
        self.findings.append({
            "check": check_name,
            "severity": severity if status == "FAIL" else "INFO",
            "status": status,
            "detail": detail
        })

    def audit_hcl(self, variables_hcl, main_hcl, module_name="module"):
        """Runs secure-by-default checks across a module's variables.tf and main.tf content."""
        self.findings = []
        self.failed_checks = 0

        # Check 1: Default CIDR must never be 0.0.0.0/0
        if re.search(r'default\s*=\s*\[?\s*"0\.0\.0\.0/0"', variables_hcl):
            self._add_finding(
                "No 0.0.0.0/0 Default CIDR",
                "FAIL",
                f"Module '{module_name}' defines '0.0.0.0/0' as a default CIDR in variables.tf.",
                "CRITICAL"
            )
        else:
            self._add_finding(
                "No 0.0.0.0/0 Default CIDR",
                "PASS",
                f"Module '{module_name}' does not default any CIDR variable to 0.0.0.0/0."
            )

        # Check 2: Sensitive variables (password / secret / token) must set sensitive = true
        var_blocks = re.findall(r'variable\s+"([^"]+)"\s*\{([^}]*)\}', variables_hcl, re.DOTALL)
        for var_name, body in var_blocks:
            if any(k in var_name.lower() for k in ("password", "secret", "token", "api_key")):
                if not re.search(r'sensitive\s*=\s*true', body):
                    self._add_finding(
                        "No Plaintext Secret Variables",
                        "FAIL",
                        f"Variable '{var_name}' in '{module_name}' holds a secret without 'sensitive = true'.",
                        "HIGH"
                    )
                else:
                    self._add_finding(
                        "No Plaintext Secret Variables",
                        "PASS",
                        f"Variable '{var_name}' in '{module_name}' properly sets 'sensitive = true'."
                    )

        # Check 3: S3 modules must bundle Public Access Block & SSE-KMS
        if "aws_s3_bucket" in main_hcl:
            if "aws_s3_bucket_public_access_block" in main_hcl:
                self._add_finding(
                    "Embedded S3 Public Access Block",
                    "PASS",
                    f"Module '{module_name}' embeds aws_s3_bucket_public_access_block by default."
                )
            else:
                self._add_finding(
                    "Embedded S3 Public Access Block",
                    "FAIL",
                    f"Module '{module_name}' creates aws_s3_bucket without an embedded Public Access Block.",
                    "CRITICAL"
                )

            if 'sse_algorithm' in main_hcl and 'aws:kms' in main_hcl:
                self._add_finding(
                    "Default S3 KMS Encryption",
                    "PASS",
                    f"Module '{module_name}' enforces aws:kms encryption by default."
                )
            else:
                self._add_finding(
                    "Default S3 KMS Encryption",
                    "FAIL",
                    f"Module '{module_name}' does not enforce sse_algorithm = 'aws:kms' by default.",
                    "HIGH"
                )

        return {
            "metadata": {
                "module": module_name,
                "total_checks": len(self.findings),
                "failed_checks": self.failed_checks,
                "decision": "FAIL" if self.failed_checks > 0 else "PASS"
            },
            "findings": self.findings
        }


def get_mock_insecure_module():
    """Returns simulated insecure Terraform module files violating all secure-by-default rules."""
    variables_hcl = '''
variable "allowed_cidr" {
  type    = string
  default = "0.0.0.0/0"
}
variable "db_password" {
  type = string
}
'''
    main_hcl = '''
resource "aws_s3_bucket" "this" {
  bucket = "mock-insecure-bucket"
}
'''
    return variables_hcl, main_hcl


def main():
    parser = argparse.ArgumentParser(
        description="Secure-Module-Auditor: Verifies Terraform modules enforce secure-by-default patterns."
    )
    parser.add_argument("action", choices=["audit"], help="Action to execute ('audit')")
    parser.add_argument("--module-dir", type=str, help="Path to Terraform module directory")
    parser.add_argument("--output", type=str, help="Optional file path to save JSON report")
    parser.add_argument("--mock", action="store_true", help="Run against simulated insecure module HCL")

    args = parser.parse_args()
    auditor = SecureModuleAuditor()

    if args.mock:
        print("[*] MOCK mode active. Auditing simulated insecure Terraform module...")
        vars_hcl, main_hcl = get_mock_insecure_module()
        report = auditor.audit_hcl(vars_hcl, main_hcl, module_name="mock_insecure_module")
    else:
        if not args.module_dir:
            print("[!] Error: Provide --module-dir <path> or use --mock.", file=sys.stderr)
            sys.exit(1)
        mod_path = Path(args.module_dir)
        if not mod_path.exists():
            print(f"[!] Error: Directory not found: {mod_path}", file=sys.stderr)
            sys.exit(1)
        vars_file = mod_path / "variables.tf"
        main_file = mod_path / "main.tf"
        vars_hcl = vars_file.read_text(encoding="utf-8") if vars_file.exists() else ""
        main_hcl = main_file.read_text(encoding="utf-8") if main_file.exists() else ""
        report = auditor.audit_hcl(vars_hcl, main_hcl, module_name=mod_path.name)

    json_out = json.dumps(report, indent=4)
    if args.output:
        out_path = Path(args.output)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(json_out, encoding="utf-8")
        print(f"[+] Report saved to: {out_path.absolute()}")
    else:
        print(json_out)

    sys.exit(1 if report["metadata"]["failed_checks"] > 0 else 0)


if __name__ == "__main__":
    main()
