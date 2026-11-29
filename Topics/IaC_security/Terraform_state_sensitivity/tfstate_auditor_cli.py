# --- IMPORTS (LIBRARIES AND MODULES) ---
import argparse  # (dev) Standard Python library for parsing CLI arguments.
import json      # (dev) Library for structuring and exporting audit reports.
import re        # (dev) Regular expressions for inspecting HCL backend blocks.
import sys       # (dev) Provides system-level functions for exit codes and error logs.
from pathlib import Path  # (dev) Modern, object-oriented filesystem path manipulation.


class TerraformStateAuditor:
    """
    (dev) Audits Terraform project directories and configurations for state sensitivity risks:
    1. Presence of local *.tfstate / *.tfstate.backup files in repo.
    2. .gitignore coverage for *.tfstate, *.tfstate.backup, and .terraform/.
    3. Remote S3 backend encryption (encrypt = true / kms_key_id) and locking.
    """

    REQUIRED_GITIGNORE_PATTERNS = ("*.tfstate", "*.tfstate.backup", ".terraform")

    def audit_hcl_backend(self, hcl_content, source_name="backend.tf"):
        """
        (dev) Inspects Terraform HCL content for secure S3 remote backend configuration.
        """
        findings = []
        risk_count = 0

        backend_match = re.search(r'backend\s+"s3"\s*\{([^}]*)\}', hcl_content, re.DOTALL)
        if not backend_match:
            risk_count += 1
            findings.append({
                "resource_type": "Terraform Backend",
                "resource_name": source_name,
                "check": "Remote S3 Backend Configured",
                "status": "FAIL",
                "detail": "No 'backend \"s3\"' block found. Local state risks plaintext leaks and lacks team locking."
            })
            return findings, risk_count

        block = backend_match.group(1)

        # Check 1: Encryption at rest (encrypt = true)
        if not re.search(r'encrypt\s*=\s*true', block):
            risk_count += 1
            findings.append({
                "resource_type": "Terraform Backend",
                "resource_name": source_name,
                "check": "State Encryption at Rest (encrypt = true)",
                "status": "FAIL",
                "detail": "S3 remote backend lacks 'encrypt = true'. State secrets are not encrypted at rest."
            })
        else:
            has_kms = bool(re.search(r'kms_key_id\s*=', block))
            findings.append({
                "resource_type": "Terraform Backend",
                "resource_name": source_name,
                "check": "State Encryption at Rest",
                "status": "PASS",
                "detail": (
                    "S3 backend enforces encryption at rest with explicit KMS key."
                    if has_kms
                    else "S3 backend enforces SSE-S3 encryption (recommend adding explicit 'kms_key_id')."
                )
            })

        # Check 2: State Locking (dynamodb_table or use_lockfile)
        has_lock = bool(re.search(r'(dynamodb_table|use_lockfile)\s*=', block))
        if not has_lock:
            risk_count += 1
            findings.append({
                "resource_type": "Terraform Backend",
                "resource_name": source_name,
                "check": "State Concurrency Locking",
                "status": "FAIL",
                "detail": "S3 backend lacks 'dynamodb_table' or 'use_lockfile'. Concurrent applies risk state corruption."
            })
        else:
            findings.append({
                "resource_type": "Terraform Backend",
                "resource_name": source_name,
                "check": "State Concurrency Locking",
                "status": "PASS",
                "detail": "State locking is configured on remote S3 backend."
            })

        return findings, risk_count

    def audit_directory(self, target_dir):
        """
        (dev) Scans a local Terraform directory for leaked state files, .gitignore hygiene,
        and .tf backend blocks.
        """
        root = Path(target_dir)
        findings = []
        risk_count = 0

        # 1. Check for leaked local state files
        state_files = list(root.rglob("*.tfstate")) + list(root.rglob("*.tfstate.backup"))
        if state_files:
            for sf in state_files:
                risk_count += 1
                sensitive_hint = ""
                try:
                    raw = sf.read_text(encoding='utf-8', errors='ignore')
                    if any(k in raw.lower() for k in ("password", "secret", "private_key", "access_key")):
                        sensitive_hint = " Plaintext secret indicators detected inside state JSON!"
                except OSError:
                    pass

                findings.append({
                    "resource_type": "Terraform State File",
                    "resource_name": sf.name,
                    "check": "Plaintext State File Exposure",
                    "status": "FAIL",
                    "detail": f"CRITICAL: State file '{sf}' present in repository.{sensitive_hint}"
                })
        else:
            findings.append({
                "resource_type": "Terraform Repository",
                "resource_name": str(root),
                "check": "Plaintext State File Exposure",
                "status": "PASS",
                "detail": "No *.tfstate or *.tfstate.backup files found in working tree."
            })

        # 2. Check .gitignore rules
        gitignore_path = root / ".gitignore"
        if not gitignore_path.exists():
            risk_count += 1
            findings.append({
                "resource_type": "Git Hygiene",
                "resource_name": ".gitignore",
                "check": "Terraform State Exclusion Rules",
                "status": "FAIL",
                "detail": "Missing .gitignore file. State files risk accidental commit to version control."
            })
        else:
            gi_content = gitignore_path.read_text(encoding='utf-8', errors='ignore')
            missing_patterns = [p for p in self.REQUIRED_GITIGNORE_PATTERNS if p not in gi_content]
            if missing_patterns:
                risk_count += 1
                findings.append({
                    "resource_type": "Git Hygiene",
                    "resource_name": ".gitignore",
                    "check": "Terraform State Exclusion Rules",
                    "status": "FAIL",
                    "detail": f".gitignore is missing mandatory exclusion patterns: {', '.join(missing_patterns)}"
                })
            else:
                findings.append({
                    "resource_type": "Git Hygiene",
                    "resource_name": ".gitignore",
                    "check": "Terraform State Exclusion Rules",
                    "status": "PASS",
                    "detail": ".gitignore properly excludes *.tfstate, *.tfstate.backup, and .terraform/."
                })

        # 3. Inspect .tf files for backend blocks
        tf_contents = []
        for tf_file in root.rglob("*.tf"):
            tf_contents.append((tf_file.name, tf_file.read_text(encoding='utf-8', errors='ignore')))

        combined_hcl = "\n".join(c for _, c in tf_contents)
        backend_findings, backend_risks = self.audit_hcl_backend(combined_hcl, source_name=f"{root}/*.tf")
        findings.extend(backend_findings)
        risk_count += backend_risks

        return findings, risk_count


# --- MOCK SIMULATION ---
def run_mock_audit(auditor):
    """
    (dev) Simulates auditing a Terraform repository containing both insecure and secure patterns.
    """
    findings = []
    risk_count = 0

    # Simulated leaked state finding
    risk_count += 1
    findings.append({
        "resource_type": "Terraform State File",
        "resource_name": "prod/terraform.tfstate",
        "check": "Plaintext State File Exposure",
        "status": "FAIL",
        "detail": (
            "CRITICAL: Plaintext state file found containing 'aws_db_instance.master_password' "
            "and 'aws_iam_access_key.secret' in clear text."
        )
    })

    # Simulated insecure HCL backend
    insecure_hcl = '''
    terraform {
      backend "s3" {
        bucket = "company-tfstate-unencrypted"
        key    = "prod/terraform.tfstate"
        region = "eu-central-1"
      }
    }
    '''
    b_findings, b_risks = auditor.audit_hcl_backend(insecure_hcl, source_name="mock_insecure_backend.tf")
    findings.extend(b_findings)
    risk_count += b_risks

    return findings, risk_count


# --- MAIN CLI LOGIC (ARGPARSE) ---
def main():
    """
    (dev) CLI entry point. Parses CLI flags, executes Terraform state audits, exports JSON reports,
    and sets CI/CD pipeline exit codes.
    """
    parser = argparse.ArgumentParser(
        description="Terraform-State-Auditor: Audits Terraform state hygiene, .gitignore rules, and S3 backend encryption."
    )

    parser.add_argument('action', choices=['audit'], help="Action to execute ('audit')")
    parser.add_argument('--path', type=str, help="Path to Terraform directory to audit", default=".")
    parser.add_argument('--output', type=str, help="File path to save JSON audit report", default=None)
    parser.add_argument('--mock', action='store_true', help="Run auditor against simulated vulnerable Terraform state")

    args = parser.parse_args()

    if args.action == 'audit':
        auditor = TerraformStateAuditor()

        if args.mock:
            print("[*] MOCK mode active. Evaluating simulated Terraform state and backend configuration...")
            findings, risk_count = run_mock_audit(auditor)
        else:
            target = Path(args.path)
            if not target.exists():
                print(f"[!] Error: Target path '{target}' does not exist.", file=sys.stderr)
                sys.exit(1)
            findings, risk_count = auditor.audit_directory(target)

        report = {
            "metadata": {
                "philosophy": (
                    "Terraform State Sensitivity: Treat terraform.tfstate as a critical secret store. "
                    "Enforce .gitignore rules, forbid local state commits, and require encrypted S3 remote backends with locking."
                ),
                "total_checks": len(findings),
                "failed_checks": risk_count
            },
            "findings": findings
        }

        json_output = json.dumps(report, indent=4)

        if args.output:
            output_path = Path(args.output)
            output_path.parent.mkdir(parents=True, exist_ok=True)
            output_path.write_text(json_output, encoding='utf-8')
            print(f"[+] Audit report written to: {output_path.absolute()}")
        else:
            print(json_output)

        # --- PIPELINE EXIT CODE HANDLING ---
        if risk_count > 0:
            print(
                f"\n[!] SECURITY ALERT: Detected {risk_count} Terraform state sensitivity violation(s)!",
                file=sys.stderr
            )
            sys.exit(1)
        else:
            print("\n[+] SUCCESS: Terraform state hygiene and remote backend encryption verified.", file=sys.stderr)
            sys.exit(0)


if __name__ == "__main__":
    main()
