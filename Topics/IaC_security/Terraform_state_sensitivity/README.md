# 🔐 Terraform-State-Auditor CLI (Remote Backend Encryption, Locking & Secret Exposure Gate)

![Python](https://img.shields.io/badge/Python-3.9+-blue.svg)
![Terraform](https://img.shields.io/badge/Terraform-IaC_Security-7B42BC?logo=terraform)
![DevSecOps](https://img.shields.io/badge/DevSecOps-Pipeline_Gate-brightgreen)

**Terraform-State-Auditor** is an automated Python CLI security scanner built to enforce Infrastructure-as-Code (IaC) state hygiene and prevent plaintext secret leaks.

Because Terraform records all resource attributes—including secrets marked `sensitive = true`—in plaintext JSON inside `terraform.tfstate`, committing state files to Git or hosting them in unencrypted S3 backends exposes entire cloud environments. This tool inspects Terraform repositories and `.tf` configurations to verify `.gitignore` exclusions, detect leaked local state files, and validate remote S3 backend encryption (`encrypt = true` / KMS) and state locking.

## ✨ Key Features

- **Leaked State File Detection:** Scans target directories for committed or unignored `*.tfstate` and `*.tfstate.backup` files containing plaintext infrastructure secrets.
- **`.gitignore` Hygiene Verification:** Ensures repository `.gitignore` files explicitly block `*.tfstate`, `*.tfstate.backup`, and `.terraform/`.
- **Remote Backend Security Audit:** Parses `backend "s3"` HCL configurations to verify mandatory encryption at rest (`encrypt = true`, `kms_key_id`) and concurrency locking (`dynamodb_table` or `use_lockfile`).
- **CI/CD Ready (Pipeline Breaker):** Returns non-zero exit codes (`1`) whenever plaintext state files or insecure backend definitions are detected.
- **Built-in Test Environment (Mocking):** Supports `--mock` mode with simulated vulnerable and compliant Terraform project configurations for instant local execution.

## 🚀 Installation

1. Navigate to the module folder.
2. No external dependencies required (uses Python 3.9+ standard library: `argparse`, `json`, `re`, `pathlib`).

## 🛠️ Usage

**Display help menu:**
```bash
python tfstate_auditor_cli.py -h
```

1. Run in mock mode (Evaluates simulated Terraform project configurations):
```bash
python tfstate_auditor_cli.py audit --mock
```

2. Scan a real Terraform repository directory and save the JSON report:
```bash
python tfstate_auditor_cli.py audit --path ./infra/terraform --output ./reports/tfstate_audit.json
```

## 📊 Sample Output (JSON)

```json
{
    "metadata": {
        "philosophy": "Terraform State Sensitivity: Treat terraform.tfstate as a critical secret store. Enforce .gitignore rules, forbid local state commits, and require encrypted S3 remote backends with locking.",
        "total_checks": 4,
        "failed_checks": 2
    },
    "findings": [
        {
            "resource_type": "Terraform State File",
            "resource_name": "terraform.tfstate",
            "check": "Plaintext State File Exposure",
            "status": "FAIL",
            "detail": "CRITICAL: Plaintext state file found in repository containing sensitive resource attributes (e.g., DB passwords / IAM keys)."
        }
    ]
}
```

```bash

```
