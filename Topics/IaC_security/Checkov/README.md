# 🛡️ Checkov-IaC-Gate CLI (Shift-Left Static & Plan JSON Security Scanner)

![Python](https://img.shields.io/badge/Python-3.9+-blue.svg)
![Checkov](https://img.shields.io/badge/Checkov-IaC_Policy_Gate-blueviolet)
![Terraform](https://img.shields.io/badge/Terraform-HCL_&_Plan_JSON-7B42BC?logo=terraform)
![DevSecOps](https://img.shields.io/badge/DevSecOps-Shift_Left-brightgreen)

**Checkov-IaC-Gate** is an automated Python CLI policy engine modeled after **Checkov** to enforce **Shift-Left Security** in CI/CD pull requests before infrastructure reaches production.

Static analysis of raw `.tf` files often misses misconfigurations hidden behind dynamic variables and conditional expressions (`count`, `for_each`). To eliminate this blind spot, this tool evaluates both raw HCL manifests and compiled **Terraform Plan JSON** (`terraform show -json tfplan`), while strictly auditing inline `checkov:skip` suppressions to guarantee every exception includes a documented engineering justification.

## ✨ Key Features

- **Terraform Plan JSON Evaluation:** Inspects resolved resource attributes after variable interpolation (`planned_values.root_module.resources`), catching runtime misconfigurations static HCL parsing misses.
- **Core AWS Checkov Ruleset:** Evaluates critical benchmarks including `CKV_AWS_20` (Public S3 ACL), `CKV_AWS_23` (Unrestricted `0.0.0.0/0` Security Group ingress), and `CKV_AWS_19` (S3 Server-Side Encryption).
- **Suppression Governance (`checkov:skip`):** Verifies that any inline check suppression includes an explicit justification comment (`# checkov:skip=CKV_AWS_XX:Reason`), rejecting silent or undocumented bypasses.
- **Blocking CI/CD Security Gate:** Enforces `soft_fail: false` behavior by returning exit code `1` whenever unmitigated misconfigurations or undocumented skips are found.
- **Built-in Test Environment (Mocking):** Supports `--mock` mode with a simulated compiled `plan.json` containing interpolated variable traps.

## 🚀 Installation

1. Navigate to the module folder.
2. No external dependencies required (uses Python 3.9+ standard library: `argparse`, `json`, `re`, `pathlib`).

## 🛠️ Usage

**Display help menu:**
```bash
python checkov_gate_cli.py -h
```

1. Run in mock mode (Scans simulated compiled Terraform plan.json + HCL skip annotations):
```bash
python checkov_gate_cli.py scan --mock
```

2. Scan a real compiled Terraform plan JSON and save the audit report:
```bash
terraform plan -out=tfplan
terraform show -json tfplan > plan.json
python checkov_gate_cli.py scan --plan ./plan.json --output ./reports/checkov_gate.json
```

## 📊 Sample Output (JSON)
```json
{
    "metadata": {
        "philosophy": "Shift-Left IaC Security (Checkov): Scan compiled Terraform plan JSON to catch post-interpolation misconfigurations and enforce documented justifications for every skip-check.",
        "total_checks": 4,
        "failed_checks": 2
    },
    "findings": [
        {
            "check_id": "CKV_AWS_23",
            "resource": "aws_security_group.web_ingress",
            "severity": "HIGH",
            "status": "FAIL",
            "detail": "Security Group rule resolves to 0.0.0.0/0 ingress after variable interpolation (port 22)."
        }
    ]
}
```
