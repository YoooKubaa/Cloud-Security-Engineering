# ⚖️ OPA-Policy-As-Code-Gate CLI (Declarative Rego Guardrails & Terraform Plan Evaluation)

![Python](https://img.shields.io/badge/Python-3.9+-blue.svg)
![OPA](https://img.shields.io/badge/OPA-Rego_Policy_as_Code-0091BD)
![Terraform](https://img.shields.io/badge/Terraform-resource__changes-7B42BC?logo=terraform)
![DevSecOps](https://img.shields.io/badge/DevSecOps-Policy_Gate-brightgreen)

**OPA-Policy-As-Code-Gate** is an automated Python CLI guardrail and modular **Open Policy Agent (OPA / Rego)** policy suite designed to enforce custom organizational security policies against compiled **Terraform Plan JSON** (`resource_changes[].change.after`).

While static scanners cover generic CIS benchmarks, enterprise security teams rely on **Policy-as-Code** to enforce custom domain rules—such as mandatory cost/ownership tagging, strict IAM least-privilege boundaries, and S3 Block Public Access invariants—tested via `opa test` before deployment.

## ✨ Key Features

- **Modular Rego Policies & Unit Tests:** Includes `policies/terraform_security.rego` (`deny[msg]` rules) alongside `policies/terraform_security_test.rego` unit tests for `opa test` verification.
- **Hybrid Evaluation Engine:** Automatically invokes the native `opa eval` binary when installed in `PATH`, or seamlessly falls back to a built-in Python Rego-equivalent rule evaluator so CI/CD gates run anywhere with zero external setup.
- **Terraform `resource_changes` Inspection:** Evaluates `change.after` attributes for S3 Public Access Block flags, IAM wildcard privilege escalation policies, and mandatory governance tags (`Environment`, `Owner`).
- **Blocking CI/CD Security Gate:** Returns exit code `1` whenever `deny` set is non-empty, halting non-compliant pull requests.
- **Built-in Test Environment (Mocking):** Supports `--mock` mode with simulated `resource_changes` containing S3 BPA, IAM wildcard, and tagging violations.

## 🚀 Installation

1. Navigate to the module folder.
2. Python 3.9+ standard library handles everything out of the box. Optionally install the [OPA CLI](https://www.openpolicyagent.org/docs/latest/#running-opa) to run native `opa test policies/`.

## 🛠️ Usage

**Display help menu:**
```bash
python opa_policy_gate_cli.py -h
```

1. Run in mock mode (Evaluates simulated Terraform resource_changes against Rego policies):
```bash
python opa_policy_gate_cli.py eval --mock
```

2. Evaluate a real Terraform plan JSON and save the JSON report:
```bash
terraform plan -out=tfplan
terraform show -json tfplan > plan.json
python opa_policy_gate_cli.py eval --plan ./plan.json --output ./reports/opa_gate.json
```

3. Run native OPA unit tests (if OPA CLI is installed):
```bash
opa test ./policies -v
```

## 📊 Sample Output (JSON)

```json
{
    "metadata": {
        "philosophy": "Policy-as-Code with OPA (Rego): Express declarative deny[msg] guardrails, unit-test policies with 'opa test', and block non-compliant Terraform resource_changes before apply.",
        "package": "data.terraform.security.deny",
        "engine_mode": "python-rego-evaluator",
        "deny_count": 3
    },
    "deny_messages": [
        "S3 BPA violation on 'aws_s3_bucket_public_access_block.ledger_bpa': block_public_acls must be true.",
        "IAM Least-Privilege violation on 'aws_iam_policy.ci_overprivileged': wildcard Action '*' on Resource '*' is forbidden.",
        "Tagging governance violation on 'aws_s3_bucket.untagged_bucket': missing mandatory 'Environment' tag."
    ]
}
```
