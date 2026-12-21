# 🧪 Conftest-Gate CLI (Folder-Based Rego Policy Testing & Pre-Commit Hook)

![Python](https://img.shields.io/badge/Python-3.9+-blue.svg)
![Conftest](https://img.shields.io/badge/Conftest-OPA_Wrapper-0091BD)
![OPA](https://img.shields.io/badge/OPA-Rego-0091BD)
![Pre-Commit](https://img.shields.io/badge/pre--commit-enabled-brightgreen)
![DevSecOps](https://img.shields.io/badge/DevSecOps-Shift_Left-brightgreen)

**Conftest-Gate** demonstrates zero-boilerplate Policy-as-Code enforcement for configuration files (`plan.json`, Kubernetes YAML, Dockerfiles) using **Conftest**—the file-oriented wrapper around Open Policy Agent (OPA).

Instead of wiring custom `opa eval` queries per file, Conftest automatically discovers every `.rego` policy inside a structured `policy/` folder, parses input formats natively, and plugs directly into local **pre-commit** hooks and CI/CD pipelines.

## ✨ Key Features

- **Folder-Based Policy Discovery:** Automatically loads modular `.rego` files from `policy/` (`deny_public_s3.rego`, `deny_open_ssh.rego`).
- **Multiple Output Formats:** Supports both `json` (for CI/CD artifact parsing) and `table` (for human-readable terminal feedback).
- **Local Pre-Commit Shift-Left:** Designed to catch policy violations on developer workstations before code reaches a pull request.
- **Hybrid Execution:** Uses the native `conftest` binary when available or runs a standalone Python fallback for zero-dependency `--mock` testing.
- **CI/CD Blocking Gate:** Returns exit code `1` whenever any policy failure is reported, preventing non-compliant configurations from merging.

## 🚀 Installation

1. Navigate to the module folder (`Topics/IaC_Security/Conftest_Gate/`).
2. Python 3.9+ standard library handles everything out of the box.
3. *(Optional)* Install the native [Conftest CLI](https://www.conftest.dev/install/) to execute raw `.rego` files directly instead of the Python fallback.

## 🛠️ Usage

**Display help menu:**
```bash
python conftest_gate_cli.py -h
```

1. Run mock test with human-readable table output:
```bash
python conftest_gate_cli.py test --mock --format table
```

2. Run mock test with CI-friendly JSON output:
```bash
python conftest_gate_cli.py test --mock --format json
```

3. Test a compiled Terraform plan JSON and save JSON results:
```bash
terraform plan -out=tfplan
terraform show -json tfplan > plan.json
python conftest_gate_cli.py test --target plan.json --policy-dir ./policy --output results.json
```

## 🪝 Local Pre-Commit Integration (.pre-commit-config.yaml)
```YAML 
repos:
  - repo: https://github.com/open-policy-agent/conftest
    rev: v0.46.0
    hooks:
      - id: conftest-test
        args: ["-p", "policy/"]
```

## 📊 Sample Output (JSON)
```json 
{
    "metadata": {
        "tool": "Conftest-Gate",
        "mode": "mock-fallback",
        "policy_dir": "policy",
        "loaded_policies": [
            "deny_open_ssh.rego",
            "deny_public_s3.rego"
        ],
        "failures_count": 2
    },
    "failures": [
        "S3 bucket 'aws_s3_bucket.public_assets' must not use public-read ACL",
        "Security group 'aws_security_group.bastion' exposes SSH (port 22) to 0.0.0.0/0"
    ]
}
```

## 📊 Sample Output (Table)
```Plaintext
Policies loaded: deny_open_ssh.rego, deny_public_s3.rego
----------------------------------------------------------------
FAIL | S3 bucket 'aws_s3_bucket.public_assets' must not use public-read ACL
FAIL | Security group 'aws_security_group.bastion' exposes SSH (port 22) to 0.0.0.0/0
----------------------------------------------------------------
```

## 🎯 Portfolio Value (STAR Method)
- Situation (S): Running raw opa eval commands requires boilerplate query paths (-d, -i, package expressions) for every file type, adding friction for developers testing configs locally.

- Task (T): Streamline Policy-as-Code adoption with a folder-based Conftest runner that supports pre-commit workflows, multiple output formats, and CI/CD exit codes.

- Action (A): Created modular Rego policies (policy/deny_public_s3.rego, policy/deny_open_ssh.rego) and built a Python CLI wrapper (argparse, subprocess, json) supporting both native conftest execution and standalone --mock evaluation.

- Result (R): Lowered the barrier to shift-left security testing by letting engineers catch S3 and SSH exposure violations locally before opening a pull request.
