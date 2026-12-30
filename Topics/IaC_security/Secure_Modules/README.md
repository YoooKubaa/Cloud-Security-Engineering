# 🧱 Secure-Module-Auditor CLI (Secure-by-Default Terraform Module Gate)

![Python](https://img.shields.io/badge/Python-3.9+-blue.svg)
![Terraform](https://img.shields.io/badge/Terraform-Secure_Modules-7B42BC?logo=terraform)
![DevSecOps](https://img.shields.io/badge/DevSecOps-Pit_of_Success-brightgreen)

**Secure-Module-Auditor** verifies that reusable Terraform modules enforce **Secure-by-Default ("pit of success")** invariants so consumers get hardened infrastructure automatically, requiring explicit opt-outs for exceptions.

## ✨ Key Features

- **No `0.0.0.0/0` Defaults:** Flags variables defaulting to unrestricted CIDR blocks in `variables.tf`.
- **Sensitive Variable Enforcement:** Ensures `password`, `secret`, `token`, and `api_key` inputs explicitly set `sensitive = true`.
- **Embedded S3 Guardrails:** Verifies S3 modules bundle `aws_s3_bucket_public_access_block` and `sse_algorithm = "aws:kms"` internally.
- **Reference Module Included:** Provides `modules/s3_secure/` (`allow_public = false` default + KMS encryption).
- **CI/CD Blocking Gate:** Returns exit code `1` on any insecure module default.

## 🛠️ Usage

```bash
# 1. Test against simulated insecure module
python secure_module_auditor_cli.py audit --mock

# 2. Audit the included compliant reference module (exits 0)
python secure_module_auditor_cli.py audit --module-dir ./modules/s3_secure
```
