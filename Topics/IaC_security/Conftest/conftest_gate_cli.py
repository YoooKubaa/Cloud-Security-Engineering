import argparse
import json
import shutil
import subprocess
import sys
from pathlib import Path


class ConftestRunner:
    """
    Wrapper around Conftest for folder-based Rego policy testing on config files
    (Terraform plan JSON, Kubernetes YAML, Dockerfiles).
    """

    def __init__(self, policy_dir="policy"):
        self.policy_dir = Path(policy_dir)

    def list_policies(self):
        """Finds all .rego policy files inside the configured policy directory."""
        if not self.policy_dir.exists():
            return []
        return sorted(p.name for p in self.policy_dir.glob("*.rego"))

    def run_native_conftest(self, target_file):
        """Executes 'conftest test <target> -p <policy_dir> --output json' via subprocess."""
        cmd = [
            "conftest", "test", str(target_file),
            "-p", str(self.policy_dir),
            "--output", "json"
        ]
        proc = subprocess.run(cmd, capture_output=True, text=True, check=False)
        try:
            results = json.loads(proc.stdout) if proc.stdout.strip() else []
        except json.JSONDecodeError:
            raise RuntimeError(f"Conftest execution error: {proc.stderr.strip()}")

        failures = []
        for entry in results:
            for fail in entry.get("failures", []):
                failures.append(fail.get("msg", "Unknown policy failure"))
        return failures

    def evaluate_plan_fallback(self, plan_data):
        """Standalone fallback matching policy/deny_public_s3.rego and policy/deny_open_ssh.rego."""
        failures = []
        for rc in plan_data.get("resource_changes", []):
            address = rc.get("address", "unknown")
            res_type = rc.get("type", "")
            after = (rc.get("change") or {}).get("after") or {}

            if res_type == "aws_s3_bucket" and after.get("acl") == "public-read":
                failures.append(f"S3 bucket '{address}' must not use public-read ACL")

            if res_type == "aws_security_group":
                for rule in after.get("ingress", []):
                    if (
                        rule.get("from_port", 99999) <= 22 <= rule.get("to_port", -1)
                        and "0.0.0.0/0" in (rule.get("cidr_blocks") or [])
                    ):
                        failures.append(f"Security group '{address}' exposes SSH (port 22) to 0.0.0.0/0")
        return failures


def get_mock_plan():
    """Returns simulated Terraform plan JSON violating both S3 ACL and SSH ingress policies."""
    return {
        "resource_changes": [
            {
                "address": "aws_s3_bucket.public_assets",
                "type": "aws_s3_bucket",
                "change": {"after": {"acl": "public-read"}}
            },
            {
                "address": "aws_security_group.bastion",
                "type": "aws_security_group",
                "change": {
                    "after": {
                        "ingress": [{"from_port": 22, "to_port": 22, "cidr_blocks": ["0.0.0.0/0"]}]
                    }
                }
            }
        ]
    }


def format_table(failures, policies):
    """Formats results as a human-readable CLI table similar to 'conftest test --output table'."""
    lines = [
        f"Policies loaded: {', '.join(policies) or 'none'}",
        "-" * 64
    ]
    if not failures:
        lines.append("PASS | All configuration checks passed (0 failures).")
    else:
        for msg in failures:
            lines.append(f"FAIL | {msg}")
    lines.append("-" * 64)
    return "\n".join(lines)


def main():
    parser = argparse.ArgumentParser(
        description="Conftest-Gate: Folder-based Rego policy runner for pre-commit and CI/CD."
    )
    parser.add_argument("action", choices=["test"], help="Action to execute ('test')")
    parser.add_argument("--target", type=str, help="Config file to test (e.g., plan.json, deployment.yaml)")
    parser.add_argument("--policy-dir", type=str, default="policy", help="Directory containing .rego files")
    parser.add_argument("--format", choices=["json", "table"], default="json", help="Output format")
    parser.add_argument("--output", type=str, help="Optional file path to save report")
    parser.add_argument("--mock", action="store_true", help="Run against simulated Terraform plan.json")

    args = parser.parse_args()
    runner = ConftestRunner(policy_dir=args.policy_dir)
    policies = runner.list_policies()

    if args.mock:
        mode = "mock-fallback"
        failures = runner.evaluate_plan_fallback(get_mock_plan())
    else:
        if not args.target:
            print("[!] Error: Provide --target <file> or use --mock.", file=sys.stderr)
            sys.exit(1)
        target_path = Path(args.target)
        if not target_path.exists():
            print(f"[!] Error: Target file not found: {target_path}", file=sys.stderr)
            sys.exit(1)

        if shutil.which("conftest") and policies:
            mode = "native-conftest"
            failures = runner.run_native_conftest(target_path)
        else:
            mode = "python-fallback"
            failures = runner.evaluate_plan_fallback(json.loads(target_path.read_text(encoding="utf-8")))

    report = {
        "metadata": {
            "tool": "Conftest-Gate",
            "mode": mode,
            "policy_dir": str(runner.policy_dir),
            "loaded_policies": policies,
            "failures_count": len(failures)
        },
        "failures": failures
    }

    rendered = (
        format_table(failures, policies)
        if args.format == "table"
        else json.dumps(report, indent=4)
    )

    if args.output:
        out_path = Path(args.output)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(rendered, encoding="utf-8")
        print(f"[+] Report written to: {out_path.absolute()}")
    else:
        print(rendered)

    sys.exit(1 if failures else 0)


if __name__ == "__main__":
    main()
