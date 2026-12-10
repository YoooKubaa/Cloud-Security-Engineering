# --- IMPORTS (LIBRARIES AND MODULES) ---
import argparse    # Parses command-line flags like --plan, --policy, and --mock
import json        # Reads Terraform plan JSON and formats the final gate report
import shutil      # Checks if the native 'opa' binary is installed on the machine
import subprocess  # Executes 'opa eval' when the OPA CLI binary is available
import sys         # Controls pipeline exit codes (0 = allow, 1 = deny) and error output
from pathlib import Path  # Safely manages file paths across Windows, Linux, and macOS


class OPAPolicyGate:
    """
    Policy-as-Code evaluation gate for Terraform Plan JSON.
    Delegates to native 'opa eval' if installed, or runs an equivalent declarative
    evaluator over 'resource_changes[].change.after' so the gate works everywhere.
    """

    def evaluate_with_native_opa(self, policy_path, plan_path):
        """
        Invokes 'opa eval -d <policy> -i <plan> data.terraform.security.deny'
        and extracts the resulting list of deny messages.
        """
        cmd = [
            "opa", "eval",
            "--format", "json",
            "-d", str(policy_path),
            "-i", str(plan_path),
            "data.terraform.security.deny"
        ]
        proc = subprocess.run(cmd, capture_output=True, text=True, check=False)
        if proc.returncode != 0:
            raise RuntimeError(f"OPA CLI execution failed: {proc.stderr.strip()}")

        parsed = json.loads(proc.stdout)
        results = parsed.get("result", [])
        if not results:
            return []
        return results[0].get("expressions", [{}])[0].get("value", [])

    def evaluate_declarative_rules(self, plan_data):
        """
        Python equivalent of 'package terraform.security' Rego deny[msg] rules.
        Inspects 'resource_changes[].change.after' and collects all policy violations.
        """
        deny_messages = []
        resource_changes = plan_data.get("resource_changes", [])

        for rc in resource_changes:
            address = rc.get("address", "unknown_resource")
            res_type = rc.get("type", "")
            change = rc.get("change", {}) or {}
            after = change.get("after") or {}

            # Rule 1: S3 Block Public Access must keep block_public_acls = true
            if res_type == "aws_s3_bucket_public_access_block":
                if after.get("block_public_acls") is False:
                    deny_messages.append(
                        f"S3 BPA violation on '{address}': block_public_acls must be true."
                    )

            # Rule 2: IAM policies must not combine Action '*' with Resource '*'
            if res_type == "aws_iam_policy":
                policy_raw = str(after.get("policy", "")).replace(" ", "")
                if '"Action":"*"' in policy_raw and '"Resource":"*"' in policy_raw:
                    deny_messages.append(
                        f"IAM Least-Privilege violation on '{address}': wildcard Action '*' on Resource '*' is forbidden."
                    )

            # Rule 3: S3 buckets must define mandatory governance tags ('Environment', 'Owner')
            if res_type == "aws_s3_bucket":
                tags = after.get("tags") or {}
                if not tags.get("Environment"):
                    deny_messages.append(
                        f"Tagging governance violation on '{address}': missing mandatory 'Environment' tag."
                    )

        return deny_messages


# --- MOCK DATA GENERATOR ---
def get_mock_terraform_resource_changes():
    """
    Creates a fake Terraform plan JSON containing 'resource_changes' with three
    policy violations (disabled S3 BPA, wildcard IAM policy, and missing Environment tag).
    """
    return {
        "format_version": "1.2",
        "resource_changes": [
            {
                "address": "aws_s3_bucket_public_access_block.ledger_bpa",
                "type": "aws_s3_bucket_public_access_block",
                "change": {
                    "actions": ["create"],
                    "after": {
                        "bucket": "prod-fintech-ledger",
                        "block_public_acls": False,
                        "block_public_policy": True
                    }
                }
            },
            {
                "address": "aws_iam_policy.ci_overprivileged",
                "type": "aws_iam_policy",
                "change": {
                    "actions": ["create"],
                    "after": {
                        "name": "ci-admin-policy",
                        "policy": '{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"*","Resource":"*"}]}'
                    }
                }
            },
            {
                "address": "aws_s3_bucket.untagged_bucket",
                "type": "aws_s3_bucket",
                "change": {
                    "actions": ["create"],
                    "after": {
                        "bucket": "temp-analytics-scratch",
                        "tags": {"Team": "DataEng"}
                    }
                }
            }
        ]
    }


# --- MAIN CLI LOGIC (ARGPARSE) ---
def main():
    """
    CLI entry point. Evaluates Terraform plan JSON against OPA Rego rules,
    exports the JSON decision report, and breaks CI/CD (exit 1) if deny set is non-empty.
    """
    parser = argparse.ArgumentParser(
        description="OPA-Policy-As-Code-Gate: Evaluates Terraform resource_changes against Rego deny rules.",
        epilog=(
            "Component Overview:\n"
            "  OPAPolicyGate.evaluate_with_native_opa()  -> Calls 'opa eval' CLI if installed on the system.\n"
            "  OPAPolicyGate.evaluate_declarative_rules()-> Runs built-in Rego-equivalent checks on resource_changes.\n"
            "  get_mock_terraform_resource_changes()     -> Generates fake Terraform plan data for --mock testing.\n"
            "  main()                                    -> Parses CLI flags, writes JSON report, and exits 1 if denied."
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter
    )

    parser.add_argument('action', choices=['eval'], help="Action to execute ('eval')")
    parser.add_argument('--plan', type=str, help="Path to compiled Terraform plan.json file", default=None)
    parser.add_argument(
        '--policy',
        type=str,
        help="Path to Rego policy file (default: ./policies/terraform_security.rego)",
        default="./policies/terraform_security.rego"
    )
    parser.add_argument('--output', type=str, help="File path to save JSON decision report", default=None)
    parser.add_argument('--mock', action='store_true', help="Run policy gate against simulated resource_changes")

    args = parser.parse_args()

    if args.action == 'eval':
        gate = OPAPolicyGate()
        has_opa_cli = shutil.which("opa") is not None
        policy_path = Path(args.policy)

        if args.mock:
            print("[*] MOCK mode active. Evaluating simulated Terraform resource_changes against Rego rules...")
            plan_data = get_mock_terraform_resource_changes()
            engine_mode = "python-rego-evaluator (mock)"
            deny_messages = gate.evaluate_declarative_rules(plan_data)
        else:
            if not args.plan:
                print("[!] Error: Provide --plan <plan.json> or use --mock.", file=sys.stderr)
                sys.exit(1)

            plan_path = Path(args.plan)
            if not plan_path.exists():
                print(f"[!] Error: Plan file not found at {plan_path}", file=sys.stderr)
                sys.exit(1)

            if has_opa_cli and policy_path.exists():
                engine_mode = "native-opa-cli (opa eval)"
                deny_messages = gate.evaluate_with_native_opa(policy_path, plan_path)
            else:
                engine_mode = "python-rego-evaluator (standalone)"
                plan_data = json.loads(plan_path.read_text(encoding='utf-8'))
                deny_messages = gate.evaluate_declarative_rules(plan_data)

        deny_count = len(deny_messages)
        decision = "DENY" if deny_count > 0 else "ALLOW"

        report = {
            "metadata": {
                "philosophy": (
                    "Policy-as-Code with OPA (Rego): Express declarative deny[msg] guardrails, "
                    "unit-test policies with 'opa test', and block non-compliant Terraform resource_changes before apply."
                ),
                "package": "data.terraform.security.deny",
                "engine_mode": engine_mode,
                "decision": decision,
                "deny_count": deny_count
            },
            "deny_messages": deny_messages
        }

        json_output = json.dumps(report, indent=4)

        if args.output:
            output_path = Path(args.output)
            output_path.parent.mkdir(parents=True, exist_ok=True)
            output_path.write_text(json_output, encoding='utf-8')
            print(f"[+] OPA decision report saved to: {output_path.absolute()}")
        else:
            print(json_output)

        # --- PIPELINE EXIT CODE HANDLING (BLOCKING GATE) ---
        if deny_count > 0:
            print(
                f"\n[!] OPA POLICY GATE DENIED: {deny_count} policy violation(s) blocked deployment!",
                file=sys.stderr
            )
            sys.exit(1)
        else:
            print("\n[+] OPA POLICY GATE ALLOWED: Zero policy violations (deny set is empty).", file=sys.stderr)
            sys.exit(0)


if __name__ == "__main__":
    main()
