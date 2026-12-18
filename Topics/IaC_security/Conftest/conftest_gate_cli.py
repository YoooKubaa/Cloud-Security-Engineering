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
    print(f"[*] Loaded policy directory '{runner.policy_dir}': {runner.list_policies()}")
    sys.exit(0)


if __name__ == "__main__":
    main()
