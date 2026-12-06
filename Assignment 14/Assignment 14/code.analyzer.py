import ast
import csv
from pathlib import Path

# Resolve paths relative to this script
BASE = Path(__file__).resolve().parent
SAMPLES_DIR = BASE / "source_samples"
OUT = BASE / "reports"
OUT.mkdir(exist_ok=True)


class SecurityASTVisitor(ast.NodeVisitor):
    """AST visitor that detects candidate insecure coding patterns (R01-R04)."""

    def __init__(self, filename: str) -> None:
        self.filename = filename
        self.findings = []

    def _add_finding(self, line: int, rule: str, severity: str, description: str) -> None:
        self.findings.append({
            "File": self.filename,
            "Line": line,
            "Rule": rule,
            "Severity": severity,
            "Finding": description
        })

    def visit_Assign(self, node: ast.Assign) -> None:
        """R01: Literal string assigned to password, secret, or api_key."""
        sensitive_names = {"password", "secret", "api_key"}

        if isinstance(node.value, ast.Constant) and isinstance(node.value.value, str):
            # Ignore empty strings if desired, or flag any non-empty literal string
            if node.value.value != "":
                for target in node.targets:
                    if isinstance(target, ast.Name) and target.id.lower() in sensitive_names:
                        self._add_finding(
                            line=node.lineno,
                            rule="R01",
                            severity="High",
                            description="Hardcoded secret"
                        )
                    elif isinstance(target, ast.Attribute) and target.attr.lower() in sensitive_names:
                        self._add_finding(
                            line=node.lineno,
                            rule="R01",
                            severity="High",
                            description="Hardcoded secret"
                        )

        self.generic_visit(node)

    def visit_Call(self, node: ast.Call) -> None:
        """Check function calls for R02, R03, and R04."""
        func_name = self._get_call_name(node.func)

        # R02: hashlib.md5 or hashlib.sha1 calls
        if func_name in ("hashlib.md5", "hashlib.sha1"):
            self._add_finding(
                line=node.lineno,
                rule="R02",
                severity="Medium",
                description="Weak hash algorithm"
            )

        # R03: subprocess.run or subprocess.Popen with shell=True
        elif func_name in ("subprocess.run", "subprocess.Popen"):
            for kw in node.keywords:
                if (
                    kw.arg == "shell"
                    and isinstance(kw.value, ast.Constant)
                    and kw.value.value is True
                ):
                    self._add_finding(
                        line=node.lineno,
                        rule="R03",
                        severity="High",
                        description="Shell execution enabled"
                    )

        # R04: requests.get or requests.post with verify=False
        elif func_name in ("requests.get", "requests.post"):
            for kw in node.keywords:
                if (
                    kw.arg == "verify"
                    and isinstance(kw.value, ast.Constant)
                    and kw.value.value is False
                ):
                    self._add_finding(
                        line=node.lineno,
                        rule="R04",
                        severity="High",
                        description="TLS verification disabled"
                    )

        self.generic_visit(node)

    @staticmethod
    def _get_call_name(func_node: ast.AST) -> str:
        """Resolve dotted attribute calls like 'requests.get' or 'hashlib.md5'."""
        if isinstance(func_node, ast.Name):
            return func_node.id
        if isinstance(func_node, ast.Attribute) and isinstance(func_node.value, ast.Name):
            return f"{func_node.value.id}.{func_node.attr}"
        return ""


def analyze_file(filepath: Path) -> tuple[bool, list[dict]]:
    """Safely read and parse a single Python file without executing it."""
    try:
        source_text = filepath.read_text(encoding="utf-8")
        tree = ast.parse(source_text, filename=filepath.name)
    except (SyntaxError, UnicodeDecodeError, OSError):
        return False, []

    visitor = SecurityASTVisitor(filepath.name)
    visitor.visit(tree)
    return True, visitor.findings


def export_csv(filepath: Path, rows: list[dict]) -> None:
    """Save detailed findings to CSV."""
    fieldnames = ["File", "Line", "Rule", "Severity", "Finding"]
    with filepath.open("w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(rows)


def main() -> None:
    print("=" * 60)
    print("SECURE CODE PATTERN ANALYZER")
    print("=" * 60)

    if not SAMPLES_DIR.exists() or not SAMPLES_DIR.is_dir():
        print(f"Error: Folder '{SAMPLES_DIR}' not found.")
        print("Create 'source_samples' next to code_analyzer.py and add the .py files.")
        return

    py_files = sorted(SAMPLES_DIR.glob("*.py"))
    if not py_files:
        print(f"No .py files found in '{SAMPLES_DIR}'.")
        return

    discovered = len(py_files)
    parsed_count = 0
    error_count = 0
    all_findings = []

    for py_file in py_files:
        print(f"Scanning: {py_file.name}")
        success, findings = analyze_file(py_file)
        if success:
            parsed_count += 1
            all_findings.extend(findings)
        else:
            error_count += 1
            print(f"Unable to analyze: {py_file.name}")

    print("\n" + "=" * 60)
    print("SECURITY ASSESSMENT SUMMARY")
    print("=" * 60)
    print(f"Files discovered: {discovered}")
    print(f"Files parsed: {parsed_count}")
    print(f"Scan errors: {error_count}")
    print(f"Potential findings: {len(all_findings)}")

    print("\nDETAILED SECURITY FINDINGS")
    print("-" * 60)
    print(f"{'File':<18} {'Line':>4} {'Rule':<6} {'Severity':<8} {'Finding':>20}")
    for item in all_findings:
        print(
            f"{item['File']:<18} {item['Line']:>4} {item['Rule']:<6} "
            f"{item['Severity']:<8} {item['Finding']:>20}"
        )

    # Rule summary counts
    rule_meta = {
        "R01": "High",
        "R02": "Medium",
        "R03": "High",
        "R04": "High",
    }
    rule_counts = {r: 0 for r in rule_meta}
    for item in all_findings:
        if item["Rule"] in rule_counts:
            rule_counts[item["Rule"]] += 1

    print("\nFINDINGS SUMMARY")
    print(f"{'Rule':<6} {'Severity':<8} {'Count':>5}")
    for rule, sev in rule_meta.items():
        print(f"{rule:<6} {sev:<8} {rule_counts[rule]:>5}")

    csv_path = OUT / "code_findings.csv"
    export_csv(csv_path, all_findings)
    print(f"\nReport saved to: {csv_path}")


if __name__ == "__main__":
    main()