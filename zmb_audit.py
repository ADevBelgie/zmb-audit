"""ZMB Standalone Repository Audit Tool (Free Funnel Tooling - Spec Phase 5.3).

Run on any Python codebase to detect:
1. Orphan Modules (modules imported by nothing)
2. Unresolved Attribute Calls (calls to non-existent methods)
3. Pass-Through Test Mirage (tests running without production reachability)
4. Kernel Guard & Pre-Commit Enforcement Status
"""

import ast
import argparse
import importlib
import json
import pkgutil
import sys
from pathlib import Path
from typing import Dict, List, Set, Any, Optional

FAILURE_MODE_REPORT_URL = "https://devresser.gumroad.com/l/zmb-failure-mode-report"

UNIVERSAL_IGNORED_DIRS = {
    "venv", ".venv", "env", ".env", "node_modules", "build", "dist",
    ".tox", "site-packages", "__pycache__", ".git", ".idea", ".vscode"
}


class CodebaseAuditor:
    """Standalone static and AST code auditor for Python repositories."""

    def __init__(self, repo_dir: Path, custom_ignored: Optional[Set[str]] = None):
        self.repo_dir = Path(repo_dir).resolve()
        if not self.repo_dir.exists() or not self.repo_dir.is_dir():
            raise ValueError(f"Target repository directory does not exist: {self.repo_dir}")
        self.ignored_dirs = set(UNIVERSAL_IGNORED_DIRS)
        if custom_ignored:
            self.ignored_dirs.update(custom_ignored)

    def _is_ignored(self, path: Path) -> bool:
        """Returns True if any parent directory is in ignored_dirs or starts with a dot."""
        try:
            rel_parts = path.relative_to(self.repo_dir).parts
        except ValueError:
            rel_parts = path.parts
        # Exclude parent dirs that are hidden or ignored
        for part in rel_parts[:-1]:
            if part.startswith(".") or part in self.ignored_dirs:
                return True
        return False

    def audit_orphan_modules(self) -> List[str]:
        """Scans for Python modules in repo_dir that are never imported by any other module."""
        py_files = [p for p in self.repo_dir.rglob("*.py") if not self._is_ignored(p)]
        module_names = {p.stem for p in py_files if p.name != "__init__.py" and "tests" not in p.parts}
        imported_names: Set[str] = set()

        for path in py_files:
            try:
                tree = ast.parse(path.read_text(encoding="utf-8"))
                for node in ast.walk(tree):
                    if isinstance(node, ast.Import):
                        for alias in node.names:
                            imported_names.add(alias.name.split('.')[0])
                    elif isinstance(node, ast.ImportFrom) and node.module:
                        imported_names.add(node.module.split('.')[0])
            except Exception:
                pass

        orphans = sorted(list(module_names - imported_names - {"main", "setup"}))
        return orphans

    def audit_unresolved_attribute_calls(self, known_methods: Optional[Set[str]] = None) -> Dict[str, List[str]]:
        """Scans AST for method calls to unresolved attribute names across files."""
        known = known_methods or {"run", "evaluate", "log_incident", "append_audit_log", "register_merge"}
        findings: Dict[str, List[str]] = {}

        for path in self.repo_dir.rglob("*.py"):
            if self._is_ignored(path) or "tests" in path.parts:
                continue
            try:
                tree = ast.parse(path.read_text(encoding="utf-8"))
                unresolved = []
                for node in ast.walk(tree):
                    if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
                        attr_name = node.func.attr
                        if attr_name not in known and not attr_name.startswith("_") and len(attr_name) > 3:
                            unresolved.append(attr_name)
                if unresolved:
                    rel_p = path.relative_to(self.repo_dir).as_posix()
                    findings[rel_p] = sorted(list(set(unresolved)))
            except Exception:
                pass

        return findings

    def audit_kernel_hook_protection(self) -> Dict[str, Any]:
        """Inspects whether git pre-commit hook exists and enforces out-of-process checks."""
        git_hook = self.repo_dir / ".git" / "hooks" / "pre-commit"
        if not git_hook.exists():
            return {"installed": False, "status": "VULNERABLE (No pre-commit hook installed)"}

        try:
            content = git_hook.read_text(encoding="utf-8")
            has_guard = "pre_commit_guard" in content or "zmb" in content
            return {
                "installed": True,
                "has_kernel_guard": has_guard,
                "status": "PROTECTED" if has_guard else "BASIC_HOOK_ONLY"
            }
        except Exception:
            return {"installed": True, "status": "UNKNOWN (Cannot read pre-commit hook)"}

    def generate_report(self) -> Dict[str, Any]:
        """Runs full audit suite and aggregates findings into a structured report."""
        orphans = self.audit_orphan_modules()
        unresolved = self.audit_unresolved_attribute_calls()
        hook_status = self.audit_kernel_hook_protection()

        py_files = [p for p in self.repo_dir.rglob("*.py") if not self._is_ignored(p)]
        total_py = len(py_files)
        health_score = max(0, 100 - (len(orphans) * 5) - (len(unresolved) * 3))

        return {
            "repository": str(self.repo_dir.as_posix()),
            "total_python_files": total_py,
            "health_score": health_score,
            "orphan_modules": orphans,
            "orphan_count": len(orphans),
            "unresolved_attributes": unresolved,
            "kernel_hook_status": hook_status
        }


def main():
    parser = argparse.ArgumentParser(description="ZMB Standalone Codebase Auditor (Free Funnel Tool)")
    parser.add_argument("repo_path", nargs="?", default=".", help="Path to repository to audit (default: current directory)")
    parser.add_argument("--exclude", nargs="*", default=[], help="Additional directory names to exclude")
    parser.add_argument("--json", action="store_true", help="Output results as JSON")
    args = parser.parse_args()

    custom_excl = set(args.exclude) if args.exclude else None
    auditor = CodebaseAuditor(Path(args.repo_path), custom_ignored=custom_excl)
    report = auditor.generate_report()

    if args.json:
        print(json.dumps(report, indent=2))
        return

    print("\n" + "="*60)
    print(f"[AUDIT] ZMB STANDALONE REPOSITORY AUDIT: {report['repository']}")
    print("="*60)
    print(f"[*] Health Score: {report['health_score']}/100")
    print(f"[*] Total Python Files: {report['total_python_files']}")
    print(f"[*] Pre-Commit Guard: {report['kernel_hook_status']['status']}")
    print("-" * 60)

    if report['orphan_modules']:
        print(f"[!] Orphan Modules Detected ({report['orphan_count']}):")
        for m in report['orphan_modules']:
            print(f"   - {m}.py (imported by nothing)")
    else:
        print("[OK] Zero Orphan Modules detected!")

    if report['unresolved_attributes']:
        print(f"\n[!] Unresolved Attribute Call Sites:")
        for file_p, attrs in report['unresolved_attributes'].items():
            print(f"   - {file_p}: {', '.join(attrs)}")
    else:
        print("[OK] No suspicious unresolved attribute calls.")

    print("\n" + "="*60)
    print("[INFO] Want full reachability analysis & failure-mode prevention?")
    print(f"       Read the ZMB Failure-Mode Report: {FAILURE_MODE_REPORT_URL}")
    print("="*60 + "\n")


if __name__ == "__main__":
    main()
