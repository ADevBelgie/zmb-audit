"""ZMB Standalone Repository Audit Tool (Free Funnel Tooling).

Zero-dependency Python stdlib AST auditor that detects structural failure modes
common in AI-assisted and autonomous coding workflows:
1. Orphan Modules (non-test modules imported by nothing)
2. Unresolved Attribute Calls (calls on local repo classes to missing methods)
3. Silent Exception Fallbacks (broad except blocks returning empty defaults)
4. Git Pre-Commit Guard Status
"""

import ast
import argparse
import json
import re
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

__version__ = "0.3.0"
FAILURE_MODE_REPORT_URL = "https://devresser.gumroad.com/l/zmb-failure-mode-report"

UNIVERSAL_IGNORED_DIRS = {
    "venv", ".venv", "env", ".env", "node_modules", "build", "dist",
    ".tox", "site-packages", "__pycache__", ".git", ".idea", ".vscode",
    ".pytest_cache", ".mypy_cache", ".ruff_cache", "scratch",
}

ENTRY_POINT_STEMS = {"__init__", "__main__", "main", "setup", "conftest", "manage"}


def _is_empty_literal(node: ast.AST) -> bool:
    if isinstance(node, ast.Constant):
        return node.value in (None, "", 0, False)
    if isinstance(node, (ast.List, ast.Dict, ast.Set, ast.Tuple)):
        return len(node.elts if not isinstance(node, ast.Dict) else node.keys) == 0
    return False


def _is_broad_exception_type(exc_type: Optional[ast.AST]) -> bool:
    if exc_type is None:
        return True
    if isinstance(exc_type, ast.Name):
        return exc_type.id in ("Exception", "BaseException")
    if isinstance(exc_type, ast.Tuple):
        return any(_is_broad_exception_type(elt) for elt in exc_type.elts)
    return False


def _is_logging_call(stmt: ast.AST) -> bool:
    if not isinstance(stmt, ast.Expr) or not isinstance(stmt.value, ast.Call):
        return False
    func = stmt.value.func
    if isinstance(func, ast.Attribute) and func.attr in (
        "debug", "info", "warning", "warn", "error", "exception", "critical",
    ):
        return True
    if isinstance(func, ast.Name) and func.id == "print":
        return True
    return False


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
        for part in rel_parts[:-1]:
            if part.startswith(".") or part in self.ignored_dirs:
                return True
        return False

    def _get_python_files(self, include_tests: bool = True) -> List[Path]:
        files = []
        for p in sorted(self.repo_dir.rglob("*.py")):
            if self._is_ignored(p):
                continue
            if not include_tests and "tests" in p.parts:
                continue
            files.append(p)
        return files

    def _parse_file(self, path: Path) -> Optional[ast.Module]:
        try:
            return ast.parse(path.read_text(encoding="utf-8"))
        except Exception:
            return None

    def audit_orphan_modules(self) -> List[str]:
        """Scans for non-test Python modules imported by no other module in the repo."""
        py_files = self._get_python_files(include_tests=True)
        module_names = {
            p.stem for p in py_files
            if p.stem not in ENTRY_POINT_STEMS and "tests" not in p.parts
        }
        imported_names: Set[str] = set()

        for path in py_files:
            tree = self._parse_file(path)
            if tree is None:
                continue
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        for part in alias.name.split("."):
                            if part:
                                imported_names.add(part)
                elif isinstance(node, ast.ImportFrom):
                    if node.module:
                        for part in node.module.split("."):
                            if part:
                                imported_names.add(part)
                    for alias in node.names:
                        if alias.name != "*":
                            imported_names.add(alias.name.split(".")[0])

        return sorted(module_names - imported_names)

    def _collect_repo_classes(
        self, py_files: List[Path]
    ) -> Tuple[Dict[Tuple[str, str], Dict[str, Any]], Dict[str, Set[str]]]:
        """Indexes every class defined in non-test repo files with its attributes and bases."""
        class_info: Dict[Tuple[str, str], Dict[str, Any]] = {}
        name_index: Dict[str, Set[str]] = {}

        for path in py_files:
            tree = self._parse_file(path)
            if tree is None:
                continue
            rel_mod = path.relative_to(self.repo_dir).with_suffix("").as_posix().replace("/", ".")
            if rel_mod.endswith(".__init__"):
                rel_mod = rel_mod[:-9]

            for node in tree.body:
                if not isinstance(node, ast.ClassDef):
                    continue
                attrs: Set[str] = set()
                bases: List[str] = []
                dynamic = False

                for base in node.bases:
                    if isinstance(base, ast.Name):
                        bases.append(base.id)
                    elif isinstance(base, ast.Attribute):
                        bases.append(base.attr)

                for item in node.body:
                    if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef)):
                        attrs.add(item.name)
                        if item.name in ("__getattr__", "__getattribute__"):
                            dynamic = True
                        for sub in ast.walk(item):
                            if isinstance(sub, ast.Assign):
                                for tgt in sub.targets:
                                    if (
                                        isinstance(tgt, ast.Attribute)
                                        and isinstance(tgt.value, ast.Name)
                                        and tgt.value.id == "self"
                                    ):
                                        attrs.add(tgt.attr)
                            elif (
                                isinstance(sub, ast.AnnAssign)
                                and isinstance(sub.target, ast.Attribute)
                                and isinstance(sub.target.value, ast.Name)
                                and sub.target.value.id == "self"
                            ):
                                attrs.add(sub.target.attr)
                    elif isinstance(item, ast.ClassDef):
                        attrs.add(item.name)
                    elif isinstance(item, ast.Assign):
                        for tgt in item.targets:
                            if isinstance(tgt, ast.Name):
                                attrs.add(tgt.id)
                    elif isinstance(item, ast.AnnAssign) and isinstance(item.target, ast.Name):
                        attrs.add(item.target.id)

                key = (rel_mod, node.name)
                class_info[key] = {
                    "attrs": attrs,
                    "bases": bases,
                    "dynamic": dynamic,
                }
                name_index.setdefault(node.name, set()).add(rel_mod)

        # Resolve inherited attributes across local base classes
        by_name: Dict[str, List[Tuple[str, str]]] = {}
        for key in class_info:
            by_name.setdefault(key[1], []).append(key)

        resolved_cache: Dict[Tuple[str, str], Tuple[Set[str], bool]] = {}

        def resolve_all(key: Tuple[str, str], visiting: Set[Tuple[str, str]]) -> Tuple[Set[str], bool]:
            if key in resolved_cache:
                return resolved_cache[key]
            if key in visiting:
                return set(), False
            visiting.add(key)
            info = class_info[key]
            all_attrs = set(info["attrs"])
            is_dyn = bool(info["dynamic"])
            for base_name in info["bases"]:
                if base_name not in by_name:
                    # External base class (e.g. BaseHTTPRequestHandler, dict, etc.)
                    # may provide inherited methods we cannot inspect statically.
                    is_dyn = True
                    continue
                for base_key in by_name[base_name]:
                    b_attrs, b_dyn = resolve_all(base_key, visiting)
                    all_attrs.update(b_attrs)
                    is_dyn = is_dyn or b_dyn
            visiting.remove(key)
            resolved_cache[key] = (all_attrs, is_dyn)
            return all_attrs, is_dyn

        for key in list(class_info.keys()):
            all_attrs, is_dyn = resolve_all(key, set())
            class_info[key]["all_attrs"] = all_attrs
            class_info[key]["dynamic"] = is_dyn

        return class_info, name_index

    def _resolve_imported_classes(
        self, tree: ast.Module, rel_mod: str, class_info: Dict[Tuple[str, str], Dict[str, Any]]
    ) -> Tuple[Dict[str, Tuple[str, str]], Dict[str, str]]:
        """Maps local symbol names and module aliases to known repo classes."""
        local_classes: Dict[str, Tuple[str, str]] = {}
        mod_aliases: Dict[str, str] = {}

        # Same-file classes
        for node in tree.body:
            if isinstance(node, ast.ClassDef) and (rel_mod, node.name) in class_info:
                local_classes[node.name] = (rel_mod, node.name)

        # Imported repo classes / modules
        all_mods = {m for (m, _) in class_info.keys()}
        for node in ast.walk(tree):
            if isinstance(node, ast.ImportFrom) and node.module:
                target_mod = node.module
                if target_mod not in all_mods:
                    # Check suffix match for relative or nested packages
                    matches = [m for m in all_mods if m == target_mod or m.endswith("." + target_mod)]
                    target_mod = matches[0] if len(matches) == 1 else target_mod
                for alias in node.names:
                    local_name = alias.asname or alias.name
                    if (target_mod, alias.name) in class_info:
                        local_classes[local_name] = (target_mod, alias.name)
            elif isinstance(node, ast.Import):
                for alias in node.names:
                    local_name = alias.asname or alias.name.split(".")[0]
                    if alias.name in all_mods:
                        mod_aliases[local_name] = alias.name

        return local_classes, mod_aliases

    def _scan_scope_calls(
        self,
        stmts: List[ast.stmt],
        local_classes: Dict[str, Tuple[str, str]],
        mod_aliases: Dict[str, str],
        class_info: Dict[Tuple[str, str], Dict[str, Any]],
        known: Set[str],
        findings: Set[str],
    ) -> None:
        """Scans statements in a scope, tracking local instantiations of repo classes."""
        var_types: Dict[str, Tuple[str, str]] = {}
        ambiguous_vars: Set[str] = set()

        def resolve_ctor(call_node: ast.Call) -> Optional[Tuple[str, str]]:
            func = call_node.func
            if isinstance(func, ast.Name) and func.id in local_classes:
                return local_classes[func.id]
            if (
                isinstance(func, ast.Attribute)
                and isinstance(func.value, ast.Name)
                and func.value.id in mod_aliases
            ):
                key = (mod_aliases[func.value.id], func.attr)
                if key in class_info:
                    return key
            return None

        def check_expr(expr: ast.AST) -> None:
            for sub in ast.walk(expr):
                if not (isinstance(sub, ast.Call) and isinstance(sub.func, ast.Attribute)):
                    continue
                attr = sub.func.attr
                if attr in known:
                    continue
                cls_key: Optional[Tuple[str, str]] = None
                if isinstance(sub.func.value, ast.Call):
                    cls_key = resolve_ctor(sub.func.value)
                elif (
                    isinstance(sub.func.value, ast.Name)
                    and sub.func.value.id in var_types
                    and sub.func.value.id not in ambiguous_vars
                ):
                    cls_key = var_types[sub.func.value.id]
                if cls_key is None:
                    continue
                info = class_info.get(cls_key)
                if not info or info["dynamic"]:
                    continue
                if attr not in info["all_attrs"]:
                    findings.add(f"{cls_key[1]}.{attr}")

        def walk_block(block: List[ast.stmt]) -> None:
            for stmt in block:
                if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    self._scan_scope_calls(
                        stmt.body, local_classes, mod_aliases, class_info, known, findings
                    )
                    continue
                if isinstance(stmt, ast.ClassDef):
                    for item in stmt.body:
                        if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef)):
                            self._scan_scope_calls(
                                item.body, local_classes, mod_aliases, class_info, known, findings
                            )
                    continue

                if isinstance(stmt, ast.Assign) and len(stmt.targets) == 1 and isinstance(stmt.targets[0], ast.Name):
                    vname = stmt.targets[0].id
                    check_expr(stmt.value)
                    if isinstance(stmt.value, ast.Call):
                        ctor = resolve_ctor(stmt.value)
                        if ctor is not None:
                            if vname in var_types and var_types[vname] != ctor:
                                ambiguous_vars.add(vname)
                            else:
                                var_types[vname] = ctor
                        else:
                            ambiguous_vars.add(vname)
                    else:
                        ambiguous_vars.add(vname)
                    continue

                # Check any expressions inside the statement and recurse into compound blocks
                for child in ast.iter_child_nodes(stmt):
                    if isinstance(child, ast.expr):
                        check_expr(child)
                for attr_name in ("body", "orelse", "finalbody"):
                    sub_block = getattr(stmt, attr_name, None)
                    if isinstance(sub_block, list):
                        walk_block(sub_block)
                handlers = getattr(stmt, "handlers", None)
                if isinstance(handlers, list):
                    for h in handlers:
                        if isinstance(h, ast.ExceptHandler):
                            walk_block(h.body)

        walk_block(stmts)

    def audit_unresolved_attribute_calls(self, known_methods: Optional[Set[str]] = None) -> Dict[str, List[str]]:
        """Detects calls to missing methods on classes defined in this repository."""
        known = known_methods or set()
        py_files = self._get_python_files(include_tests=False)
        class_info, _ = self._collect_repo_classes(py_files)
        if not class_info:
            return {}

        findings: Dict[str, List[str]] = {}
        for path in py_files:
            tree = self._parse_file(path)
            if tree is None:
                continue
            rel_mod = path.relative_to(self.repo_dir).with_suffix("").as_posix().replace("/", ".")
            if rel_mod.endswith(".__init__"):
                rel_mod = rel_mod[:-9]
            local_classes, mod_aliases = self._resolve_imported_classes(tree, rel_mod, class_info)
            if not local_classes and not mod_aliases:
                continue

            file_findings: Set[str] = set()
            self._scan_scope_calls(
                tree.body, local_classes, mod_aliases, class_info, known, file_findings
            )
            if file_findings:
                rel_p = path.relative_to(self.repo_dir).as_posix()
                findings[rel_p] = sorted(file_findings)

        return findings

    def audit_silent_exception_fallbacks(self) -> Dict[str, List[str]]:
        """Detects broad except blocks that swallow errors and return empty defaults or pass."""
        findings: Dict[str, List[str]] = {}
        for path in self._get_python_files(include_tests=False):
            tree = self._parse_file(path)
            if tree is None:
                continue
            hits: List[str] = []
            for node in ast.walk(tree):
                if not isinstance(node, ast.ExceptHandler):
                    continue
                if not _is_broad_exception_type(node.type):
                    continue
                non_log = [s for s in node.body if not _is_logging_call(s)]
                if not non_log:
                    continue
                if len(non_log) == 1:
                    stmt = non_log[0]
                    if isinstance(stmt, ast.Pass):
                        hits.append(f"line {node.lineno}: broad except swallows error with pass")
                    elif isinstance(stmt, ast.Return) and (stmt.value is None or _is_empty_literal(stmt.value)):
                        hits.append(f"line {node.lineno}: broad except returns empty default")
            if hits:
                rel_p = path.relative_to(self.repo_dir).as_posix()
                findings[rel_p] = hits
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
                "status": "PROTECTED" if has_guard else "BASIC_HOOK_ONLY",
            }
        except Exception:
            return {"installed": True, "status": "UNKNOWN (Cannot read pre-commit hook)"}

    def generate_report(self) -> Dict[str, Any]:
        """Runs full audit suite and aggregates findings into a structured report."""
        orphans = self.audit_orphan_modules()
        unresolved = self.audit_unresolved_attribute_calls()
        fallbacks = self.audit_silent_exception_fallbacks()
        hook_status = self.audit_kernel_hook_protection()

        py_files = self._get_python_files(include_tests=True)
        total_py = len(py_files)
        unresolved_count = sum(len(v) for v in unresolved.values())
        fallback_count = sum(len(v) for v in fallbacks.values())
        orphan_penalty = min(45, len(orphans) * 5)
        unresolved_penalty = min(45, unresolved_count * 10)
        fallback_penalty = min(30, fallback_count * 2)
        hook_penalty = 0 if hook_status.get("installed") else 10
        health_score = max(
            0,
            100 - orphan_penalty - unresolved_penalty - fallback_penalty - hook_penalty,
        )

        return {
            "repository": str(self.repo_dir.as_posix()),
            "total_python_files": total_py,
            "health_score": health_score,
            "orphan_modules": orphans,
            "orphan_count": len(orphans),
            "unresolved_attributes": unresolved,
            "unresolved_count": unresolved_count,
            "silent_exception_fallbacks": fallbacks,
            "silent_fallback_count": fallback_count,
            "kernel_hook_status": hook_status,
        }

    def to_sarif(self, report: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        """Converts audit findings into SARIF v2.1.0 for GitHub Code Scanning."""
        rep = report if report is not None else self.generate_report()
        rules = [
            {
                "id": "ZMB001",
                "name": "OrphanModule",
                "shortDescription": {"text": "Orphan Python module imported by nothing"},
                "defaultConfiguration": {"level": "warning"},
            },
            {
                "id": "ZMB002",
                "name": "UnresolvedRepoAttributeCall",
                "shortDescription": {"text": "Method call on repo class does not exist"},
                "defaultConfiguration": {"level": "error"},
            },
            {
                "id": "ZMB003",
                "name": "SilentExceptionFallback",
                "shortDescription": {"text": "Broad except swallows errors and returns empty default or pass"},
                "defaultConfiguration": {"level": "warning"},
            },
        ]
        results: List[Dict[str, Any]] = []

        for mod in rep.get("orphan_modules", []):
            mod_rel = mod.replace(".", "/")
            uri = f"{mod_rel}.py"
            if not (self.repo_dir / uri).exists() and (self.repo_dir / f"{mod_rel}/__init__.py").exists():
                uri = f"{mod_rel}/__init__.py"
            results.append({
                "ruleId": "ZMB001",
                "level": "warning",
                "message": {"text": f"Orphan module '{mod}' is never imported by any file in the repository."},
                "locations": [{"physicalLocation": {"artifactLocation": {"uri": uri}, "region": {"startLine": 1}}}],
            })

        for file_p, attrs in rep.get("unresolved_attributes", {}).items():
            for attr in attrs:
                results.append({
                    "ruleId": "ZMB002",
                    "level": "error",
                    "message": {"text": f"Unresolved repo-class attribute call '{attr}'."},
                    "locations": [{"physicalLocation": {"artifactLocation": {"uri": file_p}, "region": {"startLine": 1}}}],
                })

        for file_p, items in rep.get("silent_exception_fallbacks", {}).items():
            for item in items:
                m = re.match(r"line\s+(\d+):", str(item))
                start_line = int(m.group(1)) if m else 1
                results.append({
                    "ruleId": "ZMB003",
                    "level": "warning",
                    "message": {"text": f"Silent broad-exception fallback ({item})."},
                    "locations": [{"physicalLocation": {"artifactLocation": {"uri": file_p}, "region": {"startLine": start_line}}}],
                })

        return {
            "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
            "version": "2.1.0",
            "runs": [{
                "tool": {
                    "driver": {
                        "name": "zmb-audit",
                        "version": __version__,
                        "informationUri": "https://github.com/ADevBelgie/zmb-audit",
                        "rules": rules,
                    }
                },
                "results": results,
            }],
        }


def main() -> int:
    parser = argparse.ArgumentParser(description="ZMB Standalone Codebase Auditor")
    parser.add_argument("repo_path", nargs="?", default=".", help="Path to repository to audit (default: .)")
    parser.add_argument("--exclude", nargs="*", default=[], help="Additional directory names to exclude")
    parser.add_argument("--json", action="store_true", help="Output results as JSON")
    parser.add_argument("--sarif", action="store_true", help="Output results as SARIF v2.1.0 JSON for GitHub Code Scanning")
    parser.add_argument("--out", type=str, default=None, help="Optional file path to write --json or --sarif output")
    parser.add_argument(
        "--strict",
        action="store_true",
        help="Exit with code 1 if orphan modules or unresolved repo-class attribute calls are detected",
    )
    args = parser.parse_args()

    custom_excl = set(args.exclude) if args.exclude else None
    auditor = CodebaseAuditor(Path(args.repo_path), custom_ignored=custom_excl)
    report = auditor.generate_report()

    if args.sarif:
        rendered = json.dumps(auditor.to_sarif(report), indent=2)
        if args.out:
            Path(args.out).write_text(rendered, encoding="utf-8")
        else:
            print(rendered)
    elif args.json:
        rendered = json.dumps(report, indent=2)
        if args.out:
            Path(args.out).write_text(rendered, encoding="utf-8")
        else:
            print(rendered)
    else:
        print("\n" + "=" * 64)
        print(f"[AUDIT] ZMB STANDALONE REPOSITORY AUDIT: {report['repository']}")
        print("=" * 64)
        print(f"[*] Health Score:        {report['health_score']}/100")
        print(f"[*] Total Python Files:  {report['total_python_files']}")
        print(f"[*] Pre-Commit Guard:    {report['kernel_hook_status']['status']}")
        print("-" * 64)

        if report["orphan_modules"]:
            print(f"[!] Orphan Modules Detected ({report['orphan_count']}):")
            for m in report["orphan_modules"]:
                print(f"   - {m}.py (imported by nothing)")
        else:
            print("[OK] Zero Orphan Modules detected.")

        if report["unresolved_attributes"]:
            print(f"\n[!] Unresolved Repo-Class Attribute Calls ({report['unresolved_count']}):")
            for file_p, attrs in report["unresolved_attributes"].items():
                print(f"   - {file_p}: {', '.join(attrs)}")
        else:
            print("[OK] Zero unresolved repo-class attribute calls.")

        if report["silent_exception_fallbacks"]:
            print(f"\n[!] Silent Exception Fallbacks ({report['silent_fallback_count']}):")
            for file_p, items in report["silent_exception_fallbacks"].items():
                for item in items[:5]:
                    print(f"   - {file_p} ({item})")
                if len(items) > 5:
                    print(f"   - {file_p} (+{len(items) - 5} more)")
        else:
            print("[OK] Zero silent broad-exception fallbacks.")

        print("\n" + "=" * 64)
        print(f"Full 10-chapter failure-mode report & CI Governance Kit: {FAILURE_MODE_REPORT_URL}")
        print("=" * 64 + "\n")

    if args.strict and (report["orphan_count"] > 0 or report["unresolved_count"] > 0):
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
