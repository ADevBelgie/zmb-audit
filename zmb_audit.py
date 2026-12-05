"""ZMB Standalone Repository Audit Tool (Free Funnel Tooling).

Zero-dependency Python stdlib AST auditor that detects structural failure modes
common in AI-assisted and autonomous coding workflows:
1. Orphan Modules (non-test modules imported by nothing)
2. Unresolved Attribute Calls (calls on local repo classes to missing methods)
3. Silent Exception Fallbacks (broad except blocks returning empty defaults)
4. Custom .zmb-audit.toml Policy Rules (forbidden imports, banned calls, thresholds)
5. Multi-Repo Audits, Markdown PR Summaries, SARIF v2.1.0, GitHub Annotations, and Secret/Shell Checks
"""

import ast
import argparse
import fnmatch
import json
import re
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple

try:
    import tomllib as _tomllib  # Python 3.11+
except ImportError:  # pragma: no cover - Python 3.8-3.10 fallback
    _tomllib = None

__version__ = "0.5.0"
FAILURE_MODE_REPORT_URL = "https://devresser.gumroad.com/l/zmb-failure-mode-report"
TEAM_POLICY_PACK_URL = "https://devresser.gumroad.com/l/yqrwka"

SECRET_LITERAL_PATTERNS: Tuple[Tuple[str, str], ...] = (
    ("github_token", r"(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}"),
    ("google_api_key", r"AIza[0-9A-Za-z_-]{30,}"),
    ("openai_or_stripe_key", r"sk-[A-Za-z0-9]{20,}"),
    ("private_key_block", r"-----BEGIN (?:RSA |OPENSSH |EC |DSA )?PRIVATE KEY-----"),
)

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


def _parse_simple_toml(raw_text: str) -> Dict[str, Any]:
    """Minimal fallback parser for flat/sectioned .zmb-audit.toml files on Python < 3.11."""
    data: Dict[str, Any] = {}
    section: Optional[str] = None
    buf = ""
    key_pending: Optional[str] = None
    for raw_line in raw_text.splitlines():
        stripped = raw_line.split("#", 1)[0].strip()
        if not stripped:
            continue
        if key_pending is not None:
            buf += " " + stripped
            if "]" in stripped:
                raw_val = buf.strip()
                key_name = key_pending
                key_pending = None
                buf = ""
                parsed = json.loads(raw_val.replace("'", '"'))
                target = data.setdefault(section, {}) if section else data
                target[key_name] = parsed
            continue
        if stripped.startswith("[") and stripped.endswith("]"):
            section = stripped[1:-1].strip()
            data.setdefault(section, {})
            continue
        if "=" not in stripped:
            continue
        k, v = [part.strip() for part in stripped.split("=", 1)]
        if v.startswith("[") and "]" not in v:
            key_pending = k
            buf = v
            continue
        target = data.setdefault(section, {}) if section else data
        if v.startswith("[") or v.startswith('"') or v.startswith("'"):
            target[k] = json.loads(v.replace("'", '"'))
        elif v.lower() in ("true", "false"):
            target[k] = v.lower() == "true"
        else:
            try:
                target[k] = int(v)
            except ValueError:
                target[k] = v.strip('"\'')
    return data


def _as_str_list(val: Any) -> List[str]:
    if not val:
        return []
    if isinstance(val, str):
        return [val]
    return [str(x).strip() for x in val if str(x).strip()]


def _as_opt_int(val: Any) -> Optional[int]:
    if val is None or val == "":
        return None
    return int(val)


def load_policy_config(config_path: Path) -> Dict[str, Any]:
    """Loads policy thresholds and AST rules from a .zmb-audit.toml file."""
    path = Path(config_path).resolve()
    raw_text = path.read_text(encoding="utf-8")
    if _tomllib is not None:
        parsed = _tomllib.loads(raw_text)
    else:  # pragma: no cover
        parsed = _parse_simple_toml(raw_text)

    sec = parsed.get("policy") if isinstance(parsed.get("policy"), dict) else {}
    merged: Dict[str, Any] = dict(parsed)
    merged.update(sec)

    return {
        "min_health_score": _as_opt_int(merged.get("min_health_score")),
        "max_orphans": _as_opt_int(merged.get("max_orphans")),
        "max_unresolved": _as_opt_int(merged.get("max_unresolved")),
        "max_silent_fallbacks": _as_opt_int(merged.get("max_silent_fallbacks")),
        "max_secrets": _as_opt_int(merged.get("max_secrets")),
        "max_unsafe_calls": _as_opt_int(merged.get("max_unsafe_calls")),
        "ignore_paths": _as_str_list(merged.get("ignore_paths")),
        "allow_orphan_modules": _as_str_list(merged.get("allow_orphan_modules")),
        "forbidden_imports": _as_str_list(merged.get("forbidden_imports")),
        "banned_calls": _as_str_list(merged.get("banned_calls")),
    }


def _dotted_name(node: ast.AST) -> str:
    parts: List[str] = []
    cur: Optional[ast.AST] = node
    while isinstance(cur, ast.Attribute):
        parts.append(cur.attr)
        cur = cur.value
    if isinstance(cur, ast.Name):
        parts.append(cur.id)
        return ".".join(reversed(parts))
    return ""


class CodebaseAuditor:
    """Standalone static and AST code auditor for Python repositories."""

    def __init__(
        self,
        repo_dir: Path,
        custom_ignored: Optional[Set[str]] = None,
        policy: Optional[Dict[str, Any]] = None,
        config_path: Optional[Path] = None,
        auto_config: bool = True,
    ):
        self.repo_dir = Path(repo_dir).resolve()
        if not self.repo_dir.exists() or not self.repo_dir.is_dir():
            raise ValueError(f"Target repository directory does not exist: {self.repo_dir}")
        self.ignored_dirs = set(UNIVERSAL_IGNORED_DIRS)
        if custom_ignored:
            self.ignored_dirs.update(custom_ignored)

        self.config_path: Optional[Path] = None
        if policy is not None:
            resolved_policy = dict(policy)
        elif config_path is not None:
            self.config_path = Path(config_path).resolve()
            resolved_policy = load_policy_config(self.config_path)
        elif auto_config and (self.repo_dir / ".zmb-audit.toml").is_file():
            self.config_path = (self.repo_dir / ".zmb-audit.toml").resolve()
            resolved_policy = load_policy_config(self.config_path)
        else:
            resolved_policy = {}

        self.policy: Dict[str, Any] = {
            "min_health_score": _as_opt_int(resolved_policy.get("min_health_score")),
            "max_orphans": _as_opt_int(resolved_policy.get("max_orphans")),
            "max_unresolved": _as_opt_int(resolved_policy.get("max_unresolved")),
            "max_silent_fallbacks": _as_opt_int(resolved_policy.get("max_silent_fallbacks")),
            "max_secrets": _as_opt_int(resolved_policy.get("max_secrets")),
            "max_unsafe_calls": _as_opt_int(resolved_policy.get("max_unsafe_calls")),
            "ignore_paths": _as_str_list(resolved_policy.get("ignore_paths")),
            "allow_orphan_modules": _as_str_list(resolved_policy.get("allow_orphan_modules")),
            "forbidden_imports": _as_str_list(resolved_policy.get("forbidden_imports")),
            "banned_calls": _as_str_list(resolved_policy.get("banned_calls")),
        }

    def _is_ignored(self, path: Path) -> bool:
        """Returns True if any parent directory is ignored or path matches policy ignore_paths."""
        try:
            rel_path = path.relative_to(self.repo_dir)
            rel_posix = rel_path.as_posix()
            rel_parts = rel_path.parts
        except ValueError:
            rel_posix = path.as_posix()
            rel_parts = path.parts
        for part in rel_parts[:-1]:
            if part.startswith(".") or part in self.ignored_dirs:
                return True
        for pattern in self.policy.get("ignore_paths", []):
            if fnmatch.fnmatch(rel_posix, pattern):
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

        orphans = sorted(module_names - imported_names)
        allow_patterns = self.policy.get("allow_orphan_modules") or []
        if not allow_patterns:
            return orphans
        return [
            mod for mod in orphans
            if not any(fnmatch.fnmatch(mod, pat) or mod == pat for pat in allow_patterns)
        ]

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

    def audit_policy_rules(self) -> Tuple[Dict[str, List[str]], Dict[str, List[str]]]:
        """Scans non-test code for custom forbidden_imports and banned_calls rules."""
        forb = self.policy.get("forbidden_imports") or []
        banned = self.policy.get("banned_calls") or []
        if not forb and not banned:
            return {}, {}

        forbidden_hits: Dict[str, List[str]] = {}
        banned_hits: Dict[str, List[str]] = {}

        for path in self._get_python_files(include_tests=False):
            tree = self._parse_file(path)
            if tree is None:
                continue
            rel_p = path.relative_to(self.repo_dir).as_posix()
            f_list: List[str] = []
            b_list: List[str] = []

            for node in ast.walk(tree):
                if forb and isinstance(node, ast.Import):
                    for alias in node.names:
                        if any(alias.name == pat or alias.name.startswith(pat + ".") for pat in forb):
                            f_list.append(f"line {node.lineno}: forbidden import '{alias.name}'")
                elif forb and isinstance(node, ast.ImportFrom) and node.module:
                    if any(node.module == pat or node.module.startswith(pat + ".") for pat in forb):
                        f_list.append(f"line {node.lineno}: forbidden import '{node.module}'")
                elif banned and isinstance(node, ast.Call):
                    call_name = _dotted_name(node.func)
                    if call_name and any(call_name == pat or call_name.endswith("." + pat) for pat in banned):
                        b_list.append(f"line {node.lineno}: banned call '{call_name}()'")

            if f_list:
                forbidden_hits[rel_p] = f_list
            if b_list:
                banned_hits[rel_p] = b_list

        return forbidden_hits, banned_hits

    def audit_security_rules(self) -> Tuple[Dict[str, List[str]], Dict[str, List[str]]]:
        """Scans non-test code for ZMB006 hardcoded secret literals and ZMB007 unsafe exec/shell calls."""
        secret_hits: Dict[str, List[str]] = {}
        unsafe_hits: Dict[str, List[str]] = {}
        subprocess_funcs = {"subprocess.run", "subprocess.Popen", "subprocess.call", "subprocess.check_call", "subprocess.check_output"}

        for path in self._get_python_files(include_tests=False):
            tree = self._parse_file(path)
            if tree is None:
                continue
            rel_p = path.relative_to(self.repo_dir).as_posix()
            s_list: List[str] = []
            u_list: List[str] = []

            for node in ast.walk(tree):
                if isinstance(node, ast.Constant) and isinstance(node.value, str) and len(node.value) >= 20:
                    for rule_name, pat in SECRET_LITERAL_PATTERNS:
                        if re.search(pat, node.value):
                            s_list.append(f"line {getattr(node, 'lineno', 1)}: hardcoded secret literal ({rule_name})")
                elif isinstance(node, ast.Call):
                    call_name = _dotted_name(node.func)
                    if isinstance(node.func, ast.Name) and node.func.id in ("eval", "exec"):
                        u_list.append(f"line {node.lineno}: unsafe dynamic call '{node.func.id}()'")
                    elif call_name in subprocess_funcs:
                        for kw in node.keywords:
                            if kw.arg == "shell" and isinstance(kw.value, ast.Constant) and kw.value.value is True:
                                u_list.append(f"line {node.lineno}: unsafe '{call_name}(..., shell=True)'")

            if s_list:
                secret_hits[rel_p] = s_list
            if u_list:
                unsafe_hits[rel_p] = u_list

        return secret_hits, unsafe_hits

    def evaluate_policy_gates(self, report: Dict[str, Any]) -> Dict[str, Any]:
        """Evaluates .zmb-audit.toml threshold and rule gates against a report."""
        violations: List[str] = []
        min_hs = self.policy.get("min_health_score")
        max_orph = self.policy.get("max_orphans")
        max_unres = self.policy.get("max_unresolved")
        max_sil = self.policy.get("max_silent_fallbacks")
        max_sec = self.policy.get("max_secrets")
        max_unsafe = self.policy.get("max_unsafe_calls")

        if min_hs is not None and int(report.get("health_score", 0)) < int(min_hs):
            violations.append(f"health_score {report.get('health_score', 0)} < min_health_score {min_hs}")
        if max_orph is not None and int(report.get("orphan_count", 0)) > int(max_orph):
            violations.append(f"orphan_count {report.get('orphan_count', 0)} > max_orphans {max_orph}")
        if max_unres is not None and int(report.get("unresolved_count", 0)) > int(max_unres):
            violations.append(f"unresolved_count {report.get('unresolved_count', 0)} > max_unresolved {max_unres}")
        if max_sil is not None and int(report.get("silent_fallback_count", 0)) > int(max_sil):
            violations.append(
                f"silent_fallback_count {report.get('silent_fallback_count', 0)} > max_silent_fallbacks {max_sil}"
            )
        if int(report.get("forbidden_import_count", 0)) > 0:
            violations.append(f"forbidden_import_count {report.get('forbidden_import_count', 0)} > 0")
        if int(report.get("banned_call_count", 0)) > 0:
            violations.append(f"banned_call_count {report.get('banned_call_count', 0)} > 0")
        sec_cap = 0 if max_sec is None else int(max_sec)
        if int(report.get("secret_count", 0)) > sec_cap:
            violations.append(f"secret_count {report.get('secret_count', 0)} > max_secrets {sec_cap}")
        if max_unsafe is not None and int(report.get("unsafe_exec_count", 0)) > int(max_unsafe):
            violations.append(f"unsafe_exec_count {report.get('unsafe_exec_count', 0)} > max_unsafe_calls {max_unsafe}")

        return {"passed": len(violations) == 0, "violations": violations}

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
        forbidden_hits, banned_hits = self.audit_policy_rules()
        secret_hits, unsafe_hits = self.audit_security_rules()
        hook_status = self.audit_kernel_hook_protection()

        py_files = self._get_python_files(include_tests=True)
        total_py = len(py_files)
        unresolved_count = sum(len(v) for v in unresolved.values())
        fallback_count = sum(len(v) for v in fallbacks.values())
        forbidden_count = sum(len(v) for v in forbidden_hits.values())
        banned_count = sum(len(v) for v in banned_hits.values())
        secret_count = sum(len(v) for v in secret_hits.values())
        unsafe_count = sum(len(v) for v in unsafe_hits.values())

        orphan_penalty = min(45, len(orphans) * 5)
        unresolved_penalty = min(45, unresolved_count * 10)
        fallback_penalty = min(30, fallback_count * 2)
        policy_penalty = min(25, (forbidden_count + banned_count) * 5)
        secret_penalty = min(40, secret_count * 20)
        hook_penalty = 0 if hook_status.get("installed") else 10
        health_score = max(
            0,
            100 - orphan_penalty - unresolved_penalty - fallback_penalty - policy_penalty - secret_penalty - hook_penalty,
        )

        report: Dict[str, Any] = {
            "version": __version__,
            "repository": str(self.repo_dir.as_posix()),
            "config_path": str(self.config_path.as_posix()) if self.config_path else None,
            "total_python_files": total_py,
            "health_score": health_score,
            "orphan_modules": orphans,
            "orphan_count": len(orphans),
            "unresolved_attributes": unresolved,
            "unresolved_count": unresolved_count,
            "silent_exception_fallbacks": fallbacks,
            "silent_fallback_count": fallback_count,
            "forbidden_imports": forbidden_hits,
            "forbidden_import_count": forbidden_count,
            "banned_calls": banned_hits,
            "banned_call_count": banned_count,
            "hardcoded_secrets": secret_hits,
            "secret_count": secret_count,
            "unsafe_exec_calls": unsafe_hits,
            "unsafe_exec_count": unsafe_count,
            "kernel_hook_status": hook_status,
        }
        gate = self.evaluate_policy_gates(report)
        report["policy_passed"] = gate["passed"]
        report["policy_violations"] = gate["violations"]
        return report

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
        include_forb = bool(self.policy.get("forbidden_imports") or rep.get("forbidden_import_count"))
        include_banned = bool(self.policy.get("banned_calls") or rep.get("banned_call_count"))
        if include_forb:
            rules.append({
                "id": "ZMB004",
                "name": "ForbiddenImport",
                "shortDescription": {"text": "Import disallowed by .zmb-audit.toml policy"},
                "defaultConfiguration": {"level": "error"},
            })
        if include_banned:
            rules.append({
                "id": "ZMB005",
                "name": "BannedCall",
                "shortDescription": {"text": "Function or API call banned by .zmb-audit.toml policy"},
                "defaultConfiguration": {"level": "error"},
            })
        if rep.get("secret_count"):
            rules.append({
                "id": "ZMB006",
                "name": "HardcodedSecretLiteral",
                "shortDescription": {"text": "Hardcoded API key or private key literal detected"},
                "defaultConfiguration": {"level": "error"},
            })
        if rep.get("unsafe_exec_count"):
            rules.append({
                "id": "ZMB007",
                "name": "UnsafeSubprocessOrEval",
                "shortDescription": {"text": "Unsafe subprocess shell=True or dynamic eval/exec call detected"},
                "defaultConfiguration": {"level": "warning"},
            })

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

        for file_p, items in rep.get("forbidden_imports", {}).items():
            for item in items:
                m = re.match(r"line\s+(\d+):", str(item))
                start_line = int(m.group(1)) if m else 1
                results.append({
                    "ruleId": "ZMB004",
                    "level": "error",
                    "message": {"text": f"Policy violation ({item})."},
                    "locations": [{"physicalLocation": {"artifactLocation": {"uri": file_p}, "region": {"startLine": start_line}}}],
                })

        for file_p, items in rep.get("banned_calls", {}).items():
            for item in items:
                m = re.match(r"line\s+(\d+):", str(item))
                start_line = int(m.group(1)) if m else 1
                results.append({
                    "ruleId": "ZMB005",
                    "level": "error",
                    "message": {"text": f"Policy violation ({item})."},
                    "locations": [{"physicalLocation": {"artifactLocation": {"uri": file_p}, "region": {"startLine": start_line}}}],
                })

        for file_p, items in rep.get("hardcoded_secrets", {}).items():
            for item in items:
                m = re.match(r"line\s+(\d+):", str(item))
                start_line = int(m.group(1)) if m else 1
                results.append({
                    "ruleId": "ZMB006",
                    "level": "error",
                    "message": {"text": f"Secret hygiene violation ({item})."},
                    "locations": [{"physicalLocation": {"artifactLocation": {"uri": file_p}, "region": {"startLine": start_line}}}],
                })

        for file_p, items in rep.get("unsafe_exec_calls", {}).items():
            for item in items:
                m = re.match(r"line\s+(\d+):", str(item))
                start_line = int(m.group(1)) if m else 1
                results.append({
                    "ruleId": "ZMB007",
                    "level": "warning",
                    "message": {"text": f"Security warning ({item})."},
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

    def to_markdown(self, report: Optional[Dict[str, Any]] = None) -> str:
        """Renders a GitHub PR / Step Summary friendly Markdown audit report."""
        rep = report if report is not None else self.generate_report()
        repo_name = Path(rep.get("repository") or ".").name
        badge = "PASS" if rep.get("policy_passed", True) else "FAIL"
        lines: List[str] = [
            f"## zmb-audit Summary: `{repo_name}` ({badge})",
            "",
            "| Metric | Value |",
            "|---|---|",
            f"| Health Score | **{rep.get('health_score', 0)}/100** |",
            f"| Python Files | {rep.get('total_python_files', 0)} |",
            f"| Orphan Modules | {rep.get('orphan_count', 0)} |",
            f"| Unresolved Calls | {rep.get('unresolved_count', 0)} |",
            f"| Silent Fallbacks | {rep.get('silent_fallback_count', 0)} |",
            f"| Policy Violations | {rep.get('forbidden_import_count', 0) + rep.get('banned_call_count', 0)} rules / {len(rep.get('policy_violations', []))} gates |",
            "",
        ]
        if rep.get("policy_violations"):
            lines.append("### Policy Gate Violations")
            for v in rep["policy_violations"]:
                lines.append(f"- {v}")
            lines.append("")
        if rep.get("orphan_modules"):
            lines.append("### Orphan Modules")
            for m in rep["orphan_modules"][:10]:
                lines.append(f"- `{m}.py`")
            lines.append("")
        if rep.get("unresolved_attributes"):
            lines.append("### Unresolved Repo-Class Attribute Calls")
            for fp, attrs in list(rep["unresolved_attributes"].items())[:10]:
                lines.append(f"- `{fp}`: {', '.join(attrs)}")
            lines.append("")
        if rep.get("forbidden_imports") or rep.get("banned_calls"):
            lines.append("### Forbidden Imports & Banned Calls")
            for fp, hits in list(rep.get("forbidden_imports", {}).items())[:10]:
                for h in hits[:3]:
                    lines.append(f"- `{fp}`: {h}")
            for fp, hits in list(rep.get("banned_calls", {}).items())[:10]:
                for h in hits[:3]:
                    lines.append(f"- `{fp}`: {h}")
            lines.append("")
        if rep.get("hardcoded_secrets") or rep.get("unsafe_exec_calls"):
            lines.append("### Security Rules (ZMB006 / ZMB007)")
            for fp, hits in list(rep.get("hardcoded_secrets", {}).items())[:10]:
                for h in hits[:3]:
                    lines.append(f"- `[ZMB006]` `{fp}`: {h}")
            for fp, hits in list(rep.get("unsafe_exec_calls", {}).items())[:10]:
                for h in hits[:3]:
                    lines.append(f"- `[ZMB007]` `{fp}`: {h}")
            lines.append("")
        lines.append(
            f"_zmb-audit v{__version__} · [Team/CI Policy Pack & Governance Kit]({TEAM_POLICY_PACK_URL})_"
        )
        return "\n".join(lines).rstrip() + "\n"

    def to_github_annotations(self, report: Optional[Dict[str, Any]] = None) -> str:
        """Emits native GitHub Actions ::error / ::warning diff annotations."""
        sarif = self.to_sarif(report)
        lines: List[str] = []
        for res in sarif.get("runs", [{}])[0].get("results", []):
            rule_id = res.get("ruleId", "ZMB")
            lvl = "error" if res.get("level") == "error" else "warning"
            msg = str((res.get("message") or {}).get("text") or "").replace("\n", " ")
            loc = (res.get("locations") or [{}])[0].get("physicalLocation") or {}
            uri = str((loc.get("artifactLocation") or {}).get("uri") or ".")
            line = int((loc.get("region") or {}).get("startLine") or 1)
            lines.append(f"::{lvl} file={uri},line={line},title={rule_id}::{msg}")
        return ("\n".join(lines) + "\n") if lines else ""


def audit_multiple_repos(
    repo_paths: Sequence[Path],
    custom_ignored: Optional[Set[str]] = None,
    policy: Optional[Dict[str, Any]] = None,
    config_path: Optional[Path] = None,
    auto_config: bool = True,
) -> Dict[str, Any]:
    """Audits multiple repository paths and returns a consolidated summary."""
    repos: List[Dict[str, Any]] = []
    for rp in repo_paths:
        auditor = CodebaseAuditor(
            Path(rp),
            custom_ignored=custom_ignored,
            policy=policy,
            config_path=config_path,
            auto_config=auto_config,
        )
        repos.append(auditor.generate_report())

    count = len(repos)
    avg_health = round(sum(int(r.get("health_score", 0)) for r in repos) / count, 1) if count else 0.0
    total_orphans = sum(int(r.get("orphan_count", 0)) for r in repos)
    total_unresolved = sum(int(r.get("unresolved_count", 0)) for r in repos)
    total_fallbacks = sum(int(r.get("silent_fallback_count", 0)) for r in repos)
    all_passed = all(bool(r.get("policy_passed", True)) for r in repos)
    return {
        "version": __version__,
        "repo_count": count,
        "average_health_score": avg_health,
        "total_orphans": total_orphans,
        "total_unresolved": total_unresolved,
        "total_silent_fallbacks": total_fallbacks,
        "all_passed": all_passed,
        "repositories": repos,
    }


def render_multi_markdown(multi_report: Dict[str, Any]) -> str:
    """Renders a multi-repository Markdown summary table."""
    lines: List[str] = [
        f"## zmb-audit Multi-Repo Summary ({multi_report.get('repo_count', 0)} repositories)",
        "",
        f"- **Average Health Score**: `{multi_report.get('average_health_score', 0.0)}/100`",
        f"- **All Policy Gates Passed**: `{multi_report.get('all_passed', True)}`",
        "",
        "| Repository | Files | Health | Orphans | Unresolved | Silent Fallbacks | Policy |",
        "|---|---:|---:|---:|---:|---:|---|",
    ]
    for r in multi_report.get("repositories", []):
        name = Path(r.get("repository") or ".").name
        pol = "PASS" if r.get("policy_passed", True) else "FAIL"
        lines.append(
            f"| `{name}` | {r.get('total_python_files', 0)} | {r.get('health_score', 0)}/100 "
            f"| {r.get('orphan_count', 0)} | {r.get('unresolved_count', 0)} "
            f"| {r.get('silent_fallback_count', 0)} | {pol} |"
        )
    lines.append("")
    lines.append(f"_zmb-audit v{__version__} · [Team/CI Policy Pack & Governance Kit]({TEAM_POLICY_PACK_URL})_")
    return "\n".join(lines).rstrip() + "\n"


def _strict_failed(auditor: CodebaseAuditor, report: Dict[str, Any]) -> bool:
    if not report.get("policy_passed", True):
        return True
    has_threshold = (
        auditor.policy.get("max_orphans") is not None
        or auditor.policy.get("max_unresolved") is not None
    )
    if not has_threshold:
        return bool(report.get("orphan_count", 0) > 0 or report.get("unresolved_count", 0) > 0)
    return False


def main() -> int:
    parser = argparse.ArgumentParser(description="ZMB Standalone Codebase Auditor")
    parser.add_argument("repo_paths", nargs="*", default=["."], help="One or more repository paths to audit (default: .)")
    parser.add_argument("--exclude", nargs="*", default=[], help="Additional directory names to exclude")
    parser.add_argument("--config", type=str, default=None, help="Path to a custom .zmb-audit.toml policy file")
    parser.add_argument("--no-config", action="store_true", help="Disable auto-loading repo .zmb-audit.toml")
    parser.add_argument("--json", action="store_true", help="Output results as JSON")
    parser.add_argument("--markdown", action="store_true", help="Output results as a PR-ready Markdown summary")
    parser.add_argument("--sarif", action="store_true", help="Output results as SARIF v2.1.0 JSON for GitHub Code Scanning")
    parser.add_argument("--github-annotations", action="store_true", help="Emit native GitHub Actions ::error/::warning diff annotations")
    parser.add_argument("--out", type=str, default=None, help="Optional file path to write --json, --sarif, or --markdown output")
    parser.add_argument("--summary-file", type=str, default=None, help="Optional path to write Markdown summary (e.g. GITHUB_STEP_SUMMARY)")
    parser.add_argument(
        "--strict",
        action="store_true",
        help="Exit with code 1 if policy gates fail or (without custom thresholds) orphans/unresolved calls exist",
    )
    args = parser.parse_args()

    custom_excl = set(args.exclude) if args.exclude else None
    cfg_path = Path(args.config) if args.config else None
    auto_cfg = not args.no_config
    paths = [Path(p) for p in (args.repo_paths or ["."])]

    if len(paths) == 1:
        auditor = CodebaseAuditor(paths[0], custom_ignored=custom_excl, config_path=cfg_path, auto_config=auto_cfg)
        report = auditor.generate_report()
        md_text = auditor.to_markdown(report)
        strict_fail = _strict_failed(auditor, report)

        if args.summary_file:
            Path(args.summary_file).write_text(md_text, encoding="utf-8")
        if args.github_annotations:
            ann_text = auditor.to_github_annotations(report)
            if ann_text:
                sys.stdout.write(ann_text)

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
        elif args.markdown:
            if args.out:
                Path(args.out).write_text(md_text, encoding="utf-8")
            else:
                print(md_text)
        else:
            print("\n" + "=" * 64)
            print(f"[AUDIT] ZMB STANDALONE REPOSITORY AUDIT: {report['repository']}")
            print("=" * 64)
            print(f"[*] Health Score:        {report['health_score']}/100")
            print(f"[*] Total Python Files:  {report['total_python_files']}")
            print(f"[*] Pre-Commit Guard:    {report['kernel_hook_status']['status']}")
            if report.get("config_path"):
                print(f"[*] Policy Config:       {report['config_path']} ({'PASS' if report['policy_passed'] else 'FAIL'})")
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

            if report.get("policy_violations"):
                print("\n[!] Policy Gate Violations:")
                for pv in report["policy_violations"]:
                    print(f"   - {pv}")

            print("\n" + "=" * 64)
            print(f"Full 10-chapter failure-mode report & CI Governance Kit: {FAILURE_MODE_REPORT_URL}")
            print("=" * 64 + "\n")

        return 1 if (args.strict and strict_fail) else 0

    multi = audit_multiple_repos(paths, custom_ignored=custom_excl, config_path=cfg_path, auto_config=auto_cfg)
    md_text = render_multi_markdown(multi)
    if args.summary_file:
        Path(args.summary_file).write_text(md_text, encoding="utf-8")

    if args.json:
        rendered = json.dumps(multi, indent=2)
        if args.out:
            Path(args.out).write_text(rendered, encoding="utf-8")
        else:
            print(rendered)
    elif args.markdown:
        if args.out:
            Path(args.out).write_text(md_text, encoding="utf-8")
        else:
            print(md_text)
    else:
        print(md_text)

    if args.strict:
        for rp, rep in zip(paths, multi["repositories"]):
            aud = CodebaseAuditor(rp, custom_ignored=custom_excl, config_path=cfg_path, auto_config=auto_cfg)
            if _strict_failed(aud, rep):
                return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
