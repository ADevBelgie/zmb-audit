# ZMB Standalone Codebase Auditor (`zmb_audit.py`)

A zero-dependency, standalone static analysis tool for Python codebases.

## Overview

`zmb_audit.py` scans any target Python repository using Python's standard library `ast` parser to identify structural governance risks and code rot:

- **Orphan Modules**: Finds Python modules that exist in the codebase but are imported by nothing.
- **Unresolved Attribute Calls**: Detects suspicious method calls across files to missing or renamed symbols.
- **Kernel Guard Status**: Verifies whether git pre-commit hook protection is active.

## Installation & Requirements

- **Requirements**: Python 3.8+ (Stdlib only — no pip dependencies required).
- **Setup**: Download `zmb_audit.py` and run it directly.

## Usage

```bash
# Audit current directory
python zmb_audit.py

# Audit specific repository path
python zmb_audit.py /path/to/repository

# Output results as structured JSON
python zmb_audit.py /path/to/repository --json

# Exclude specific custom directories from scan
python zmb_audit.py /path/to/repository --exclude legacy_code experimental
```

## Deep-Dive Report

For full empirical analysis of 8 autonomous self-modification failure modes and production reachability instrumentation:

👉 **[Read the ZMB Failure-Mode Report](https://devresser.gumroad.com/l/zmb-failure-mode-report)**
