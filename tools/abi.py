#!/usr/bin/env python3
"""Generate a deterministic JSON ABI manifest for libmongocrypt.

The manifest is derived from two sources of truth, neither of which is
treated as authoritative over the other:

1. The installed public header ``mongocrypt.h``, parsed with Homebrew
   clang's ``-ast-dump=json`` (no guessing from preprocessor output).
2. The dynamic library's exported symbol table via ``nm`` (macOS: global
   defined symbols; Linux fallback: global defined symbols on ELF).

Captured: public ``mongocrypt_*`` function signatures, public enums,
callback function-pointer typedefs, the public ``mongocrypt_binary_t``
struct fields, and a coverage ledger of declared functions vs. exported
symbols (missing and unexpected). This is an *observation* ledger only;
it makes no claims of ABI conformance.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any, Iterable

DEFAULT_CLANG_CANDIDATES = (
    "/opt/homebrew/opt/llvm/bin/clang",
    "/usr/local/opt/llvm/bin/clang",
)


def _find_clang() -> str:
    """Locate a suitable clang (Homebrew LLVM preferred)."""
    env = os.environ.get("MONGOCRYPT_CLANG") or os.environ.get("CC")
    if env:
        return env
    for candidate in DEFAULT_CLANG_CANDIDATES:
        if os.path.isfile(candidate):
            return candidate
    found = shutil.which("clang")
    if found:
        return found
    raise FileNotFoundError(
        "clang not found; set MONGOCRYPT_CLANG to a clang binary"
    )


def _run(cmd: list[str]) -> str:
    proc = subprocess.run(
        cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True
    )
    if proc.returncode != 0:
        raise RuntimeError(
            "command failed (%d): %s\n%s"
            % (proc.returncode, " ".join(cmd), proc.stderr.strip())
        )
    return proc.stdout


def _dump_ast(include_dir: Path, header: Path) -> dict[str, Any]:
    """Parse *header* with clang and return the JSON AST tree."""
    clang = _find_clang()
    out = _run(
        [
            clang,
            "-x",
            "c",
            "-std=c11",
            "-I",
            str(include_dir),
            "-Xclang",
            "-ast-dump=json",
            "-fsyntax-only",
            str(header),
        ]
    )
    tree = json.loads(out)
    _normalize_files(tree)
    return tree


def _normalize_files(node: dict[str, Any], current_file: str | None = None) -> str | None:
    """Fill in ``loc.file`` where clang omitted it.

    ``-ast-dump=json`` omits the ``file`` key of a location when it is
    identical to the previously-dumped location, so inherit the last
    file seen during an in-order traversal. Returns the current file.
    """
    if isinstance(node.get("file"), str):
        current_file = node["file"]
    for key in ("loc", "spellingLoc", "expansionLoc"):
        loc = node.get(key)
        if isinstance(loc, dict):
            if isinstance(loc.get("file"), str):
                current_file = loc["file"]
            elif "file" not in loc and current_file:
                loc["file"] = current_file
    for child in node.get("inner", []) or []:
        if isinstance(child, dict):
            current_file = _normalize_files(child, current_file)
    return current_file


def _decls(node: dict[str, Any]) -> Iterable[dict[str, Any]]:
    """Yield every node in the AST depth-first."""
    yield node
    for child in node.get("inner", []) or []:
        if isinstance(child, dict):
            yield from _decls(child)


def _is_public_export(node: dict[str, Any]) -> bool:
    """True if the node carries MONGOCRYPT_EXPORT (a VisibilityAttr)."""
    return any(
        isinstance(child, dict) and child.get("kind") == "VisibilityAttr"
        for child in node.get("inner", []) or []
    )


def _in_header(node: dict[str, Any], header: Path) -> bool:
    """True if the node's spelling location is in the target header."""
    loc = node.get("loc", {})
    file_path = loc.get("file")
    return bool(file_path) and Path(file_path).resolve() == header.resolve()


def _parse_functions(
    tree: dict[str, Any], header: Path
) -> dict[str, dict[str, Any]]:
    """Extract public mongocrypt_* function declarations."""
    functions: dict[str, dict[str, Any]] = {}
    for node in _decls(tree):
        if node.get("kind") != "FunctionDecl":
            continue
        if not _in_header(node, header):
            continue
        name = node.get("name", "")
        if not name.startswith("mongocrypt_"):
            continue
        loc = node["loc"]
        params = []
        for idx, child in enumerate(node.get("inner", []) or []):
            if isinstance(child, dict) and child.get("kind") == "ParmVarDecl":
                params.append(
                    {
                        "index": len(params),
                        "name": child.get("name"),
                        "type": child.get("type", {}).get("qualType"),
                        "line": child.get("loc", {}).get("line"),
                    }
                )
        qual_type: str = node.get("type", {}).get("qualType", "")
        variadic = bool(node.get("variadic"))
        functions[name] = {
            "name": name,
            "kind": "function",
            "return_type": _return_type(qual_type, len(params), variadic),
            "params": params,
            "variadic": variadic,
            "signature": _signature(name, qual_type),
            "export_macro": "MONGOCRYPT_EXPORT" if _is_public_export(node) else None,
            "declared_in": header.name,
            "line": loc.get("line"),
        }
    return functions


def _return_type(qual_type: str, n_params: int, variadic: bool) -> str:
    # qualType has the form "<ret>(<params>)"; params may contain no
    # commas inside parens for these C APIs, but be defensive: cut at the
    # last ")(" boundary is unreliable, so strip the trailing paren group.
    match = re.match(r"^(.*)\(", qual_type, re.S)
    if match:
        return match.group(1).strip()
    return qual_type


def _signature(name: str, qual_type: str) -> str:
    # Insert the function name into the type string for readability:
    # "const char *(uint32_t *)" -> "const char *name(uint32_t *)"
    match = re.match(r"^(.*?)\((.*)\)$", qual_type, re.S)
    if match:
        return "%s %s(%s)" % (match.group(1).strip(), name, match.group(2))
    return "%s %s" % (qual_type, name)


def _parse_enums(tree: dict[str, Any], header: Path) -> dict[str, dict[str, Any]]:
    """Extract public enums defined in the header (values are observations)."""
    # clang dumps `typedef enum { ... } name;` as an anonymous EnumDecl
    # plus a separate TypedefDecl whose type refers to the enum. Pair
    # them up in document order (stable for these headers).
    enum_defs: list[dict[str, Any]] = []  # EnumDecl nodes, in dump order
    enum_typedefs: list[tuple[str, str | None]] = []  # (typedef name, tag)
    for node in _decls(tree):
        if not _in_header(node, header):
            continue
        kind = node.get("kind")
        if kind == "EnumDecl" and not node.get("name"):
            if any(
                isinstance(c, dict) and c.get("kind") == "EnumConstantDecl"
                for c in node.get("inner", []) or []
            ):
                enum_defs.append(node)
        elif kind == "TypedefDecl":
            for child in node.get("inner", []) or []:
                if (
                    isinstance(child, dict)
                    and child.get("kind") == "EnumType"
                ):
                    tag = child.get("type", {}).get("qualType", "")
                    tag = tag[len("enum "):] if tag.startswith("enum ") else tag
                    enum_typedefs.append((node["name"], tag))
                    break

    enums: dict[str, dict[str, Any]] = {}
    for idx, node in enumerate(enum_defs):
        if idx < len(enum_typedefs):
            public_name, tag = enum_typedefs[idx]
        else:
            public_name, tag = "<anonymous_enum_%d>" % idx, None
        enumerators = []
        for child in node.get("inner", []) or []:
            if isinstance(child, dict) and child.get("kind") == "EnumConstantDecl":
                enumerators.append(
                    {
                        "name": child.get("name"),
                        "value": _eval_enum_value(child),
                    }
                )
        enums[public_name] = {
            "name": public_name,
            "kind": "enum",
            "tag": tag,
            "enumerators": enumerators,
            "line": node.get("loc", {}).get("line"),
        }
    return enums


def _eval_enum_value(node: dict[str, Any]) -> Any:
    """Best-effort constant value for an EnumConstantDecl."""
    # clang wraps the value in a ConstantExpr with a 'value' field.
    for child in node.get("inner", []) or []:
        if isinstance(child, dict) and child.get("value") is not None:
            return child["value"]
    value = node.get("value")
    if value is not None:
        return value
    return None


def _parse_callback_typedefs(
    tree: dict[str, Any], header: Path
) -> dict[str, dict[str, Any]]:
    """Extract function-pointer callback typedefs from the header."""
    callbacks: dict[str, dict[str, Any]] = {}
    for node in _decls(tree):
        if node.get("kind") != "TypedefDecl":
            continue
        if not _in_header(node, header):
            continue
        name = node.get("name", "")
        qual_type: str = node.get("type", {}).get("qualType", "")
        if "(*)" not in qual_type and not re.search(r"\(\*\s*\w*\)", qual_type):
            continue
        callbacks[name] = {
            "name": name,
            "kind": "callback_typedef",
            "type": qual_type,
            "line": node.get("loc", {}).get("line"),
        }
    return callbacks


def _parse_binary_fields(
    tree: dict[str, Any], header: Path
) -> list[dict[str, Any]]:
    """Extract fields of the public mongocrypt_binary_t struct."""
    fields: list[dict[str, Any]] = []
    for node in _decls(tree):
        if node.get("kind") != "FieldDecl":
            continue
        if not _in_header(node, header):
            continue
        fields.append(
            {
                "name": node.get("name"),
                "type": node.get("type", {}).get("qualType"),
                "line": node.get("loc", {}).get("line"),
            }
        )
    return fields


def _nm_library_symbols(library: Path) -> set[str]:
    """Return globally-defined symbol names in *library*.

    macOS: ``nm -gU`` (external, defined only). Linux ELF fallback:
    ``nm -D -g --defined-only``. Mach-O symbols carry a leading underscore,
    which is stripped.
    """
    system = sys.platform
    if system == "darwin":
        out = _run(["nm", "-gU", str(library)])
        strip_underscore = True
    else:  # linux and other ELF platforms
        out = _run(["nm", "-D", "-g", "--defined-only", str(library)])
        strip_underscore = False
    symbols: set[str] = set()
    for line in out.splitlines():
        # Lines look like "0000... T _symbol" or "0000... A symbol".
        parts = line.split(maxsplit=2)
        if len(parts) != 3:
            continue
        name = parts[2].strip()
        if strip_underscore:
            name = name.removeprefix("_")
        if name:
            symbols.add(name)
    return symbols


def function_manifest(include_dir: Path, library: Path) -> dict[str, Any]:
    """Build the ABI manifest.

    :param include_dir: Directory containing ``mongocrypt/mongocrypt.h``
        (the include root, e.g. ``<prefix>/include``).
    :param library: Path to the shared library (``.dylib``/``.so``).
    :returns: Manifest dict with at least a ``'functions'`` key mapping
        function names to signature records, plus enums, callback
        typedefs, ``mongocrypt_binary_t`` fields, symbol deltas, and a
        per-function coverage ledger. Deterministic: sorted keys,
        stable ordering throughout.
    """
    include_dir = Path(include_dir)
    library = Path(library)
    header = include_dir / "mongocrypt" / "mongocrypt.h"
    if not header.is_file():
        raise FileNotFoundError("header not found: %s" % header)
    if not library.is_file():
        raise FileNotFoundError("library not found: %s" % library)

    tree = _dump_ast(include_dir, header)
    functions = _parse_functions(tree, header)
    enums = _parse_enums(tree, header)
    callbacks = _parse_callback_typedefs(tree, header)
    binary_fields = _parse_binary_fields(tree, header)

    lib_symbols = _nm_library_symbols(library)
    declared = set(functions)
    exported_public = {
        s for s in lib_symbols if s.startswith("mongocrypt_")
    }
    missing = sorted(declared - exported_public)
    unexpected = sorted(exported_public - declared)

    # Per-function coverage ledger: observation of declaration vs.
    # library export only. No conformance claims are made anywhere in
    # this manifest.
    ledger: dict[str, dict[str, Any]] = {}
    for name in sorted(declared):
        exported = name in exported_public
        ledger[name] = {
            "declared_in_header": True,
            "exported_in_library": exported,
            "status": "exported" if exported else "missing_from_library",
        }
    for name in sorted(exported_public - declared):
        ledger[name] = {
            "declared_in_header": False,
            "exported_in_library": True,
            "status": "unexpected_in_library",
        }

    return {
        "schema_version": 1,
        "note": (
            "Observational ABI manifest: records declared API and library "
            "exports. Does not claim or assert ABI conformance."
        ),
        "header": header.name,
        "library": library.name,
        "platform": sys.platform,
        "functions": functions,
        "enums": enums,
        "callback_typedefs": callbacks,
        "binary_struct_fields": binary_fields,
        "symbols": {
            "declared_in_header": len(declared),
            "public_exported_in_library": len(exported_public),
            "missing_from_library": missing,
            "unexpected_in_library": unexpected,
        },
        "coverage": {
            "per_function": ledger,
            "summary": {
                "declared": len(declared),
                "exported": len(exported_public & declared),
                "missing": len(missing),
                "unexpected": len(unexpected),
            },
        },
    }


def _deterministic_json(manifest: dict[str, Any]) -> str:
    return json.dumps(manifest, indent=2, sort_keys=True) + "\n"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Generate a deterministic JSON ABI manifest for "
        "libmongocrypt (declarations vs. library exports; no "
        "conformance claims)."
    )
    parser.add_argument(
        "--include-dir",
        required=True,
        type=Path,
        help="Include root containing mongocrypt/mongocrypt.h "
        "(e.g. <prefix>/include).",
    )
    parser.add_argument(
        "--library",
        required=True,
        type=Path,
        help="Path to the shared library (libmongocrypt.dylib/.so).",
    )
    parser.add_argument(
        "--output",
        type=Path,
        default=None,
        help="Write JSON here (default: stdout).",
    )
    args = parser.parse_args(argv)

    manifest = function_manifest(args.include_dir, args.library)
    text = _deterministic_json(manifest)
    if args.output is not None:
        args.output.write_text(text, encoding="utf-8")
    else:
        sys.stdout.write(text)
    return 0


if __name__ == "__main__":
    sys.exit(main())
