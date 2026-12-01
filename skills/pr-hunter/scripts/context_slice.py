#!/usr/bin/env python3
"""PR-Hunter zero-dep Symbol & Line Slicer.

Modes on a target file (--file <path>):
  --list-symbols                List symbols (kind, name, start_line, end_line)
  --symbol <name> [--context N] Print only that symbol's line range with line numbers
  --lines <start:end>           Slice exact 1-based inclusive line range
  --match <regex> [--context N] Slice matching lines with context

Exit codes:
  0 = Slice / symbol index succeeded
  2 = Fatal error (missing file, binary file, symbol not found, invalid regex or range)

Supports --json for machine-readable output.
"""
import argparse
import ast
import json
import os
import re
import sys

BRACE_LANG_EXTS = {
    ".c", ".cc", ".cpp", ".cxx", ".h", ".hh", ".hpp", ".hxx",
    ".rs", ".go", ".js", ".jsx", ".ts", ".tsx", ".java", ".cs",
}

FUNC_SIG_RE = re.compile(
    r"^\s*(?:(?:public|private|protected|internal|static|inline|virtual|explicit|"
    r"constexpr|const|extern|async|pub(?:\([^)]*\))?|unsafe|fn|func)\s+)*"
    r"(?:[A-Za-z_~][\w:<>*&\s,\[\]]*\s+)?"
    r"([A-Za-z_~][\w:]*)\s*\([^;]*$"
)
TYPE_SIG_RE = re.compile(
    r"^\s*(?:(?:pub(?:\([^)]*\))?|export|abstract|final)\s+)*"
    r"(class|struct|enum|interface|trait|impl|namespace)\s+([A-Za-z_][\w:]*)"
)
SKIP_NAMES = {"if", "else", "for", "while", "switch", "catch", "match", "return", "sizeof"}


class SliceFatalError(Exception):
    """Raised on missing file, binary file, invalid regex/range, or missing symbol (exit 2)."""


def _read_text_lines(file_path):
    if not file_path or not os.path.isfile(file_path):
        raise SliceFatalError("File not found: {}".format(file_path))
    try:
        with open(file_path, "rb") as f:
            raw = f.read()
    except OSError as exc:
        raise SliceFatalError("Unable to read file {}: {}".format(file_path, exc))

    if b"\x00" in raw[:8192]:
        raise SliceFatalError("Refusing to slice binary file: {}".format(file_path))

    text = raw.decode("utf-8", errors="replace")
    lines = text.splitlines()
    return text, lines


def _extract_python_symbols(text):
    try:
        tree = ast.parse(text)
    except SyntaxError as exc:
        raise SliceFatalError("Python syntax error while parsing symbols: {}".format(exc))

    symbols = []

    def _visit(node, prefix=""):
        for child in ast.iter_child_nodes(node):
            if isinstance(child, ast.ClassDef):
                qname = "{}.{}".format(prefix, child.name) if prefix else child.name
                symbols.append({
                    "kind": "class",
                    "name": child.name,
                    "qualified_name": qname,
                    "start_line": child.lineno,
                    "end_line": getattr(child, "end_lineno", child.lineno),
                })
                _visit(child, prefix=qname)
            elif isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef)):
                kind = "async_function" if isinstance(child, ast.AsyncFunctionDef) else "function"
                qname = "{}.{}".format(prefix, child.name) if prefix else child.name
                symbols.append({
                    "kind": kind,
                    "name": child.name,
                    "qualified_name": qname,
                    "start_line": child.lineno,
                    "end_line": getattr(child, "end_lineno", child.lineno),
                })

    _visit(tree)
    return symbols


def _strip_comments_and_strings(line, in_block_comment, raw_delim=None):
    """Return code-only text (stripping comments, normal strings, and C++ raw strings) plus state."""
    out = []
    i = 0
    n = len(line)
    in_str = None
    while i < n:
        ch = line[i]
        nxt = line[i + 1] if i + 1 < n else ""
        if raw_delim is not None:
            close_seq = ")" + raw_delim + '"'
            if line.startswith(close_seq, i):
                raw_delim = None
                i += len(close_seq)
                continue
            i += 1
            continue
        if in_block_comment:
            if ch == "*" and nxt == "/":
                in_block_comment = False
                i += 2
                continue
            i += 1
            continue
        if in_str:
            if ch == "\\":
                i += 2
                continue
            if ch == in_str:
                in_str = None
            i += 1
            continue
        if ch == "/" and nxt == "/":
            break
        if ch == "/" and nxt == "*":
            in_block_comment = True
            i += 2
            continue
        # Detect C++ raw string literal: R"delim(...)delim"
        if ch == "R" and nxt == '"':
            prev_ok = (i == 0) or not (line[i - 1].isalnum() or line[i - 1] == "_")
            if prev_ok:
                paren_idx = line.find("(", i + 2)
                if paren_idx != -1:
                    delim = line[i + 2:paren_idx]
                    if len(delim) <= 16 and not any(c in delim for c in " \t()\\"):
                        raw_delim = delim
                        i = paren_idx + 1
                        continue
        if ch in ('"', "'", "`"):
            in_str = ch
            i += 1
            continue
        out.append(ch)
        i += 1
    return "".join(out), in_block_comment, raw_delim


def _extract_brace_symbols(lines):
    """Extract symbols from C/C++/Rust/JS/TS/Go using signature + brace-depth tracking."""
    symbols = []
    depth = 0
    in_block = False
    raw_delim = None
    pending = None  # (kind, name, start_line, base_depth)
    active = []     # stack of (kind, name, start_line, open_depth)

    for idx, line in enumerate(lines, 1):
        clean, in_block, raw_delim = _strip_comments_and_strings(line, in_block, raw_delim)
        stripped = clean.strip()

        if pending is None and stripped and not stripped.startswith("#"):
            m_type = TYPE_SIG_RE.match(stripped)
            if m_type and ";" not in stripped:
                pending = (m_type.group(1), m_type.group(2), idx, depth)
            else:
                m_fn = FUNC_SIG_RE.match(stripped)
                if m_fn:
                    fn_name = m_fn.group(1)
                    if fn_name not in SKIP_NAMES and ";" not in stripped:
                        pending = ("function", fn_name, idx, depth)

        for ch in clean:
            if ch == "{":
                depth += 1
                if pending is not None and depth == pending[3] + 1:
                    active.append((pending[0], pending[1], pending[2], pending[3]))
                    pending = None
            elif ch == "}":
                depth = max(0, depth - 1)
                while active and depth <= active[-1][3]:
                    kind, name, start_ln, _od = active.pop()
                    symbols.append({
                        "kind": kind,
                        "name": name,
                        "qualified_name": name,
                        "start_line": start_ln,
                        "end_line": idx,
                    })

        if pending is not None and ";" in stripped and "{" not in clean:
            pending = None

    symbols.sort(key=lambda s: (s["start_line"], s["end_line"]))
    return symbols


def list_symbols(file_path):
    """Return symbol list for Python or brace-delimited language files."""
    text, lines = _read_text_lines(file_path)
    _, ext = os.path.splitext(file_path.lower())
    if ext == ".py":
        syms = _extract_python_symbols(text)
    elif ext in BRACE_LANG_EXTS:
        syms = _extract_brace_symbols(lines)
    else:
        syms = _extract_brace_symbols(lines)
    return syms, len(lines)


def slice_lines(file_path, start, end):
    """Slice 1-based inclusive line range [start, end]."""
    _text, lines = _read_text_lines(file_path)
    total = len(lines)
    if start < 1 or end < start or end > total:
        raise SliceFatalError(
            "Invalid line range {}:{} for {} (total lines={})".format(start, end, file_path, total)
        )
    sliced = [
        {"line": idx, "text": lines[idx - 1]}
        for idx in range(start, end + 1)
    ]
    return sliced, total


def slice_symbol(file_path, symbol_name, context=0):
    """Extract only the specified symbol's exact line range (+/- context)."""
    syms, total = list_symbols(file_path)
    target = None
    for s in syms:
        if s["qualified_name"] == symbol_name or s["name"] == symbol_name:
            target = s
            break
    if target is None:
        for s in syms:
            qn = s["qualified_name"]
            if qn.endswith("::" + symbol_name) or qn.endswith("." + symbol_name):
                target = s
                break
    if target is None:
        raise SliceFatalError("Symbol '{}' not found in {}".format(symbol_name, file_path))

    start = max(1, target["start_line"] - max(0, context))
    end = min(total, target["end_line"] + max(0, context))
    sliced, _ = slice_lines(file_path, start, end)
    return {
        "file": file_path,
        "symbol": target,
        "start_line": start,
        "end_line": end,
        "total_lines": total,
        "lines": sliced,
    }


def slice_match(file_path, pattern, context=2):
    """Slice regex matches with merged surrounding context lines."""
    try:
        rx = re.compile(pattern)
    except re.error as exc:
        raise SliceFatalError("Invalid regex '{}': {}".format(pattern, exc))

    _text, lines = _read_text_lines(file_path)
    total = len(lines)
    hit_indices = [idx for idx, line in enumerate(lines, 1) if rx.search(line)]
    selected = set()
    ctx = max(0, context)
    for idx in hit_indices:
        for ln in range(max(1, idx - ctx), min(total, idx + ctx) + 1):
            selected.add(ln)

    sliced = [{"line": ln, "text": lines[ln - 1]} for ln in sorted(selected)]
    return {
        "file": file_path,
        "pattern": pattern,
        "match_lines": hit_indices,
        "total_lines": total,
        "lines": sliced,
    }


class _JsonArgumentParser(argparse.ArgumentParser):
    """ArgumentParser that emits structured JSON errors when --json is requested."""

    def error(self, message):
        if "--json" in sys.argv:
            print(json.dumps({"error": message}, indent=2))
            sys.exit(2)
        super().error(message)


def _normalize_cli_args(raw_argv):
    """Attach '-' values directly to value flags so '--lines -1:5' is not parsed as a flag."""
    out = []
    value_flags = {"--lines", "--symbol", "--match", "--file", "--context"}
    i = 0
    while i < len(raw_argv):
        tok = raw_argv[i]
        if tok in value_flags and i + 1 < len(raw_argv) and raw_argv[i + 1].startswith("-"):
            out.append("{}={}".format(tok, raw_argv[i + 1]))
            i += 2
            continue
        out.append(tok)
        i += 1
    return out


def main():
    parser = _JsonArgumentParser(description="PR-Hunter symbol & line context slicer")
    parser.add_argument("--file", required=True, help="Target file path")
    parser.add_argument("--list-symbols", action="store_true", help="List symbols in file")
    parser.add_argument("--symbol", default=None, help="Extract specific symbol")
    parser.add_argument("--lines", default=None, help="Extract 1-based line range start:end")
    parser.add_argument("--match", default=None, help="Extract lines matching regex")
    parser.add_argument("--context", type=int, default=0, help="Context lines for --symbol or --match")
    parser.add_argument("--json", action="store_true", help="JSON output")
    args = parser.parse_args(_normalize_cli_args(sys.argv[1:]))

    try:
        mode_count = sum(
            1 for m in (args.list_symbols, args.symbol is not None, args.lines is not None, args.match is not None) if m
        )
        if mode_count != 1:
            raise SliceFatalError("Specify exactly one of --list-symbols, --symbol, --lines, or --match")

        if args.list_symbols:
            syms, total = list_symbols(args.file)
            result = {"file": args.file, "total_lines": total, "symbols": syms}
        elif args.symbol is not None:
            result = slice_symbol(args.file, args.symbol, context=args.context)
        elif args.lines is not None:
            if ":" not in args.lines:
                raise SliceFatalError("Invalid --lines '{}'; expected start:end".format(args.lines))
            s_str, e_str = args.lines.split(":", 1)
            if not (s_str.isdigit() and e_str.isdigit()):
                raise SliceFatalError("Invalid --lines '{}'; integers required".format(args.lines))
            sliced, total = slice_lines(args.file, int(s_str), int(e_str))
            result = {
                "file": args.file,
                "start_line": int(s_str),
                "end_line": int(e_str),
                "total_lines": total,
                "lines": sliced,
            }
        else:
            ctx = args.context if args.context > 0 else 2
            result = slice_match(args.file, args.match, context=ctx)
    except SliceFatalError as exc:
        if args.json:
            print(json.dumps({"error": str(exc)}, indent=2))
        else:
            print("ERROR: {}".format(exc), file=sys.stderr)
        sys.exit(2)
    except Exception as exc:
        if args.json:
            print(json.dumps({"error": str(exc)}, indent=2))
        else:
            print("ERROR: {}".format(exc), file=sys.stderr)
        sys.exit(2)

    if args.json:
        print(json.dumps(result, indent=2))
    else:
        if args.list_symbols:
            print("Symbols in {} ({} lines):".format(args.file, result["total_lines"]))
            for s in result["symbols"]:
                print("  {:14s} {:30s} L{}-L{}".format(
                    s["kind"], s["qualified_name"], s["start_line"], s["end_line"]
                ))
        else:
            for item in result["lines"]:
                print("{:>5d}: {}".format(item["line"], item["text"]))

    sys.exit(0)


if __name__ == "__main__":
    main()
