#!/usr/bin/env python3
"""md2pdf.py — build ONE PDF from every Markdown document of the repository.

The book (docs/, in the order given by `tools/doctools.py order`) comes first;
every other Markdown file follows as appendices grouped by top-level directory
(project files, configs/, labs/, examples/, status/, prompts/, references/ ...).

Usage:
    scripts/md2pdf.py                         # whole repository -> build/enforcing-linux-complete.pdf
    scripts/md2pdf.py -o out.pdf a.md b.md    # only the given files, in that order
    scripts/md2pdf.py -e weasyprint           # force an engine
    scripts/md2pdf.py --mermaid code          # keep Mermaid blocks as code (no rendering)

Engines: auto (default) | lualatex | xelatex | weasyprint | chrome.
auto = first available of lualatex, xelatex, weasyprint, chrome.

Mermaid diagrams are rendered to PNG with `npx @mermaid-js/mermaid-cli`
(cached in build/mermaid/, keyed by content hash). A diagram that fails to
render is kept as a code block and reported at the end.

By default SUMMARY.md (a generated table of contents: the PDF has its own) and
docs/*/fragments/ (already merged into the glossary and bibliography) are
skipped; --include-summary / --include-fragments add them back.

Sources are never modified: pre-processed copies are written to a temp dir.
Requires: python3 >= 3.8, pandoc; plus lualatex/xelatex, weasyprint or Chrome.
"""

from __future__ import annotations

import argparse
import hashlib
import os
import re
import shutil
import subprocess
import sys
import tempfile
from concurrent.futures import ThreadPoolExecutor
from datetime import date
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DEFAULT_OUT = ROOT / "build" / "enforcing-linux-complete.pdf"
DEFAULT_TITLE = "Linux Kernel Security & System Hardening — Complete Repository"

SKIP_DIRS = {".git", "build", "node_modules", "target", "__pycache__", ".venv", "venv"}
# Appendix order for top-level directories (others follow alphabetically).
GROUP_ORDER = ["", "configs", "labs", "examples", "scripts", "tests", "tools",
               "status", "prompts", "references", "diagrams"]
ROOT_FILE_ORDER = ["README.md", "ARCHITECTURE.md", "CONTRIBUTING.md", "PROJECT_STATUS.md"]
GROUP_TITLES = {
    "": "Project documents",
    "configs": "Configuration files (configs/)",
    "labs": "Laboratories (labs/)",
    "examples": "Code examples (examples/)",
    "scripts": "Scripts (scripts/)",
    "tests": "Tests (tests/)",
    "tools": "Tools (tools/)",
    "status": "Validation status logs (status/)",
    "prompts": "Specification prompts (prompts/)",
    "references": "Research references (references/)",
    "diagrams": "Diagrams (diagrams/)",
}

# Glyphs missing from DejaVu fonts (same list as scripts/build-pdf.sh).
GLYPHS = {"✔": "yes", "✓": "yes", "✘": "no", "␟": "<US>", "✅": "[done]",
          "🟡": "[partial]", "⬜": "[todo]", "⛔": "[n/a]"}
EMOJI = re.compile("[\U0001F300-\U0001FAFF☀-⛿✀-➿️]")

FENCE = re.compile(r"^ {0,3}(`{3,}|~{3,})(.*)$")
HEADING = re.compile(r"^(#{1,6})(\s+.*)$")
MERMAID = re.compile(r"^ {0,3}```mermaid[ \t]*\n(.*?)^ {0,3}```[ \t]*$", re.S | re.M)
LINK = re.compile(r"(?<!!)\[([^\]\n]+)\]\(([^)\s]+)(?:\s+\"[^\"]*\")?\)")
IMAGE = re.compile(r"!\[([^\]\n]*)\]\(([^)\s]+)\)")
YAML = re.compile(r"\A---\s*\n.*?\n(---|\.\.\.)\s*\n", re.S)


def info(msg: str) -> None:
    print(f"==> {msg}", file=sys.stderr)


def die(msg: str) -> None:
    print(f"error: {msg}", file=sys.stderr)
    sys.exit(1)


def have(cmd: str) -> bool:
    return shutil.which(cmd) is not None


# --------------------------------------------------------------------------- sources
def natural_key(p: Path):
    parts = []
    for comp in p.parts:
        readme = 0 if comp.lower() == "readme.md" else 1
        parts.append((readme, [int(t) if t.isdigit() else t.lower()
                               for t in re.split(r"(\d+)", comp)]))
    return parts


def collect(root: Path, include_summary: bool, include_fragments: bool) -> list[Path]:
    files = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
        for name in filenames:
            if not name.lower().endswith(".md") or name.startswith(".pdfbuild-"):
                continue
            p = Path(dirpath, name)
            rel = p.relative_to(root)
            if not include_summary and rel == Path("SUMMARY.md"):
                continue
            if not include_fragments and "fragments" in rel.parts:
                continue
            files.append(p)
    return files


def book_order(root: Path) -> list[Path]:
    """Chapter order from tools/doctools.py, if present."""
    tool = root / "tools" / "doctools.py"
    if not tool.exists():
        return []
    r = subprocess.run([sys.executable, str(tool), "order"], cwd=root,
                       capture_output=True, text=True)
    if r.returncode != 0:
        info(f"doctools order failed, using natural order: {r.stderr.strip()[:200]}")
        return []
    return [Path(x).resolve() for x in r.stdout.split()]


def plan(root: Path, files: list[Path]) -> tuple[list[Path], list[tuple[str, list[Path]]]]:
    """Return (book files, [(group, appendix files)])."""
    files = sorted({f.resolve() for f in files}, key=lambda p: natural_key(p.relative_to(root)))
    docs = [f for f in files if f.relative_to(root).parts[0] == "docs"]
    others = [f for f in files if f.relative_to(root).parts[0] != "docs"]

    front = [f for f in docs if f.name == "00-front-matter.md"]
    ordered = [f for f in book_order(root) if f in set(docs)]
    rest = [f for f in docs if f not in set(front) | set(ordered)]
    book = front + ordered + rest

    groups: dict[str, list[Path]] = {}
    for f in others:
        rel = f.relative_to(root)
        g = "" if len(rel.parts) == 1 else rel.parts[0]
        groups.setdefault(g, []).append(f)
    if "" in groups:
        groups[""].sort(key=lambda p: (ROOT_FILE_ORDER.index(p.name)
                                       if p.name in ROOT_FILE_ORDER else 99, p.name))
    names = sorted(groups, key=lambda g: (GROUP_ORDER.index(g) if g in GROUP_ORDER else 99, g))
    return book, [(g, groups[g]) for g in names]


# --------------------------------------------------------------------------- mermaid
def mermaid_hash(code: str) -> str:
    return hashlib.sha1(code.encode("utf-8")).hexdigest()[:16]


def render_mermaid(code: str, cache: Path) -> tuple[str, str | None]:
    h = mermaid_hash(code)
    png = cache / f"{h}.png"
    if png.exists() and png.stat().st_size > 0:
        return h, None
    src = cache / f"{h}.mmd"
    src.write_text(code, encoding="utf-8")
    pcfg = cache / "puppeteer.json"
    try:
        r = subprocess.run(
            ["npx", "-y", "@mermaid-js/mermaid-cli", "-i", str(src), "-o", str(png),
             "-s", "2", "-b", "white", "-p", str(pcfg)],
            capture_output=True, text=True, timeout=180)
    except subprocess.TimeoutExpired:
        return h, "timeout"
    if r.returncode != 0 or not png.exists():
        lines = (r.stderr or r.stdout or "").strip().splitlines()
        err = next((l for l in lines if "Error" in l), lines[-1] if lines else "unknown error")
        return h, err.strip()[:200]
    return h, None


def render_all_mermaid(texts: dict[Path, str], cache: Path, jobs: int) -> dict[str, str]:
    """Render every distinct diagram; return {hash: error} for failures."""
    codes = {}
    for text in texts.values():
        for m in MERMAID.finditer(text):
            codes.setdefault(mermaid_hash(m.group(1)), m.group(1))
    if not codes:
        return {}
    cache.mkdir(parents=True, exist_ok=True)
    (cache / "puppeteer.json").write_text('{"args":["--no-sandbox"]}', encoding="utf-8")
    todo = [c for h, c in codes.items() if not (cache / f"{h}.png").exists()]
    info(f"mermaid: {len(codes)} diagram(s), {len(codes) - len(todo)} cached, {len(todo)} to render")
    errors = {}
    with ThreadPoolExecutor(max_workers=jobs) as pool:
        for i, (h, err) in enumerate(pool.map(lambda c: render_mermaid(c, cache), todo), 1):
            if err:
                errors[h] = err
            if i % 25 == 0 or i == len(todo):
                info(f"mermaid: {i}/{len(todo)} rendered")
    return errors


# --------------------------------------------------------------------------- preprocessing
def rewrite_line(line: str, src_dir: Path) -> str:
    """Outside code: links to local files become plain text, images get absolute paths."""
    def img(m):
        target = m.group(2)
        if re.match(r"^[a-z]+:", target) or target.startswith("/"):
            return m.group(0)
        p = (src_dir / target.split("#")[0]).resolve()
        return f"![{m.group(1)}]({p})" if p.exists() else m.group(0)

    def link(m):
        text, target = m.group(1), m.group(2)
        if re.match(r"^(https?|mailto|ftp):", target) or target.startswith("#"):
            return m.group(0)
        return text  # cross-file link: meaningless inside a single PDF

    return LINK.sub(link, IMAGE.sub(img, line))


def preprocess(path: Path, text: str, root: Path, *, shift: int, source_note: bool,
               mermaid_ok: set[str] | None, cache: Path, latex: bool) -> str:
    rel = path.relative_to(root).as_posix()
    if path.name != "00-front-matter.md":
        text = YAML.sub("", text, count=1)

    if mermaid_ok is not None:
        def rep(m):
            h = mermaid_hash(m.group(1))
            if h not in mermaid_ok:
                return m.group(0)
            cap = re.search(r"^%%\s*caption:\s*(.+)$", m.group(1), re.M)
            return f"![{cap.group(1).strip() if cap else ''}]({cache / (h + '.png')})"
        text = MERMAID.sub(rep, text)

    out, fence, first_heading_seen = [], None, False
    for line in text.splitlines():
        fm = FENCE.match(line)
        if fence:
            if fm and fm.group(1)[0] == fence[0] and len(fm.group(1)) >= len(fence) and not fm.group(2).strip():
                fence = None
            out.append(line)
            continue
        if fm:
            fence = fm.group(1)
            out.append(line)
            continue
        hm = HEADING.match(line)
        if hm:
            level = min(len(hm.group(1)) + shift, 6)
            line = "#" * level + hm.group(2)
            if not first_heading_seen:
                first_heading_seen = True
                if source_note:
                    out += [line, "", f"*Source: `{rel}`*", ""]
                    continue
        out.append(rewrite_line(line, path.parent))

    body = "\n".join(out)
    if not first_heading_seen and path.name != "00-front-matter.md":
        note = f"\n\n*Source: `{rel}`*" if source_note else ""
        body = f"{'#' * (1 + shift)} {rel}{note}\n\n{body}"
    if latex:
        for k, v in GLYPHS.items():
            body = body.replace(k, v)
        body = EMOJI.sub("", body)
    return body.rstrip() + "\n\n"


# --------------------------------------------------------------------------- engines
def pick_engine(engine: str) -> str:
    if engine != "auto":
        return engine
    for e in ("lualatex", "xelatex", "weasyprint"):
        if have(e):
            return e
    if any(have(b) for b in ("google-chrome", "chromium", "chromium-browser")):
        return "chrome"
    die("no PDF engine found: install texlive-luatex, texlive-xetex, weasyprint or chromium")
    return ""


PRINT_CSS = """@page { size: A4; margin: 18mm 16mm; @bottom-center { content: counter(page); font-size: 9pt; } }
body { font-family: "DejaVu Serif", serif; font-size: 10pt; line-height: 1.4; max-width: none; }
h1, h2, h3, h4 { font-family: "DejaVu Sans", sans-serif; page-break-after: avoid; }
h1 { page-break-before: always; }
pre, code { font-family: "DejaVu Sans Mono", monospace; font-size: 8.5pt; }
pre { background: #f5f5f5; border: 1px solid #ddd; padding: 6px; white-space: pre-wrap; }
table { border-collapse: collapse; width: 100%; font-size: 8.5pt; }
th, td { border: 1px solid #bbb; padding: 3px 5px; vertical-align: top; }
th { background: #e8e8e8; }
img { max-width: 100%; }
nav#TOC { page-break-after: always; }
a { color: #0645ad; text-decoration: none; }
"""


def run_pandoc(inputs: list[Path], out: Path, title: str, engine: str, tmp: Path) -> None:
    common = [
        "pandoc", "--from=markdown+pipe_tables+fenced_code_attributes+auto_identifiers+implicit_figures",
        "--standalone", "--toc", "--toc-depth=2",
        "--highlight-style=tango", f"--resource-path={ROOT}:{tmp}",
        f"--metadata=title:{title}", "--metadata=lang:en-US",
        f"--metadata=date:{date.today().isoformat()}",
    ]
    files = [str(p) for p in inputs]
    if engine in ("lualatex", "xelatex"):
        cmd = common + [
            f"--pdf-engine={engine}", "--top-level-division=chapter",
            "-V", "documentclass=report", "-V", "papersize=a4", "-V", "geometry:margin=2cm",
            "-V", "mainfont=DejaVu Serif", "-V", "sansfont=DejaVu Sans",
            "-V", "monofont=DejaVu Sans Mono", "-V", "monofontoptions=Scale=0.85",
            "-V", "fontsize=10pt", "-V", "colorlinks=true", "-V", "linkcolor=blue",
            "-V", "urlcolor=blue", "-V", "toccolor=black",
            "-o", str(out)] + files
        r = subprocess.run(cmd, capture_output=True, text=True)
    else:
        css = tmp / "print.css"
        css.write_text(PRINT_CSS, encoding="utf-8")
        html = tmp / "book.html"
        r = subprocess.run(common + ["--to=html5", f"--css={css}", "--self-contained",
                                     "-o", str(html)] + files, capture_output=True, text=True)
        if r.returncode == 0:
            if engine == "weasyprint":
                r = subprocess.run(["weasyprint", str(html), str(out)], capture_output=True, text=True)
            else:
                browser = next(b for b in ("google-chrome", "chromium", "chromium-browser") if have(b))
                r = subprocess.run([browser, "--headless", "--disable-gpu", "--no-sandbox",
                                    "--no-pdf-header-footer", f"--print-to-pdf={out}",
                                    html.as_uri()], capture_output=True, text=True)
    if r.returncode != 0:
        log = tmp / "pandoc.log"
        log.write_text(r.stdout + "\n" + r.stderr, encoding="utf-8")
        die(f"{engine} failed (exit {r.returncode}):\n{r.stderr[-2000:]}")


# --------------------------------------------------------------------------- main
def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0],
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("files", nargs="*", type=Path, help="Markdown files (default: whole repository)")
    ap.add_argument("-o", "--output", type=Path, default=DEFAULT_OUT)
    ap.add_argument("-t", "--title", default=DEFAULT_TITLE)
    ap.add_argument("-e", "--engine", default="auto",
                    choices=["auto", "lualatex", "xelatex", "weasyprint", "chrome"])
    ap.add_argument("--mermaid", default="render", choices=["render", "code"],
                    help="render diagrams to PNG (default) or keep them as code blocks")
    ap.add_argument("-j", "--jobs", type=int, default=min(8, os.cpu_count() or 2),
                    help="parallel Mermaid renders")
    ap.add_argument("--include-summary", action="store_true", help="also include SUMMARY.md")
    ap.add_argument("--include-fragments", action="store_true",
                    help="also include glossary/bibliography fragments")
    ap.add_argument("--keep-tmp", action="store_true", help="keep the pre-processed Markdown")
    args = ap.parse_args()

    if not have("pandoc"):
        die("pandoc is required (apt install pandoc | dnf install pandoc | pacman -S pandoc)")
    engine = pick_engine(args.engine)
    latex = engine in ("lualatex", "xelatex")

    if args.files:
        missing = [f for f in args.files if not f.is_file()]
        if missing:
            die(f"cannot read: {', '.join(map(str, missing))}")
        book = [f.resolve() for f in args.files]
        groups: list[tuple[str, list[Path]]] = []
        root = Path(os.path.commonpath([f.parent for f in book]))
    else:
        root = ROOT
        book, groups = plan(root, collect(root, args.include_summary, args.include_fragments))
    total = len(book) + sum(len(g) for _, g in groups)
    if total == 0:
        die("no Markdown files found")
    info(f"sources: {len(book)} book file(s) + {total - len(book)} appendix file(s) = {total}")
    info(f"engine:  {engine}")

    texts = {p: p.read_text(encoding="utf-8", errors="replace")
             for p in book + [f for _, g in groups for f in g]}

    cache = ROOT / "build" / "mermaid"
    mermaid_ok: set[str] | None = None
    errors: dict[str, str] = {}
    if args.mermaid == "render":
        if have("npx"):
            errors = render_all_mermaid(texts, cache, args.jobs)
            mermaid_ok = {p.stem for p in cache.glob("*.png")} - set(errors)
        else:
            info("npx not found: Mermaid diagrams kept as code blocks")

    tmp = Path(tempfile.mkdtemp(prefix="md2pdf-"))
    try:
        inputs, n = [], 0

        def emit(name: str, content: str) -> None:
            nonlocal n
            n += 1
            p = tmp / f"{n:04d}-{name}"
            p.write_text(content, encoding="utf-8")
            inputs.append(p)

        for f in book:
            emit(f.name, preprocess(f, texts[f], root, shift=0, source_note=False,
                                    mermaid_ok=mermaid_ok, cache=cache, latex=latex))
        for letter, (g, members) in zip("ABCDEFGHIJKLMNOPQRSTUVWXYZ", groups):
            title = GROUP_TITLES.get(g, f"{g}/")
            emit(f"appendix-{letter}.md",
                 f"# Appendix {letter} — {title}\n\n"
                 f"{len(members)} document(s) from `{g or '.'}/`.\n\n")
            for f in members:
                emit(f.name, preprocess(f, texts[f], root, shift=1, source_note=True,
                                        mermaid_ok=mermaid_ok, cache=cache, latex=latex))

        args.output.parent.mkdir(parents=True, exist_ok=True)
        info(f"running pandoc on {len(inputs)} file(s) (this can take several minutes)")
        run_pandoc(inputs, args.output.resolve(), args.title, engine, tmp)
    finally:
        if args.keep_tmp:
            info(f"pre-processed Markdown kept in {tmp}")
        else:
            shutil.rmtree(tmp, ignore_errors=True)

    if errors:
        info(f"{len(errors)} Mermaid diagram(s) kept as code (render failed):")
        for h, e in sorted(errors.items()):
            print(f"    {cache / (h + '.mmd')}: {e}", file=sys.stderr)
    if not args.output.exists() or args.output.stat().st_size == 0:
        die("PDF was not produced")
    size = args.output.stat().st_size / 1e6
    info(f"done: {args.output} ({size:.1f} MB)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
