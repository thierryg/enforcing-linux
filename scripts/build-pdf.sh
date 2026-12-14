#!/usr/bin/env bash
# build-pdf.sh — render the Linux Firewall Bible (or any Markdown files) to PDF.
#
# Usage:
#   scripts/build-pdf.sh [-o OUTPUT.pdf] [-t TITLE] [-e ENGINE] [FILE.md ...]
#
# With no FILE arguments, sources are resolved in this order:
#   1. book/ALL-IN-ONE.md
#   2. book/00-front-matter/*.md, book/[0-9]*.md, book/appendix-*.md,
#      book/glossary.md, book/bibliography.md, book/index.md (sorted)
#
# ENGINE: auto (default) | xelatex | lualatex | pdflatex | weasyprint | chrome
# auto picks the first available of: xelatex, lualatex, weasyprint, chrome, pdflatex.

set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
OUT="${ROOT}/build/linux-firewall-bible.pdf"
TITLE="The Linux Firewall & Network Security Bible"
ENGINE="auto"

die()  { printf 'error: %s\n' "$*" >&2; exit 1; }
info() { printf '==> %s\n' "$*" >&2; }
have() { command -v "$1" >/dev/null 2>&1; }

while getopts ":o:t:e:h" opt; do
  case "$opt" in
    o) OUT="$OPTARG" ;;
    t) TITLE="$OPTARG" ;;
    e) ENGINE="$OPTARG" ;;
    h) sed -n '2,13p' "$0"; exit 0 ;;
    :) die "option -$OPTARG needs an argument" ;;
    *) die "unknown option -$OPTARG (use -h)" ;;
  esac
done
shift $((OPTIND - 1))

have pandoc || die "pandoc is required (apt install pandoc | dnf install pandoc | emerge app-text/pandoc-bin | pacman -S pandoc)"

# --- resolve sources ---------------------------------------------------------
SOURCES=()
if [ "$#" -gt 0 ]; then
  SOURCES=("$@")
elif [ -f "${ROOT}/book/ALL-IN-ONE.md" ]; then
  SOURCES=("${ROOT}/book/ALL-IN-ONE.md")
else
  shopt -s nullglob
  for f in "${ROOT}"/book/00-front-matter/*.md \
           "${ROOT}"/book/[0-9]*.md \
           "${ROOT}"/book/appendix-*.md \
           "${ROOT}"/book/glossary.md \
           "${ROOT}"/book/bibliography.md \
           "${ROOT}"/book/index.md; do
    SOURCES+=("$f")
  done
  shopt -u nullglob
fi
[ "${#SOURCES[@]}" -gt 0 ] || die "no Markdown sources found (book/ is empty?) — pass files explicitly"
for f in "${SOURCES[@]}"; do [ -r "$f" ] || die "cannot read $f"; done

# --- pick engine -------------------------------------------------------------
if [ "$ENGINE" = "auto" ]; then
  for e in xelatex lualatex weasyprint chrome pdflatex; do
    case "$e" in
      chrome) for b in google-chrome chromium chromium-browser; do
                have "$b" && { ENGINE=chrome; break 2; }
              done ;;
      *) have "$e" && { ENGINE="$e"; break; } ;;
    esac
  done
  [ "$ENGINE" != "auto" ] || die "no PDF engine found: install texlive-xetex, texlive-luatex, weasyprint or chromium"
fi

mkdir -p "$(dirname "$OUT")"
BUILD_DIR="$(mktemp -d "${TMPDIR:-/tmp}/fwbible.XXXXXX")"
trap 'rm -rf "$BUILD_DIR"' EXIT

# Run pandoc from the first source's directory so relative image paths resolve.
RESOURCE_PATH="${ROOT}:${ROOT}/book:${ROOT}/diagrams:$(dirname "${SOURCES[0]}")"

COMMON=(
  --from=markdown+pipe_tables+fenced_code_attributes+auto_identifiers+implicit_figures
  --standalone --toc --toc-depth=3 --number-sections
  --highlight-style=tango
  --resource-path="$RESOURCE_PATH"
  --metadata=title:"$TITLE"
  --metadata=lang:en-US
  --metadata=date:"$(date +%Y-%m-%d)"
)

# LaTeX engines: replace the few symbols DejaVu Serif/Mono lack, in temp copies
# (sources are untouched). Copies keep their directory so relative paths resolve.
glyph_fixup() {
  local i=0 out=()
  for f in "${SOURCES[@]}"; do
    i=$((i + 1))
    local tmp
    tmp="$(dirname "$f")/.pdfbuild-$i-$(basename "$f")"
    sed -e 's/✔/yes/g; s/✓/yes/g; s/✘/no/g; s/␟/<US>/g; s/✅/[done]/g; s/🟡/[partial]/g; s/⬜/[todo]/g; s/⛔/[n\/a]/g' "$f" >"$tmp"
    out+=("$tmp")
  done
  SOURCES=("${out[@]}")
  CLEANUP_COPIES=1
}
CLEANUP_COPIES=0
case "$ENGINE" in xelatex|lualatex|pdflatex) glyph_fixup ;; esac
trap 'rm -rf "$BUILD_DIR"; [ "$CLEANUP_COPIES" = 1 ] && rm -f "${SOURCES[@]}"' EXIT

info "sources: ${#SOURCES[@]} file(s)"
info "engine:  $ENGINE"

case "$ENGINE" in
  xelatex|lualatex)
    pandoc "${COMMON[@]}" --pdf-engine="$ENGINE" \
      -V documentclass=report -V papersize=a4 -V geometry:margin=2cm \
      -V mainfont="DejaVu Serif" -V sansfont="DejaVu Sans" -V monofont="DejaVu Sans Mono" \
      -V monofontoptions="Scale=0.85" -V fontsize=10pt \
      -V colorlinks=true -V linkcolor=blue -V urlcolor=blue -V toccolor=black \
      -o "$OUT" "${SOURCES[@]}"
    ;;
  pdflatex)
    info "warning: pdflatex has poor Unicode support (box-drawing chars, arrows); prefer xelatex/lualatex"
    pandoc "${COMMON[@]}" --pdf-engine=pdflatex \
      -V documentclass=report -V papersize=a4 -V geometry:margin=2cm \
      -V colorlinks=true -o "$OUT" "${SOURCES[@]}"
    ;;
  weasyprint|chrome)
    CSS="${BUILD_DIR}/print.css"
    cat >"$CSS" <<'EOF'
@page { size: A4; margin: 18mm 16mm; @bottom-center { content: counter(page); font-size: 9pt; } }
body  { font-family: "DejaVu Serif", serif; font-size: 10pt; line-height: 1.4; max-width: none; }
h1, h2, h3, h4 { font-family: "DejaVu Sans", sans-serif; page-break-after: avoid; }
h1 { page-break-before: always; }
pre, code { font-family: "DejaVu Sans Mono", monospace; font-size: 8.5pt; }
pre  { background: #f5f5f5; border: 1px solid #ddd; padding: 6px; white-space: pre-wrap; page-break-inside: avoid; }
table { border-collapse: collapse; width: 100%; font-size: 8.5pt; page-break-inside: auto; }
th, td { border: 1px solid #bbb; padding: 3px 5px; vertical-align: top; }
th { background: #e8e8e8; }
nav#TOC { page-break-after: always; }
a { color: #0645ad; text-decoration: none; }
EOF
    HTML="${BUILD_DIR}/book.html"
    pandoc "${COMMON[@]}" --to=html5 --css="$CSS" --self-contained \
      -o "$HTML" "${SOURCES[@]}"
    if [ "$ENGINE" = "weasyprint" ]; then
      weasyprint "$HTML" "$OUT"
    else
      for b in google-chrome chromium chromium-browser; do have "$b" && { BROWSER="$b"; break; }; done
      "$BROWSER" --headless --disable-gpu --no-sandbox --no-pdf-header-footer \
        --print-to-pdf="$OUT" "file://${HTML}" 2>/dev/null
    fi
    ;;
  *) die "unknown engine: $ENGINE" ;;
esac

[ -s "$OUT" ] || die "PDF was not produced"
info "done: $OUT ($(du -h "$OUT" | cut -f1))"
