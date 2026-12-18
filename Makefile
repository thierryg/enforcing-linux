# Makefile — Linux Kernel Security & System Hardening
# Run `make help` for the list of targets.

SHELL        := /usr/bin/env bash
ROOT         := $(abspath $(dir $(lastword $(MAKEFILE_LIST))))
BUILD        := $(ROOT)/build
ENGINE       ?= auto
PDF_SCRIPT   := $(ROOT)/scripts/build-pdf.sh
DOCTOOLS     := python3 $(ROOT)/tools/doctools.py
TITLE        := Linux Kernel Security & System Hardening

BOOK_PDF     := $(BUILD)/linux-kernel-security-bible.pdf
BOOK_HTML    := $(BUILD)/linux-kernel-security-bible.html
FW_PROMPT    := $(ROOT)/prompts/PROMPT_linux_firewall_bible.md
MASTER       := $(ROOT)/prompts/MASTER_PROMPT_linux_kernel_security.md

SH_SCRIPTS    = $(shell find $(ROOT)/scripts $(ROOT)/labs $(ROOT)/tests $(ROOT)/examples -type f -name '*.sh' 2>/dev/null) \
                $(wildcard $(ROOT)/scripts/audit/lks-audit $(ROOT)/scripts/sanity/lks-sanity)
BOOK_ORDER    = $(shell $(DOCTOOLS) order)

.DEFAULT_GOAL := help
.PHONY: help docs summary glossary bibliography index linkcheck pdf pdf-all html prompts-pdf \
        lint examples audit sanity test deps clean

help: ## Show this help
	@grep -E '^[a-zA-Z_-]+:.*?## ' $(MAKEFILE_LIST) | \
	  awk 'BEGIN{FS=":.*?## "}{printf "  \033[36m%-14s\033[0m %s\n", $$1, $$2}'
	@echo "  Variables: ENGINE=auto|xelatex|lualatex|pdflatex|weasyprint|chrome"

docs: glossary bibliography index summary linkcheck ## Regenerate glossary, bibliography, index, SUMMARY and check links

summary: ## Regenerate SUMMARY.md (table of contents)
	@$(DOCTOOLS) summary

glossary: ## Merge glossary fragments into docs/27-glossary/README.md
	@$(DOCTOOLS) glossary

bibliography: ## Merge bibliography fragments into docs/28-bibliography/README.md
	@$(DOCTOOLS) bibliography

index: ## Generate the technical index docs/29-index/README.md
	@$(DOCTOOLS) index

linkcheck: ## Check every relative Markdown link and anchor
	@$(DOCTOOLS) linkcheck

pdf: glossary bibliography index ## Build the whole book as PDF (build/linux-kernel-security-bible.pdf)
	@$(PDF_SCRIPT) -e $(ENGINE) -t "$(TITLE)" -o $(BOOK_PDF) $(ROOT)/docs/00-front-matter.md $(BOOK_ORDER)

pdf-all: ## Build ONE PDF from every Markdown file (book + appendices; build/enforcing-linux-complete.pdf)
	@python3 $(ROOT)/scripts/md2pdf.py -e $(ENGINE)

html: glossary bibliography index ## Build the whole book as a single HTML file
	@mkdir -p $(BUILD)
	@pandoc --standalone --self-contained --toc --toc-depth=3 --number-sections \
	   --metadata=title:"$(TITLE)" --resource-path=$(ROOT):$(ROOT)/docs:$(ROOT)/diagrams \
	   -o $(BOOK_HTML) $(ROOT)/docs/00-front-matter.md $(BOOK_ORDER) && echo "==> done: $(BOOK_HTML)"

prompts-pdf: ## Render the two specification prompts to PDF
	@$(PDF_SCRIPT) -e $(ENGINE) -t "Master prompt — Linux Kernel Security" -o $(BUILD)/MASTER_PROMPT.pdf $(MASTER)
	@$(PDF_SCRIPT) -e $(ENGINE) -t "Prompt — Linux Firewall Bible" -o $(BUILD)/PROMPT_linux_firewall_bible.pdf $(FW_PROMPT)

lint: ## shellcheck every shell script; py_compile every Python file
	@command -v shellcheck >/dev/null || { echo "error: shellcheck not installed"; exit 1; }
	@shellcheck -x -S warning $(SH_SCRIPTS) && echo "==> shellcheck OK ($(words $(SH_SCRIPTS)) files)"
	@find $(ROOT) -name '*.py' -not -path '*/.git/*' -print0 | xargs -0 -r python3 -m py_compile && echo "==> py_compile OK"

examples: ## Build all examples that have a Makefile (kernel modules need headers; nothing is loaded)
	@set -e; for mk in $$(find $(ROOT)/examples -mindepth 2 -maxdepth 3 -name Makefile | sort); do \
	   d=$$(dirname $$mk); echo "==> $${d#$(ROOT)/}"; $(MAKE) -s -C $$d || echo "    FAILED: $${d#$(ROOT)/}"; done

audit: ## Run the read-only security audit (unprivileged is fine; more checks as root)
	@$(ROOT)/scripts/audit/lks-audit

sanity: ## Run the read-only sanity checks
	@$(ROOT)/scripts/sanity/lks-sanity all

test: ## Run unit tests (audit toolkit, sanity harness)
	@if [ -d $(ROOT)/tests ]; then \
	   for t in $$(find $(ROOT)/tests -maxdepth 2 -name 'run*.sh' -o -maxdepth 2 -name 'test_*.sh' | sort); do echo "==> $$t"; bash $$t; done; \
	   if ls $(ROOT)/tests/audit*/test_*.py >/dev/null 2>&1; then python3 -m unittest discover -s $(ROOT)/tests -p 'test_*.py'; fi; \
	 fi

deps: ## Report which build tools are installed
	@for t in pandoc xelatex lualatex pdflatex weasyprint google-chrome chromium shellcheck clang llc bpftool gcc rustc cargo go; do \
	   printf '  %-14s ' $$t; command -v $$t >/dev/null && echo ok || echo missing; done

clean: ## Remove build outputs
	rm -rf $(BUILD)
