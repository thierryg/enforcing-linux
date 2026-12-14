# examples/nftables — validate the reference rulesets without touching the host.
SHELL := /usr/bin/env bash
RULESETS := $(sort $(wildcard [0-9][0-9]-*/ruleset.nft))

.DEFAULT_GOAL := help
.PHONY: help check lint list

help: ## Show targets
	@grep -E '^[a-z-]+:.*## ' $(MAKEFILE_LIST) | awk 'BEGIN{FS=":.*## "}{printf "  %-8s %s\n",$$1,$$2}'

check: ## nft -c + real load + reload (+coexist) in an unprivileged user+net namespace
	@./validate.sh $(RULESETS)

lint: ## shellcheck validate.sh
	@shellcheck validate.sh && echo "shellcheck OK"

list: ## List rulesets
	@printf '%s\n' $(RULESETS)
