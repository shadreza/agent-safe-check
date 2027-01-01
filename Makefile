# Install or update agent-safe, here and on your other machines.
#   make install          this machine: get the new commits of this branch, then install
#   make install-remote   your other machines, over SSH: clone or update, then install the same branch
#   make install-all      both
# Your machines: one name for SSH on each line of ~/.config/agent-safe/hosts, or HOSTS="user@one user@two".
# DIR is the folder of the tool in the home folder of the other machine.
HOSTS  ?= $(shell cat "$$HOME/.config/agent-safe/hosts" 2>/dev/null)
DIR    ?= Work/agent-safe-check
REPO   ?= https://github.com/shadreza/agent-safe-check.git
BRANCH ?= $(or $(shell git branch --show-current),main)

.PHONY: help install install-remote install-all test
help:
	@sed -n 's/^#   //p' Makefile

install:
	git pull --ff-only
	./install.sh

# "git switch" and "git pull --ff-only" stop if the other machine has own changes. Nothing is overwritten.
install-remote:
	@[ -n "$(HOSTS)" ] || { echo 'STOP: no machines. Use HOSTS="user@host", or write ~/.config/agent-safe/hosts' >&2; exit 2; }
	@bad=""; for h in $(HOSTS); do echo "== $$h"; \
	  ssh -t -- "$$h" 'set -e; cd; [ -d "$(DIR)/.git" ] || git clone "$(REPO)" "$(DIR)"; cd "$(DIR)"; git fetch origin; git switch "$(BRANCH)"; git pull --ff-only; ./install.sh' || bad="$$bad $$h"; \
	done; [ -z "$$bad" ] || { echo "STOP: not installed on:$$bad" >&2; exit 1; }

install-all: install install-remote

test:
	./tests/run.sh
