# SPDX-License-Identifier: MIT
PYTHON = python3
RM = rm

# For buildroot, override $DESTDIR if using something else
BR_HOME ?= $(HOME)/devel/buildroot
DESTDIR ?= $(BR_HOME)/output/target
# Address of the collector, taken from its certificate if not set
COLLECTOR ?=
# Clear this if changes are not allowed on the hosts
CHANGES ?= 1
# Set this if registers can be written on the hosts
WRITES ?=

# Where the Python module of tbtools is if it is not installed. The collector shows registers of
# the saved states with it, everything else works without.
TBTOOLS ?= $(HOME)/devel/tbtools/target/release

# Program that is run when a test has ended or a kernel crashed, see README.md
NOTIFY ?=

run:
	@PYTHONPATH="$(TBTOOLS)$(if $(PYTHONPATH),:$(PYTHONPATH))" $(PYTHON) -B -m vasama collector run \
		$(if $(NOTIFY),--notify "$(NOTIFY)")

# Saved states to show, and the page that is created of them
STATE ?=
PAGE ?= view.html

view:
	@test -n "$(STATE)" || { echo "Usage: make view STATE=state.json" 1>&2; exit 1; }
	@PYTHONPATH="$(TBTOOLS)$(if $(PYTHONPATH),:$(PYTHONPATH))" $(PYTHON) -B -m vasama view $(STATE) -o "$(PAGE)"
	@echo "Created $(PAGE)"
	@$(PYTHON) -m webbrowser "file://$(abspath $(PAGE))" > /dev/null

reset:
	@$(PYTHON) -B -m vasama collector reset

trust:
	@$(PYTHON) -B -m vasama collector trust

untrust:
	@$(PYTHON) -B -m vasama collector untrust

install:
	@test -d "$(DESTDIR)/etc/init.d" || \
		{ echo "Error: no $(DESTDIR)/etc/init.d, set DESTDIR" 1>&2; exit 1; }
	$(PYTHON) -B -m vasama collector install $(if $(COLLECTOR),--url "$(COLLECTOR)") \
		$(if $(CHANGES),--allow-changes) $(if $(WRITES),--allow-register-writes) \
		"$(DESTDIR)"

uninstall:
	$(RM) -rf "$(DESTDIR)/usr/share/vasama" "$(DESTDIR)/etc/vasama"
	$(RM) -f "$(DESTDIR)/etc/default/vasama" "$(DESTDIR)/etc/init.d/S70vasama"

test:
	$(PYTHON) -B -m unittest discover -s tests -t .

.PHONY: run view reset trust untrust install uninstall test
