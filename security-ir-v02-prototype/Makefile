PYTHON ?= .venv/bin/python
PYTHON_VERSION ?= 3.14.2
export PYTHONPATH := $(CURDIR)/src$(if $(PYTHONPATH),:$(PYTHONPATH))

.PHONY: setup test verify-freeze verify-c5 verify-c6 run-pilots build-pilots build-c6

test:
	$(PYTHON) -m unittest discover -s tests -v

setup:
	@test -x "$(PYTHON)" || uv venv --python "$(PYTHON_VERSION)" .venv
	uv pip install --python "$(PYTHON)" -r requirements.txt

verify-freeze:
	$(PYTHON) -m scripts.verify_freeze

verify-c5:
	$(PYTHON) -m scripts.verify_c5

verify-c6:
	$(PYTHON) -m scripts.verify_c6

run-pilots:
	$(PYTHON) -m scripts.run_pilots

build-pilots:
	$(PYTHON) -m scripts.build_pilots

build-c6:
	$(PYTHON) -m scripts.build_c6
