
.PHONY: install build test clean package

PYTHON = ../.venv/bin/python
PYB = ../.venv/bin/pyb

install:
	$(PYTHON) -m pip install -r ../requirements.txt
	$(PYTHON) -m pip install pybuilder pytest

build:
	$(PYB) compile_sources

test:
	$(PYTHON) -m pytest tests/ -v

clean:
	rm -rf target .pytest_cache

package:
	$(PYTHON) -I -m build --outdir dist

