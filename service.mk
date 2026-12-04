PYTHON ?= ../.venv/bin/python
PYB ?= $(dir $(PYTHON))pyb

.PHONY: install build test clean package

install:
	$(PYTHON) -m pip install -r ../requirements-dev.txt

build:
	$(PYB) build_service

test:
	"$(PYTHON)" -m pytest -c ../pytest.ini tests

clean:
	rm -rf target .pytest_cache

package:
	$(PYB) package_service
