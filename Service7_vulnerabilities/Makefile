.PHONY: install build test clean

install:
	pyb install_dependencies

build:
	pyb

test:
	python -m pytest -v

clean:
	python -c "import shutil; shutil.rmtree('target', ignore_errors=True); shutil.rmtree('__pycache__', ignore_errors=True)"