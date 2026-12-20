.PHONY: help bootstrap-rattle

help:
	@echo "Run make bootstrap-rattle to build and enable Rattle on Apple silicon."

bootstrap-rattle:
	python3 scripts/bootstrap-rattle.py
