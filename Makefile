.PHONY: help bootstrap-rattle

help:
	@echo "Run make bootstrap-rattle to build and enable Rattle on Apple silicon."

bootstrap-rattle:
	/usr/bin/python3 -E -s -B scripts/bootstrap-rattle.py
