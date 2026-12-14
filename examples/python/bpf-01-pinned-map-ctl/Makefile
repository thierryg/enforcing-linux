.PHONY: check
check:
	python3 -m py_compile bpfmapctl.py test_bpfmapctl.py
	python3 test_bpfmapctl.py -v
	mypy --strict bpfmapctl.py
