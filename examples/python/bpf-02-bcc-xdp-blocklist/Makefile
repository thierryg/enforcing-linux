.PHONY: check
check:
	python3 -m py_compile bcc_xdp_blocklist.py
	mypy --strict bcc_xdp_blocklist.py
	python3 -c 'import sys; sys.path.insert(0, "."); import bcc_xdp_blocklist as m; k = m.make_key("192.0.2.0/24"); assert k.prefixlen == 24; print("make_key OK")'
