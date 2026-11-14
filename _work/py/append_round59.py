#!/usr/bin/env python3
"""Append _work/doc_round59.md to the master 43499 log (idempotent)."""
import pathlib

TARGET = pathlib.Path("work/cve-2026-43499-revisit.md")
SRC = pathlib.Path("_work/doc_round59.md")
MARK = "## 59. 第 59 轮"

body = SRC.read_text(encoding="utf-8")
cur = TARGET.read_text(encoding="utf-8")
if MARK in cur:
    print("already appended")
else:
    TARGET.write_text(cur.rstrip("\n") + "\n" + body, encoding="utf-8", newline="")
    print("appended", len(body), "chars")
