"""Sinks: the dangerous calls that untrusted input may reach.

Every finder in this package returns `list[SinkInfo]` and never decides
whether a vulnerability is real. It only says where the dangerous call is.
"""
