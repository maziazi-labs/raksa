---
description: Four kinds of leak, and packages that do not exist.
---

# What Raksa looks for

The gate can prove four kinds of problem. Each has sample apps you can run in the demo.

## Reading someone else's record

An app returns a record by its number and forgets to check the owner. Its technical name is IDOR.

Example: Tenant A opens `/invoices/2` and sees Tenant B's invoice.

## SQL injection

Text from a search box becomes part of a database command. An attacker can then read other tables.

## Command injection

Text from a visitor becomes part of a system command. An attacker can then run their own.

## Path traversal

An app opens a file by a name the visitor chose. A name with `..` in it can reach files outside the folder.

## Packages that do not exist

AI tools sometimes invent package names. An attacker can publish a harmful package under that name. `raksa check` and the editor tools look up each package on PyPI.

In a 2025 study of 576,000 code samples, at least 5.2% of the packages suggested by commercial models did not exist.

* [Read the study](https://arxiv.org/abs/2406.10279)

## Related pages

* [Try the demo](../start/try-the-demo.md)
* [What Raksa cannot tell you](limits.md)
