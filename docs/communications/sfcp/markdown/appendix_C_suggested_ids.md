Appendix C: Suggested IDs
=========================

It is valid to assign any Node ID to any Node, however it can be useful to have
a structured scheme, in order to have more easily reusable SFCP implementation
code.

Recommended ID ordering
---------------------

Starting from 0, the following system components should be assigned IDs in the
following order:

1. RSEs
2. SCPs
3. MCPs
4. AP PASes
5. LCPs
6. SoC-Specific Nodes
7. Platform-Specific Nodes

Example
-------

In a system with:

* 2 RSEs
* 1 SCP
* 1 MCP
* 2 AP PASes
* 4 LCPs
* A BMC

The Node IDs would be allocated as follows:

| ID | System component |
|----|------------------|
| 0  | RSE 0            |
| 1  | RSE 1            |
| 2  | SCP              |
| 3  | MCP              |
| 4  | AP S PAS         |
| 5  | AP NS PAS        |
| 6  | LCP 0            |
| 7  | LCP 1            |
| 8  | LCP 2            |
| 9  | LCP 3            |
| 10 | BMC              |
