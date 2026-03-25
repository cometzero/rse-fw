Introduction
============

This document is a reference for the _SFCP_ protocol, and associated API
and library. This protocol is designed as a lightweight wrapper around other
application protocols adding routing and optional encryption. It is link-layer
agnostic, though some standard link protocols are detailed in this document.

The SFCP protocol implements OSI layer 3 (Network), and some parts of layer 4
(Transport). The SFCP protocol must be carried over a Link protocol which
implements OSI layers 1 and 2 (Physical and Data link). It provides Transport
Layer Security via the concept of Trusted Subnets, and a cryptography protocol
extension where required.
