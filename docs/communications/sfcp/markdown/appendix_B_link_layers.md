Appendix B: SFCP link layers
============================

Any underlying link layer can be used with SFCP, provided it can transfer at
least an SFCP header and any other data in a single frame. The following link
layers are provided as a suggestion to increase interoperability across common
physical links.

``sfcp_link_mhu``
-----------------

This MHU link layer requires a minimum of 2 channels. 4 channels is the minimum
recommended in order to minimize link overhead.

``` {.C}
!include`snippetStart="/* docs_anchor:sfcp_link_mhu_frame_decl:start */", snippetEnd="/* docs_anchor:sfcp_link_mhu_frame_decl:end */"` ../headers/link_layers/sfcp_link_mhu.h
```

The link payload is written into the first N-1 registers, and subsequently the
last register is written with a combination of the remaining length in the link
transmit and a CRC16 which covers the payload transmitted in this frame. The
last register MUST be written once with the already-combined value.

The CRC16 covers the payload only. The CRC16 MUST be validated.

The link trust type varies depending on SoC topology. On a single-chip SoC it is
likely to be in the ``SFCP_TRUSTED_SUBNET_TRUSTED_LINKS`` category.

``sfcp_link_mhu_shared_mem``
----------------------------

This MHU link layer requires a minimum of 1 channels. It requires a pre-agreed
memory buffer which is accessible to both Nodes.

Unless access control to the shared memory buffer is carefully controlled, this
Link is likely to be in the ``SFCP_TRUSTED_SUBNET_UNTRUSTED_LINKS`` category.

``` {.C}
!include`snippetStart="/* docs_anchor:sfcp_link_mhu_shared_mem_buffer_decl:start */", snippetEnd="/* docs_anchor:sfcp_link_mhu_shared_mem_frame_decl:end */"` ../headers/link_layers/sfcp_link_mhu_shared_mem.h
```

The link payload is written into the shared memory buffer, preceded by a CRC32.
The offset into the shared memory buffer and the size of the shared memory
buffer are combined and written into the last MHU channel.

The CRC32 covers the payload only. The CRC32 MUST be validated after the message
is copied from the shared buffer into Node memory.

``sfcp_link_i3c``
-----------------

The I3C link layer requires I3C subordinates to be able to trigger interrupts on
the Initiator.

The `reserved0` field MUST be `0x1`

``` {.C}
!include`snippetStart="/* docs_anchor:sfcp_link_i3c_frame_decl:start */", snippetEnd="/* docs_anchor:sfcp_link_i3c_frame_decl:end */"` ../headers/link_layers/sfcp_link_i3c.h
```

The CRC covers the payload only. The CRC8 MUST be validated.
