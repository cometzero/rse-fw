/*
 * SPDX-FileCopyrightText: Copyright The TrustedFirmware-M Contributors
 *
 * SPDX-License-Identifier: BSD-3-Clause
 *
 */

#ifndef __SFCP_LINK_DEFS_H__
#define __SFCP_LINK_DEFS_H__

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/**
 * \typedef sfcp_node_id_t
 * \brief Represents the unique identifier for a node.
 *
 * A node ID is an 8-bit unsigned integer used to identify a node
 * in a network or system.
 */
/* docs_anchor:sfcp_node_id_decl:start */
typedef uint8_t sfcp_node_id_t;
/* docs_anchor:sfcp_node_id_decl:end */

/**
 * \typedef sfcp_link_id_t
 * \brief Represents the unique identifier for a communication link.
 *
 * A link ID is an 8-bit unsigned integer used to identify a communication
 * link between nodes.
 */
/* docs_anchor:sfcp_link_id_decl:start */
typedef uint8_t sfcp_link_id_t;
/* docs_anchor:sfcp_link_id_decl:end */

#ifdef __cplusplus
}
#endif

#endif /* __SFCP_LINK_DEFS_H__ */
