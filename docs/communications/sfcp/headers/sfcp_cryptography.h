#ifndef __SFCP_CRYPTOGRAPHY_H__
#define __SFCP_CRYPTOGRAPHY_H__

#include <stdint.h>
#include <stddef.h>

#include "sfcp_routing.h"

#define __PACKED_STRUCT struct __attribute__((packed))
#define __PACKED_UNION union __attribute__((packed))

#define BITFIELD_SIZE UINT8_MAX

#ifdef __cplusplus
extern "C" {
#endif

enum sfcp_cryptography_mode_t {
    SFCP_CRYPTOGRAPHY_MODE_NONE       = 0,
    SFCP_CRYPTOGRAPHY_MODE_AES256_CCM = 1,
    SFCP_CRYPTOGRAPHY_MODE_SM4_CCM    = 2,

    _SFCP_CRYPTOGRAPHY_AES256_MODE_PAD = UINT8_MAX,
};

__PACKED_STRUCT sfcp_cryptography_config_t {
    uint16_t seq_num;
    enum sfcp_cryptography_mode_t mode;
    uint8_t trusted_subnet_id;
};

__PACKED_STRUCT sfcp_cryptography_none_metadata_t {
};

__PACKED_STRUCT sfcp_cryptography_ccm_metadata_t {
    uint8_t tag[16];
};

__PACKED_STRUCT sfcp_cryptography_metadata_t {
    sfcp_cryptography_config_t config;
    __PACKED_UNION {
        sfcp_cryptography_none_metadata_t none;
        sfcp_cryptography_ccm_metadata_t ccm;
    };
};

enum sfcp_trusted_subnet_type_t {
    SFCP_TRUSTED_SUBNET_TRUSTED_LINKS,
    SFCP_TRUSTED_SUBNET_INITIALLY_UNTRUSTED_LINKS,
    SFCP_TRUSTED_SUBNET_UNTRUSTED_LINKS,
};

struct sfcp_trusted_subnet_config_t {
    uint8_t id;
    enum sfcp_trusted_subnet_type_t type;
    uint32_t key_id;
    enum sfcp_cryptography_mode_t mode;
    uint8_t node_amount;
    struct {
        sfcp_node_id_t id;
        uint16_t send_seq_num;
        uint16_t recv_seq_num;
        uint8_t bitfield_start_index;
        uint8_t inflight_bitfield[(BITFIELD_SIZE + 7) / 8];
    } nodes[];
};

extern struct   sfcp_trusted_subnet_t trusted_subnets[];
extern uint32_t trusted_subnet_amount;

enum sfcp_handshake_msg_type_t {
    /* Session key generation */
    SFCP_HANDSHAKE_PAYLOAD_CLIENT_SESSION_KEY_REQUEST_MSG = 0x1010,
    SFCP_HANDSHAKE_PAYLOAD_SERVER_SESSION_KEY_GET_IV_MSG = 0x1020,
    SFCP_HANDSHAKE_PAYLOAD_SERVER_SESSION_KEY_SEND_IVS_MSG = 0x1030,
    /* Re-keying */
    SFCP_HANDSHAKE_PAYLOAD_CLIENT_RE_KEY_REQUEST_MSG = 0x2010,
    SFCP_HANDSHAKE_PAYLOAD_SERVER_RE_KEY_SEND_IVS_MSG = 0x2030,
    /* Mutual authentication */
    SFCP_HANDSHAKE_PAYLOAD_CLIENT_AUTH_MSG = 0x3010,
    SFCP_HANDSHAKE_PAYLOAD_TYPE_PAD = UINT16_MAX
};

__PACKED_STRUCT sfcp_handshake_msg_header_t {
    enum sfcp_handshake_msg_type_t type;
    uint8_t trusted_subnet_id;
};

__PACKED_STRUCT sfcp_handshake_request_msg_payload_t {
    struct sfcp_handshake_msg_header_t header;
    /* Pad to 4 byte alignment */
    uint8_t __reserved[1];
};

__PACKED_STRUCT sfcp_handshake_get_iv_msg_payload_t {
    struct sfcp_handshake_msg_header_t header;
    /* Pad to 4 byte alignment */
    uint8_t __reserved[1];
};

__PACKED_STRUCT sfcp_handshake_get_iv_reply_payload_t {
    uint8_t iv[32];
};

__PACKED_STRUCT sfcp_handshake_send_ivs_msg_payload_t {
    struct sfcp_handshake_msg_header_t header;
    uint8_t iv_amount;
    uint8_t ivs[][32];
};

__PACKED_STRUCT sfcp_handshake_auth_msg_payload_t {
    struct sfcp_handshake_msg_header_t header;
    /* Pad to 4 byte alignment */
    uint8_t __reserved[1];
};

#ifdef __cplusplus
}
#endif

#endif /* __SFCP_CRYPTOGRAPHY_H__ */
