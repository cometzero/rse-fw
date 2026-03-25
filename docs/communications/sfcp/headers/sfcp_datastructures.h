#ifndef __SFCP_DATASTRUCTURES_H__
#define __SFCP_DATASTRUCTURES_H__

#include <stdint.h>
#include <stddef.h>

#include "sfcp_cryptography.h"

#define __PACKED_STRUCT struct __attribute__((packed))
#define __PACKED_UNION union __attribute__((packed))

#define SFCP_PROTOCOL_VERSION 2

#ifdef __cplusplus
extern "C" {
#endif

enum sfcp_packet_type_t {
    SFCP_PACKET_TYPE_MSG_NEEDS_REPLY      = 0b00,
    SFCP_PACKET_TYPE_MSG_NO_REPLY         = 0b01,
    SFCP_PACKET_TYPE_REPLY                = 0b10,
    SFCP_PACKET_TYPE_PROTOCOL_ERROR_REPLY = 0b11,
};

__PACKED_STRUCT sfcp_header_t {
    __PACKED_UNION {
        /* C doesn't specify the ordering of bitfields in the spec, so it must
         * be done manually. In this case, the first element in the struct is
         * the highest bits, with the last being the lowest bits.
         */
        __PACKED_STRUCT {
            unsigned int packet_type       : 2;
            unsigned int uses_cryptography : 1;
            unsigned int uses_id_extension : 1;
            unsigned int reserved          : 1;
            unsigned int protocol_version  : 3;
        };
        uint8_t raw;
    } metadata;

    uint8_t sender_id;
    uint8_t receiver_id;
    uint8_t message_id;
};

__PACKED_STRUCT sfcp_id_extension_payload {
    __PACKED_UNION {
        __PACKED_STRUCT {
            uint16_t client_id;
            uint16_t application_id;
            uint8_t payload[1];
        } id_extension_used;
        __PACKED_STRUCT {
            uint8_t payload[1];
        } id_extension_not_used;
    };
};

__PACKED_STRUCT sfcp_packet_t {
    struct sfcp_header_t header;
    __PACKED_UNION {
        __PACKED_STRUCT {
            struct sfcp_cryptography_metadata_t cryptography_metadata;
            struct sfcp_id_extension_payload id_extension_payload;
        } cryptography_used;
        __PACKED_STRUCT {
            struct sfcp_id_extension_payload id_extension_payload;
        } cryptography_not_used;
        __PACKED_STRUCT {
            uint16_t client_id;
            uint16_t protocol_error;
        } error_reply;
    };
};

typedef struct sfcp_packet_t sfcp_msg_t;
typedef struct sfcp_packet_t sfcp_reply_t;

#ifdef __cplusplus
}
#endif

#endif /* __SFCP_DATASTRUCTURES_H__ */
