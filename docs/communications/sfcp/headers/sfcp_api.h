#ifndef __SFCP_API_H__
#define __SFCP_API_H__

#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>

#include "sfcp_routing.h"
#include "sfcp_error.h"
#include "sfcp_cryptography.h"

#ifdef __cplusplus
extern "C" {
#endif

struct sfcp_msg_metadata_t {
    sfcp_node_id_t sender;
    uint16_t client_id;
    uint8_t message_id;
    bool cryptography_used;
    struct sfcp_cryptography_config_t cryptography_config;
};

struct sfcp_reply_metadata_t {
    sfcp_node_id_t receiver;
    uint16_t application_id;
    uint8_t message_id;
};

typedef uint32_t sfcp_buffer_handle_t;

typedef enum sfcp_error_t (*sfcp_handler_func_t)(sfcp_buffer_handle_t buffer_handle);

enum sfcp_error_t sfcp_init(void);

enum sfcp_error_t sfcp_uninit(void);

enum sfcp_error_t sfcp_send_msg(struct sfcp_msg_t *msg,
                                enum sfcp_routing_priority priority,
                                size_t msg_size,
                                size_t payload_size);

enum sfcp_error_t sfcp_send_reply(struct sfcp_reply_t *reply,
                                  size_t reply_size,
                                  size_t payload_size);

bool sfcp_poll_msg(sfcp_node_id_t sender);
bool sfcp_poll_any_msg(sfcp_node_id_t *sender);

enum sfcp_error_t sfcp_receive_msg(uint8_t *buf,
                                   size_t buf_size,
                                   sfcp_node_id_t sender,
                                   uint16_t application_id,
                                   uint16_t *client_id,
                                   uint8_t **payload, size_t *payload_len,
                                   struct sfcp_msg_metadata_t *metadata);

enum sfcp_error_t sfcp_receive_reply(uint8_t *buf,
                                     size_t buf_size,
                                     uint8_t **payload, size_t *payload_len,
                                     struct sfcp_reply_metadata_t *metadata);


enum sfcp_error_t sfcp_init_msg(uint8_t *buf, size_t buf_size,
                                sfcp_node_id_t receiver,
                                uint16_t application_id,
                                uint16_t client_id,
                                bool needs_reply,
                                bool manually_specify_trusted_subnet, uint8_t trusted_subnet_id,
                                uint8_t **payload,
                                size_t *payload_len,
                                struct sfcp_msg_t **msg, size_t *msg_size,
                                struct sfcp_reply_metadata_t *metadata);

enum sfcp_error_t sfcp_init_reply(uint8_t *buf, size_t buf_size,
                                  struct sfcp_msg_metadata_t metadata,
                                  uint8_t **payload, size_t *payload_size,
                                  struct sfcp_reply_t **reply, size_t *reply_size);

enum sfcp_error_t sfcp_get_msg_handler(uint16_t client_id, sfcp_handler_func_t *handler);

enum sfcp_error_t sfcp_pop_msg_from_buffer(sfcp_buffer_handle_t buffer_handle,
                                           sfcp_node_id_t *sender,
                                           uint16_t *client_id,
                                           bool *needs_reply,
                                           const uint8_t *payload,
                                           size_t payload_len,
                                           size_t *payload_size,
                                           struct sfcp_msg_metadata_t *metadata);

enum sfcp_error_t sfcp_get_reply_handler(uint16_t client_id, sfcp_handler_func_t *handler);

enum sfcp_error_t sfcp_pop_reply_from_buffer(sfcp_buffer_handle_t buffer_handle,
                                             const uint8_t *payload,
                                             size_t payload_len,
                                             size_t *payload_size,
                                             struct sfcp_msg_metadata_t *metadata);

#ifdef __cplusplus
}
#endif

#endif /* __SFCP_API_H__ */
