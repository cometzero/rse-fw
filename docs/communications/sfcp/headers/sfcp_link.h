#ifndef __SFCP_LINK_H__
#define __SFCP_LINK_H__

#include <stdint.h>
#include <stddef.h>
#include "sfcp_error.h"
#include "sfcp_routing.h"

#ifdef __cplusplus
extern "C" {
#endif

struct sfcp_link_driver_t {
    bool (*poll)(void *ctx);

    bool (*send)(void *ctx,
                 sfcp_node_id_t node,
                 uint8_t *packet,
                 size_t *packet_size);

    bool (*receive)(void *ctx,
                    uint8_t *packet,
                    size_t packet_len,
                    sfcp_node_id_t *node,
                    size_t *packet_size);
};

extern struct sfcp_link_driver_t link_drivers[];

struct sfcp_link_t {
    struct sfcp_link_driver *driver;
    void *ctx;
};

extern struct sfcp_link_t links[];

bool sfcp_link_poll_for_msg(uint32_t link_id);

bool sfcp_link_send_packet(uint32_t link_id,
                           sfcp_node_id_t node, uint8_t *packet,
                           size_t *packet_size);

bool sfcp_link_receive_packet(uint32_t link_id,
                              uint8_t *packet, size_t packet_len,
                              sfcp_node_id_t *node,
                              size_t *packet_size);

#ifdef __cplusplus
}
#endif

#endif /* __SFCP_LINK_H__ */
