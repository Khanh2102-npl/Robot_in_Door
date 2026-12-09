/*
 * Door Node <-> Robot binary protocol (xem protocol.h)
 *
 * SPDX-License-Identifier: Apache-2.0
 */
#include "protocol.h"

#include <string.h>

/* -------------------------------------------------------------------------- */
/* Little Endian helpers                                                      */
/* -------------------------------------------------------------------------- */
uint16_t protocol_read_u16_le(const uint8_t *p)
{
    return (uint16_t)p[0] | ((uint16_t)p[1] << 8);
}

uint32_t protocol_read_u32_le(const uint8_t *p)
{
    return (uint32_t)p[0] |
           ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) |
           ((uint32_t)p[3] << 24);
}

void protocol_write_u16_le(uint8_t *p, uint16_t value)
{
    p[0] = (uint8_t)(value & 0xffU);
    p[1] = (uint8_t)((value >> 8) & 0xffU);
}

void protocol_write_u32_le(uint8_t *p, uint32_t value)
{
    p[0] = (uint8_t)(value & 0xffU);
    p[1] = (uint8_t)((value >> 8) & 0xffU);
    p[2] = (uint8_t)((value >> 16) & 0xffU);
    p[3] = (uint8_t)((value >> 24) & 0xffU);
}

/* -------------------------------------------------------------------------- */
/* Parse                                                                      */
/* -------------------------------------------------------------------------- */
door_error_t protocol_parse_command(const uint8_t *buf, uint16_t len,
                                    door_command_t *out)
{
    if (out == NULL) {
        return DOOR_ERR_INTERNAL;
    }
    memset(out, 0, sizeof(*out));

    if (buf == NULL || len != COMMAND_PACKET_LEN) {
        return DOOR_ERR_INVALID;
    }

    out->sequence   = protocol_read_u16_le(&buf[2]);
    out->robot_id   = protocol_read_u16_le(&buf[4]);
    out->door_id    = protocol_read_u16_le(&buf[6]);
    out->command_id = protocol_read_u32_le(&buf[8]);
    out->action     = (door_action_t)buf[13];

    if (buf[0] != DOOR_PROTOCOL_VERSION ||
        buf[1] != DOOR_MSG_COMMAND ||
        buf[12] != 1U) {
        return DOOR_ERR_INVALID;
    }
    return DOOR_ERR_NONE;
}

door_error_t protocol_parse_auth_response(const uint8_t *buf, uint16_t len,
                                          uint16_t *robot_id,
                                          uint32_t *session_id,
                                          const uint8_t **hmac)
{
    if (buf == NULL || robot_id == NULL || session_id == NULL || hmac == NULL) {
        return DOOR_ERR_INTERNAL;
    }
    if (len != AUTH_RESPONSE_LEN || buf[0] != DOOR_PROTOCOL_VERSION) {
        return DOOR_ERR_INVALID;
    }

    *robot_id   = protocol_read_u16_le(&buf[1]);
    *session_id = protocol_read_u32_le(&buf[3]);
    *hmac       = &buf[7];
    return DOOR_ERR_NONE;
}

/* -------------------------------------------------------------------------- */
/* Build                                                                      */
/* -------------------------------------------------------------------------- */
void protocol_build_info(uint8_t out[DOOR_INFO_LEN], uint16_t door_id,
                         uint8_t access_mode, uint8_t fw_major, uint8_t fw_minor)
{
    out[0] = DOOR_PROTOCOL_VERSION;
    protocol_write_u16_le(&out[1], door_id);
    out[3] = access_mode;
    out[4] = fw_major;
    out[5] = fw_minor;
    out[6] = 0U; /* reserved */
}

void protocol_build_challenge(uint8_t out[AUTH_CHALLENGE_LEN], uint16_t door_id,
                              uint32_t session_id,
                              const uint8_t nonce[DOOR_NONCE_LEN])
{
    out[0] = DOOR_PROTOCOL_VERSION;
    protocol_write_u16_le(&out[1], door_id);
    protocol_write_u32_le(&out[3], session_id);
    memcpy(&out[7], nonce, DOOR_NONCE_LEN);
}

void protocol_build_auth_input(uint8_t out[DOOR_AUTH_INPUT_LEN],
                               uint16_t robot_id, uint16_t door_id,
                               uint32_t session_id,
                               const uint8_t nonce[DOOR_NONCE_LEN])
{
    protocol_write_u16_le(&out[0], robot_id);
    protocol_write_u16_le(&out[2], door_id);
    memcpy(&out[4], nonce, DOOR_NONCE_LEN);
    protocol_write_u32_le(&out[4 + DOOR_NONCE_LEN], session_id);
}

void protocol_build_response(uint8_t out[RESPONSE_PACKET_LEN], uint16_t sequence,
                             uint8_t msg_type, uint32_t command_id,
                             uint8_t status, uint8_t error_code)
{
    out[0] = DOOR_PROTOCOL_VERSION;
    out[1] = msg_type;
    protocol_write_u16_le(&out[2], sequence);
    protocol_write_u32_le(&out[4], command_id);
    out[8] = status;
    out[9] = error_code;
}

void protocol_build_status(uint8_t out[DOOR_STATUS_LEN], uint16_t door_id,
                           uint8_t state, uint8_t fault_code,
                           uint32_t active_command_id)
{
    out[0] = DOOR_PROTOCOL_VERSION;
    protocol_write_u16_le(&out[1], door_id);
    out[3] = state;
    out[4] = fault_code;
    protocol_write_u32_le(&out[5], active_command_id);
}