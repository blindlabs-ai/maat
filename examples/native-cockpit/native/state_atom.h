/* Generated deterministically by maat_native_gen.py from Maat-IR v1. Do not hand-edit. */
#ifndef MAAT_STATE_ATOM_H
#define MAAT_STATE_ATOM_H

#include <stddef.h>
#include <stdint.h>

#define MAAT_TUN_DISCLOSURE_PENDING 0u
#define MAAT_TUN_DISCONNECTED       1u
#define MAAT_TUN_CONNECTING         2u
#define MAAT_TUN_PROTECTED          3u

#define MAAT_ERR_OK                     0u
#define MAAT_ERR_DISCLOSURE_REQUIRED    1u
#define MAAT_ERR_ILLEGAL_OP_OR_STATE    2u
#define MAAT_ERR_BAD_MAC_OR_REPLAY      3u

#define MAAT_FLAG_DISCLOSURE_ACCEPTED   1u
#define MAAT_FLAG_KILLSWITCH_ARMED      2u
#define MAAT_FLAG_TUN_FD_LIVE           4u

#define MAAT_OP_ACCEPT_DISCLOSURE       1u
#define MAAT_OP_CONNECT                 2u
#define MAAT_OP_DISCONNECT              3u
#define MAAT_OP_SET_ROUTE               4u

#define MAAT_SSM_OMEGA_RAD_S            12.000000f
#define MAAT_ATOM_CHECK_START           4u
#define MAAT_ATOM_CHECK_END             60u

typedef struct {
    _Alignas(64) uint32_t seq;
    uint8_t tun_state;
    uint8_t err_code;
    uint8_t flags;
    uint8_t hops;
    uint32_t last_action_seq;
    uint16_t disclosure_ver;
    uint16_t route_id;
    uint64_t rx_bytes;
    uint64_t tx_bytes;
    float ssm[4];
    uint32_t rtt_us;
    uint32_t uptime_s;
    uint32_t frame_tick;
    uint32_t check;
} StateAtom64;

typedef struct {
    _Alignas(16) uint32_t action_seq;
    uint8_t op;
    uint8_t arg0;
    uint16_t arg1;
    uint32_t cap_tag32;
    uint32_t reserved;
} ActionSlot16;

_Static_assert(sizeof(StateAtom64) == 64, "StateAtom64 size must be 64 bytes");
_Static_assert(_Alignof(StateAtom64) == 64, "StateAtom64 align must be 64 bytes");
_Static_assert(sizeof(ActionSlot16) == 16, "ActionSlot16 size must be 16 bytes");
_Static_assert(_Alignof(ActionSlot16) == 16, "ActionSlot16 align must be 16 bytes");
_Static_assert(sizeof(((StateAtom64 *)0)->ssm) == 16, "StateAtom64.ssm must be 16 bytes");

_Static_assert(offsetof(StateAtom64, seq) == 0, "StateAtom64.seq offset must be 0");
_Static_assert(offsetof(StateAtom64, tun_state) == 4, "StateAtom64.tun_state offset must be 4");
_Static_assert(offsetof(StateAtom64, err_code) == 5, "StateAtom64.err_code offset must be 5");
_Static_assert(offsetof(StateAtom64, flags) == 6, "StateAtom64.flags offset must be 6");
_Static_assert(offsetof(StateAtom64, hops) == 7, "StateAtom64.hops offset must be 7");
_Static_assert(offsetof(StateAtom64, last_action_seq) == 8, "StateAtom64.last_action_seq offset must be 8");
_Static_assert(offsetof(StateAtom64, disclosure_ver) == 12, "StateAtom64.disclosure_ver offset must be 12");
_Static_assert(offsetof(StateAtom64, route_id) == 14, "StateAtom64.route_id offset must be 14");
_Static_assert(offsetof(StateAtom64, rx_bytes) == 16, "StateAtom64.rx_bytes offset must be 16");
_Static_assert(offsetof(StateAtom64, tx_bytes) == 24, "StateAtom64.tx_bytes offset must be 24");
_Static_assert(offsetof(StateAtom64, ssm) == 32, "StateAtom64.ssm offset must be 32");
_Static_assert(offsetof(StateAtom64, rtt_us) == 48, "StateAtom64.rtt_us offset must be 48");
_Static_assert(offsetof(StateAtom64, uptime_s) == 52, "StateAtom64.uptime_s offset must be 52");
_Static_assert(offsetof(StateAtom64, frame_tick) == 56, "StateAtom64.frame_tick offset must be 56");
_Static_assert(offsetof(StateAtom64, check) == 60, "StateAtom64.check offset must be 60");

_Static_assert(offsetof(ActionSlot16, action_seq) == 0, "ActionSlot16.action_seq offset must be 0");
_Static_assert(offsetof(ActionSlot16, op) == 4, "ActionSlot16.op offset must be 4");
_Static_assert(offsetof(ActionSlot16, arg0) == 5, "ActionSlot16.arg0 offset must be 5");
_Static_assert(offsetof(ActionSlot16, arg1) == 6, "ActionSlot16.arg1 offset must be 6");
_Static_assert(offsetof(ActionSlot16, cap_tag32) == 8, "ActionSlot16.cap_tag32 offset must be 8");
_Static_assert(offsetof(ActionSlot16, reserved) == 12, "ActionSlot16.reserved offset must be 12");

static inline uint32_t maat_atom_fnv1a32(const StateAtom64 *atom) {
    const uint8_t *p = (const uint8_t *)atom;
    uint32_t h = 0x811c9dc5u;
    for (size_t i = MAAT_ATOM_CHECK_START; i < MAAT_ATOM_CHECK_END; ++i) {
        h = (h ^ (uint32_t)p[i]) * 0x01000193u;
    }
    return h;
}

#endif /* MAAT_STATE_ATOM_H */
