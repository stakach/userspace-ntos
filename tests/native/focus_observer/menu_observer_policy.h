#ifndef NT_MENU_OBSERVER_POLICY_H
#define NT_MENU_OBSERVER_POLICY_H

#include <stdint.h>

/* Pinned LiberNT StartMenu2 uses a topmost layered popup and LWA_ALPHA. */
#define MENU_WS_EX_TOPMOST 0x00000008u
#define MENU_WS_EX_LAYERED 0x00080000u
#define MENU_LWA_ALPHA 0x00000002u
#define MENU_RECEIPT_INTERVAL_SAMPLES 10u

static inline uint16_t menu_ascii_lower(uint16_t character) {
    return character >= 'A' && character <= 'Z' ? character + ('a' - 'A')
                                                : character;
}

static inline int menu_class_is_start_menu2(const uint16_t *name, uint32_t length) {
    static const char start_menu2[] = "startmenu2";
    if (name == 0 || length != 10) return 0;
    for (uint32_t index = 0; index < 10; ++index)
        if (menu_ascii_lower(name[index]) != (uint16_t)start_menu2[index]) return 0;
    return 1;
}

static inline int menu_class_is_shell_tray(const uint16_t *name, uint32_t length) {
    static const char shell_tray[] = "shell_traywnd";
    if (name == 0 || length != 13) return 0;
    for (uint32_t index = 0; index < 13; ++index)
        if (menu_ascii_lower(name[index]) != (uint16_t)shell_tray[index]) return 0;
    return 1;
}

typedef struct {
    uintptr_t shell, menu, owner;
    uint32_t shell_pid, menu_tid, menu_pid, owner_tid, owner_pid;
    int menu_class, owner_class;
} MenuPopupIdentity;

static inline int menu_popup_unique(uintptr_t first, uintptr_t second) {
    return first != 0 && second == 0;
}

typedef struct {
    uintptr_t hwnd;
    uint32_t tid, pid;
} MenuForegroundIdentity;

static inline int menu_foreground_stable(MenuForegroundIdentity before,
                                         MenuForegroundIdentity after) {
    return before.hwnd && before.tid && before.pid
        && before.hwnd == after.hwnd && before.tid == after.tid
        && before.pid == after.pid;
}

static inline int menu_popup_identity_valid(MenuPopupIdentity identity) {
    return identity.shell && identity.shell_pid
        && identity.menu_class == 1 && identity.owner_class == 1
        && identity.menu && identity.menu != identity.owner
        && identity.menu_tid && identity.menu_pid == identity.shell_pid
        && identity.owner && identity.owner_tid
        && identity.owner_pid == identity.shell_pid;
}

static inline int menu_popup_identity_stable(MenuPopupIdentity before,
                                              MenuPopupIdentity after) {
    return menu_popup_identity_valid(before) && menu_popup_identity_valid(after)
        && before.shell == after.shell && before.shell_pid == after.shell_pid
        && before.menu == after.menu && before.menu_tid == after.menu_tid
        && before.menu_pid == after.menu_pid
        && before.owner == after.owner && before.owner_tid == after.owner_tid
        && before.owner_pid == after.owner_pid;
}

typedef enum {
    MENU_UNKNOWN,
    MENU_REFUSED,
    MENU_HIDDEN,
    MENU_STYLE_MISMATCH,
    MENU_ALPHA_ZERO,
    MENU_ALPHA_ZERO_STALLED,
    MENU_ALPHA_PROGRESS,
    MENU_ALPHA_NONZERO,
    MENU_OPAQUE,
} MenuPhase;

typedef enum {
    MENU_REFUSAL_NONE,
    MENU_REFUSAL_IDENTITY,
    MENU_REFUSAL_API,
} MenuRefusalReason;

typedef struct {
    MenuPopupIdentity owner;
    uint32_t zero_since, last_emit, last_sample;
    uint8_t previous_alpha;
    MenuPhase previous_phase;
    MenuRefusalReason previous_reason;
    int armed, zero_active, has_alpha, has_sample;
} MenuObserverPolicy;

typedef struct {
    MenuPhase phase;
    MenuRefusalReason reason;
    int emit;
} MenuObservation;

static inline int menu_observer_retain(MenuObserverPolicy *policy,
                                       MenuPopupIdentity owner) {
    if (policy == 0 || !menu_popup_identity_valid(owner)) return 0;
    if (!policy->armed || !menu_popup_identity_stable(policy->owner, owner)) {
        *policy = (MenuObserverPolicy){0};
        policy->owner = owner;
        policy->armed = 1;
    }
    return 1;
}

static inline int menu_observer_sample_due(const MenuObserverPolicy *policy,
                                           uint32_t sequence) {
    if (policy == 0 || !policy->armed) return 0;
    if (!policy->has_sample) return 1;
    uint32_t interval = policy->previous_phase == MENU_ALPHA_ZERO ||
        policy->previous_phase == MENU_ALPHA_PROGRESS
        ? 1u : MENU_RECEIPT_INTERVAL_SAMPLES;
    return sequence - policy->last_sample >= interval;
}

static inline MenuObservation menu_observer_observe(
    MenuObserverPolicy *policy, uint32_t sequence, MenuPopupIdentity identity,
    int api_ok, int visible, uint32_t exstyle, uint8_t alpha, uint32_t flags) {
    if (policy == 0) return (MenuObservation){MENU_REFUSED, MENU_REFUSAL_IDENTITY, 0};
    MenuPhase phase;
    MenuRefusalReason reason = MENU_REFUSAL_NONE;
    if (!policy->armed || !menu_popup_identity_stable(policy->owner, identity)) {
        phase = MENU_REFUSED;
        reason = MENU_REFUSAL_IDENTITY;
        policy->has_alpha = policy->zero_active = 0;
    } else if (!api_ok) {
        phase = MENU_REFUSED;
        reason = MENU_REFUSAL_API;
        policy->has_alpha = policy->zero_active = 0;
    } else if (!visible) {
        phase = MENU_HIDDEN;
        policy->has_alpha = policy->zero_active = 0;
    } else if ((exstyle & (MENU_WS_EX_TOPMOST | MENU_WS_EX_LAYERED)) !=
                   (MENU_WS_EX_TOPMOST | MENU_WS_EX_LAYERED) ||
               !(flags & MENU_LWA_ALPHA)) {
        phase = MENU_STYLE_MISMATCH;
        policy->has_alpha = policy->zero_active = 0;
    } else if (alpha == 0) {
        if (!policy->zero_active) policy->zero_since = sequence;
        phase = sequence - policy->zero_since >= MENU_RECEIPT_INTERVAL_SAMPLES
            ? MENU_ALPHA_ZERO_STALLED : MENU_ALPHA_ZERO;
        policy->zero_active = 1;
        policy->previous_alpha = 0;
        policy->has_alpha = 1;
    } else {
        phase = alpha == 255 ? MENU_OPAQUE
            : policy->has_alpha && alpha > policy->previous_alpha
              ? MENU_ALPHA_PROGRESS : MENU_ALPHA_NONZERO;
        policy->zero_active = 0;
        policy->previous_alpha = alpha;
        policy->has_alpha = 1;
    }
    int emit = phase != policy->previous_phase || reason != policy->previous_reason ||
        sequence - policy->last_emit >= MENU_RECEIPT_INTERVAL_SAMPLES;
    if (emit) policy->last_emit = sequence;
    policy->previous_phase = phase;
    policy->previous_reason = reason;
    policy->last_sample = sequence;
    policy->has_sample = 1;
    return (MenuObservation){phase, reason, emit};
}

#endif
