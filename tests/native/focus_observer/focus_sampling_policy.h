#ifndef NT_FOCUS_OBSERVER_SAMPLING_POLICY_H
#define NT_FOCUS_OBSERVER_SAMPLING_POLICY_H

#include <stdint.h>

#define FOCUS_TEXT_QUERY_INTERVAL_SAMPLES 10u

typedef struct { int32_t left, top, right, bottom; } FocusEditRect;
typedef struct { int32_t x, y; } FocusEditPoint;

/* The pinned shell creates a standard EDIT child. Match its class and choose
 * a point inside the current child bounds, independent of menu row height. */
static inline int focus_class_is_edit(const uint16_t *name, uint32_t length) {
    static const char edit[] = "edit";
    if (name == 0 || length != 4) return 0;
    for (uint32_t index = 0; index < 4; ++index)
        if ((name[index] | 0x20u) != (uint16_t)edit[index]) return 0;
    return 1;
}

static inline int focus_edit_point(FocusEditRect rect, FocusEditPoint *point) {
    int64_t width = (int64_t)rect.right - rect.left;
    int64_t height = (int64_t)rect.bottom - rect.top;
    if (point == 0 || width <= 0 || height <= 0 ||
        width > 4096 || height > 4096) return 0;
    point->x = (int32_t)((int64_t)rect.left + width / 2);
    point->y = (int32_t)((int64_t)rect.top + height / 2);
    return 1;
}

/* Keep the sampling decision independent of user32 calls and text receipt formatting. */
typedef struct {
    uintptr_t baseline_target;
    uintptr_t previous_target;
    uintptr_t previous_focus;
    uint32_t last_query_sequence;
    int initialized;
} FocusSamplingPolicy;

/* A text receipt belongs to the visible focused Edit child only while its
 * current center hit and focus have the same shell-owned identity. */
typedef struct {
    uintptr_t shell;
    uint32_t shell_pid;
    int edit_class;
    uintptr_t target;
    uint32_t target_tid;
    uint32_t target_pid;
    uintptr_t focus;
    uint32_t focus_tid;
    uint32_t focus_pid;
} FocusTextIdentity;

static inline int focus_text_identity_valid(FocusTextIdentity identity) {
    return identity.shell != 0 && identity.shell_pid != 0 && identity.edit_class == 1
        && identity.target != 0 && identity.target == identity.focus
        && identity.target_tid != 0 && identity.target_tid == identity.focus_tid
        && identity.target_pid == identity.shell_pid
        && identity.focus_pid == identity.shell_pid;
}

static inline int focus_text_identity_stable(FocusTextIdentity before,
                                       FocusTextIdentity after) {
    return focus_text_identity_valid(before) && focus_text_identity_valid(after)
        && before.shell == after.shell && before.shell_pid == after.shell_pid
        && before.target == after.target && before.target_tid == after.target_tid
        && before.target_pid == after.target_pid && before.focus == after.focus
        && before.focus_tid == after.focus_tid && before.focus_pid == after.focus_pid;
}

static inline int focus_text_query_due(FocusSamplingPolicy *policy, uint32_t sequence,
                                uintptr_t target, uintptr_t focus) {
    if (!policy->initialized) {
        if (target == 0) return 0;
        /* READY precedes Start input, so the first real hit is the desktop baseline. */
        policy->baseline_target = target;
        policy->initialized = 1;
        policy->previous_target = target;
        policy->previous_focus = focus;
        return 0;
    }
    int relevant = target != 0 && target != policy->baseline_target;
    int changed = target != policy->previous_target || focus != policy->previous_focus;
    int due = relevant && (changed ||
        sequence - policy->last_query_sequence >= FOCUS_TEXT_QUERY_INTERVAL_SAMPLES);
    policy->previous_target = target;
    policy->previous_focus = focus;
    if (due) policy->last_query_sequence = sequence;
    return due;
}

#endif
