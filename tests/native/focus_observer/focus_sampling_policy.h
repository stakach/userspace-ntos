#ifndef NT_FOCUS_OBSERVER_SAMPLING_POLICY_H
#define NT_FOCUS_OBSERVER_SAMPLING_POLICY_H

#include <stdint.h>

#define FOCUS_TEXT_QUERY_INTERVAL_SAMPLES 10u

/* Keep the sampling decision independent of user32 calls and text receipt formatting. */
typedef struct {
    uintptr_t baseline_target;
    uintptr_t previous_target;
    uintptr_t previous_focus;
    uint32_t last_query_sequence;
    int initialized;
} FocusSamplingPolicy;

static int focus_text_query_due(FocusSamplingPolicy *policy, uint32_t sequence,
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
