/* Windowless Explorer search diagnostic. It observes focus, text and menu state. */
#include "fixture.h"
#include "focus_sampling_policy.h"
#include "menu_observer_policy.h"

typedef FocusEditRect RECT;
typedef FocusEditPoint POINT;
typedef struct {
    ULONG cbSize;
    ULONG flags;
    HANDLE hwndActive;
    HANDLE hwndFocus;
    HANDLE hwndCapture;
    HANDLE hwndMenuOwner;
    HANDLE hwndMoveSize;
    HANDLE hwndCaret;
    RECT rcCaret;
} GUI_THREAD_INFO;

_Static_assert(sizeof(void *) == 8, "AMD64 observer");
_Static_assert(sizeof(GUI_THREAD_INFO) == 72, "Win32 GUITHREADINFO layout");

IMPORT int NTAPI GetGUIThreadInfo(ULONG, GUI_THREAD_INFO *);
IMPORT HANDLE NTAPI WindowFromPoint(POINT);
IMPORT HANDLE NTAPI GetShellWindow(void);
IMPORT ULONG NTAPI GetWindowThreadProcessId(HANDLE, ULONG *);
IMPORT int NTAPI GetClassNameW(HANDLE, WCHAR *, int);
IMPORT int NTAPI GetWindowRect(HANDLE, RECT *);
IMPORT HANDLE NTAPI GetWindow(HANDLE, ULONG);
IMPORT HANDLE NTAPI FindWindowExW(HANDLE, HANDLE, const WCHAR *, const WCHAR *);
IMPORT int NTAPI IsWindowVisible(HANDLE);
IMPORT intptr_t NTAPI GetWindowLongPtrW(HANDLE, int);
IMPORT int NTAPI GetLayeredWindowAttributes(HANDLE, ULONG *, uint8_t *, ULONG *);
IMPORT HANDLE NTAPI GetForegroundWindow(void);
IMPORT intptr_t NTAPI SendMessageTimeoutW(HANDLE, ULONG, ULONG_PTR, intptr_t,
                                           ULONG, ULONG, ULONG_PTR *);
IMPORT ULONG NTAPI GetLastError(void);
IMPORT void NTAPI SetLastError(ULONG);
IMPORT NTSTATUS NTAPI NtDelayExecution(unsigned char, int64_t *);

#define WM_GETTEXT 13u
#define WM_GETTEXTLENGTH 14u
#define SMTO_BLOCK 1u
#define SMTO_ABORTIFHUNG 2u
#define ERROR_TIMEOUT 1460u
#define TEXT_CAPACITY 64u
#define QUERY_TIMEOUT_MS 75u
#define GWL_EXSTYLE (-20)
#define GW_OWNER 4u
#define SAMPLE_INTERVAL_100NS (-1000000LL)
#define MAX_BASELINE_ATTEMPTS 300u
#define MAX_SAMPLES 12000u
#define PERIODIC_RECEIPT_SAMPLES 50u

enum TextState { TEXT_SKIPPED, TEXT_OK, TEXT_TIMEOUT, TEXT_ERROR };
enum AuthState { AUTH_NONE, AUTH_INVALID, AUTH_CHANGED, AUTH_STABLE };

typedef struct {
    ULONG_PTR active;
    ULONG_PTR focus;
    ULONG_PTR capture;
    ULONG_PTR caret;
    ULONG_PTR target;
    ULONG_PTR shell;
    ULONG_PTR text_hwnd;
    ULONG shell_pid;
    ULONG target_tid;
    ULONG target_pid;
    ULONG focus_tid;
    ULONG focus_pid;
    ULONG text_len;
    enum TextState text;
    enum AuthState auth;
    int exact;
    int gui_ok;
} Sample;

typedef struct {
    int api_ok, visible, style_known, alpha_known, foreground_known;
    ULONG exstyle, flags;
    uint8_t alpha;
    MenuForegroundIdentity foreground;
} MenuRead;

typedef struct {
    ULONG_PTR first, second;
} MenuDiscovery;

static MenuPopupIdentity menu_popup_identity_now(HANDLE menu) {
    MenuPopupIdentity identity = {0};
    HANDLE shell = GetShellWindow();
    identity.shell = (ULONG_PTR)shell;
    if (shell) GetWindowThreadProcessId(shell, &identity.shell_pid);
    identity.menu = (ULONG_PTR)menu;
    if (menu) {
        identity.menu_tid = GetWindowThreadProcessId(menu, &identity.menu_pid);
        WCHAR class_name[16] = {0};
        int length = GetClassNameW(menu, class_name,
                                   sizeof(class_name) / sizeof(class_name[0]));
        identity.menu_class = length > 0 &&
            menu_class_is_start_menu2(class_name, (ULONG)length);
        HANDLE owner = GetWindow(menu, GW_OWNER);
        identity.owner = (ULONG_PTR)owner;
        if (owner) {
            identity.owner_tid = GetWindowThreadProcessId(owner, &identity.owner_pid);
            length = GetClassNameW(owner, class_name,
                                   sizeof(class_name) / sizeof(class_name[0]));
            identity.owner_class = length > 0 &&
                menu_class_is_shell_tray(class_name, (ULONG)length);
        }
    }
    return identity;
}

static MenuPopupIdentity discover_menu_popup(MenuDiscovery *discovery) {
    static const WCHAR menu_class[] = L"StartMenu2";
    HANDLE first = FindWindowExW(0, 0, menu_class, 0);
    HANDLE second = first ? FindWindowExW(0, first, menu_class, 0) : 0;
    if (discovery) {
        discovery->first = (ULONG_PTR)first;
        discovery->second = (ULONG_PTR)second;
    }
    if (!menu_popup_unique((ULONG_PTR)first, (ULONG_PTR)second))
        return (MenuPopupIdentity){0};
    return menu_popup_identity_now(first);
}

static void emit_menu_discovery(ULONG sequence, MenuDiscovery found,
                                MenuPopupIdentity candidate) {
    char line[256], *out = append(line, "[menu-observer] DISCOVERY seq=");
    out = decimal(out, sequence);
    out = append(out, " reason=");
    out = append(out, found.first == 0 ? "absent" :
                      found.second != 0 ? "ambiguous" : "identity");
    out = append(out, " first="); out = hex_pointer(out, found.first);
    out = append(out, " second="); out = hex_pointer(out, found.second);
    out = append(out, " owner="); out = hex_pointer(out, candidate.owner);
    out = append(out, " shell_pid="); out = decimal(out, candidate.shell_pid);
    out = append(out, " menu_pid="); out = decimal(out, candidate.menu_pid);
    out = append(out, " owner_pid="); out = decimal(out, candidate.owner_pid);
    *out = 0;
    emit(line);
}

static MenuRead read_menu_state(HANDLE menu) {
    MenuRead state = {0};
    HANDLE foreground = GetForegroundWindow();
    state.foreground.hwnd = (ULONG_PTR)foreground;
    if (foreground)
        state.foreground.tid = GetWindowThreadProcessId(
            foreground, &state.foreground.pid);
    state.visible = IsWindowVisible(menu) != 0;
    if (!state.visible) {
        state.api_ok = 1;
        return state;
    }
    SetLastError(0);
    intptr_t style = GetWindowLongPtrW(menu, GWL_EXSTYLE);
    if (!style && GetLastError()) return state;
    state.exstyle = (ULONG)style;
    state.style_known = 1;
    if (state.exstyle & MENU_WS_EX_LAYERED) {
        ULONG color_key = 0;
        if (!GetLayeredWindowAttributes(menu, &color_key, &state.alpha,
                                        &state.flags)) return state;
        state.alpha_known = 1;
    }
    state.api_ok = 1;
    return state;
}

static const char *menu_phase_name(MenuPhase phase) {
    switch (phase) {
    case MENU_REFUSED: return "refused";
    case MENU_HIDDEN: return "hidden";
    case MENU_STYLE_MISMATCH: return "style-mismatch";
    case MENU_ALPHA_ZERO: return "alpha-zero";
    case MENU_ALPHA_ZERO_STALLED: return "alpha-zero-stalled";
    case MENU_ALPHA_PROGRESS: return "alpha-progress";
    case MENU_ALPHA_NONZERO: return "alpha-nonzero";
    case MENU_OPAQUE: return "opaque";
    default: return "unknown";
    }
}

static const char *menu_refusal_name(MenuRefusalReason reason) {
    return reason == MENU_REFUSAL_IDENTITY ? "identity" :
           reason == MENU_REFUSAL_API ? "api" : "none";
}

static void emit_menu_sample(ULONG sequence, MenuPopupIdentity expected,
                             MenuPopupIdentity observed, MenuRead state,
                             MenuObservation result) {
    char line[512], *out = append(line, "[menu-observer] SAMPLE seq=");
    out = decimal(out, sequence);
    out = append(out, " menu="); out = hex_pointer(out, expected.menu);
    out = append(out, " owner="); out = hex_pointer(out, observed.owner);
    out = append(out, " shell="); out = hex_pointer(out, observed.shell);
    out = append(out, " shell_pid="); out = decimal(out, observed.shell_pid);
    out = append(out, " menu_pid="); out = decimal(out, observed.menu_pid);
    out = append(out, " owner_pid="); out = decimal(out, observed.owner_pid);
    out = append(out, " phase="); out = append(out, menu_phase_name(result.phase));
    out = append(out, " reason="); out = append(out, menu_refusal_name(result.reason));
    out = append(out, " visible=");
    out = append(out, result.phase == MENU_REFUSED ? "unknown" :
                      state.visible ? "1" : "0");
    out = append(out, " exstyle=");
    out = state.style_known && result.phase != MENU_REFUSED
        ? hex_pointer(out, state.exstyle) : append(out, "unknown");
    out = append(out, " alpha=");
    out = state.alpha_known && result.phase != MENU_REFUSED
        ? decimal(out, state.alpha) : append(out, "unknown");
    out = append(out, " flags=");
    out = state.alpha_known && result.phase != MENU_REFUSED
        ? hex_pointer(out, state.flags) : append(out, "unknown");
    out = append(out, " foreground=");
    out = result.phase == MENU_REFUSED || !state.foreground_known
        ? append(out, "unknown") : hex_pointer(out, state.foreground.hwnd);
    out = append(out, " foreground_tid=");
    out = result.phase == MENU_REFUSED || !state.foreground_known
        ? append(out, "unknown") : decimal(out, state.foreground.tid);
    out = append(out, " foreground_pid=");
    out = result.phase == MENU_REFUSED || !state.foreground_known
        ? append(out, "unknown") : decimal(out, state.foreground.pid);
    *out = 0;
    emit(line);
}

static enum TextState failed_text_message(void) {
    return GetLastError() == ERROR_TIMEOUT ? TEXT_TIMEOUT : TEXT_ERROR;
}

static enum TextState sample_text(HANDLE target, ULONG *length, int *exact) {
    *length = 0;
    *exact = 0;
    if (!target) return TEXT_ERROR;

    ULONG_PTR reported = 0;
    SetLastError(0);
    if (!SendMessageTimeoutW(target, WM_GETTEXTLENGTH, 0, 0,
                             SMTO_ABORTIFHUNG | SMTO_BLOCK, QUERY_TIMEOUT_MS, &reported))
        return failed_text_message();
    if (reported >= TEXT_CAPACITY) {
        *length = reported > UINT32_MAX ? UINT32_MAX : (ULONG)reported;
        return TEXT_ERROR;
    }

    WCHAR text[TEXT_CAPACITY + 1];
    for (ULONG index = 0; index <= TEXT_CAPACITY; ++index) text[index] = 0xffffu;
    ULONG_PTR copied = 0;
    SetLastError(0);
    if (!SendMessageTimeoutW(target, WM_GETTEXT, TEXT_CAPACITY,
                             (intptr_t)text, SMTO_ABORTIFHUNG | SMTO_BLOCK,
                             QUERY_TIMEOUT_MS, &copied))
        return failed_text_message();
    if (copied >= TEXT_CAPACITY || text[copied] != 0 || text[TEXT_CAPACITY] != 0xffffu)
        return TEXT_ERROR;
    *length = (ULONG)copied;
    static const WCHAR query[] = L"command";
    if (copied == sizeof(query) / sizeof(WCHAR) - 1) {
        *exact = 1;
        for (ULONG index = 0; index < copied; ++index) {
            if (text[index] != query[index]) {
                *exact = 0;
                break;
            }
        }
    }
    return TEXT_OK;
}

static FocusTextIdentity sample_identity(Sample *result) {
    FocusTextIdentity identity = {0};
    HANDLE shell = GetShellWindow();
    result->shell = identity.shell = (ULONG_PTR)shell;
    if (shell) GetWindowThreadProcessId(shell, &result->shell_pid);
    identity.shell_pid = result->shell_pid;
    GUI_THREAD_INFO info = {0};
    info.cbSize = sizeof(info);
    result->gui_ok = GetGUIThreadInfo(0, &info) != 0;
    if (result->gui_ok) {
        result->active = (ULONG_PTR)info.hwndActive;
        result->focus = identity.focus = (ULONG_PTR)info.hwndFocus;
        result->capture = (ULONG_PTR)info.hwndCapture;
        result->caret = (ULONG_PTR)info.hwndCaret;
        if (info.hwndFocus)
            result->focus_tid = GetWindowThreadProcessId(info.hwndFocus, &result->focus_pid);
    }
    identity.focus_tid = result->focus_tid;
    identity.focus_pid = result->focus_pid;
    HANDLE target = shell;
    if (result->gui_ok && info.hwndFocus && result->shell_pid &&
        result->focus_pid == result->shell_pid) {
        WCHAR class_name[16] = {0};
        int class_length = GetClassNameW(info.hwndFocus, class_name,
                                         sizeof(class_name) / sizeof(class_name[0]));
        RECT rect = {0};
        POINT point = {0};
        if (class_length > 0 &&
            focus_class_is_edit(class_name, (ULONG)class_length) &&
            GetWindowRect(info.hwndFocus, &rect) &&
            focus_edit_point(rect, &point)) {
            identity.edit_class = 1;
            target = WindowFromPoint(point);
        }
    }
    result->target = identity.target = (ULONG_PTR)target;
    if (target) result->target_tid = GetWindowThreadProcessId(target, &result->target_pid);
    identity.target_tid = result->target_tid;
    identity.target_pid = result->target_pid;
    return identity;
}

static Sample sample_gui(FocusSamplingPolicy *policy, ULONG sequence) {
    Sample result = {0};
    FocusTextIdentity before = sample_identity(&result);
    if (!focus_text_query_due(policy, sequence, result.target, result.focus)) {
        result.text = TEXT_SKIPPED;
    } else if (!focus_text_identity_valid(before)) {
        result.auth = AUTH_INVALID;
        result.text = TEXT_SKIPPED;
    } else {
        result.text_hwnd = result.focus;
        result.text = sample_text((HANDLE)result.focus, &result.text_len, &result.exact);
        Sample after = {0};
        FocusTextIdentity post = sample_identity(&after);
        if (focus_text_identity_stable(before, post)) {
            result.auth = AUTH_STABLE;
        } else {
            result.auth = AUTH_CHANGED;
            result.text = TEXT_ERROR;
            result.text_len = 0;
            result.exact = 0;
        }
    }
    return result;
}

static int changed(Sample left, Sample right) {
    return left.active != right.active || left.focus != right.focus
        || left.capture != right.capture || left.caret != right.caret
        || left.target != right.target || left.text_hwnd != right.text_hwnd
        || left.shell != right.shell || left.shell_pid != right.shell_pid
        || left.target_tid != right.target_tid
        || left.target_pid != right.target_pid || left.focus_tid != right.focus_tid
        || left.focus_pid != right.focus_pid || left.text_len != right.text_len
        || left.text != right.text || left.auth != right.auth
        || left.exact != right.exact || left.gui_ok != right.gui_ok;
}

static void emit_sample(ULONG sequence, Sample sample) {
    char line[512], *out = append(line, "[focus-observer] SAMPLE seq=");
    out = decimal(out, sequence);
    out = append(out, " active="); out = hex_pointer(out, sample.active);
    out = append(out, " focus="); out = hex_pointer(out, sample.focus);
    out = append(out, " capture="); out = hex_pointer(out, sample.capture);
    out = append(out, " caret="); out = hex_pointer(out, sample.caret);
    out = append(out, " target="); out = hex_pointer(out, sample.target);
    out = append(out, " tid="); out = decimal(out, sample.target_tid);
    out = append(out, " pid="); out = decimal(out, sample.target_pid);
    out = append(out, " text=");
    out = append(out, sample.text == TEXT_SKIPPED ? "skipped" :
                      sample.text == TEXT_OK ? "ok" :
                      sample.text == TEXT_TIMEOUT ? "timeout" : "error");
    out = append(out, " len="); out = decimal(out, sample.text_len);
    out = append(out, " exact="); out = decimal(out, sample.exact);
    out = append(out, " gui="); out = append(out, sample.gui_ok ? "ok" : "error");
    out = append(out, " focus_tid="); out = decimal(out, sample.focus_tid);
    out = append(out, " focus_pid="); out = decimal(out, sample.focus_pid);
    out = append(out, " text_hwnd="); out = hex_pointer(out, sample.text_hwnd);
    out = append(out, " shell="); out = hex_pointer(out, sample.shell);
    out = append(out, " shell_pid="); out = decimal(out, sample.shell_pid);
    out = append(out, " auth=");
    out = append(out, sample.auth == AUTH_NONE ? "none" :
                      sample.auth == AUTH_INVALID ? "invalid" :
                      sample.auth == AUTH_CHANGED ? "changed" : "stable");
    *out = 0;
    emit(line);
}

static void sleep_sample_interval(void) {
    int64_t interval = SAMPLE_INTERVAL_100NS;
    NTSTATUS status = NtDelayExecution(0, &interval);
    if (status < 0) {
        char line[96], *cursor = append(line, "[focus-observer] FAIL DELAY status=");
        cursor = hex_pointer(cursor, (ULONG)status);
        *cursor = 0;
        emit(line);
        terminate(status);
    }
}

void WinMainCRTStartup(void) {
    ULONG_PTR pid = 0;
    NTSTATUS status = own_pid(&pid);
    if (status != 0) {
        emit("[focus-observer] FAIL PID-QUERY");
        terminate(status);
    }
    FocusSamplingPolicy policy = {0};
    Sample previous = {0};
    for (ULONG attempt = 0; attempt < MAX_BASELINE_ATTEMPTS; ++attempt) {
        previous = sample_gui(&policy, 0);
        if (policy.initialized) break;
        if (attempt + 1 < MAX_BASELINE_ATTEMPTS) sleep_sample_interval();
    }
    if (!policy.initialized) {
        emit("[focus-observer] FAIL NO-DESKTOP-TARGET");
        terminate((NTSTATUS)0xc0000001);
    }
    char ready[96], *out = append(ready, "[focus-observer] READY pid=");
    out = decimal(out, pid);
    *out = 0;
    emit(ready);
    emit_sample(0, previous);

    MenuObserverPolicy menu_policy = {0};
    for (ULONG sequence = 1; sequence < MAX_SAMPLES; ++sequence) {
        sleep_sample_interval();
        Sample current = sample_gui(&policy, sequence);
        if (changed(current, previous) || sequence % PERIODIC_RECEIPT_SAMPLES == 0)
            emit_sample(sequence, current);
        /* Popup discovery does not depend on the search EDIT receiving focus. */
        if (sequence == 1 || sequence % MENU_RECEIPT_INTERVAL_SAMPLES == 0) {
            MenuDiscovery found = {0};
            MenuPopupIdentity candidate = discover_menu_popup(&found);
            if (menu_popup_identity_valid(candidate))
                menu_observer_retain(&menu_policy, candidate);
            else
                emit_menu_discovery(sequence, found, candidate);
        }
        if (menu_observer_sample_due(&menu_policy, sequence)) {
            HANDLE menu = (HANDLE)menu_policy.owner.menu;
            MenuPopupIdentity before = discover_menu_popup(0);
            MenuRead state = {0};
            MenuPopupIdentity after = before;
            if (menu_popup_identity_stable(menu_policy.owner, before)) {
                state = read_menu_state(menu);
                after = discover_menu_popup(0);
                HANDLE foreground_after = GetForegroundWindow();
                MenuForegroundIdentity last_foreground = {
                    .hwnd = (ULONG_PTR)foreground_after,
                };
                if (foreground_after)
                    last_foreground.tid = GetWindowThreadProcessId(
                        foreground_after, &last_foreground.pid);
                state.foreground_known = menu_foreground_stable(
                    state.foreground, last_foreground);
            }
            MenuObservation observation = menu_observer_observe(
                &menu_policy, sequence, after, state.api_ok, state.visible,
                state.exstyle, state.alpha, state.flags);
            if (observation.emit)
                emit_menu_sample(sequence, menu_policy.owner, after, state,
                                 observation);
        }
        previous = current;
    }
    emit("[focus-observer] END SAMPLE-LIMIT");
    terminate(0);
}
