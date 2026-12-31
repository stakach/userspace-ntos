/* The documented declarations the probe needs, from winsock2.h, fwptypes.h, fwpmtypes.h and
 * fwpmu.h. The build machine has no Windows SDK. */
#ifndef FILTER_API_H
#define FILTER_API_H
#include <stddef.h>
#include <stdint.h>

#define IMPORT __declspec(dllimport)
typedef void *HANDLE;
typedef uint64_t SOCKET;

typedef struct {
    uint32_t a;
    uint16_t b, c;
    uint8_t d[8];
} GUID;

enum { STD_OUTPUT_HANDLE = -11 };
IMPORT HANDLE GetStdHandle(uint32_t);
IMPORT int WriteFile(HANDLE, const void *, uint32_t, uint32_t *, void *);
IMPORT __declspec(noreturn) void ExitProcess(uint32_t);

enum { AF_INET = 2, SOCK_STREAM = 1, SOCK_DGRAM = 2 };
/* 127.0.0.1 in network order. */
enum { LOOPBACK_ADDRESS = 0x0100007f };
struct sockaddr_in {
    uint16_t family, port;
    uint32_t address;
    uint8_t zero[8];
};
typedef struct {
    uint32_t count;
    SOCKET sockets[64];
} fd_set;
struct timeval {
    int32_t seconds, microseconds;
};
IMPORT int WSAStartup(uint16_t, void *);
IMPORT SOCKET socket(int, int, int);
IMPORT int closesocket(SOCKET);
IMPORT int bind(SOCKET, const void *, int);
IMPORT int listen(SOCKET, int);
IMPORT SOCKET accept(SOCKET, void *, int *);
IMPORT int connect(SOCKET, const void *, int);
IMPORT int send(SOCKET, const void *, int, int);
IMPORT int sendto(SOCKET, const void *, int, int, const void *, int);
IMPORT int recv(SOCKET, void *, int, int);
IMPORT int select(int, fd_set *, fd_set *, fd_set *, const struct timeval *);
IMPORT uint16_t htons(uint16_t);

enum { RPC_C_AUTHN_WINNT = 10, FWPM_SESSION_FLAG_DYNAMIC = 1 };
enum { FWP_UINT16 = 2, FWP_MATCH_EQUAL = 0, FWP_ACTION_BLOCK = 0x1001 };
typedef struct {
    const uint16_t *name, *description;
} FWPM_DISPLAY_DATA0;
typedef struct {
    uint32_t type;
    union {
        uint16_t uint16;
        void *pointer;
    } value;
} FWP_VALUE0;
typedef struct {
    GUID fieldKey;
    uint32_t matchType;
    FWP_VALUE0 conditionValue;
} FWPM_FILTER_CONDITION0;
typedef struct {
    GUID sessionKey;
    FWPM_DISPLAY_DATA0 displayData;
    uint32_t flags, txnWaitTimeoutInMSec, processId;
    void *sid;
    uint16_t *username;
    int kernelMode;
} FWPM_SESSION0;
typedef struct {
    GUID filterKey;
    FWPM_DISPLAY_DATA0 displayData;
    uint32_t flags;
    GUID *providerKey;
    struct {
        uint32_t size;
        uint8_t *data;
    } providerData;
    GUID layerKey, subLayerKey;
    FWP_VALUE0 weight;
    uint32_t numFilterConditions;
    FWPM_FILTER_CONDITION0 *filterCondition;
    struct {
        uint32_t type;
        GUID calloutKey;
    } action;
    union {
        uint64_t rawContext;
        GUID providerContextKey;
    } context;
    GUID *reserved;
    uint64_t filterId;
    FWP_VALUE0 effectiveWeight;
} FWPM_FILTER0;

static const GUID LAYER_DATAGRAM_DATA_V4 = {
    0x3d08bf4e, 0x45f6, 0x4930, {0xa9, 0x22, 0x41, 0x70, 0x98, 0xe2, 0x00, 0x27}};
static const GUID LAYER_STREAM_V4 = {
    0x3b89653c, 0xc170, 0x49e4, {0xb1, 0xcd, 0xe0, 0xee, 0xee, 0xe1, 0x9a, 0x3e}};
static const GUID CONDITION_IP_REMOTE_PORT = {
    0xc35a604d, 0xd22b, 0x4e1a, {0x91, 0xb4, 0x68, 0xf6, 0x74, 0xee, 0x67, 0x4b}};

IMPORT uint32_t FwpmEngineOpen0(const uint16_t *, uint32_t, void *, const FWPM_SESSION0 *, HANDLE *);
IMPORT uint32_t FwpmEngineClose0(HANDLE);
IMPORT uint32_t FwpmFilterAdd0(HANDLE, const FWPM_FILTER0 *, void *, uint64_t *);
IMPORT uint32_t FwpmFilterDeleteById0(HANDLE, uint64_t);
#endif
