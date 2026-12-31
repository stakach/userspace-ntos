/* Test-only console program: a block filter of the Windows Filtering Platform stops loopback
 * traffic to one port while it exists, and only then (#1162). It uses only public API calls. */
#include "filter_api.h"

enum { FIRST_PORT = 47100, WAIT_SECONDS = 3 };

static uint16_t next_port = FIRST_PORT;

static void print(const char *text)
{
    uint32_t length = 0, written;
    while (text[length])
        length++;
    WriteFile(GetStdHandle(STD_OUTPUT_HANDLE), text, length, &written, 0);
}

static void print_hex(uint32_t value)
{
    char text[9];
    for (int digit = 0; digit < 8; digit++)
        text[digit] = "0123456789abcdef"[value >> (28 - 4 * digit) & 15];
    text[8] = 0;
    print(text);
}

static int readable(SOCKET socket)
{
    static fd_set set;
    struct timeval timeout = {WAIT_SECONDS, 0};
    set.count = 1;
    set.sockets[0] = socket;
    return select(0, &set, 0, 0, &timeout) == 1;
}

static int receives(SOCKET socket)
{
    char text[8];
    return readable(socket) && recv(socket, text, sizeof text, 0) == 5;
}

/* Whether five bytes for `address` arrive. */
static int udp_arrives(const struct sockaddr_in *address)
{
    SOCKET receiver = socket(AF_INET, SOCK_DGRAM, 0), sender = socket(AF_INET, SOCK_DGRAM, 0);
    int arrives = bind(receiver, address, sizeof *address) == 0
        && sendto(sender, "hello", 5, 0, address, sizeof *address) == 5
        && receives(receiver);
    closesocket(sender);
    closesocket(receiver);
    return arrives;
}

static int tcp_arrives(const struct sockaddr_in *address)
{
    SOCKET listener = socket(AF_INET, SOCK_STREAM, 0), client = socket(AF_INET, SOCK_STREAM, 0);
    int arrives = 0;
    if (bind(listener, address, sizeof *address) == 0 && listen(listener, 1) == 0
        && connect(client, address, sizeof *address) == 0 && readable(listener)) {
        SOCKET server = accept(listener, 0, 0);
        send(client, "hello", 5, 0);
        arrives = receives(server);
        closesocket(server);
    }
    closesocket(client);
    closesocket(listener);
    return arrives;
}

static uint32_t block(HANDLE engine, const GUID *layer, uint16_t port, uint64_t *id)
{
    FWPM_FILTER_CONDITION0 condition = {CONDITION_IP_REMOTE_PORT, FWP_MATCH_EQUAL, {FWP_UINT16, {port}}};
    FWPM_FILTER0 filter = {0};
    filter.displayData.name = L"filter probe";
    filter.layerKey = *layer;
    filter.numFilterConditions = 1;
    filter.filterCondition = &condition;
    filter.action.type = FWP_ACTION_BLOCK;
    return FwpmFilterAdd0(engine, &filter, 0, id);
}

/* Whether traffic arrives without a filter, not with one, and again when it is gone. */
static int stops(HANDLE engine, const char *protocol, const GUID *layer,
                 int (*arrives)(const struct sockaddr_in *))
{
    struct sockaddr_in address = {AF_INET, 0, LOOPBACK_ADDRESS, {0}};
    uint64_t filter = 0;
    int before, during, after;
    uint32_t error;

    address.port = htons(next_port++);
    before = arrives(&address);
    address.port = htons(next_port);
    error = block(engine, layer, next_port++, &filter);
    during = arrives(&address);
    if (!error)
        error = FwpmFilterDeleteById0(engine, filter);
    address.port = htons(next_port - 1);
    after = arrives(&address);
    if (error || !before || during || !after) {
        print(protocol);
        print(before ? ": before yes" : ": before no");
        print(during ? ", during yes" : ", during no");
        print(after ? ", after yes" : ", after no");
        print(", error ");
        print_hex(error);
        print("\r\n");
        return 0;
    }
    return 1;
}

void mainCRTStartup(void)
{
    static uint64_t winsock[64];
    FWPM_SESSION0 session = {0};
    HANDLE engine = 0;
    uint32_t error;
    int good;

    WSAStartup(0x0202, winsock);
    session.flags = FWPM_SESSION_FLAG_DYNAMIC;
    error = FwpmEngineOpen0(0, RPC_C_AUTHN_WINNT, 0, &session, &engine);
    if (error) {
        print("No filter engine, error ");
        print_hex(error);
        print("\r\n");
        ExitProcess(1);
    }
    good = stops(engine, "udp", &LAYER_DATAGRAM_DATA_V4, udp_arrives)
        & stops(engine, "tcp", &LAYER_STREAM_V4, tcp_arrives);
    FwpmEngineClose0(engine);
    if (good)
        print("The filter stopped datagrams and streams\r\n");
    ExitProcess(!good);
}
