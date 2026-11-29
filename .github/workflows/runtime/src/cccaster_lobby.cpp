#include "mbaa_recomp/cccaster_lobby.h"

#include <algorithm>
#include <array>
#include <cctype>
#include <cerrno>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <deque>
#include <mutex>
#include <string>
#include <vector>

#if defined(_WIN32)
    #ifndef WIN32_LEAN_AND_MEAN
        #define WIN32_LEAN_AND_MEAN
    #endif
    #ifndef NOMINMAX
        #define NOMINMAX
    #endif
    #include <winsock2.h>
    #include <ws2tcpip.h>
    #pragma comment(lib, "ws2_32.lib")
#else
    #include <arpa/inet.h>
    #include <fcntl.h>
    #include <netdb.h>
    #include <netinet/in.h>
    #include <netinet/tcp.h>
    #include <poll.h>
    #include <sys/socket.h>
    #include <sys/types.h>
    #include <unistd.h>
#endif

namespace mbaa_recomp {

namespace {

#if defined(_WIN32)
using SocketHandle = SOCKET;
inline constexpr SocketHandle kInvalidSock = INVALID_SOCKET;
inline int last_sock_err() noexcept { return WSAGetLastError(); }
inline bool is_would_block(int e) noexcept {
    return e == WSAEWOULDBLOCK || e == WSAEINPROGRESS || e == WSAEALREADY || e == WSAEINTR;
}
inline void close_sock(SocketHandle s) noexcept {
    if (s != kInvalidSock) closesocket(s);
}
#else
using SocketHandle = int;
inline constexpr SocketHandle kInvalidSock = -1;
inline int last_sock_err() noexcept { return errno; }
inline bool is_would_block(int e) noexcept {
    return e == EAGAIN || e == EWOULDBLOCK || e == EINPROGRESS || e == EALREADY || e == EINTR;
}
inline void close_sock(SocketHandle s) noexcept {
    if (s != kInvalidSock) ::close(s);
}
#endif

void ensure_wsa_once() noexcept {
#if defined(_WIN32)
    static const int init_rc = []() -> int {
        WSADATA wsa{};
        return WSAStartup(MAKEWORD(2, 2), &wsa);
    }();
    (void)init_rc;
#endif
}

std::string trim_ascii(const std::string& s) {
    size_t b = 0u;
    while (b < s.size() && static_cast<unsigned char>(s[b]) <= 0x20u) {
        ++b;
    }
    size_t e = s.size();
    while (e > b && static_cast<unsigned char>(s[e - 1u]) <= 0x20u) {
        --e;
    }
    return s.substr(b, e - b);
}

bool iequals_ascii(const std::string& a, const std::string& b) noexcept {
    if (a.size() != b.size()) return false;
    for (size_t i = 0u; i < a.size(); ++i) {
        if (std::tolower(static_cast<unsigned char>(a[i])) !=
            std::tolower(static_cast<unsigned char>(b[i]))) {
            return false;
        }
    }
    return true;
}

std::string sockaddr_ipv4_string(const sockaddr_in& sa) {
    char buf[INET_ADDRSTRLEN] = {};
    if (inet_ntop(AF_INET, &sa.sin_addr, buf, static_cast<socklen_t>(sizeof(buf))) != nullptr) {
        return std::string(buf);
    }
    return std::string{};
}

std::vector<std::string> split_char(const std::string& s, char delim) {
    std::vector<std::string> out;
    size_t pos = 0u;
    while (true) {
        const size_t nxt = s.find(delim, pos);
        if (nxt == std::string::npos) {
            out.emplace_back(s.substr(pos));
            break;
        }
        out.emplace_back(s.substr(pos, nxt - pos));
        pos = nxt + 1u;
    }
    return out;
}

bool parse_nonneg_count(const std::string& s, size_t& out) noexcept {
    const std::string t = trim_ascii(s);
    if (t.empty()) return false;
    for (unsigned char ch : t) {
        if (ch < '0' || ch > '9') return false;
    }
    char* end = nullptr;
    errno = 0;
    const unsigned long v = std::strtoul(t.c_str(), &end, 10);
    if (errno != 0 || end == t.c_str() || *end != '\0') return false;
    out = static_cast<size_t>(v);
    return true;
}

bool is_ipv4_literal(const std::string& host) noexcept {
    if (host.empty()) return false;
    struct in_addr a{};
    return inet_pton(AF_INET, host.c_str(), &a) == 1;
}

bool resolve_tcp_ipv4(const std::string& host, uint16_t port, sockaddr_in& out_sa, std::string& out_err) {
    ensure_wsa_once();
    std::memset(&out_sa, 0, sizeof(out_sa));
    out_sa.sin_family = AF_INET;
    out_sa.sin_port   = htons(port);

    const std::string trimmed = trim_ascii(host);
    if (trimmed.empty()) {
        out_err = "Empty server address";
        return false;
    }

    if (inet_pton(AF_INET, trimmed.c_str(), &out_sa.sin_addr) == 1) {
        return true;
    }

    struct addrinfo hints{};
    hints.ai_family   = AF_INET;
    hints.ai_socktype = SOCK_STREAM;
    hints.ai_protocol = IPPROTO_TCP;

    char port_buf[16] = {};
    std::snprintf(port_buf, sizeof(port_buf), "%u", static_cast<unsigned>(port));

    struct addrinfo* res = nullptr;
    const int rc = ::getaddrinfo(trimmed.c_str(), port_buf, &hints, &res);
    if (rc != 0 || !res) {
        out_err = "DNS lookup failed for '" + trimmed + "'";
        if (res) ::freeaddrinfo(res);
        return false;
    }

    bool ok = false;
    for (struct addrinfo* p = res; p != nullptr; p = p->ai_next) {
        if (p->ai_family == AF_INET && p->ai_addr && p->ai_addrlen >= sizeof(sockaddr_in)) {
            std::memcpy(&out_sa, p->ai_addr, sizeof(sockaddr_in));
            ok = true;
            break;
        }
    }
    ::freeaddrinfo(res);
    if (!ok) {
        out_err = "No IPv4 address for '" + trimmed + "'";
    }
    return ok;
}

bool start_nonblocking_tcp_connect(const sockaddr_in& sa,
                                   SocketHandle& out_fd,
                                   bool& out_in_progress,
                                   std::string& out_err) {
    ensure_wsa_once();
    out_fd          = kInvalidSock;
    out_in_progress = false;

    const SocketHandle s = ::socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (s == kInvalidSock) {
        out_err = "TCP socket() failed";
        return false;
    }

    int one = 1;
#if defined(SO_NOSIGPIPE)
    (void)::setsockopt(s, SOL_SOCKET, SO_NOSIGPIPE, reinterpret_cast<const char*>(&one), sizeof(one));
#endif
    (void)::setsockopt(s, IPPROTO_TCP, TCP_NODELAY, reinterpret_cast<const char*>(&one), sizeof(one));

#if defined(_WIN32)
    u_long nonblock = 1u;
    if (ioctlsocket(s, FIONBIO, &nonblock) != 0) {
        close_sock(s);
        out_err = "ioctlsocket(FIONBIO) failed";
        return false;
    }
#else
    const int flags = ::fcntl(s, F_GETFL, 0);
    if (flags < 0 || ::fcntl(s, F_SETFL, flags | O_NONBLOCK) < 0) {
        close_sock(s);
        out_err = "fcntl(O_NONBLOCK) failed";
        return false;
    }
#endif

    const int rc = ::connect(s, reinterpret_cast<const sockaddr*>(&sa),
                             static_cast<socklen_t>(sizeof(sa)));
    if (rc == 0) {
        out_fd          = s;
        out_in_progress = false;
        return true;
    }

    const int err = last_sock_err();
    if (is_would_block(err)) {
        out_fd          = s;
        out_in_progress = true;
        return true;
    }

    close_sock(s);
    out_err = "TCP connect() failed (err=" + std::to_string(err) + ")";
    return false;
}

enum class TcpConnProbe : uint8_t {
    Pending = 0,
    Ready   = 1,
    Failed  = 2,
};

TcpConnProbe probe_tcp_connect(SocketHandle s, std::string& out_err) {
    if (s == kInvalidSock) return TcpConnProbe::Failed;
#if defined(_WIN32)
    fd_set wfds;
    fd_set efds;
    FD_ZERO(&wfds);
    FD_ZERO(&efds);
    FD_SET(s, &wfds);
    FD_SET(s, &efds);
    timeval tv{0, 0};
    const int n = ::select(0, nullptr, &wfds, &efds, &tv);
    if (n == 0) return TcpConnProbe::Pending;
    if (n < 0) {
        out_err = "TCP select() failed";
        return TcpConnProbe::Failed;
    }
    int so_err = 0;
    int len = sizeof(so_err);
    if (::getsockopt(s, SOL_SOCKET, SO_ERROR, reinterpret_cast<char*>(&so_err), &len) != 0 || so_err != 0) {
        out_err = "TCP connect error (" + std::to_string(so_err) + ")";
        return TcpConnProbe::Failed;
    }
    return FD_ISSET(s, &efds) ? TcpConnProbe::Failed : TcpConnProbe::Ready;
#else
    struct pollfd pfd{};
    pfd.fd     = s;
    pfd.events = POLLOUT;
    const int n = ::poll(&pfd, 1, 0);
    if (n == 0) return TcpConnProbe::Pending;
    if (n < 0) {
        if (errno == EINTR) return TcpConnProbe::Pending;
        out_err = "TCP poll() failed";
        return TcpConnProbe::Failed;
    }
    int so_err = 0;
    socklen_t len = sizeof(so_err);
    if (::getsockopt(s, SOL_SOCKET, SO_ERROR, &so_err, &len) != 0 || so_err != 0) {
        out_err = "TCP connect failed (" + std::string(std::strerror(so_err)) + ")";
        return TcpConnProbe::Failed;
    }
    if ((pfd.revents & (POLLERR | POLLHUP | POLLNVAL)) != 0 && (pfd.revents & POLLOUT) == 0) {
        out_err = "TCP connection refused";
        return TcpConnProbe::Failed;
    }
    return TcpConnProbe::Ready;
#endif
}

std::string format_lobby_addr_arg(uint16_t match_port) {
    const uint16_t p = (match_port == 0u) ? kCccasterLobbyMatchPort : match_port;
    // Live server testing (150.230.44.244:3502) proved HOST,<name>|<port> and CCHAL,<id>|<port>
    // require bare "<port>" (no leading ':') so peer CLOBBY publishes "<ext_ip>:<port>"; a leading
    // ":" leaves the peer's CLOBBY address as "None".
    return std::to_string(static_cast<unsigned>(p));
}

bool looks_like_host_addr_token(const std::string& tok) {
    std::string ip;
    uint16_t port = 0u;
    if (tok.find(':') == std::string::npos) return false;
    return parse_lobby_ipv4_and_port(tok, ip, port, 0u) && !ip.empty() && port != 0u;
}

std::string extract_public_room_code(const std::string& entry) {
    const std::vector<std::string> sub = split_char(entry, kCccasterLobbySubSep);
    if (!sub.empty()) {
        const std::string cand = normalize_lobby_code(sub[0]);
        if (is_valid_lobby_code(cand)) return cand;
    }
    std::string head;
    for (unsigned char ch : trim_ascii(entry)) {
        if (std::isalnum(ch) != 0) {
            head.push_back(static_cast<char>(ch));
        } else {
            break;
        }
    }
    if (is_valid_lobby_code(head)) return head;
    return std::string{};
}

} // namespace

// -----------------------------------------------------------------------------
// Pure Lobby & Relay Helpers
// -----------------------------------------------------------------------------

bool is_valid_lobby_code(const std::string& code) noexcept {
    // Disassembled rule at 0x004660b0: length in [2..8], every char ASCII alphanumeric
    if (code.size() < 2u || code.size() > 8u) return false;
    for (unsigned char ch : code) {
        if (std::isalnum(ch) == 0) return false;
    }
    return true;
}

std::string sanitize_lobby_token(const std::string& raw, size_t max_len) {
    std::string trimmed = trim_ascii(raw);
    std::string out;
    out.reserve(std::min(trimmed.size(), max_len));
    for (unsigned char ch : trimmed) {
        if (ch < 0x20u || ch == 0x7Fu) continue;
        if (ch == ',' || ch == '|') continue;
        out.push_back(static_cast<char>(ch));
        if (out.size() >= max_len) break;
    }
    return trim_ascii(out);
}

std::string normalize_lobby_code(const std::string& raw) {
    std::string out;
    for (unsigned char ch : raw) {
        if (std::isalnum(ch) != 0) {
            out.push_back(static_cast<char>(ch));
        }
    }
    return out;
}

std::string lobby_unescape_percent(const std::string& raw) {
    // Exact recursive logic from 0x005a6670: replace "%%" with "%"
    std::string out;
    out.reserve(raw.size());
    for (size_t i = 0u; i < raw.size(); ++i) {
        if (raw[i] == '%' && (i + 1u) < raw.size() && raw[i + 1u] == '%') {
            out.push_back('%');
            ++i;
        } else {
            out.push_back(raw[i]);
        }
    }
    return out;
}

bool parse_lobby_ipv4_and_port(const std::string& text,
                               std::string& out_ip,
                               uint16_t& out_port,
                               uint16_t default_port) {
    out_ip.clear();
    out_port = 0u;

    const std::string s = trim_ascii(text);
    if (s.empty()) return false;

    const size_t colon = s.rfind(':');
    if (colon == std::string::npos) {
        if (is_ipv4_literal(s)) {
            out_ip   = s;
            out_port = default_port;
            return true;
        }
        size_t p = 0u;
        if (parse_nonneg_count(s, p) && p >= 1u && p <= 65535u) {
            out_port = static_cast<uint16_t>(p);
            return true;
        }
        return false;
    }

    std::string host_part = trim_ascii(s.substr(0u, colon));
    while (!host_part.empty() && host_part.back() == ':') {
        host_part.pop_back();
    }
    host_part = trim_ascii(host_part);
    const std::string port_part = trim_ascii(s.substr(colon + 1u));
    size_t p = 0u;
    if (!parse_nonneg_count(port_part, p) || p == 0u || p > 65535u) {
        return false;
    }
    if (!host_part.empty() && !is_ipv4_literal(host_part)) {
        return false;
    }
    out_ip   = host_part;
    out_port = static_cast<uint16_t>(p);
    return !out_ip.empty() || out_port != 0u;
}

std::string format_lobby_create(const std::string& player_name, bool is_private) {
    std::string name = sanitize_lobby_token(player_name, 24u);
    if (name.empty()) name = "iOS";
    const std::string msg = "CCREATE," + name + "|" + (is_private ? "Private" : "Public");
    return lobby_unescape_percent(msg);
}

std::string format_lobby_join(const std::string& player_name, const std::string& code) {
    std::string name = sanitize_lobby_token(player_name, 24u);
    if (name.empty()) name = "iOS";
    const std::string clean_code = normalize_lobby_code(code);
    const std::string msg = "CJOIN," + name + "|" + clean_code;
    return lobby_unescape_percent(msg);
}

std::string format_lobby_list_public() {
    // Disassembled 0x0046c1bd / 0x0046f289: Public Lobbies tab sends "CLIST,none"
    return "CLIST,none";
}

std::string format_lobby_list_default() {
    // Disassembled 0x0046d870 / 0x0046f0a1: Legacy default lobby sends "LIST,none"
    return "LIST,none";
}

std::string format_lobby_refresh_room(bool is_public_type) {
    // Disassembled 0x0046ed9a: Inside any room (Public or Private), timer refreshes with "CLOBBY,none"
    (void)is_public_type;
    return "CLOBBY,none";
}

std::string format_lobby_host(const std::string& player_name, const std::string& addr_port) {
    std::string name = sanitize_lobby_token(player_name, 24u);
    if (name.empty()) name = "iOS";
    const std::string clean_addr = sanitize_lobby_token(addr_port, 32u);
    return lobby_unescape_percent("HOST," + name + "|" + clean_addr);
}

std::string format_lobby_challenge(const std::string& target_name, const std::string& addr_port) {
    const std::string target = sanitize_lobby_token(target_name, 24u);
    const std::string clean_addr = sanitize_lobby_token(addr_port, 32u);
    return lobby_unescape_percent("CCHAL," + target + "|" + clean_addr);
}

std::string format_lobby_preaccept(const std::string& target_name) {
    return lobby_unescape_percent("CPREACCEPT," + sanitize_lobby_token(target_name, 24u));
}

std::string format_lobby_accept(const std::string& target_name) {
    return lobby_unescape_percent("CACCEPT," + sanitize_lobby_token(target_name, 24u));
}

std::string format_lobby_unhost() {
    return "UNHOST,none";
}

std::string format_lobby_end() {
    return "CEND,";
}

std::string format_lobby_ping_reply() {
    return "5";
}

namespace {

void split_player_name_and_tag(const std::string& raw_col0,
                               std::string& out_name,
                               std::string& out_tag) {
    const size_t bar = raw_col0.find('|');
    if (bar == std::string::npos) {
        out_name = trim_ascii(raw_col0);
        out_tag.clear();
        return;
    }
    out_name = trim_ascii(raw_col0.substr(0u, bar));
    out_tag  = trim_ascii(raw_col0.substr(bar + 1u));
}

LobbyPlayerEntry parse_lobby_player_tuple(const std::string& token) {
    LobbyPlayerEntry entry{};
    const std::vector<std::string> sub = split_char(token, kCccasterLobbySubSep);
    if (sub.empty()) return entry;

    std::string inline_tag;
    split_player_name_and_tag(sub[0], entry.name, inline_tag);
    if (sub.size() >= 3u && !trim_ascii(sub[2]).empty()) {
        entry.target_name = trim_ascii(sub[2]);
    } else {
        entry.target_name = entry.name;
    }

    if (sub.size() >= 2u) {
        const std::string s1 = trim_ascii(sub[1]);
        std::string ip;
        uint16_t port = 0u;
        if (!s1.empty() && !iequals_ascii(s1, "None")) {
            if (parse_lobby_ipv4_and_port(s1, ip, port, 0u) && !ip.empty() && port != 0u) {
                const std::string normalized_addr =
                    ip + ":" + std::to_string(static_cast<unsigned>(port));
                entry.addr_port    = normalized_addr;
                entry.is_hosting   = true;
                entry.status_label = "Hosting " + normalized_addr;
            } else {
                entry.addr_port    = s1;
                entry.is_hosting   = false;
                entry.status_label = s1;
            }
        } else {
            entry.is_hosting   = false;
            entry.status_label = inline_tag.empty() ? std::string("Waiting") : inline_tag;
        }
    } else {
        entry.is_hosting   = false;
        entry.status_label = inline_tag.empty() ? std::string("Waiting") : inline_tag;
    }
    return entry;
}

bool is_lobby_delim_char(char ch) noexcept {
    return ch == '\0' || ch == '\r' || ch == '\n';
}

bool starts_with_str(const std::string& s, size_t offset, const char* lit) noexcept {
    const size_t len = std::strlen(lit);
    return offset + len <= s.size() && s.compare(offset, len, lit) == 0;
}

bool is_strict_prefix_of_lit(const std::string& s, const char* lit) noexcept {
    const size_t len = std::strlen(lit);
    return !s.empty() && s.size() < len && std::memcmp(s.data(), lit, s.size()) == 0;
}

void split_coalesced_chunk(const std::string& chunk, std::vector<std::string>& out) {
    static constexpr std::array<const char*, 9> kMarkers = {
        "PINGTEST",
        "CCREATE\x1f",
        "CLOBBY\x1f",
        "CLIST\x1f",
        "CERROR\x1f",
        "CJOINF\x1f",
        "CCHAL\x1f",
        "HOST\x1f",
        "LIST\x1f",
    };

    size_t start = 0u;
    while (start < chunk.size()) {
        if (starts_with_str(chunk, start, "PINGTEST")) {
            out.emplace_back("PINGTEST");
            start += 8u;
            continue;
        }
        if (starts_with_str(chunk, start, "SUCCESS")) {
            const size_t after = start + 7u;
            if (after == chunk.size()) {
                out.emplace_back("SUCCESS");
                break;
            }
            bool marker_follows = false;
            for (const char* m : kMarkers) {
                if (starts_with_str(chunk, after, m)) {
                    marker_follows = true;
                    break;
                }
            }
            if (marker_follows) {
                out.emplace_back("SUCCESS");
                start = after;
                continue;
            }
        }

        size_t next_pos = std::string::npos;
        for (const char* m : kMarkers) {
            const size_t found = chunk.find(m, start + 1u);
            if (found != std::string::npos && found < next_pos) {
                next_pos = found;
            }
        }
        if (next_pos == std::string::npos) {
            out.push_back(chunk.substr(start));
            break;
        }
        out.push_back(chunk.substr(start, next_pos - start));
        start = next_pos;
    }
}

bool is_incomplete_unterminated_tail(const std::string& tail) {
    if (tail.empty()) return false;
    if (tail.size() >= 8192u) return false;

    static constexpr std::array<const char*, 10> kLeadPrefixes = {
        "PINGTEST",
        "SUCCESS",
        "CCREATE\x1f",
        "CLOBBY\x1f",
        "CLIST\x1f",
        "CERROR\x1f",
        "CJOINF\x1f",
        "CCHAL\x1f",
        "HOST\x1f",
        "LIST\x1f",
    };

    if (tail.find(kCccasterLobbyFieldSep) == std::string::npos) {
        for (const char* lit : kLeadPrefixes) {
            if (is_strict_prefix_of_lit(tail, lit)) {
                return true;
            }
        }
        return false;
    }

    if (tail.back() == kCccasterLobbySubSep) {
        return true;
    }

    const size_t sep = tail.find(kCccasterLobbyFieldSep);
    if (sep != std::string::npos && sep + 1u == tail.size()) {
        // "<CMD>\x1f" with no payload field yet
        return true;
    }

    const std::vector<std::string> tokens = split_char(tail, kCccasterLobbyFieldSep);
    if (!tokens.empty() && tokens[0] == "CCREATE") {
        if (tokens.size() < 3u || tokens.back().empty()) {
            return true;
        }
        size_t declared = 0u;
        if (parse_nonneg_count(tokens[1], declared) && tokens.size() < (2u + declared + 1u)) {
            return true;
        }
    }
    if (tokens.size() >= 2u &&
        (tokens[0] == "CLOBBY" || tokens[0] == "CLIST" || tokens[0] == "LIST")) {
        size_t declared = 0u;
        if (parse_nonneg_count(tokens[1], declared) && declared > 0u) {
            size_t item_count = 0u;
            for (size_t i = 2u; i < tokens.size(); ++i) {
                if (!tokens[i].empty()) ++item_count;
            }
            if (item_count < declared) {
                return true;
            }
        }
    }
    return false;
}

} // namespace

std::vector<std::string> split_lobby_tcp_frames(std::string& rx_buffer) {
    std::vector<std::string> out;
    auto strip_leading_delims = [&]() {
        size_t skip = 0u;
        while (skip < rx_buffer.size() && is_lobby_delim_char(rx_buffer[skip])) {
            ++skip;
        }
        if (skip > 0u) rx_buffer.erase(0u, skip);
    };

    strip_leading_delims();
    static constexpr std::array<const char*, 9> kCoalesceMarkers = {
        "PINGTEST",
        "CCREATE\x1f",
        "CLOBBY\x1f",
        "CLIST\x1f",
        "CERROR\x1f",
        "CJOINF\x1f",
        "CCHAL\x1f",
        "HOST\x1f",
        "LIST\x1f",
    };

    while (!rx_buffer.empty()) {
        if (starts_with_str(rx_buffer, 0u, "PINGTEST")) {
            out.emplace_back("PINGTEST");
            rx_buffer.erase(0u, 8u);
            strip_leading_delims();
            continue;
        }

        size_t delim_pos = std::string::npos;
        for (size_t i = 0u; i < rx_buffer.size(); ++i) {
            if (is_lobby_delim_char(rx_buffer[i])) {
                delim_pos = i;
                break;
            }
        }
        if (delim_pos != std::string::npos) {
            const std::string chunk = rx_buffer.substr(0u, delim_pos);
            rx_buffer.erase(0u, delim_pos + 1u);
            strip_leading_delims();
            if (!chunk.empty()) {
                split_coalesced_chunk(chunk, out);
            }
            continue;
        }

        if (starts_with_str(rx_buffer, 0u, "SUCCESS")) {
            if (rx_buffer.size() == 7u) {
                out.emplace_back("SUCCESS");
                rx_buffer.clear();
                break;
            }
            bool marker_follows = false;
            for (const char* m : kCoalesceMarkers) {
                if (starts_with_str(rx_buffer, 7u, m)) {
                    marker_follows = true;
                    break;
                }
            }
            if (marker_follows) {
                out.emplace_back("SUCCESS");
                rx_buffer.erase(0u, 7u);
                continue;
            }
        }

        size_t next_pos = std::string::npos;
        for (const char* m : kCoalesceMarkers) {
            const size_t found = rx_buffer.find(m, 1u);
            if (found != std::string::npos && found < next_pos) {
                next_pos = found;
            }
        }
        if (next_pos != std::string::npos) {
            const std::string chunk = rx_buffer.substr(0u, next_pos);
            rx_buffer.erase(0u, next_pos);
            if (!chunk.empty()) {
                out.push_back(chunk);
            }
            continue;
        }

        if (is_incomplete_unterminated_tail(rx_buffer)) {
            break;
        }

        out.push_back(std::move(rx_buffer));
        rx_buffer.clear();
        break;
    }

    return out;
}

ParsedLobbyMessage parse_lobby_message(const std::string& raw) {
    ParsedLobbyMessage res{};
    if (raw.empty()) return res;

    const std::vector<std::string> tokens = split_char(raw, kCccasterLobbyFieldSep);
    if (tokens.empty() || tokens[0].empty()) return res;

    const std::string& cmd = tokens[0];
    if (cmd == "PINGTEST") {
        res.kind = LobbyInboundKind::PingTest;
        return res;
    }
    if (cmd == "SUCCESS") {
        res.kind = LobbyInboundKind::Success;
        return res;
    }
    if (cmd == "CERROR" || cmd == "CJOINF") {
        res.kind = LobbyInboundKind::Error;
        for (size_t i = 1u; i < tokens.size(); ++i) {
            if (tokens[i].empty()) continue;
            if (!res.error_text.empty()) res.error_text += " ";
            res.error_text += tokens[i];
        }
        if (res.error_text.empty()) res.error_text = cmd;
        return res;
    }
    if (cmd == "HOST") {
        res.kind = LobbyInboundKind::Host;
        if (tokens.size() >= 2u) {
            const std::string v = trim_ascii(tokens[1]);
            res.host_accepted = (iequals_ascii(v, "True") || v == "1");
            if (!res.host_accepted && !v.empty() && !iequals_ascii(v, "False") && v != "0") {
                res.error_text = v;
            }
        }
        return res;
    }
    if (cmd == "CCHAL") {
        res.kind = LobbyInboundKind::Chal;
        if (tokens.size() >= 2u) {
            const std::vector<std::string> sub = split_char(tokens[1], kCccasterLobbySubSep);
            if (!sub.empty()) {
                const std::string s0 = trim_ascii(sub[0]);
                if (!s0.empty() && !iequals_ascii(s0, "OK")) {
                    if (looks_like_host_addr_token(s0)) {
                        res.chal_addr_port = s0;
                    } else {
                        res.chal_opponent = s0;
                    }
                }
            }
            for (size_t k = 1u; k < sub.size(); ++k) {
                if (looks_like_host_addr_token(sub[k])) {
                    res.chal_addr_port = trim_ascii(sub[k]);
                    break;
                }
            }
            if (sub.size() >= 3u && !res.chal_addr_port.empty()) {
                const std::string s2 = trim_ascii(sub[2]);
                if (!s2.empty() && !iequals_ascii(s2, "OK") && !looks_like_host_addr_token(s2)) {
                    res.chal_opponent = s2;
                }
            }
        }
        if (tokens.size() >= 3u) {
            for (size_t i = 2u; i < tokens.size(); ++i) {
                if (looks_like_host_addr_token(tokens[i])) {
                    res.chal_addr_port = trim_ascii(tokens[i]);
                    break;
                }
                const std::vector<std::string> sub = split_char(tokens[i], kCccasterLobbySubSep);
                for (const std::string& part : sub) {
                    if (looks_like_host_addr_token(part)) {
                        res.chal_addr_port = trim_ascii(part);
                        break;
                    }
                }
                if (!res.chal_addr_port.empty()) break;
            }
        }
        return res;
    }
    if (cmd == "CLIST" || cmd == "LIST") {
        res.kind = LobbyInboundKind::List;
        size_t idx = 1u;
        size_t declared_count = 0u;
        if (tokens.size() >= 2u && parse_nonneg_count(tokens[1], declared_count)) {
            idx = 2u;
        }
        for (; idx < tokens.size(); ++idx) {
            if (tokens[idx].empty()) continue;
            const std::vector<std::string> sub = split_char(tokens[idx], kCccasterLobbySubSep);
            LobbyPublicRoom room{};
            room.code = !sub.empty() ? extract_public_room_code(sub[0])
                                     : extract_public_room_code(tokens[idx]);
            if (sub.size() >= 2u) {
                if (!room.code.empty() && trim_ascii(sub[0]) == room.code) {
                    size_t pcount = 0u;
                    if (parse_nonneg_count(sub[1], pcount)) {
                        room.label = std::to_string(pcount) + (pcount == 1u ? " player" : " players");
                    } else {
                        room.label = trim_ascii(sub[1]);
                    }
                } else {
                    room.label = trim_ascii(sub[0] + "   " + sub[1]);
                }
            } else {
                std::string label = tokens[idx];
                std::replace(label.begin(), label.end(), kCccasterLobbySubSep, ' ');
                room.label = trim_ascii(label);
            }
            if (!room.code.empty() || !room.label.empty()) {
                res.public_rooms.push_back(std::move(room));
            }
        }
        return res;
    }
    if (cmd == "CCREATE" || cmd == "CLOBBY") {
        res.kind = (cmd == "CCREATE") ? LobbyInboundKind::Create : LobbyInboundKind::Lobby;

        size_t end_idx = tokens.size();
        size_t idle_count = 0u;
        size_t start_idx  = 1u;
        const bool has_count = (tokens.size() >= 2u && parse_nonneg_count(tokens[1], idle_count));
        if (has_count) {
            start_idx = 2u;
        }

        if (cmd == "CCREATE" && tokens.size() >= 2u) {
            const std::string& back = tokens.back();
            const bool back_has_sub = (back.find(kCccasterLobbySubSep) != std::string::npos);
            const size_t min_tokens_for_code = has_count ? (2u + idle_count + 1u) : 2u;
            if (!back_has_sub && is_valid_lobby_code(back) && tokens.size() >= min_tokens_for_code) {
                res.room_code = back;
                end_idx = tokens.size() - 1u;
            }
        }

        if (!has_count) {
            idle_count = (end_idx > 1u) ? (end_idx - 1u) : 0u;
        }

        const size_t idle_end = std::min(end_idx, start_idx + idle_count);
        for (size_t i = start_idx; i < idle_end; ++i) {
            if (tokens[i].empty()) continue;
            LobbyPlayerEntry entry = parse_lobby_player_tuple(tokens[i]);
            if (!entry.name.empty() || !entry.target_name.empty()) {
                res.players.push_back(std::move(entry));
            }
        }

        // Hosting or active-match pairs following idle list
        for (size_t i = idle_end; i < end_idx; ++i) {
            if (tokens[i].empty()) continue;
            const std::vector<std::string> sub = split_char(tokens[i], kCccasterLobbySubSep);
            if (sub.empty() || trim_ascii(sub[0]).empty()) continue;

            if (sub.size() >= 2u && looks_like_host_addr_token(sub[1])) {
                LobbyPlayerEntry entry = parse_lobby_player_tuple(tokens[i]);
                bool merged = false;
                for (LobbyPlayerEntry& ex : res.players) {
                    if ((!entry.target_name.empty() && ex.target_name == entry.target_name) ||
                        ex.name == entry.name) {
                        ex.is_hosting   = true;
                        ex.addr_port    = entry.addr_port;
                        ex.status_label = entry.status_label;
                        merged = true;
                        break;
                    }
                }
                if (!merged) res.players.push_back(std::move(entry));
            } else {
                std::string p1;
                std::string p1_tag;
                split_player_name_and_tag(sub[0], p1, p1_tag);
                if (p1.empty()) continue;
                std::string p2;
                std::string p2_tag;
                if (sub.size() >= 2u) {
                    split_player_name_and_tag(sub[1], p2, p2_tag);
                }
                bool merged = false;
                for (LobbyPlayerEntry& ex : res.players) {
                    if (ex.target_name == p1 || ex.name == p1) {
                        if (!p2.empty() && !ex.is_hosting) {
                            ex.status_label = "Playing vs " + p2;
                        }
                        merged = true;
                        break;
                    }
                }
                if (!merged) {
                    LobbyPlayerEntry entry{};
                    entry.name         = p1;
                    entry.target_name  = p1;
                    entry.is_hosting   = false;
                    entry.status_label = p2.empty()
                                             ? (p1_tag.empty() ? std::string("In Match") : p1_tag)
                                             : ("Playing vs " + p2);
                    res.players.push_back(std::move(entry));
                }
            }
        }
        return res;
    }

    return res;
}

std::vector<uint8_t> encode_relay_listen_control(uint16_t local_port, bool is_udp) {
    // Verified in cccaster.v3.1.exe (0x0047f6eb) & live melty.argoneus.com:3939:
    // 'U' (0x55) = UDP tunnel, 'T' (0x54) = TCP tunnel, followed by uint16_le port (3 bytes total).
    const uint8_t tag = is_udp ? static_cast<uint8_t>('U') : static_cast<uint8_t>('T');
    return {
        tag,
        static_cast<uint8_t>(local_port & 0xFFu),
        static_cast<uint8_t>((local_port >> 8u) & 0xFFu),
    };
}

std::vector<uint8_t> encode_relay_connect_control(const std::string& peer_ip,
                                                  uint16_t peer_port,
                                                  bool is_udp) {
    // Verified in cccaster.v3.1.exe (0x0047fae2) & live melty.argoneus.com:3939:
    // 'U' (0x55) = UDP tunnel, 'T' (0x54) = TCP tunnel, followed by "<ip>:<port>".
    const char tag = is_udp ? 'U' : 'T';
    const std::string payload = std::string(1u, tag) + peer_ip + ":" + std::to_string(peer_port);
    return std::vector<uint8_t>(payload.begin(), payload.end());
}

std::vector<uint8_t> encode_relay_udp_probe(uint8_t mode_flag, uint32_t token) {
    // Disassembled 0x00481140..0x00481479: 5-byte UDP probe [mode (0=listen/1=connect), uint32_le token]
    return {
        mode_flag,
        static_cast<uint8_t>(token & 0xFFu),
        static_cast<uint8_t>((token >> 8u) & 0xFFu),
        static_cast<uint8_t>((token >> 16u) & 0xFFu),
        static_cast<uint8_t>((token >> 24u) & 0xFFu),
    };
}

ParsedRelayMessage parse_relay_tcp_message(const uint8_t* data, size_t len) {
    ParsedRelayMessage out{};
    if (!data || len == 0u) return out;

    // "MatchInfo" (9B) + uint32_le (4B) = 13B (0x00481e8d)
    if (len >= 13u && std::memcmp(data, "MatchInfo", 9u) == 0) {
        out.kind = RelayInboundKind::MatchInfo;
        out.token = static_cast<uint32_t>(data[9]) |
                    (static_cast<uint32_t>(data[10]) << 8u) |
                    (static_cast<uint32_t>(data[11]) << 16u) |
                    (static_cast<uint32_t>(data[12]) << 24u);
        out.consumed = 13u;
        return out;
    }

    // "TunInfo" (7B) + uint32_le (4B) + NUL-terminated "<ip>:<port>" (0x00482420 -> 0x00460520)
    if (len >= 12u && std::memcmp(data, "TunInfo", 7u) == 0) {
        size_t nul_pos = 11u;
        const size_t max_scan = std::min(len, size_t{11u + 32u});
        while (nul_pos < max_scan && data[nul_pos] != 0u) {
            ++nul_pos;
        }
        if (nul_pos < max_scan && data[nul_pos] == 0u) {
            out.kind = RelayInboundKind::TunInfo;
            out.token = static_cast<uint32_t>(data[7]) |
                        (static_cast<uint32_t>(data[8]) << 8u) |
                        (static_cast<uint32_t>(data[9]) << 16u) |
                        (static_cast<uint32_t>(data[10]) << 24u);
            const std::string raw_addr(reinterpret_cast<const char*>(data + 11u), nul_pos - 11u);
            std::string parsed_ip;
            uint16_t parsed_port = 0u;
            if (parse_lobby_ipv4_and_port(raw_addr, parsed_ip, parsed_port, 0u) && !parsed_ip.empty()) {
                out.peer_ip   = std::move(parsed_ip);
                out.peer_port = parsed_port;
            } else {
                out.peer_ip   = trim_ascii(raw_addr);
                out.peer_port = 0u;
            }
            out.consumed = nul_pos + 1u;
            return out;
        }
    }

    return out;
}

// -----------------------------------------------------------------------------
// CccasterLobbyClient::Impl
// -----------------------------------------------------------------------------

struct CccasterLobbyClient::Impl {
    enum class PendingOp : uint8_t {
        None = 0,
        CreateRoom,
        JoinRoom,
        ListPublic,
    };

    mutable std::mutex mutex;
    SocketHandle sock_fd = kInvalidSock;
    bool pending_dns     = false;
    bool tcp_connecting  = false;
    uint64_t connect_started_ms = 0u;
    uint64_t last_refresh_ms    = 0u;

    std::string pending_host;
    uint16_t    pending_port = kCccasterDefaultLobbyPort;

    CccasterLobbyConfig config{};
    PendingOp pending_op = PendingOp::None;
    uint16_t local_match_port = kCccasterLobbyMatchPort;
    bool waiting_cchal_host   = false;

    std::string rx_buffer;
    std::string tx_buffer;
    CccasterLobbyStatus status{};
    std::deque<LobbyChallengeInfo> pending_challenges;

    void reset_locked() {
        close_sock(sock_fd);
        sock_fd             = kInvalidSock;
        pending_dns         = false;
        tcp_connecting      = false;
        connect_started_ms  = 0u;
        last_refresh_ms     = 0u;
        pending_host.clear();
        pending_port        = kCccasterDefaultLobbyPort;
        pending_op          = PendingOp::None;
        waiting_cchal_host  = false;
        rx_buffer.clear();
        tx_buffer.clear();
        pending_challenges.clear();

        status.state        = LobbyConnState::Disconnected;
        status.connected    = false;
        status.in_room      = false;
        status.is_hosting   = false;
        status.in_match     = false;
        status.room_code.clear();
        status.opponent_name.clear();
        status.opponent_addr.clear();
        status.players.clear();
        status.state_label  = "Disconnected";
        status.last_error.clear();
    }

    void set_error_locked(const std::string& err, bool keep_room = false) {
        if (!keep_room) {
            close_sock(sock_fd);
            sock_fd            = kInvalidSock;
            pending_dns        = false;
            tcp_connecting     = false;
            waiting_cchal_host = false;
            status.connected   = false;
            status.in_room     = false;
            status.is_hosting  = false;
            status.in_match    = false;
        }
        status.state       = keep_room ? status.state : LobbyConnState::Error;
        status.last_error  = err;
        status.state_label = err;
    }

    void queue_send_locked(const std::string& msg) {
        if (sock_fd == kInvalidSock || msg.empty()) return;
        tx_buffer.append(msg);
        flush_tx_locked();
    }

    void flush_tx_locked() {
        if (sock_fd == kInvalidSock || tcp_connecting || tx_buffer.empty()) return;
        while (!tx_buffer.empty()) {
#if defined(_WIN32)
            const int sent = ::send(sock_fd, tx_buffer.data(), static_cast<int>(tx_buffer.size()), 0);
#else
            const ssize_t sent = ::send(sock_fd, tx_buffer.data(), tx_buffer.size(), 0);
#endif
            if (sent > 0) {
                tx_buffer.erase(0u, static_cast<size_t>(sent));
                continue;
            }
            if (sent == 0) break;
            const int err = last_sock_err();
            if (is_would_block(err)) break;
            set_error_locked("Lobby TCP send failed");
            break;
        }
    }

    bool start_connect_resolved_locked(const std::string& host, uint16_t port, uint64_t now_ms) {
        sockaddr_in sa{};
        std::string err;
        if (!resolve_tcp_ipv4(host, port, sa, err)) {
            set_error_locked(err);
            return false;
        }
        bool in_prog = false;
        SocketHandle fd = kInvalidSock;
        if (!start_nonblocking_tcp_connect(sa, fd, in_prog, err)) {
            set_error_locked(err);
            return false;
        }

        sock_fd            = fd;
        tcp_connecting     = in_prog;
        connect_started_ms = now_ms;
        status.connected   = !in_prog;
        status.state       = in_prog ? LobbyConnState::Connecting : LobbyConnState::Connected;
        status.state_label = in_prog ? ("Connecting to " + status.server_addr + "...")
                                     : ("Connected to " + status.server_addr);
        return true;
    }

    bool ensure_tcp_locked(const std::string& host, uint16_t port, uint64_t now_ms) {
        const std::string target_host = trim_ascii(host).empty()
                                            ? std::string(kCccasterDefaultLobbyHost)
                                            : trim_ascii(host);
        const uint16_t target_port    = (port == 0u) ? kCccasterDefaultLobbyPort : port;
        const std::string addr_str    = target_host + ":" + std::to_string(target_port);

        if ((sock_fd != kInvalidSock || pending_dns) && status.server_addr == addr_str) {
            return true;
        }

        reset_locked();
        status.server_addr = addr_str;
        pending_host       = target_host;
        pending_port       = target_port;

        // Avoid blocking the UI thread with synchronous DNS for non-IPv4 hostnames;
        // numeric IPv4 literals (like default 150.230.44.244) connect non-blockingly immediately.
        if (!is_ipv4_literal(target_host)) {
            pending_dns        = true;
            connect_started_ms = now_ms;
            status.connected   = false;
            status.state       = LobbyConnState::Connecting;
            status.state_label = "Resolving " + target_host + "...";
            return true;
        }

        return start_connect_resolved_locked(target_host, target_port, now_ms);
    }

    void execute_pending_locked(uint64_t now_ms) {
        if (!status.connected || tcp_connecting || pending_dns) return;
        switch (pending_op) {
            case PendingOp::CreateRoom: {
                pending_op = PendingOp::None;
                status.state       = LobbyConnState::CreatingRoom;
                status.state_label = "Creating room...";
                last_refresh_ms    = now_ms;
                queue_send_locked(format_lobby_create(config.player_name, config.is_private));
                break;
            }
            case PendingOp::JoinRoom: {
                pending_op = PendingOp::None;
                status.state       = LobbyConnState::JoiningRoom;
                status.state_label = "Joining " + config.room_code + "...";
                last_refresh_ms    = now_ms;
                queue_send_locked(format_lobby_join(config.player_name, config.room_code));
                break;
            }
            case PendingOp::ListPublic: {
                pending_op = PendingOp::None;
                status.state_label = "Loading public rooms...";
                queue_send_locked(format_lobby_list_public());
                break;
            }
            case PendingOp::None:
                break;
        }
    }

    void handle_parsed_locked(const ParsedLobbyMessage& msg, uint64_t now_ms) {
        switch (msg.kind) {
            case LobbyInboundKind::PingTest:
                queue_send_locked(format_lobby_ping_reply());
                break;

            case LobbyInboundKind::Error:
                status.last_error  = msg.error_text;
                waiting_cchal_host = false;
                if (!status.in_room) {
                    status.state       = LobbyConnState::Error;
                    status.state_label = msg.error_text;
                } else {
                    if (status.state == LobbyConnState::Challenging) {
                        status.state = LobbyConnState::InRoom;
                        status.opponent_name.clear();
                        status.opponent_addr.clear();
                    }
                    status.state_label = msg.error_text;
                }
                break;

            case LobbyInboundKind::Create:
                if (!msg.room_code.empty()) {
                    status.room_code = msg.room_code;
                }
                waiting_cchal_host = false;
                status.in_room     = true;
                status.is_hosting  = false;
                status.in_match    = false;
                status.players     = msg.players;
                status.last_error.clear();
                status.state       = LobbyConnState::InRoom;
                status.state_label = status.room_code.empty()
                                         ? std::string("In Room")
                                         : ("Room: " + status.room_code);
                last_refresh_ms = now_ms;
                break;

            case LobbyInboundKind::Lobby:
                if (!status.in_room && !config.room_code.empty()) {
                    status.room_code = config.room_code;
                }
                status.in_room = true;
                status.players = msg.players;
                status.last_error.clear();
                if (!status.is_hosting && !status.in_match &&
                    status.state != LobbyConnState::Challenging) {
                    status.state       = LobbyConnState::InRoom;
                    status.state_label = status.room_code.empty()
                                             ? std::string("In Room")
                                             : ("Room: " + status.room_code);
                }
                break;

            case LobbyInboundKind::Host:
                if (msg.host_accepted) {
                    status.in_room    = true;
                    status.is_hosting = true;
                    status.last_error.clear();
                    if (!status.in_match) {
                        status.state = LobbyConnState::WaitingHost;
                        status.state_label = "Hosting in room (" +
                            (status.room_code.empty() ? std::string("Lobby") : status.room_code) + ")";
                    }
                } else {
                    status.is_hosting  = false;
                    waiting_cchal_host = false;
                    status.last_error  = msg.error_text.empty()
                                             ? std::string("Server declined host request")
                                             : msg.error_text;
                    if (status.in_room && !status.in_match) {
                        status.state       = LobbyConnState::InRoom;
                        status.state_label = status.last_error;
                    }
                }
                break;

            case LobbyInboundKind::List:
                status.public_rooms = msg.public_rooms;
                if (!status.in_room) {
                    status.state_label = msg.public_rooms.empty()
                                             ? std::string("No public rooms found")
                                             : (std::to_string(msg.public_rooms.size()) + " public room(s)");
                }
                break;

            case LobbyInboundKind::Chal: {
                LobbyChallengeInfo info{};
                info.opponent_name = !msg.chal_opponent.empty() ? msg.chal_opponent : status.opponent_name;
                const std::string& raw_addr = !msg.chal_addr_port.empty() ? msg.chal_addr_port : status.opponent_addr;
                if (!raw_addr.empty() &&
                    parse_lobby_ipv4_and_port(raw_addr, info.peer_ip, info.peer_port, kCccasterLobbyMatchPort)) {
                    info.has_address = !info.peer_ip.empty();
                }

                if (!info.opponent_name.empty()) {
                    status.opponent_name = info.opponent_name;
                }
                if (!msg.chal_addr_port.empty()) {
                    status.opponent_addr = msg.chal_addr_port;
                }

                if (waiting_cchal_host) {
                    // Disassembled 0x0046b03e -> 0x004121c3: challenger becomes Host on :46318
                    waiting_cchal_host = false;
                    info.as_host       = true;
                    status.is_hosting  = true;
                    status.in_match    = false;
                    status.state       = LobbyConnState::WaitingHost;
                    status.state_label = info.opponent_name.empty()
                                             ? std::string("Hosting challenge...")
                                             : ("Hosting challenge vs " + info.opponent_name + "...");
                    pending_challenges.push_back(std::move(info));
                } else if (status.is_hosting) {
                    // Already listening as Host; only forward NAT punch info if peer IP:port supplied.
                    info.as_host = true;
                    if (info.has_address) {
                        pending_challenges.push_back(std::move(info));
                    }
                } else if (info.has_address) {
                    // Connect as Client to challenger's endpoint
                    info.as_host       = false;
                    status.in_match    = false;
                    status.state       = LobbyConnState::Challenging;
                    status.state_label = info.opponent_name.empty()
                                             ? std::string("Connecting to opponent...")
                                             : ("Connecting to " + info.opponent_name + "...");
                    pending_challenges.push_back(std::move(info));
                }
                break;
            }

            case LobbyInboundKind::Success:
                status.last_error.clear();
                break;

            case LobbyInboundKind::Unknown:
                break;
        }
    }

    void poll_locked(uint64_t now_ms) {
        if (pending_dns) {
            pending_dns = false;
            if (!start_connect_resolved_locked(pending_host, pending_port, now_ms)) {
                return;
            }
            if (!tcp_connecting) {
                execute_pending_locked(now_ms);
            }
        }

        if (sock_fd == kInvalidSock) return;

        if (tcp_connecting) {
            std::string err;
            const TcpConnProbe pr = probe_tcp_connect(sock_fd, err);
            if (pr == TcpConnProbe::Pending) {
                if (now_ms >= connect_started_ms && (now_ms - connect_started_ms) >= kCccasterLobbyConnectMs) {
                    set_error_locked("Lobby server connect timed out (" + status.server_addr + ")");
                }
                return;
            }
            if (pr == TcpConnProbe::Failed) {
                set_error_locked(err.empty() ? ("Cannot reach " + status.server_addr) : err);
                return;
            }
            tcp_connecting   = false;
            status.connected = true;
            status.state     = LobbyConnState::Connected;
            status.state_label = "Connected to " + status.server_addr;
            execute_pending_locked(now_ms);
        }

        flush_tx_locked();
        if (sock_fd == kInvalidSock) return;

        // Read available TCP bytes
        char buf[4096];
        for (int iter = 0; iter < 16 && sock_fd != kInvalidSock; ++iter) {
#if defined(_WIN32)
            const int n = ::recv(sock_fd, buf, static_cast<int>(sizeof(buf)), 0);
#else
            const ssize_t n = ::recv(sock_fd, buf, sizeof(buf), 0);
#endif
            if (n > 0) {
                rx_buffer.append(buf, static_cast<size_t>(n));
                continue;
            }
            if (n == 0) {
                set_error_locked("Lobby server disconnected");
                return;
            }
            const int err = last_sock_err();
            if (is_would_block(err)) break;
            set_error_locked("Lobby connection lost");
            return;
        }

        if (!rx_buffer.empty()) {
            const std::vector<std::string> frames = split_lobby_tcp_frames(rx_buffer);
            for (const std::string& frame : frames) {
                const ParsedLobbyMessage msg = parse_lobby_message(frame);
                handle_parsed_locked(msg, now_ms);
            }
        }

        // Periodic room keepalive/roster refresh matching CCCaster WaitRoom (~2s)
        if (status.connected && status.in_room && !status.in_match) {
            if (last_refresh_ms == 0u ||
                (now_ms >= last_refresh_ms && (now_ms - last_refresh_ms) >= kCccasterLobbyRefreshMs)) {
                last_refresh_ms = now_ms;
                queue_send_locked(format_lobby_refresh_room(!status.is_private));
            }
        }
    }
};

// -----------------------------------------------------------------------------
// CccasterLobbyClient Public API
// -----------------------------------------------------------------------------

CccasterLobbyClient::CccasterLobbyClient() : impl_(std::make_unique<Impl>()) {}

CccasterLobbyClient::~CccasterLobbyClient() {
    disconnect();
}

uint64_t CccasterLobbyClient::steady_clock_ms() noexcept {
    const auto now = std::chrono::steady_clock::now().time_since_epoch();
    return static_cast<uint64_t>(
        std::chrono::duration_cast<std::chrono::milliseconds>(now).count());
}

bool CccasterLobbyClient::create_room(const CccasterLobbyConfig& cfg) {
    std::lock_guard<std::mutex> lock(impl_->mutex);
    impl_->config = cfg;
    impl_->config.player_name = sanitize_lobby_token(cfg.player_name, 24u);
    if (impl_->config.player_name.empty()) impl_->config.player_name = "iOS";

    impl_->status.player_name = impl_->config.player_name;
    impl_->status.is_private  = cfg.is_private;
    impl_->status.in_room     = false;
    impl_->status.is_hosting  = false;
    impl_->status.in_match    = false;
    impl_->status.room_code.clear();
    impl_->status.players.clear();
    impl_->status.last_error.clear();

    const uint64_t now = steady_clock_ms();
    if (!impl_->ensure_tcp_locked(cfg.server_host, cfg.server_port, now)) {
        return false;
    }
    impl_->pending_op = Impl::PendingOp::CreateRoom;
    impl_->execute_pending_locked(now);
    return true;
}

bool CccasterLobbyClient::join_room(const CccasterLobbyConfig& cfg) {
    std::lock_guard<std::mutex> lock(impl_->mutex);
    const std::string code = normalize_lobby_code(cfg.room_code);
    if (!is_valid_lobby_code(code)) {
        impl_->status.last_error  = "Room code must be 2-8 letters/numbers";
        impl_->status.state_label = impl_->status.last_error;
        return false;
    }

    impl_->config = cfg;
    impl_->config.room_code   = code;
    impl_->config.player_name = sanitize_lobby_token(cfg.player_name, 24u);
    if (impl_->config.player_name.empty()) impl_->config.player_name = "iOS";

    impl_->status.player_name = impl_->config.player_name;
    impl_->status.is_private  = cfg.is_private;
    impl_->status.in_room     = false;
    impl_->status.is_hosting  = false;
    impl_->status.in_match    = false;
    impl_->status.room_code   = code;
    impl_->status.players.clear();
    impl_->status.last_error.clear();

    const uint64_t now = steady_clock_ms();
    if (!impl_->ensure_tcp_locked(cfg.server_host, cfg.server_port, now)) {
        return false;
    }
    impl_->status.room_code = code;
    impl_->pending_op = Impl::PendingOp::JoinRoom;
    impl_->execute_pending_locked(now);
    return true;
}

bool CccasterLobbyClient::request_public_rooms(const std::string& server_host, uint16_t server_port) {
    std::lock_guard<std::mutex> lock(impl_->mutex);
    impl_->status.last_error.clear();
    const uint64_t now = steady_clock_ms();
    if (!impl_->ensure_tcp_locked(server_host, server_port, now)) {
        return false;
    }
    impl_->pending_op = Impl::PendingOp::ListPublic;
    impl_->execute_pending_locked(now);
    return true;
}

bool CccasterLobbyClient::refresh_room() {
    std::lock_guard<std::mutex> lock(impl_->mutex);
    if (!impl_->status.connected || impl_->tcp_connecting) return false;
    impl_->last_refresh_ms = steady_clock_ms();
    impl_->queue_send_locked(format_lobby_refresh_room(!impl_->status.is_private));
    return true;
}

bool CccasterLobbyClient::start_hosting(uint16_t match_port) {
    std::lock_guard<std::mutex> lock(impl_->mutex);
    if (!impl_->status.connected || impl_->tcp_connecting || !impl_->status.in_room) {
        return false;
    }
    impl_->local_match_port  = (match_port == 0u) ? kCccasterLobbyMatchPort : match_port;
    impl_->status.is_hosting = true;
    impl_->status.in_match   = false;
    impl_->status.state      = LobbyConnState::WaitingHost;
    impl_->status.state_label = "Hosting in room (" +
        (impl_->status.room_code.empty() ? std::string("Lobby") : impl_->status.room_code) + ")";
    impl_->queue_send_locked(
        format_lobby_host(impl_->status.player_name, format_lobby_addr_arg(impl_->local_match_port)));
    return true;
}

bool CccasterLobbyClient::stop_hosting() {
    std::lock_guard<std::mutex> lock(impl_->mutex);
    if (!impl_->status.connected) return false;
    const bool was_hosting     = impl_->status.is_hosting;
    const bool was_challenging = (impl_->status.state == LobbyConnState::Challenging) ||
                                 impl_->waiting_cchal_host ||
                                 impl_->status.in_match;
    impl_->status.is_hosting   = false;
    impl_->waiting_cchal_host  = false;
    impl_->status.in_match     = false;
    impl_->status.opponent_name.clear();
    impl_->status.opponent_addr.clear();
    impl_->pending_challenges.clear();

    if (impl_->status.in_room) {
        impl_->status.state = LobbyConnState::InRoom;
        impl_->status.state_label = impl_->status.room_code.empty()
                                        ? std::string("In Room")
                                        : ("Room: " + impl_->status.room_code);
    }
    if (was_hosting) {
        impl_->queue_send_locked(format_lobby_unhost());
    }
    if (was_challenging) {
        impl_->queue_send_locked(format_lobby_end());
    }
    if (impl_->status.in_room) {
        impl_->queue_send_locked(format_lobby_refresh_room(!impl_->status.is_private));
    }
    return true;
}

bool CccasterLobbyClient::challenge_player(const std::string& target_name,
                                           const std::string& target_addr_port,
                                           uint16_t local_match_port) {
    std::lock_guard<std::mutex> lock(impl_->mutex);
    if (!impl_->status.connected || impl_->tcp_connecting || impl_->pending_dns ||
        !impl_->status.in_room || impl_->status.in_match) {
        return false;
    }
    const std::string clean_input = sanitize_lobby_token(target_name, 24u);
    if (clean_input.empty()) return false;

    std::string send_target = clean_input;
    std::string display_name = clean_input;
    std::string resolved_addr_port = trim_ascii(target_addr_port);
    for (const LobbyPlayerEntry& p : impl_->status.players) {
        if (p.target_name == clean_input || p.name == clean_input) {
            if (!p.target_name.empty()) {
                send_target = sanitize_lobby_token(p.target_name, 24u);
            }
            if (!p.name.empty()) {
                display_name = p.name;
            }
            if (resolved_addr_port.empty() && !p.addr_port.empty()) {
                resolved_addr_port = p.addr_port;
            }
            break;
        }
    }
    if (send_target.empty()) return false;
    if (display_name.empty()) display_name = send_target;

    impl_->local_match_port = (local_match_port == 0u) ? kCccasterLobbyMatchPort : local_match_port;
    impl_->status.last_error.clear();

    std::string peer_ip;
    uint16_t peer_port = 0u;
    if (!resolved_addr_port.empty() &&
        !iequals_ascii(resolved_addr_port, "None") &&
        parse_lobby_ipv4_and_port(resolved_addr_port, peer_ip, peer_port, kCccasterLobbyMatchPort) &&
        !peer_ip.empty() && peer_port != 0u) {
        // Clicking a Hosting player: send CPREACCEPT,<target_name> (0x00411807) and connect UDP as Client
        if (impl_->status.is_hosting) {
            impl_->queue_send_locked(format_lobby_unhost());
            impl_->status.is_hosting = false;
        }
        impl_->waiting_cchal_host  = false;
        impl_->status.in_match     = false;
        impl_->status.opponent_name = display_name;
        impl_->status.opponent_addr = resolved_addr_port;
        impl_->status.state         = LobbyConnState::Challenging;
        impl_->status.state_label   = "Joining " + display_name + "...";
        impl_->queue_send_locked(format_lobby_preaccept(send_target));

        LobbyChallengeInfo info{};
        info.opponent_name = display_name;
        info.peer_ip       = std::move(peer_ip);
        info.peer_port     = peer_port;
        info.as_host       = false;
        info.has_address   = true;
        impl_->pending_challenges.push_back(std::move(info));
        return true;
    }

    // Clicking a Waiting player: send CCHAL,<target_name>|<port> (0x0041218e), wait for CCHAL confirm, then Host
    if (impl_->status.is_hosting) {
        impl_->queue_send_locked(format_lobby_unhost());
        impl_->status.is_hosting = false;
    }
    impl_->waiting_cchal_host   = true;
    impl_->status.in_match      = false;
    impl_->status.opponent_name = display_name;
    impl_->status.opponent_addr.clear();
    impl_->status.state         = LobbyConnState::Challenging;
    impl_->status.state_label   = "Challenging " + display_name + "...";
    impl_->queue_send_locked(
        format_lobby_challenge(send_target, format_lobby_addr_arg(impl_->local_match_port)));
    return true;
}

bool CccasterLobbyClient::notify_match_connected() {
    std::lock_guard<std::mutex> lock(impl_->mutex);
    if (!impl_->status.connected || !impl_->status.in_room) return false;
    impl_->waiting_cchal_host = false;
    if (!impl_->status.in_match) {
        impl_->queue_send_locked(format_lobby_accept(""));
    }
    impl_->status.is_hosting  = false;
    impl_->status.in_match    = true;
    impl_->status.state       = LobbyConnState::InMatch;
    impl_->status.state_label = impl_->status.opponent_name.empty()
                                    ? std::string("In Match")
                                    : ("In Match vs " + impl_->status.opponent_name);
    return true;
}

bool CccasterLobbyClient::notify_match_ended() {
    std::lock_guard<std::mutex> lock(impl_->mutex);
    if (!impl_->status.connected) return false;
    impl_->waiting_cchal_host = false;
    impl_->pending_challenges.clear();
    if (impl_->status.is_hosting) {
        impl_->queue_send_locked(format_lobby_unhost());
        impl_->status.is_hosting = false;
    }
    impl_->queue_send_locked(format_lobby_end());
    impl_->status.in_match = false;
    impl_->status.opponent_name.clear();
    impl_->status.opponent_addr.clear();
    if (impl_->status.in_room) {
        impl_->status.state       = LobbyConnState::InRoom;
        impl_->status.state_label = impl_->status.room_code.empty()
                                        ? std::string("In Room")
                                        : ("Room: " + impl_->status.room_code);
        impl_->queue_send_locked(format_lobby_refresh_room(!impl_->status.is_private));
    }
    return true;
}

void CccasterLobbyClient::leave_room() {
    std::lock_guard<std::mutex> lock(impl_->mutex);
    if (impl_->status.connected) {
        if (impl_->status.is_hosting) {
            impl_->queue_send_locked(format_lobby_unhost());
        }
        if (impl_->status.in_match || impl_->waiting_cchal_host ||
            impl_->status.state == LobbyConnState::Challenging) {
            impl_->queue_send_locked(format_lobby_end());
        }
        impl_->flush_tx_locked();
    }
    impl_->reset_locked();
}

void CccasterLobbyClient::disconnect() {
    if (!impl_) return;
    leave_room();
}

void CccasterLobbyClient::poll(uint64_t now_ms) {
    const uint64_t ts = (now_ms == 0u) ? steady_clock_ms() : now_ms;
    std::lock_guard<std::mutex> lock(impl_->mutex);
    impl_->poll_locked(ts);
}

bool CccasterLobbyClient::pop_pending_challenge(LobbyChallengeInfo& out_info) {
    std::lock_guard<std::mutex> lock(impl_->mutex);
    if (impl_->pending_challenges.empty()) return false;
    out_info = std::move(impl_->pending_challenges.front());
    impl_->pending_challenges.pop_front();
    return true;
}

CccasterLobbyStatus CccasterLobbyClient::status() const {
    std::lock_guard<std::mutex> lock(impl_->mutex);
    return impl_->status;
}

// -----------------------------------------------------------------------------
// CccasterRelayHelper (melty.argoneus.com:3939 TCP TunInfo/MatchInfo)
// -----------------------------------------------------------------------------

struct CccasterRelayHelper::Impl {
    struct RelayCandidate {
        std::string host;
        uint16_t    port = kCccasterDefaultRelayPort;
    };

    struct UdpProbe {
        std::string          relay_ip;
        uint16_t             relay_port = kCccasterDefaultRelayPort;
        std::vector<uint8_t> payload;
    };

    struct DiscoveredPeer {
        std::string ip;
        uint16_t    port  = 0u;
        uint32_t    token = 0u;
    };

    mutable std::mutex mutex;
    SocketHandle sock_fd = kInvalidSock;
    bool pending_dns     = false;
    bool tcp_connecting  = false;
    bool active          = false;
    uint8_t mode_flag    = 0u;
    uint64_t start_ms    = 0u;

    std::vector<RelayCandidate> candidates;
    size_t                      candidate_idx = 0u;
    std::string                 active_relay_ip;
    uint16_t                    active_relay_port = kCccasterDefaultRelayPort;

    std::vector<uint8_t> control_template;
    std::vector<uint8_t> control_payload;
    std::vector<uint8_t> rx_bytes;
    std::deque<UdpProbe>       pending_udp_probes;
    std::deque<DiscoveredPeer> discovered_peers;

    void stop_locked() {
        close_sock(sock_fd);
        sock_fd        = kInvalidSock;
        pending_dns    = false;
        tcp_connecting = false;
        active         = false;
        candidates.clear();
        candidate_idx = 0u;
        active_relay_ip.clear();
        active_relay_port = kCccasterDefaultRelayPort;
        control_template.clear();
        control_payload.clear();
        rx_bytes.clear();
        pending_udp_probes.clear();
        discovered_peers.clear();
    }

    bool begin_candidate_locked(uint64_t now_ms) {
        while (candidate_idx < candidates.size()) {
            const RelayCandidate& cand = candidates[candidate_idx];
            sockaddr_in sa{};
            std::string err;
            if (!resolve_tcp_ipv4(cand.host, cand.port, sa, err)) {
                ++candidate_idx;
                continue;
            }
            bool in_prog = false;
            SocketHandle fd = kInvalidSock;
            if (!start_nonblocking_tcp_connect(sa, fd, in_prog, err)) {
                ++candidate_idx;
                continue;
            }
            close_sock(sock_fd);
            sock_fd           = fd;
            tcp_connecting    = in_prog;
            start_ms          = now_ms;
            active_relay_ip   = sockaddr_ipv4_string(sa);
            active_relay_port = cand.port;
            control_payload   = control_template;
            rx_bytes.clear();

            if (!tcp_connecting && !control_payload.empty()) {
#if defined(_WIN32)
                const int n = ::send(sock_fd, reinterpret_cast<const char*>(control_payload.data()),
                                     static_cast<int>(control_payload.size()), 0);
#else
                const ssize_t n = ::send(sock_fd, control_payload.data(), control_payload.size(), 0);
#endif
                if (n > 0) {
                    control_payload.erase(control_payload.begin(), control_payload.begin() + n);
                }
            }
            return true;
        }
        stop_locked();
        return false;
    }

    void advance_candidate_locked(uint64_t now_ms) {
        close_sock(sock_fd);
        sock_fd        = kInvalidSock;
        tcp_connecting = false;
        ++candidate_idx;
        if (candidate_idx >= candidates.size()) {
            stop_locked();
            return;
        }
        if (is_ipv4_literal(candidates[candidate_idx].host)) {
            begin_candidate_locked(now_ms);
        } else {
            pending_dns = true;
            start_ms    = now_ms;
        }
    }

    bool start_control_locked(uint8_t mode,
                              std::vector<uint8_t> payload,
                              const std::string& relay_host,
                              uint16_t relay_port) {
        stop_locked();
        const std::string host = trim_ascii(relay_host).empty()
                                     ? std::string(kCccasterDefaultRelayHost)
                                     : trim_ascii(relay_host);
        const uint16_t port = (relay_port == 0u) ? kCccasterDefaultRelayPort : relay_port;

        candidates.push_back({host, port});
        if (host == kCccasterDefaultRelayHost) {
            candidates.push_back({kCccasterFallbackRelayIp, port});
            candidates.push_back({kCccasterBackupRelayHost, port});
        }

        mode_flag        = mode;
        candidate_idx    = 0u;
        active           = true;
        start_ms         = CccasterLobbyClient::steady_clock_ms();
        control_template = std::move(payload);
        control_payload  = control_template;

        if (!is_ipv4_literal(candidates[0].host)) {
            // Defer DNS lookup to poll() on lobby_thread so UI never stalls
            pending_dns = true;
            return true;
        }
        return begin_candidate_locked(start_ms);
    }

    void poll_locked(uint64_t now_ms) {
        if (!active) return;

        if (pending_dns) {
            pending_dns = false;
            if (!begin_candidate_locked(now_ms)) {
                return;
            }
        }

        if (sock_fd == kInvalidSock) return;

        if (tcp_connecting) {
            std::string err;
            const TcpConnProbe pr = probe_tcp_connect(sock_fd, err);
            if (pr == TcpConnProbe::Pending) {
                if (now_ms >= start_ms && (now_ms - start_ms) >= 5000u) {
                    advance_candidate_locked(now_ms);
                }
                return;
            }
            if (pr == TcpConnProbe::Failed) {
                advance_candidate_locked(now_ms);
                return;
            }
            tcp_connecting = false;
        }

        if (!control_payload.empty()) {
#if defined(_WIN32)
            const int n = ::send(sock_fd, reinterpret_cast<const char*>(control_payload.data()),
                                 static_cast<int>(control_payload.size()), 0);
#else
            const ssize_t n = ::send(sock_fd, control_payload.data(), control_payload.size(), 0);
#endif
            if (n > 0) {
                control_payload.erase(control_payload.begin(), control_payload.begin() + n);
            } else if (n < 0 && !is_would_block(last_sock_err())) {
                advance_candidate_locked(now_ms);
                return;
            }
        }

        uint8_t buf[512];
        for (int i = 0; i < 8 && sock_fd != kInvalidSock; ++i) {
#if defined(_WIN32)
            const int n = ::recv(sock_fd, reinterpret_cast<char*>(buf), static_cast<int>(sizeof(buf)), 0);
#else
            const ssize_t n = ::recv(sock_fd, buf, sizeof(buf), 0);
#endif
            if (n > 0) {
                rx_bytes.insert(rx_bytes.end(), buf, buf + n);
                continue;
            }
            if (n == 0) {
                stop_locked();
                return;
            }
            if (!is_would_block(last_sock_err())) {
                stop_locked();
                return;
            }
            break;
        }

        while (!rx_bytes.empty()) {
            const ParsedRelayMessage msg = parse_relay_tcp_message(rx_bytes.data(), rx_bytes.size());
            if (msg.consumed == 0u) {
                if (rx_bytes.size() > 1024u) rx_bytes.clear();
                break;
            }
            rx_bytes.erase(rx_bytes.begin(), rx_bytes.begin() + msg.consumed);
            if (msg.kind == RelayInboundKind::MatchInfo && !active_relay_ip.empty()) {
                pending_udp_probes.push_back(
                    {active_relay_ip, active_relay_port, encode_relay_udp_probe(mode_flag, msg.token)});
            } else if (msg.kind == RelayInboundKind::TunInfo && !msg.peer_ip.empty()) {
                discovered_peers.push_back({msg.peer_ip, msg.peer_port, msg.token});
            }
        }
    }
};

CccasterRelayHelper::CccasterRelayHelper() : impl_(std::make_unique<Impl>()) {}

CccasterRelayHelper::~CccasterRelayHelper() {
    stop();
}

bool CccasterRelayHelper::start_listen_tunnel(uint16_t local_udp_port,
                                              const std::string& relay_host,
                                              uint16_t relay_port) {
    std::lock_guard<std::mutex> lock(impl_->mutex);
    return impl_->start_control_locked(0u, encode_relay_listen_control(local_udp_port, true),
                                       relay_host, relay_port);
}

bool CccasterRelayHelper::start_connect_tunnel(const std::string& peer_ip,
                                               uint16_t peer_port,
                                               const std::string& relay_host,
                                               uint16_t relay_port) {
    std::lock_guard<std::mutex> lock(impl_->mutex);
    return impl_->start_control_locked(1u, encode_relay_connect_control(peer_ip, peer_port, true),
                                       relay_host, relay_port);
}

void CccasterRelayHelper::stop() {
    if (!impl_) return;
    std::lock_guard<std::mutex> lock(impl_->mutex);
    impl_->stop_locked();
}

void CccasterRelayHelper::poll(uint64_t now_ms) {
    const uint64_t ts = (now_ms == 0u) ? CccasterLobbyClient::steady_clock_ms() : now_ms;
    std::lock_guard<std::mutex> lock(impl_->mutex);
    impl_->poll_locked(ts);
}

bool CccasterRelayHelper::pop_udp_probe(std::string& out_relay_ip,
                                        uint16_t& out_relay_port,
                                        std::vector<uint8_t>& out_payload) {
    std::lock_guard<std::mutex> lock(impl_->mutex);
    if (impl_->pending_udp_probes.empty()) return false;
    Impl::UdpProbe probe = std::move(impl_->pending_udp_probes.front());
    impl_->pending_udp_probes.pop_front();
    out_relay_ip   = std::move(probe.relay_ip);
    out_relay_port = probe.relay_port;
    out_payload    = std::move(probe.payload);
    return true;
}

bool CccasterRelayHelper::pop_discovered_peer(std::string& out_ip,
                                                uint16_t& out_port,
                                                uint32_t& out_token) {
    std::lock_guard<std::mutex> lock(impl_->mutex);
    if (impl_->discovered_peers.empty()) return false;
    Impl::DiscoveredPeer dp = std::move(impl_->discovered_peers.front());
    impl_->discovered_peers.pop_front();
    out_ip    = std::move(dp.ip);
    out_port  = dp.port;
    out_token = dp.token;
    return true;
}

bool CccasterRelayHelper::is_active() const noexcept {
    std::lock_guard<std::mutex> lock(impl_->mutex);
    return impl_->active;
}

} // namespace mbaa_recomp
