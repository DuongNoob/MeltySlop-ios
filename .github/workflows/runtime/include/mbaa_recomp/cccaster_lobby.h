#pragma once

/**
 * @file cccaster_lobby.h
 * @brief Native C++20 CCCaster v3.1 Server Lobby client and UDP Relay helper.
 *
 * Protocol commands, delimiters (\x1f / \x1e / |), room code rules (2..8 alphanumeric
 * chars), percent unescaping ("%%" -> "%"), PINGTEST -> "5" keepalive, and Relay
 * ("U"+port / "U"+ip:port for UDP, "T" for TCP, "MatchInfo" / "TunInfo") follow disassembly of
 * `cccaster.v3.1.exe` (`LobbyClient` / `Relay`) and shipped `lobby_list.txt` /
 * `relay_list.txt` (`150.230.44.244:3502`, `melty.argoneus.com:3939`, match UDP `:46318`).
 */

#include <cstdint>
#include <memory>
#include <string>
#include <vector>

namespace mbaa_recomp {

inline constexpr const char* kCccasterDefaultLobbyHost   = "150.230.44.244";
inline constexpr uint16_t    kCccasterDefaultLobbyPort   = 3502u;
inline constexpr const char* kCccasterFallbackLobbyHost  = "127.0.0.1";
inline constexpr uint16_t    kCccasterLobbyMatchPort     = 46318u;

inline constexpr const char* kCccasterDefaultRelayHost   = "melty.argoneus.com";
inline constexpr const char* kCccasterBackupRelayHost    = "melty-backup.argoneus.com";
inline constexpr const char* kCccasterFallbackRelayIp    = "104.238.130.23";
inline constexpr uint16_t    kCccasterDefaultRelayPort   = 3939u;

inline constexpr char        kCccasterLobbyFieldSep      = '\x1f';
inline constexpr char        kCccasterLobbySubSep        = '\x1e';
inline constexpr uint32_t    kCccasterLobbyRefreshMs     = 2000u;
inline constexpr uint32_t    kCccasterLobbyConnectMs     = 10000u;

enum class LobbyConnState : uint8_t {
    Disconnected = 0,
    Connecting   = 1,
    Connected    = 2,
    CreatingRoom = 3,
    JoiningRoom  = 4,
    InRoom       = 5,
    WaitingHost  = 6,
    Challenging  = 7,
    InMatch      = 8,
    Error        = 9,
};

struct LobbyPublicRoom {
    std::string code;
    std::string label;
};

struct LobbyPlayerEntry {
    std::string name;        // Display name from sub[0]
    std::string addr_port;   // "None" / empty or "ip:port" from sub[1]
    std::string target_name; // Exact target identifier from sub[2] (fallback to name)
    bool        is_hosting = false;
    std::string status_label;
};

struct LobbyChallengeInfo {
    std::string opponent_name;
    std::string peer_ip;
    uint16_t    peer_port   = kCccasterLobbyMatchPort;
    bool        as_host     = false;
    bool        has_address = false;
};

struct CccasterLobbyConfig {
    std::string server_host = kCccasterDefaultLobbyHost;
    uint16_t    server_port = kCccasterDefaultLobbyPort;
    std::string player_name = "iOS";
    std::string room_code;
    bool        is_private  = true;
};

struct CccasterLobbyStatus {
    LobbyConnState                state       = LobbyConnState::Disconnected;
    bool                          connected   = false;
    bool                          in_room     = false;
    bool                          is_private  = true;
    bool                          is_hosting  = false;
    bool                          in_match    = false;
    std::string                   server_addr;
    std::string                   room_code;
    std::string                   player_name;
    std::string                   opponent_name;
    std::string                   opponent_addr;
    std::vector<LobbyPlayerEntry> players;
    std::vector<LobbyPublicRoom>  public_rooms;
    std::string                   state_label;
    std::string                   last_error;
};

// -----------------------------------------------------------------------------
// Pure CCCaster v3.1 Lobby & Relay Wire Helpers (unit-testable without sockets)
// -----------------------------------------------------------------------------

enum class LobbyInboundKind : uint8_t {
    Unknown  = 0,
    PingTest = 1,
    Error    = 2, // CERROR / CJOINF
    Create   = 3, // CCREATE
    Lobby    = 4, // CLOBBY
    Host     = 5, // HOST (HOST\x1fTrue or HOST\x1fFalse)
    List     = 6, // CLIST / LIST (public lobbies)
    Chal     = 7, // CCHAL
    Success  = 8, // SUCCESS
};

struct ParsedLobbyMessage {
    LobbyInboundKind              kind          = LobbyInboundKind::Unknown;
    bool                          host_accepted = false;
    std::string                   room_code;
    std::string                   error_text;
    std::string                   chal_opponent;
    std::string                   chal_addr_port;
    std::vector<LobbyPlayerEntry> players;
    std::vector<LobbyPublicRoom>  public_rooms;
};

enum class RelayInboundKind : uint8_t {
    None      = 0,
    MatchInfo = 1, // "MatchInfo" + uint32_le token
    TunInfo   = 2, // "TunInfo" + uint32_le token + cstr "<ip>:<port>"
};

struct ParsedRelayMessage {
    RelayInboundKind kind      = RelayInboundKind::None;
    uint32_t         token     = 0u;
    std::string      peer_ip;
    uint16_t         peer_port = 0u;
    size_t           consumed  = 0u;
};

/// Validates room code: 2..8 ASCII alphanumeric characters (0x004660b0).
[[nodiscard]] bool is_valid_lobby_code(const std::string& code) noexcept;

/// Trims ASCII whitespace and strips disallowed chars (`\r`, `\n`, `\x1e`, `\x1f`, `,`, `|`).
[[nodiscard]] std::string sanitize_lobby_token(const std::string& raw, size_t max_len = 24u);

/// Trims whitespace and filters code characters.
[[nodiscard]] std::string normalize_lobby_code(const std::string& raw);

/// Recursive `"%%"` -> `"%"` normalization matching `cccaster.v3.1.exe` (`0x005a6670`).
[[nodiscard]] std::string lobby_unescape_percent(const std::string& raw);

/// Parses `"a.b.c.d:port"` or `":port"` or `"a.b.c.d"`. Returns false if neither valid IP nor port.
[[nodiscard]] bool parse_lobby_ipv4_and_port(const std::string& text,
                                             std::string& out_ip,
                                             uint16_t& out_port,
                                             uint16_t default_port = kCccasterLobbyMatchPort);

// Exact outbound lobby command formatters
[[nodiscard]] std::string format_lobby_create(const std::string& player_name, bool is_private);
[[nodiscard]] std::string format_lobby_join(const std::string& player_name, const std::string& code);
[[nodiscard]] std::string format_lobby_list_public();
[[nodiscard]] std::string format_lobby_list_default();
[[nodiscard]] std::string format_lobby_refresh_room(bool is_public_type = false);
[[nodiscard]] std::string format_lobby_host(const std::string& player_name, const std::string& addr_port);
[[nodiscard]] std::string format_lobby_challenge(const std::string& target_name, const std::string& addr_port);
[[nodiscard]] std::string format_lobby_preaccept(const std::string& target_name);
[[nodiscard]] std::string format_lobby_accept(const std::string& target_name = "");
[[nodiscard]] std::string format_lobby_unhost();
[[nodiscard]] std::string format_lobby_end();
[[nodiscard]] std::string format_lobby_ping_reply();

/// Parses one lobby TCP message (`\x1f` / `\x1e` delimited).
[[nodiscard]] ParsedLobbyMessage parse_lobby_message(const std::string& raw);

/// Splits raw TCP bytes into individual lobby messages (handles `\0`/`\r`/`\n`, PINGTEST, coalesced cmds, partial TCP fragments).
[[nodiscard]] std::vector<std::string> split_lobby_tcp_frames(std::string& rx_buffer);

/// Encodes CCCaster Relay TCP control packet (`'U'` + `uint16_le(port)` or `'U'` + `ip:port` for UDP; `'T'` for TCP).
[[nodiscard]] std::vector<uint8_t> encode_relay_listen_control(uint16_t local_port, bool is_udp = true);
[[nodiscard]] std::vector<uint8_t> encode_relay_connect_control(const std::string& peer_ip,
                                                                uint16_t peer_port,
                                                                bool is_udp = true);
/// Encodes CCCaster Relay 5-byte UDP registration packet (`[mode (0=listen / 1=connect), uint32_le token]`).
[[nodiscard]] std::vector<uint8_t> encode_relay_udp_probe(uint8_t mode_flag, uint32_t token);

/// Parses one leading `"MatchInfo"` or `"TunInfo"` record from a relay TCP stream buffer.
[[nodiscard]] ParsedRelayMessage parse_relay_tcp_message(const uint8_t* data, size_t len);

// -----------------------------------------------------------------------------
// Non-blocking TCP Lobby Client & Relay Hole-Punch / Tunnel Helper
// -----------------------------------------------------------------------------

class CccasterLobbyClient {
public:
    CccasterLobbyClient();
    ~CccasterLobbyClient();

    CccasterLobbyClient(const CccasterLobbyClient&) = delete;
    CccasterLobbyClient& operator=(const CccasterLobbyClient&) = delete;

    [[nodiscard]] static uint64_t steady_clock_ms() noexcept;

    bool create_room(const CccasterLobbyConfig& cfg);
    bool join_room(const CccasterLobbyConfig& cfg);
    bool request_public_rooms(const std::string& server_host, uint16_t server_port);

    bool refresh_room();
    bool start_hosting(uint16_t match_port = kCccasterLobbyMatchPort);
    bool stop_hosting();
    bool challenge_player(const std::string& target_name,
                          const std::string& target_addr_port,
                          uint16_t local_match_port = kCccasterLobbyMatchPort);
    bool notify_match_connected();
    bool notify_match_ended();
    void leave_room();
    void disconnect();

    void poll(uint64_t now_ms = 0u);

    /// Pops pending match start event (CPREACCEPT client connect or confirmed CCHAL host listen / peer punch).
    [[nodiscard]] bool pop_pending_challenge(LobbyChallengeInfo& out_info);

    [[nodiscard]] CccasterLobbyStatus status() const;

private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
};

class CccasterRelayHelper {
public:
    CccasterRelayHelper();
    ~CccasterRelayHelper();

    CccasterRelayHelper(const CccasterRelayHelper&) = delete;
    CccasterRelayHelper& operator=(const CccasterRelayHelper&) = delete;

    bool start_listen_tunnel(uint16_t local_udp_port,
                             const std::string& relay_host = kCccasterDefaultRelayHost,
                             uint16_t relay_port = kCccasterDefaultRelayPort);
    bool start_connect_tunnel(const std::string& peer_ip,
                              uint16_t peer_port,
                              const std::string& relay_host = kCccasterDefaultRelayHost,
                              uint16_t relay_port = kCccasterDefaultRelayPort);
    void stop();
    void poll(uint64_t now_ms = 0u);

    [[nodiscard]] bool pop_udp_probe(std::string& out_relay_ip,
                                     uint16_t& out_relay_port,
                                     std::vector<uint8_t>& out_payload);
    [[nodiscard]] bool pop_discovered_peer(std::string& out_ip, uint16_t& out_port, uint32_t& out_token);
    [[nodiscard]] bool is_active() const noexcept;

private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
};

} // namespace mbaa_recomp
