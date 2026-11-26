#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <bcrypt.h>
#include <winsock2.h>
#include <ws2tcpip.h>

#include <algorithm>
#include <array>
#include <cctype>
#include <cmath>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <map>
#include <random>
#include <sstream>
#include <string>
#include <vector>

#ifdef _MSC_VER
#pragma comment(lib, "ws2_32.lib")
#pragma comment(lib, "bcrypt.lib")
#endif

namespace {
constexpr char DATA_FILE[] = "usage_records.txt";
constexpr char USERS_FILE[] = "authorized_users.txt";
constexpr char INVITE_FILE[] = "invite_code_hash.txt";
constexpr int PORT = 8080;
constexpr ULONG PBKDF2_ITERATIONS = 210000;
constexpr ULONG HASH_BYTES = 32;
constexpr ULONG SALT_BYTES = 16;
constexpr int MAX_REQUEST_BYTES = 1024 * 1024;

struct UsageSession {
    std::string sessionId, userId, userName, userType, date;
    int computerNumber = 0;
    int minutesUsed = 0;
    double usageFee = 0.0;
};
struct UserAccount { std::string username, salt, passwordHash; };
struct HttpRequest {
    std::string method, path, version, body;
    std::map<std::string, std::string> headers;
};

std::vector<UsageSession> g_sessions;
std::vector<UserAccount> g_users;
std::map<std::string, std::string> g_authSessions;
std::string g_inviteSalt;
std::string g_inviteHash;

std::string trim(const std::string& value) {
    const size_t first = value.find_first_not_of(" \t\r\n");
    if (first == std::string::npos) return "";
    const size_t last = value.find_last_not_of(" \t\r\n");
    return value.substr(first, last - first + 1);
}
std::string lower(std::string value) {
    std::transform(value.begin(), value.end(), value.begin(), [](unsigned char c) {
        return static_cast<char>(std::tolower(c));
    });
    return value;
}
bool safeField(const std::string& value, size_t maxLength = 120) {
    return !value.empty() && value.size() <= maxLength && value.find('|') == std::string::npos &&
           value.find('\r') == std::string::npos && value.find('\n') == std::string::npos;
}
bool parseInt(const std::string& text, int& result) {
    std::stringstream input(text);
    input >> result;
    return input && input.peek() == std::char_traits<char>::eof();
}
std::string jsonEscape(const std::string& value) {
    std::ostringstream out;
    for (unsigned char c : value) {
        switch (c) {
            case '"': out << "\\\""; break;
            case '\\': out << "\\\\"; break;
            case '\b': out << "\\b"; break;
            case '\f': out << "\\f"; break;
            case '\n': out << "\\n"; break;
            case '\r': out << "\\r"; break;
            case '\t': out << "\\t"; break;
            default: if (c < 0x20) out << ' '; else out << static_cast<char>(c);
        }
    }
    return out.str();
}

// Reads a string-valued property from the flat JSON request bodies used by this app.
bool jsonString(const std::string& json, const std::string& key, std::string& value) {
    const std::string marker = "\"" + key + "\"";
    size_t pos = json.find(marker);
    if (pos == std::string::npos) return false;
    pos = json.find(':', pos + marker.size());
    if (pos == std::string::npos) return false;
    ++pos;
    while (pos < json.size() && std::isspace(static_cast<unsigned char>(json[pos]))) ++pos;
    if (pos >= json.size() || json[pos++] != '"') return false;
    value.clear();
    while (pos < json.size()) {
        char c = json[pos++];
        if (c == '"') return true;
        if (c == '\\') {
            if (pos >= json.size()) return false;
            char escaped = json[pos++];
            switch (escaped) {
                case '"': value.push_back('"'); break;
                case '\\': value.push_back('\\'); break;
                case '/': value.push_back('/'); break;
                case 'n': value.push_back('\n'); break;
                case 'r': value.push_back('\r'); break;
                case 't': value.push_back('\t'); break;
                default: return false;
            }
        } else {
            if (static_cast<unsigned char>(c) < 0x20) return false;
            value.push_back(c);
        }
    }
    return false;
}
std::string jsonNumber(const std::string& json, const std::string& key) {
    std::string value;
    if (jsonString(json, key, value)) return value;
    const std::string marker = "\"" + key + "\"";
    size_t pos = json.find(marker);
    if (pos == std::string::npos) return "";
    pos = json.find(':', pos + marker.size());
    if (pos == std::string::npos) return "";
    ++pos;
    while (pos < json.size() && std::isspace(static_cast<unsigned char>(json[pos]))) ++pos;
    size_t end = pos;
    while (end < json.size() && std::isdigit(static_cast<unsigned char>(json[end]))) ++end;
    return json.substr(pos, end - pos);
}

bool validDate(const std::string& date) {
    if (date.size() != 10 || date[4] != '-' || date[7] != '-') return false;
    for (size_t i = 0; i < date.size(); ++i)
        if (i != 4 && i != 7 && (date[i] < '0' || date[i] > '9')) return false;
    int year = std::stoi(date.substr(0, 4));
    int month = std::stoi(date.substr(5, 2));
    int day = std::stoi(date.substr(8, 2));
    if (year < 1 || month < 1 || month > 12) return false;
    const int days[] = {31, (year % 400 == 0 || (year % 4 == 0 && year % 100 != 0)) ? 29 : 28,
                        31, 30, 31, 30, 31, 31, 30, 31, 30, 31};
    return day >= 1 && day <= days[month - 1];
}
double hourlyRate(const std::string& type) {
    if (type == "Student") return 25.0;
    if (type == "Faculty") return 40.0;
    return 60.0;
}
double calculateFee(int minutes, double rate) {
    double fee = minutes / 60.0 * rate;
    if (minutes > 120) fee *= 0.90;
    return std::round(fee * 100.0) / 100.0;
}
bool hasSessionId(const std::string& id) {
    return std::any_of(g_sessions.begin(), g_sessions.end(), [&](const UsageSession& s) { return s.sessionId == id; });
}

bool saveRecords() {
    const std::string temporary = std::string(DATA_FILE) + ".tmp";
    std::ofstream out(temporary, std::ios::trunc);
    if (!out) return false;
    out << std::fixed << std::setprecision(2);
    for (const auto& s : g_sessions)
        out << s.sessionId << '|' << s.userId << '|' << s.userName << '|' << s.userType << '|'
            << s.date << '|' << s.computerNumber << '|' << s.minutesUsed << '|' << s.usageFee << '\n';
    out.close();
    if (!out) { std::filesystem::remove(temporary); return false; }
    if (!MoveFileExA(temporary.c_str(), DATA_FILE, MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)) {
        std::filesystem::remove(temporary);
        return false;
    }
    return true;
}
void loadRecords() {
    std::ifstream in(DATA_FILE);
    std::string line;
    while (std::getline(in, line)) {
        std::string f[8];
        std::stringstream row(line);
        bool ok = true;
        for (int i = 0; i < 8; ++i) if (!std::getline(row, f[i], '|')) { ok = false; break; }
        if (!ok || std::getline(row, f[0], '|')) continue;
        int pc = 0, minutes = 0;
        if (!parseInt(f[5], pc) || !parseInt(f[6], minutes) || pc < 1 || pc > 30 || minutes <= 0 ||
            !validDate(f[4]) || !safeField(f[0], 60) || !safeField(f[1], 60) || !safeField(f[2]) ||
            (f[3] != "Student" && f[3] != "Faculty" && f[3] != "Guest") || hasSessionId(f[0])) continue;
        UsageSession s;
        s.sessionId = f[0]; s.userId = f[1]; s.userName = f[2]; s.userType = f[3]; s.date = f[4];
        s.computerNumber = pc; s.minutesUsed = minutes; s.usageFee = calculateFee(minutes, hourlyRate(s.userType));
        g_sessions.push_back(s);
    }
}

std::string hexEncode(const unsigned char* bytes, size_t length) {
    static const char digits[] = "0123456789abcdef";
    std::string result;
    result.reserve(length * 2);
    for (size_t i = 0; i < length; ++i) {
        result.push_back(digits[bytes[i] >> 4]);
        result.push_back(digits[bytes[i] & 0x0f]);
    }
    return result;
}
bool hexDecode(const std::string& text, unsigned char* out, size_t bytes) {
    if (text.size() != bytes * 2) return false;
    auto digit = [](char c) -> int {
        if (c >= '0' && c <= '9') return c - '0';
        if (c >= 'a' && c <= 'f') return c - 'a' + 10;
        if (c >= 'A' && c <= 'F') return c - 'A' + 10;
        return -1;
    };
    for (size_t i = 0; i < bytes; ++i) {
        int hi = digit(text[i * 2]), lo = digit(text[i * 2 + 1]);
        if (hi < 0 || lo < 0) return false;
        out[i] = static_cast<unsigned char>((hi << 4) | lo);
    }
    return true;
}
bool derivePasswordHash(const std::string& password, const unsigned char* salt, unsigned char* hash) {
    BCRYPT_ALG_HANDLE algorithm = nullptr;
    NTSTATUS status = BCryptOpenAlgorithmProvider(&algorithm, BCRYPT_SHA256_ALGORITHM, nullptr,
                                                   BCRYPT_ALG_HANDLE_HMAC_FLAG);
    if (status < 0) return false;
    status = BCryptDeriveKeyPBKDF2(algorithm,
        reinterpret_cast<PUCHAR>(const_cast<char*>(password.data())), static_cast<ULONG>(password.size()),
        const_cast<PUCHAR>(salt), SALT_BYTES, PBKDF2_ITERATIONS, hash, HASH_BYTES, 0);
    BCryptCloseAlgorithmProvider(algorithm, 0);
    return status >= 0;
}
bool secureRandom(unsigned char* bytes, ULONG length) {
    return BCryptGenRandom(nullptr, bytes, length, BCRYPT_USE_SYSTEM_PREFERRED_RNG) >= 0;
}
bool validUsername(const std::string& username) {
    if (username.size() < 3 || username.size() > 32) return false;
    for (unsigned char c : username)
        if (!(std::isalnum(c) || c == '_' || c == '-' || c == '.')) return false;
    return true;
}
void loadUsers() {
    std::ifstream in(USERS_FILE);
    std::string line;
    while (std::getline(in, line)) {
        std::stringstream row(line);
        UserAccount user;
        std::string extra;
        if (std::getline(row, user.username, '|') && std::getline(row, user.salt, '|') &&
            std::getline(row, user.passwordHash, '|') && !std::getline(row, extra, '|') && validUsername(user.username))
            g_users.push_back(user);
    }
}
bool saveUsers() {
    std::ofstream out(USERS_FILE, std::ios::trunc);
    if (!out) return false;
    for (const auto& user : g_users) out << user.username << '|' << user.salt << '|' << user.passwordHash << '\n';
    return static_cast<bool>(out);
}
bool saveInviteHash() {
    std::ofstream out(INVITE_FILE, std::ios::trunc);
    if (!out) return false;
    out << g_inviteSalt << '|' << g_inviteHash << '\n';
    return static_cast<bool>(out);
}
bool loadInviteHash() {
    std::ifstream in(INVITE_FILE);
    std::string line;
    if (!std::getline(in, line)) return false;
    std::stringstream row(line);
    std::string salt, hash, extra;
    if (!std::getline(row, salt, '|') || !std::getline(row, hash, '|') || std::getline(row, extra, '|')) return false;
    std::array<unsigned char, SALT_BYTES> saltBytes{};
    std::array<unsigned char, HASH_BYTES> hashBytes{};
    if (!hexDecode(salt, saltBytes.data(), saltBytes.size()) || !hexDecode(hash, hashBytes.data(), hashBytes.size())) return false;
    g_inviteSalt = salt;
    g_inviteHash = hash;
    return true;
}
bool createInviteCode() {
    std::array<unsigned char, SALT_BYTES> codeBytes{};
    std::array<unsigned char, SALT_BYTES> saltBytes{};
    std::array<unsigned char, HASH_BYTES> hashBytes{};
    if (!secureRandom(codeBytes.data(), static_cast<ULONG>(codeBytes.size())) ||
        !secureRandom(saltBytes.data(), static_cast<ULONG>(saltBytes.size())) ||
        !derivePasswordHash(hexEncode(codeBytes.data(), codeBytes.size()), saltBytes.data(), hashBytes.data())) return false;
    const std::string code = hexEncode(codeBytes.data(), codeBytes.size());
    g_inviteSalt = hexEncode(saltBytes.data(), saltBytes.size());
    g_inviteHash = hexEncode(hashBytes.data(), hashBytes.size());
    if (!saveInviteHash()) { g_inviteSalt.clear(); g_inviteHash.clear(); return false; }
    std::cout << "New account verification code (share only with selected users): " << code << std::endl;
    return true;
}
bool ensureInviteCode() {
    if (loadInviteHash()) return true;
    return createInviteCode();
}
bool verifyInviteCode(const std::string& code) {
    if (code.size() != SALT_BYTES * 2 || g_inviteSalt.empty() || g_inviteHash.empty()) return false;
    std::array<unsigned char, SALT_BYTES> saltBytes{};
    std::array<unsigned char, HASH_BYTES> expected{}, actual{};
    if (!hexDecode(g_inviteSalt, saltBytes.data(), saltBytes.size()) ||
        !hexDecode(g_inviteHash, expected.data(), expected.size()) ||
        !derivePasswordHash(lower(code), saltBytes.data(), actual.data())) return false;
    unsigned char difference = 0;
    for (size_t i = 0; i < expected.size(); ++i) difference |= expected[i] ^ actual[i];
    return difference == 0;
}
bool usernameExists(const std::string& username) {
    return std::any_of(g_users.begin(), g_users.end(), [&](const UserAccount& u) { return u.username == username; });
}
bool addAccount(const std::string& username, const std::string& password) {
    if (!validUsername(username) || password.size() < 10 || password.size() > 256 || usernameExists(username)) return false;
    std::array<unsigned char, SALT_BYTES> salt{};
    std::array<unsigned char, HASH_BYTES> hash{};
    if (!secureRandom(salt.data(), static_cast<ULONG>(salt.size())) || !derivePasswordHash(password, salt.data(), hash.data())) return false;
    UserAccount account{username, hexEncode(salt.data(), salt.size()), hexEncode(hash.data(), hash.size())};
    g_users.push_back(account);
    if (!saveUsers()) { g_users.pop_back(); return false; }
    return true;
}
std::string readPasswordFromConsole(const std::string& prompt) {
    std::cout << prompt;
    HANDLE input = GetStdHandle(STD_INPUT_HANDLE);
    DWORD originalMode = 0;
    if (input == INVALID_HANDLE_VALUE || !GetConsoleMode(input, &originalMode)) {
        std::string password;
        std::getline(std::cin, password);
        return password;
    }
    SetConsoleMode(input, originalMode & ~ENABLE_ECHO_INPUT);
    std::string password;
    std::getline(std::cin, password);
    SetConsoleMode(input, originalMode);
    std::cout << "\n";
    return password;
}
bool authenticate(const std::string& username, const std::string& password) {
    for (const auto& user : g_users) if (user.username == username) {
        std::array<unsigned char, SALT_BYTES> salt{};
        std::array<unsigned char, HASH_BYTES> expected{}, actual{};
        if (!hexDecode(user.salt, salt.data(), salt.size()) || !hexDecode(user.passwordHash, expected.data(), expected.size()) ||
            !derivePasswordHash(password, salt.data(), actual.data())) return false;
        unsigned char difference = 0;
        for (size_t i = 0; i < expected.size(); ++i) difference |= expected[i] ^ actual[i];
        return difference == 0;
    }
    return false;
}

bool readHttpRequest(SOCKET client, HttpRequest& request) {
    std::string buffer;
    char chunk[8192];
    size_t headerEnd = std::string::npos;
    size_t contentLength = 0;
    while ((headerEnd = buffer.find("\r\n\r\n")) == std::string::npos) {
        int received = recv(client, chunk, sizeof(chunk), 0);
        if (received <= 0 || buffer.size() + static_cast<size_t>(received) > MAX_REQUEST_BYTES) return false;
        buffer.append(chunk, received);
    }
    std::istringstream headers(buffer.substr(0, headerEnd));
    std::string requestLine;
    if (!std::getline(headers, requestLine)) return false;
    if (!requestLine.empty() && requestLine.back() == '\r') requestLine.pop_back();
    std::istringstream first(requestLine);
    if (!(first >> request.method >> request.path >> request.version)) return false;
    std::string line;
    while (std::getline(headers, line)) {
        if (!line.empty() && line.back() == '\r') line.pop_back();
        size_t colon = line.find(':');
        if (colon == std::string::npos) continue;
        std::string key = lower(trim(line.substr(0, colon)));
        std::string value = trim(line.substr(colon + 1));
        request.headers[key] = value;
        if (key == "content-length") {
            try { contentLength = std::stoul(value); } catch (...) { return false; }
        }
    }
    if (contentLength > MAX_REQUEST_BYTES) return false;
    size_t bodyStart = headerEnd + 4;
    while (buffer.size() - bodyStart < contentLength) {
        int received = recv(client, chunk, sizeof(chunk), 0);
        if (received <= 0 || buffer.size() + static_cast<size_t>(received) > MAX_REQUEST_BYTES) return false;
        buffer.append(chunk, received);
    }
    request.body = buffer.substr(bodyStart, contentLength);
    return true;
}
bool sendAll(SOCKET client, const std::string& data) {
    size_t sent = 0;
    while (sent < data.size()) {
        int count = send(client, data.data() + sent, static_cast<int>(data.size() - sent), 0);
        if (count <= 0) return false;
        sent += static_cast<size_t>(count);
    }
    return true;
}
void respond(SOCKET client, int status, const std::string& statusText, const std::string& contentType,
             const std::string& body, const std::string& extraHeaders = "") {
    std::ostringstream response;
    response << "HTTP/1.1 " << status << ' ' << statusText << "\r\n"
             << "Content-Type: " << contentType << "\r\n"
             << "Content-Length: " << body.size() << "\r\n"
             << "Cache-Control: no-store\r\n"
             << "X-Content-Type-Options: nosniff\r\n"
             << "Referrer-Policy: no-referrer\r\n"
             << "Content-Security-Policy: default-src 'self'; style-src 'self'; script-src 'self'; img-src 'self' data:; connect-src 'self'; base-uri 'none'; frame-ancestors 'none'\r\n"
             << "Connection: close\r\n" << extraHeaders << "\r\n" << body;
    sendAll(client, response.str());
}
void jsonResponse(SOCKET client, int status, const std::string& statusText, const std::string& body,
                  const std::string& extraHeaders = "") {
    respond(client, status, statusText, "application/json; charset=utf-8", body, extraHeaders);
}
std::string cookieValue(const HttpRequest& req, const std::string& name) {
    auto found = req.headers.find("cookie");
    if (found == req.headers.end()) return "";
    std::stringstream cookies(found->second);
    std::string item;
    while (std::getline(cookies, item, ';')) {
        item = trim(item);
        size_t eq = item.find('=');
        if (eq != std::string::npos && item.substr(0, eq) == name) return item.substr(eq + 1);
    }
    return "";
}
std::string authenticatedUser(const HttpRequest& req) {
    std::string token = cookieValue(req, "lab_session");
    auto found = g_authSessions.find(token);
    return found == g_authSessions.end() ? "" : found->second;
}
std::string randomToken() {
    std::array<unsigned char, 32> bytes{};
    if (!secureRandom(bytes.data(), static_cast<ULONG>(bytes.size()))) return "";
    return hexEncode(bytes.data(), bytes.size());
}
std::string sessionsJson() {
    std::ostringstream out;
    out << "{\"sessions\":[";
    for (size_t i = 0; i < g_sessions.size(); ++i) {
        const auto& s = g_sessions[i];
        if (i) out << ',';
        out << "{\"sessionId\":\"" << jsonEscape(s.sessionId) << "\",\"userId\":\"" << jsonEscape(s.userId)
            << "\",\"userName\":\"" << jsonEscape(s.userName) << "\",\"userType\":\"" << s.userType
            << "\",\"date\":\"" << s.date << "\",\"computerNumber\":" << s.computerNumber
            << ",\"minutesUsed\":" << s.minutesUsed << ",\"usageFee\":" << std::fixed << std::setprecision(2) << s.usageFee << '}';
    }
    out << "]}";
    return out.str();
}
std::string reportJson(const std::string& date) {
    int count = 0, minutes = 0;
    double fees = 0.0;
    int byComputer[31]{};
    for (const auto& s : g_sessions) if (s.date == date) {
        ++count; minutes += s.minutesUsed; fees += s.usageFee; byComputer[s.computerNumber] += s.minutesUsed;
    }
    int maxMinutes = 0;
    for (int pc = 1; pc <= 30; ++pc) maxMinutes = std::max(maxMinutes, byComputer[pc]);
    std::ostringstream out;
    out << "{\"date\":\"" << date << "\",\"totalSessions\":" << count << ",\"totalMinutes\":" << minutes
        << ",\"totalFees\":" << std::fixed << std::setprecision(2) << fees << ",\"mostUsedComputers\":[";
    bool comma = false;
    if (count) for (int pc = 1; pc <= 30; ++pc) if (byComputer[pc] == maxMinutes) {
        if (comma) out << ',';
        out << "{\"computerNumber\":" << pc << ",\"minutes\":" << byComputer[pc] << '}';
        comma = true;
    }
    out << "]}";
    return out.str();
}
std::string mimeType(const std::string& path) {
    auto endsWith = [&](const std::string& suffix) {
        return path.size() >= suffix.size() && path.compare(path.size() - suffix.size(), suffix.size(), suffix) == 0;
    };
    if (endsWith(".html")) return "text/html; charset=utf-8";
    if (endsWith(".css")) return "text/css; charset=utf-8";
    if (endsWith(".js")) return "application/javascript; charset=utf-8";
    return "application/octet-stream";
}
void serveStatic(SOCKET client, const std::string& path) {
    std::string file = path == "/" ? "web/index.html" : (path == "/styles.css" ? "web/styles.css" :
                       (path == "/app.js" ? "web/app.js" : ""));
    if (file.empty()) { respond(client, 404, "Not Found", "text/plain; charset=utf-8", "Not found"); return; }
    std::ifstream in(file, std::ios::binary);
    if (!in) { respond(client, 500, "Internal Server Error", "text/plain; charset=utf-8", "Website files are missing."); return; }
    std::string body((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
    respond(client, 200, "OK", mimeType(file), body);
}
void handleRequest(SOCKET client, const HttpRequest& req) {
    const size_t queryPos = req.path.find('?');
    const std::string path = req.path.substr(0, queryPos);

    if (req.method == "GET" && path == "/api/status") {
        jsonResponse(client, 200, "OK", "{\"signupAvailable\":true}");
        return;
    }
    if (req.method == "POST" && path == "/api/signup") {
        std::string username, password, verificationCode;
        if (!jsonString(req.body, "username", username) || !jsonString(req.body, "password", password) ||
            !jsonString(req.body, "verificationCode", verificationCode)) {
            jsonResponse(client, 400, "Bad Request", "{\"error\":\"Enter a username, password, and verification code.\"}"); return;
        }
        if (!verifyInviteCode(verificationCode)) {
            jsonResponse(client, 403, "Forbidden", "{\"error\":\"The verification code is invalid. Ask an authorized lab contact for the current code.\"}"); return;
        }
        if (!validUsername(username)) {
            jsonResponse(client, 400, "Bad Request", "{\"error\":\"Usernames must be 3-32 letters, numbers, dots, dashes, or underscores.\"}"); return;
        }
        if (password.size() < 10 || password.size() > 256) {
            jsonResponse(client, 400, "Bad Request", "{\"error\":\"Password must be between 10 and 256 characters.\"}"); return;
        }
        if (usernameExists(username)) {
            jsonResponse(client, 409, "Conflict", "{\"error\":\"That username is already registered. Choose another.\"}"); return;
        }
        if (!addAccount(username, password)) {
            jsonResponse(client, 500, "Internal Server Error", "{\"error\":\"Could not create the account. Check folder access and try again.\"}"); return;
        }
        std::string token = randomToken();
        if (token.empty()) { jsonResponse(client, 500, "Internal Server Error", "{\"error\":\"Could not create a login session.\"}"); return; }
        g_authSessions[token] = username;
        jsonResponse(client, 200, "OK", "{\"ok\":true}", "Set-Cookie: lab_session=" + token + "; HttpOnly; SameSite=Strict; Path=/; Max-Age=28800\r\n");
        return;
    }
    if (req.method == "POST" && path == "/api/login") {
        std::string username, password;
        if (!jsonString(req.body, "username", username) || !jsonString(req.body, "password", password) || !authenticate(username, password)) {
            jsonResponse(client, 401, "Unauthorized", "{\"error\":\"Username or password is incorrect.\"}"); return;
        }
        std::string token = randomToken();
        if (token.empty()) { jsonResponse(client, 500, "Internal Server Error", "{\"error\":\"Could not create a login session.\"}"); return; }
        g_authSessions[token] = username;
        jsonResponse(client, 200, "OK", "{\"ok\":true}", "Set-Cookie: lab_session=" + token + "; HttpOnly; SameSite=Strict; Path=/; Max-Age=28800\r\n");
        return;
    }
    if (req.method == "POST" && path == "/api/logout") {
        std::string token = cookieValue(req, "lab_session");
        g_authSessions.erase(token);
        jsonResponse(client, 200, "OK", "{\"ok\":true}", "Set-Cookie: lab_session=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0\r\n");
        return;
    }
    if (req.method == "GET" && path == "/api/me") {
        std::string username = authenticatedUser(req);
        if (username.empty()) { jsonResponse(client, 401, "Unauthorized", "{\"error\":\"Please log in.\"}"); return; }
        jsonResponse(client, 200, "OK", "{\"username\":\"" + jsonEscape(username) + "\"}");
        return;
    }
    std::string username = authenticatedUser(req);
    if (path.rfind("/api/", 0) == 0 && username.empty()) {
        jsonResponse(client, 401, "Unauthorized", "{\"error\":\"Please log in to continue.\"}"); return;
    }
    if (req.method == "GET" && path == "/api/sessions") { jsonResponse(client, 200, "OK", sessionsJson()); return; }
    if (req.method == "GET" && path == "/api/report") {
        std::string date;
        if (queryPos != std::string::npos) {
            std::string query = req.path.substr(queryPos + 1);
            if (query.rfind("date=", 0) == 0) date = query.substr(5);
        }
        if (!validDate(date)) { jsonResponse(client, 400, "Bad Request", "{\"error\":\"Enter a valid date in YYYY-MM-DD format.\"}"); return; }
        jsonResponse(client, 200, "OK", reportJson(date)); return;
    }
    if (req.method == "POST" && path == "/api/sessions") {
        UsageSession s;
        std::string computer, minutes;
        if (!jsonString(req.body, "sessionId", s.sessionId) || !jsonString(req.body, "userId", s.userId) ||
            !jsonString(req.body, "userName", s.userName) || !jsonString(req.body, "userType", s.userType) ||
            !jsonString(req.body, "date", s.date) || !(computer = jsonNumber(req.body, "computerNumber")).size() ||
            !(minutes = jsonNumber(req.body, "minutesUsed")).size() ||
            !safeField(s.sessionId, 60) || !safeField(s.userId, 60) || !safeField(s.userName) ||
            (s.userType != "Student" && s.userType != "Faculty" && s.userType != "Guest") ||
            !validDate(s.date) || !parseInt(computer, s.computerNumber) || s.computerNumber < 1 || s.computerNumber > 30 ||
            !parseInt(minutes, s.minutesUsed) || s.minutesUsed <= 0) {
            jsonResponse(client, 400, "Bad Request", "{\"error\":\"Check all fields: IDs and name are required, choose a valid user type, date, computer 1-30, and positive minutes.\"}"); return;
        }
        if (hasSessionId(s.sessionId)) { jsonResponse(client, 409, "Conflict", "{\"error\":\"That session ID is already in use.\"}"); return; }
        s.usageFee = calculateFee(s.minutesUsed, hourlyRate(s.userType));
        g_sessions.push_back(s);
        if (!saveRecords()) {
            g_sessions.pop_back();
            jsonResponse(client, 500, "Internal Server Error", "{\"error\":\"Could not save the usage record. Check folder access.\"}"); return;
        }
        jsonResponse(client, 201, "Created", "{\"ok\":true,\"usageFee\":" + std::to_string(s.usageFee) + "}"); return;
    }
    if (path.rfind("/api/", 0) == 0) { jsonResponse(client, 404, "Not Found", "{\"error\":\"API endpoint not found.\"}"); return; }
    if (req.method == "GET") { serveStatic(client, path); return; }
    respond(client, 405, "Method Not Allowed", "text/plain; charset=utf-8", "Method not allowed");
}

bool addUserFromCommandLine(const std::string& username) {
    if (g_users.empty()) { std::cerr << "Create the first account through the local website setup page first.\n"; return false; }
    if (!validUsername(username) || usernameExists(username)) { std::cerr << "Invalid or already-authorized username. Usernames must be 3-32 letters, numbers, dots, dashes, or underscores.\n"; return false; }
    std::string password, confirmation;
    password = readPasswordFromConsole("New password (at least 10 characters): ");
    confirmation = readPasswordFromConsole("Confirm password: ");
    if (password != confirmation) { std::cerr << "Passwords did not match.\n"; return false; }
    if (!addAccount(username, password)) { std::cerr << "Could not add user. Verify the password length and folder permissions.\n"; return false; }
    std::cout << "Authorized user '" << username << "' added.\n";
    return true;
}
int runServer() {
    WSADATA wsa{};
    if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0) { std::cerr << "Could not initialize Windows networking.\n"; return 1; }
    SOCKET listener = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (listener == INVALID_SOCKET) { std::cerr << "Could not create server socket.\n"; WSACleanup(); return 1; }
    sockaddr_in address{};
    address.sin_family = AF_INET;
    address.sin_port = htons(PORT);
    inet_pton(AF_INET, "127.0.0.1", &address.sin_addr);
    if (bind(listener, reinterpret_cast<sockaddr*>(&address), sizeof(address)) == SOCKET_ERROR || listen(listener, SOMAXCONN) == SOCKET_ERROR) {
        std::cerr << "Could not start on http://127.0.0.1:" << PORT << ". Is the port already in use?\n";
        closesocket(listener); WSACleanup(); return 1;
    }
    std::cout << "Computer Laboratory Usage and Billing is running at http://127.0.0.1:" << PORT << "\n"
              << "Keep this window open. Press Ctrl+C to stop the server.\n";
    for (;;) {
        SOCKET client = accept(listener, nullptr, nullptr);
        if (client == INVALID_SOCKET) continue;
        DWORD timeout = 10000;
        setsockopt(client, SOL_SOCKET, SO_RCVTIMEO, reinterpret_cast<const char*>(&timeout), sizeof(timeout));
        HttpRequest request;
        if (readHttpRequest(client, request)) handleRequest(client, request);
        else respond(client, 400, "Bad Request", "text/plain; charset=utf-8", "Invalid request");
        shutdown(client, SD_SEND);
        closesocket(client);
    }
    closesocket(listener); WSACleanup();
    return 0;
}
} // namespace

int main(int argc, char* argv[]) {
    loadRecords();
    loadUsers();
    if (argc == 3 && std::string(argv[1]) == "--add-user") return addUserFromCommandLine(argv[2]) ? 0 : 1;
    if (argc == 2 && std::string(argv[1]) == "--rotate-invite-code") return createInviteCode() ? 0 : 1;
    if (argc != 1) {
        std::cout << "Usage: CODE_LARPERS_FINAL.exe [--add-user USERNAME | --rotate-invite-code]\n";
        return 2;
    }
    if (!ensureInviteCode()) {
        std::cerr << "Could not load or create the account verification code. Check folder access.\n";
        return 1;
    }
    return runServer();
}
