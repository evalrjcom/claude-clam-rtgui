// clamgui_v5.cpp - ClamGUI v5: a ClamWin-style graphical front-end for ClamAV (FLTK 1.3, Linux + Windows).
//
// Scans files/folders with clamscan (or a managed clamd via clamdscan), updates signatures with freshclam, keeps a quarantine, schedules scans
// and updates (Task Scheduler / cron), keeps scan reports, and can start real-time protection (clamd + clamrt).
// v2 adds: tray icon, USB/download auto-scan, hash-only lookup, signed quarantine export, background service, fleet policy.
// v3 (audit release): every change is marked "v3 FIX" / "v3" in-line.  Bounded helper runs (no UI hangs), uninitialised-variable fixes, systemd unit path,
//   curl hardening (-q -g), PowerShell notification injection fix, newline-named files reported instead of silently skipped.
// v4 (second audit + new interface): every change is marked "v4" in-line.  Folder-scan detections are confirmed by a second pass before any
//   delete/quarantine (spoofed-path data loss); safer quarantine/crontab/temp-file/policy/service handling; sidebar UI with dashboard,
//   light/dark themes, drag-and-drop and keyboard shortcuts (Ctrl+1..9/0 pages, Ctrl+O scan folder, F5 quick scan, Ctrl+Q quit).
// v5 (feature release): new code is marked "v5".  clamd confirmation, verdict cache, change-event watchers, "Explain", SHA-256 allow list,
//   hash-chained audit log, canary files, signed YARA rule packs, detection chart, scrolling pages for small screens.
//   Unit tests: clamgui_v5_unit_test.cpp includes this file.
// It does NOT contain a scan engine: it drives the official ClamAV command-line tools.
//
// Build (Linux):   g++ -std=gnu++17 -O2 -Wall -Wextra -o clamgui_v5 clamgui_v5.cpp $(fltk-config --cxxflags --ldstaticflags) -pthread
// Build (Windows): x86_64-w64-mingw32-g++-posix -std=gnu++17 -O2 -mwindows -static -o clamgui_v5_win64.exe clamgui_v5.cpp  (add the include/lib paths:)
//                    -I<fltk>/include <fltk>/lib/libfltk.a -lcomctl32 -lole32 -luuid -lgdi32 -lws2_32 -lshell32 -ladvapi32 -lcomdlg32 -lwinspool
//
// Command line:  clamgui_v5 [PATH ...]            open the GUI and scan PATH(s) (Explorer/Files context menu)
//                clamgui_v5 --scan PATH ...       headless scan, prints results, exit 0 clean / 1 infected / 2 error
//                clamgui_v5 --scheduled-scan | --scheduled-update   headless runs used by the scheduler
//                clamgui_v5 --install-schedule | --remove-schedule  apply / remove the stored schedule
//                clamgui_v5 --quarantine-list | --restore ID | --delete ID | --version | --help
//                clamgui_v5 --explain | --allow | --audit-verify | --canary-plant | --rules-install ...   (see --help)
// Environment:   CLAMGUI_HOME=DIR keeps config+data under DIR (portable mode / tests)
//
// VERSIONING: CLAMGUI_VERSION is the single source of truth for every in-file version reference (title, about
// box, usage, report headers).  The file name, guide name and guide title carry the same number.
#define CLAMGUI_VERSION "5"
#define CLAMGUI_NAME "ClamGUI"

#ifdef _WIN32
#  ifndef NOMINMAX
#    define NOMINMAX
#  endif
#  define WIN32_LEAN_AND_MEAN
#  ifndef _WIN32_WINNT
#    define _WIN32_WINNT 0x0600
#  endif
#  include <windows.h>
#  include <shellapi.h>
#else
#  include <unistd.h>
#  include <spawn.h>
#  include <sys/wait.h>
#  include <sys/file.h>
#  include <sys/stat.h>
#  include <sys/inotify.h>      // v5: folder change events
#  include <fcntl.h>
#  include <signal.h>
extern char **environ;
#endif
#include <csignal>

#include <FL/Fl.H>
#include <FL/fl_draw.H>
#include <FL/Fl_Table_Row.H>
#include <FL/Fl_Scroll.H>
#include <FL/Fl_Double_Window.H>
#include <FL/Fl_Tabs.H>
#include <FL/Fl_Group.H>
#include <FL/Fl_Input.H>
#include <FL/Fl_Int_Input.H>
#include <FL/Fl_Multiline_Input.H>
#include <FL/Fl_Button.H>
#include <FL/Fl_Check_Button.H>
#include <FL/Fl_Choice.H>
#include <FL/Fl_Box.H>
#include <FL/Fl_Progress.H>
#include <FL/Fl_Multi_Browser.H>
#include <FL/Fl_Hold_Browser.H>
#include <FL/Fl_Text_Display.H>
#include <FL/Fl_Text_Buffer.H>
#include <FL/Fl_Native_File_Chooser.H>
#include <FL/fl_ask.H>

#include <algorithm>
#include <initializer_list>
#include <cmath>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <set>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <deque>
#include <filesystem>
#include <functional>
#include <map>
#include <memory>
#include <mutex>
#include <random>
#include <string>
#include <thread>
#include <vector>

namespace fs = std::filesystem;

// ============================================================================================ small utilities
static std::string u8(const fs::path &p) { auto s = p.u8string(); return std::string(s.begin(), s.end()); }
static fs::path P(const std::string &s) { return fs::u8path(s); }
static bool ends_with(const std::string &s, const char *suf) { size_t n = strlen(suf); return s.size() >= n && s.compare(s.size() - n, n, suf) == 0; }
static bool starts_with(const std::string &s, const char *pre) { return s.compare(0, strlen(pre), pre) == 0; }
static std::string trim(const std::string &s) { size_t a = 0, b = s.size(); while (a < b && isspace((unsigned char)s[a])) a++; while (b > a && isspace((unsigned char)s[b - 1])) b--; return s.substr(a, b - a); }
static std::vector<std::string> split(const std::string &s, char d) { std::vector<std::string> v; size_t a = 0; for (;;) { size_t b = s.find(d, a); if (b == std::string::npos) { v.push_back(s.substr(a)); break; } v.push_back(s.substr(a, b - a)); a = b + 1; } return v; }
static std::string tstamp(const char *fmt, time_t t) {
    struct tm tmv; char b[64];
#ifdef _WIN32
    localtime_s(&tmv, &t);
#else
    localtime_r(&t, &tmv);
#endif
    strftime(b, sizeof b, fmt, &tmv); return b;
}

#ifdef _WIN32
static std::wstring u2w(const std::string &s) {
    if (s.empty()) return L"";
    int n = MultiByteToWideChar(CP_UTF8, 0, s.data(), (int)s.size(), nullptr, 0);
    std::wstring w(n > 0 ? n : 0, L'\0');
    if (n > 0) MultiByteToWideChar(CP_UTF8, 0, s.data(), (int)s.size(), &w[0], n);
    return w;
}
static std::string w2u(const std::wstring &w) {
    if (w.empty()) return "";
    int n = WideCharToMultiByte(CP_UTF8, 0, w.data(), (int)w.size(), nullptr, 0, nullptr, nullptr);
    std::string s(n > 0 ? n : 0, '\0');
    if (n > 0) WideCharToMultiByte(CP_UTF8, 0, w.data(), (int)w.size(), &s[0], n, nullptr, nullptr);
    return s;
}
static std::string env(const char *n) { const wchar_t *v = _wgetenv(u2w(n).c_str()); return v ? w2u(v) : ""; }
#else
static std::string env(const char *n) { const char *v = getenv(n); return v ? v : ""; }
#endif

// Escape %, TAB, CR, LF and control chars so a value is safe on one line of a TSV / key=value file.
static std::string esc(const std::string &s) {
    std::string o; char b[4];
    for (unsigned char c : s) { if (c == '%' || c < 0x20 || c == 0x7f) { snprintf(b, sizeof b, "%%%02X", c); o += b; } else o += (char)c; }
    return o;
}
static std::string unesc(const std::string &s) {
    std::string o;
    for (size_t i = 0; i < s.size(); i++) {
        if (s[i] == '%' && i + 2 < s.size() + 0 && isxdigit((unsigned char)s[i + 1]) && isxdigit((unsigned char)s[i + 2])) { o += (char)strtol(s.substr(i + 1, 2).c_str(), nullptr, 16); i += 2; }
        else o += s[i];
    }
    return o;
}
// Make arbitrary bytes (file names, tool output) safe for FLTK text widgets: valid UTF-8, no control chars, bounded.
static std::string sane(const std::string &s, size_t maxlen = 4096) {
    std::string o; o.reserve(std::min(s.size(), maxlen));
    for (size_t i = 0; i < s.size() && o.size() < maxlen;) {
        unsigned char c = (unsigned char)s[i];
        if (c < 0x80) { o += (c >= 0x20 || c == '\t') ? (char)c : '?'; i++; continue; }
        int n = c >= 0xf5 ? 0 : c >= 0xf0 ? 3 : c >= 0xe0 ? 2 : c >= 0xc2 ? 1 : 0;
        bool ok = n > 0 && i + (size_t)n < s.size();      // need n continuation bytes available (index i+n must exist)
        for (int k = 1; ok && k <= n; k++) ok = (((unsigned char)s[i + k]) & 0xc0) == 0x80;
        if (ok) {
            unsigned char c1 = (unsigned char)s[i + 1];
            if ((c == 0xe0 && c1 < 0xa0) || (c == 0xed && c1 > 0x9f) || (c == 0xf0 && c1 < 0x90) || (c == 0xf4 && c1 > 0x8f)) ok = false;   // overlong / surrogate / > U+10FFFF
        }
        if (ok) { o.append(s, i, (size_t)n + 1); i += (size_t)n + 1; } else { o += '?'; i++; }
    }
    return o;
}
static std::string at_esc(const std::string &s) { std::string o; for (char c : s) { o += c; if (c == '@') o += '@'; } return o; }   // FLTK browser format codes
static std::string human(unsigned long long b) { char t[32]; const char *u[] = {"B", "KB", "MB", "GB", "TB"}; double v = (double)b; int i = 0; while (v >= 1024 && i < 4) { v /= 1024; i++; } snprintf(t, sizeof t, i ? "%.1f %s" : "%.0f %s", v, u[i]); return t; }

// ============================================================================================ locations + config
static std::string home_dir() {
#ifdef _WIN32
    std::string h = env("USERPROFILE"); return h.empty() ? "C:\\" : h;
#else
    std::string h = env("HOME"); return h.empty() ? "/" : h;
#endif
}
static std::string config_dir() {
    std::string o = env("CLAMGUI_HOME"); if (!o.empty()) return o + "/config";
#ifdef _WIN32
    std::string a = env("APPDATA"); return (a.empty() ? home_dir() : a) + "\\clamgui";
#else
    std::string x = env("XDG_CONFIG_HOME"); return (x.empty() ? home_dir() + "/.config" : x) + "/clamgui";
#endif
}
static std::string data_dir() {
    std::string o = env("CLAMGUI_HOME"); if (!o.empty()) return o + "/data";
#ifdef _WIN32
    std::string a = env("LOCALAPPDATA"); return (a.empty() ? home_dir() : a) + "\\clamgui";
#else
    std::string x = env("XDG_DATA_HOME"); return (x.empty() ? home_dir() + "/.local/share" : x) + "/clamgui";
#endif
}
static void make_private_dir(const std::string &d) {
    std::error_code ec; fs::create_directories(P(d), ec);
#ifndef _WIN32
    chmod(d.c_str(), 0700);    // quarantine / config must not be readable by other users
#endif
}
// Atomic replace so a crash or concurrent reader never sees a half-written file.
// v4 FIX: the temp file was "<path>.tmp" (two writers clobbered each other, a planted symlink was followed) and was created with the
// umask's mode and only chmod-ed afterwards, briefly exposing curl configs with API tokens.  It is now unique, exclusive and 0600 from birth.
static bool write_file_atomic(const std::string &path, const std::string &data) {
    std::error_code ec;
#ifdef _WIN32
    static std::atomic<unsigned> seq(0);
    std::string tmp = path + "." + std::to_string(GetCurrentProcessId()) + "-" + std::to_string(seq++) + ".tmp";
    FILE *f = _wfopen(u2w(tmp).c_str(), L"wbx");
    if (!f) f = _wfopen(u2w(tmp).c_str(), L"wb");
    if (!f) return false;
#else
    std::string tmp = path + ".XXXXXX"; std::vector<char> t(tmp.begin(), tmp.end()); t.push_back(0);
    int fd = mkstemp(t.data()); if (fd < 0) return false; tmp = t.data();
    FILE *f = fdopen(fd, "wb"); if (!f) { close(fd); fs::remove(P(tmp), ec); return false; }
#endif
    bool ok = fwrite(data.data(), 1, data.size(), f) == data.size();
    ok = (fflush(f) == 0) && ok;
#ifndef _WIN32
    ok = (fsync(fileno(f)) == 0) && ok;                                    // v4: survive power loss, not just a crash
#endif
    ok = (fclose(f) == 0) && ok;
    if (!ok) { fs::remove(P(tmp), ec); return false; }
#ifdef _WIN32
    // v4: explicit replace - std::filesystem::rename over an existing file is not dependable on every mingw runtime.
    if (!MoveFileExW(u2w(tmp).c_str(), u2w(path).c_str(), MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)) { fs::remove(P(tmp), ec); return false; }
#else
    fs::rename(P(tmp), P(path), ec);
    if (ec) { fs::remove(P(tmp), ec); return false; }
#endif
    return true;
}
static bool read_file(const std::string &path, std::string &out, size_t maxb = 64u << 20) {
#ifdef _WIN32
    FILE *f = _wfopen(u2w(path).c_str(), L"rb");
#else
    FILE *f = fopen(path.c_str(), "rb");
#endif
    if (!f) return false;
    out.clear(); char b[65536]; size_t n;
    while ((n = fread(b, 1, sizeof b, f)) > 0) { out.append(b, n); if (out.size() > maxb) break; }
    fclose(f); return true;
}

// ---- executable discovery
static std::string exe_path() {
#ifdef _WIN32
    wchar_t b[32768]; DWORD n = GetModuleFileNameW(nullptr, b, 32768); return n ? w2u(std::wstring(b, n)) : "";
#else
    char b[4096]; ssize_t n = readlink("/proc/self/exe", b, sizeof b - 1); if (n <= 0) return ""; b[n] = 0; return b;
#endif
}
static bool is_exec_file(const std::string &p) {
    std::error_code ec; if (!fs::is_regular_file(P(p), ec)) return false;
#ifdef _WIN32
    return true;
#else
    return access(p.c_str(), X_OK) == 0;
#endif
}
static std::string find_tool(const std::string &base) {
#ifdef _WIN32
    std::string name = base + ".exe"; const char sep = ';';
#else
    std::string name = base; const char sep = ':';
#endif
    std::vector<std::string> dirs; std::string ed = u8(P(exe_path()).parent_path());
    if (!ed.empty()) { dirs.push_back(ed); dirs.push_back(ed + "/ClamAV"); }
#ifdef _WIN32
    dirs.push_back("C:\\Program Files\\ClamAV"); dirs.push_back("C:\\Program Files (x86)\\ClamAV"); dirs.push_back("C:\\ClamAV");
#else
    dirs.push_back("/usr/bin"); dirs.push_back("/usr/local/bin"); dirs.push_back("/usr/sbin"); dirs.push_back("/opt/clamav/bin");
#endif
    for (auto &d : split(env("PATH"), sep)) if (!d.empty()) dirs.push_back(d);
    for (auto &d : dirs) { std::string c = u8(P(d) / P(name)); if (is_exec_file(c)) return c; }
    return "";
}

// ---- config (key=value, values escaped, atomic save)
struct Config {
    std::map<std::string, std::string> kv, shadow;      // shadow = the user's own value of a key while a fleet policy overrides it
    std::set<std::string> managed;                       // keys currently controlled by the policy
    std::string get(const std::string &k) const { auto i = kv.find(k); return i == kv.end() ? "" : i->second; }
    int geti(const std::string &k, int d = 0) const { std::string v = get(k); if (v.empty()) return d; char *e; long x = strtol(v.c_str(), &e, 10); return (*e || x < -2000000000 || x > 2000000000) ? d : (int)x; }
    void set(const std::string &k, const std::string &v) { kv[k] = v; }
    std::string path() const { return config_dir() + "/clamgui.conf"; }
    void defaults() {
        std::string dd = data_dir();
        const std::pair<const char *, std::string> d[] = {
            {"clamscan", ""}, {"freshclam", ""}, {"clamd", ""}, {"clamrt", ""},
            {"db_dir", dd + "/db"}, {"quarantine_dir", dd + "/quarantine"}, {"certs_dir", ""},
            {"scan_archives", "1"}, {"scan_pua", "0"}, {"max_file_mb", "100"}, {"action", "0"}, {"excludes", ""},
            {"proxy_host", ""}, {"proxy_port", ""}, {"scan_path", home_dir()},
            {"sched_update_on", "0"}, {"sched_update_time", "03:00"},
            {"sched_scan_on", "0"}, {"sched_scan_path", home_dir()}, {"sched_scan_time", "02:00"}, {"sched_scan_days", "1111111"},
            {"rt_paths", home_dir()}, {"rt_action", "0"}, {"rt_blockexec", "0"},
            // v2
            {"clamdscan", ""}, {"engine", "0"}, {"usb_autoscan", "0"}, {"dl_watch", "0"}, {"dl_dir", home_dir() +
#ifdef _WIN32
                "\\Downloads"},
#else
                "/Downloads"},
#endif
            {"recent_days", "14"}, {"theme", "0"}, {"notify", "1"}, {"close_to_tray", "1"}, {"intel_provider", "0"}, {"intel_key_env", ""}, {"intel_url", ""},
            {"policy_src", ""}, {"report_url", ""}, {"report_paths", "1"},
            // v5
            {"allow_list", "1"}, {"verdict_cache", "1"}, {"skip_unchanged", "0"}, {"rules_pubkey", ""}};
        for (auto &p : d) if (!kv.count(p.first)) kv[p.first] = p.second;
    }
    void load() {
        kv.clear(); std::string t;
        if (read_file(path(), t, 1u << 20))
            for (auto &l : split(t, '\n')) { size_t e = l.find('='); if (e == std::string::npos || l[0] == '#') continue; std::string v = l.substr(e + 1); if (!v.empty() && v.back() == '\r') v.pop_back(); kv[trim(l.substr(0, e))] = unesc(v); }   /* v4 FIX: CRLF files left \r on every path */
        defaults();
        for (const char *tool : {"clamscan", "freshclam", "clamd", "clamrt", "clamdscan"})      // auto-detect any tool path that is empty or has vanished
            if (get(tool).empty() || !is_exec_file(get(tool))) kv[tool] = find_tool(tool);
        if (get("certs_dir").empty() && !get("clamscan").empty()) {      // official Windows/portable layouts keep the root cert in a "certs" folder next to the tools
            fs::path d = P(get("clamscan")).parent_path();
            for (const fs::path &c : {d / "certs", d.parent_path() / "certs", d.parent_path() / "share" / "clamav" / "certs"}) { std::error_code ec; if (fs::is_directory(c, ec)) { kv["certs_dir"] = u8(c); break; } }
        }
    }
    bool save() const {
        make_private_dir(config_dir()); std::string o = "# ClamGUI v" CLAMGUI_VERSION " settings\n";
        for (auto &p : kv) o += p.first + "=" + esc(managed.count(p.first) && shadow.count(p.first) ? shadow.at(p.first) : p.second) + "\n";     // never persist policy-forced values over the user's own
        return write_file_atomic(path(), o);
    }
};
static Config g_cfg;
static std::string db_dir() { return g_cfg.get("db_dir"); }
static std::string reports_dir() { return data_dir() + "/reports"; }

// ============================================================================================ child processes
struct Msg { int type; std::string s; int code; };    // type 0 = output line, 1 = process exited (code)

#ifdef _WIN32
static std::wstring quote_w(const std::wstring &a) {   // CommandLineToArgvW-compatible quoting
    if (!a.empty() && a.find_first_of(L" \t\n\v\"") == std::wstring::npos) return a;
    std::wstring r = L"\"";
    for (size_t i = 0;; i++) {
        size_t bs = 0; while (i < a.size() && a[i] == L'\\') { bs++; i++; }
        if (i == a.size()) { r.append(bs * 2, L'\\'); break; }
        if (a[i] == L'"') { r.append(bs * 2 + 1, L'\\'); r += L'"'; } else { r.append(bs, L'\\'); r += a[i]; }
    }
    return r + L"\"";
}
#endif

#ifndef _WIN32
// v4 FIX (regression from v3): children got their own process group, so Ctrl+C / SIGTERM on a headless run no longer reached
// clamscan and left it running.  Live groups are recorded here and signalled from the CLI signal handler.
static std::atomic<int> g_kids[64];
static void kid_set(int from, int to) { for (auto &k : g_kids) { int e = from; if (k.compare_exchange_strong(e, to)) return; } }
static void cli_signal(int sig) { for (auto &k : g_kids) { int p = k.load(); if (p > 0) ::kill(-p, SIGTERM); } signal(sig, SIG_DFL); raise(sig); }
#endif

// A child process whose stdout+stderr are merged and delivered as lines through a thread-safe queue.
// No shell is ever involved: arguments are passed as an array (posix_spawn / CreateProcessW).
class Proc {
public:
    Proc() {}
    // v4 FIX: the destructor sent SIGTERM and then joined forever if the child ignored it (service restarts and quit could hang).
    ~Proc() {
        if (th_.joinable()) {
            { std::lock_guard<std::mutex> lk(mu_); abort_ = true; } space_.notify_all();
            kill();
            { std::unique_lock<std::mutex> lk(mu_); if (!cv_.wait_for(lk, std::chrono::seconds(2), [this] { return done_; })) { lk.unlock(); kill_hard(); } }
            th_.join();
        }
#ifdef _WIN32
        if (job_) CloseHandle(job_);
#endif
    }
    Proc(const Proc &) = delete; Proc &operator=(const Proc &) = delete;

    bool start(const std::vector<std::string> &argv, std::string &err) {
        if (argv.empty()) { err = "empty command"; return false; }
#ifdef _WIN32
        SECURITY_ATTRIBUTES sa{sizeof sa, nullptr, TRUE};
        HANDLE rd = nullptr, wr = nullptr;
        if (!CreatePipe(&rd, &wr, &sa, 0)) { err = "pipe failed"; return false; }
        SetHandleInformation(rd, HANDLE_FLAG_INHERIT, 0);
        HANDLE nul = CreateFileW(L"NUL", GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, &sa, OPEN_EXISTING, 0, nullptr);
        std::wstring cl; for (size_t i = 0; i < argv.size(); i++) { if (i) cl += L' '; cl += quote_w(u2w(argv[i])); }
        STARTUPINFOW si{}; si.cb = sizeof si; si.dwFlags = STARTF_USESTDHANDLES | STARTF_USESHOWWINDOW; si.wShowWindow = SW_HIDE;
        si.hStdInput = nul; si.hStdOutput = wr; si.hStdError = wr;
        PROCESS_INFORMATION pi{};
        std::vector<wchar_t> buf(cl.begin(), cl.end()); buf.push_back(0);
        BOOL ok = CreateProcessW(nullptr, buf.data(), nullptr, nullptr, TRUE, CREATE_NO_WINDOW | CREATE_SUSPENDED, nullptr, nullptr, &si, &pi);
        DWORD le = GetLastError();
        CloseHandle(wr); if (nul != INVALID_HANDLE_VALUE) CloseHandle(nul);
        if (!ok) { CloseHandle(rd); err = "cannot start " + argv[0] + " (error " + std::to_string(le) + ")"; return false; }
        // v4 FIX: one job per child, assigned while suspended, so a timeout kills the whole tree (grandchildren used to keep the pipe open).
        job_ = CreateJobObjectW(nullptr, nullptr);
        if (job_) { JOBOBJECT_EXTENDED_LIMIT_INFORMATION li{}; li.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE; SetInformationJobObject(job_, JobObjectExtendedLimitInformation, &li, sizeof li);
                    if (!AssignProcessToJobObject(job_, pi.hProcess)) { CloseHandle(job_); job_ = nullptr; } }     // children die with the GUI, even if it is killed
        ResumeThread(pi.hThread);
        CloseHandle(pi.hThread); hproc_ = pi.hProcess; hrd_ = rd;
#else
        int pf[2]; if (pipe2(pf, O_CLOEXEC) != 0) { err = "pipe failed"; return false; }
        posix_spawn_file_actions_t fa; posix_spawn_file_actions_init(&fa);
        posix_spawn_file_actions_addopen(&fa, 0, "/dev/null", O_RDONLY, 0);
        posix_spawn_file_actions_adddup2(&fa, pf[1], 1);
        posix_spawn_file_actions_adddup2(&fa, pf[1], 2);
        std::vector<char *> av; for (auto &a : argv) av.push_back(const_cast<char *>(a.c_str())); av.push_back(nullptr);
        // v3 FIX: the child gets its own process group so kill() can take down grandchildren too (a wrapper script whose child keeps the
        // output pipe open made the reader thread - and therefore ~Proc - hang forever).
        posix_spawnattr_t at; posix_spawnattr_init(&at); posix_spawnattr_setpgroup(&at, 0); posix_spawnattr_setflags(&at, POSIX_SPAWN_SETPGROUP);
        pid_t pid = 0; int rc = posix_spawnp(&pid, av[0], &fa, &at, av.data(), environ);
        posix_spawnattr_destroy(&at);
        posix_spawn_file_actions_destroy(&fa);
        close(pf[1]);
        if (rc != 0) { close(pf[0]); err = "cannot start " + argv[0] + ": " + strerror(rc); return false; }
        pid_ = pid; fdr_ = pf[0]; kid_set(0, (int)pid);
#endif
        started_ = true;
        th_ = std::thread([this] { reader(); });
        return true;
    }
    // Pop the next message.  block=false returns immediately.  Returns false when nothing is available.
    bool pop(Msg &m, bool block) {
        std::unique_lock<std::mutex> lk(mu_);
        if (block) cv_.wait(lk, [this] { return !q_.empty(); });
        if (q_.empty()) return false;
        m = std::move(q_.front()); q_.pop_front(); space_.notify_one(); return true;
    }
    // v3 FIX: timed pop so callers on the UI thread can never block forever on a hung child.  Returns false on timeout/empty.
    bool pop_for(Msg &m, int ms) {
        std::unique_lock<std::mutex> lk(mu_);
        cv_.wait_for(lk, std::chrono::milliseconds(ms), [this] { return !q_.empty(); });
        if (q_.empty()) return false;
        m = std::move(q_.front()); q_.pop_front(); space_.notify_one(); return true;
    }
    void kill() {
        std::lock_guard<std::mutex> lk(pm_);
#ifdef _WIN32
        if (job_) TerminateJobObject(job_, 1); else if (hproc_) TerminateProcess(hproc_, 1);
#else
        if (pid_ > 0) { ::kill(-pid_, SIGTERM); ::kill(pid_, SIGTERM); }   // pid_ is only reset after the child was reaped, so no PID-reuse race; v3: whole group
#endif
    }
    // v3: SIGKILL the whole group (used when a helper ignores SIGTERM or hangs past its timeout).
    void kill_hard() {
        std::lock_guard<std::mutex> lk(pm_);
#ifdef _WIN32
        if (job_) TerminateJobObject(job_, 1); else if (hproc_) TerminateProcess(hproc_, 1);
#else
        if (pid_ > 0) { ::kill(-pid_, SIGKILL); ::kill(pid_, SIGKILL); }
#endif
    }
    bool started() const { return started_; }
private:
    // v4: bounded queue - a whole-disk scan could outrun the UI and grow memory without limit; the reader now waits (backpressure).
    void push(Msg m) {
        { std::unique_lock<std::mutex> lk(mu_); space_.wait(lk, [this] { return abort_ || q_.size() < 20000; }); if (m.type == 1) done_ = true; q_.push_back(std::move(m)); }
        cv_.notify_all();
    }
    void reader() {
        std::string part; char b[8192];
        for (;;) {
#ifdef _WIN32
            DWORD n = 0; if (!ReadFile(hrd_, b, sizeof b, &n, nullptr) || n == 0) break;
#else
            ssize_t n = read(fdr_, b, sizeof b); if (n < 0 && errno == EINTR) continue; if (n <= 0) break;
#endif
            for (size_t i = 0; i < (size_t)n; i++) {
                if (b[i] == '\n') { if (!part.empty() && part.back() == '\r') part.pop_back(); push({0, part, 0}); part.clear(); }
                else { part += b[i]; if (part.size() >= 16384) { push({0, part, 0}); part.clear(); } }   // bound a runaway line
            }
        }
        if (!part.empty()) push({0, part, 0});
        int code = -1;
#ifdef _WIN32
        CloseHandle(hrd_);
        WaitForSingleObject(hproc_, INFINITE);
        DWORD ec = 0; GetExitCodeProcess(hproc_, &ec); code = (int)ec;
        { std::lock_guard<std::mutex> lk(pm_); CloseHandle(hproc_); hproc_ = nullptr; }
#else
        close(fdr_);
        siginfo_t si; memset(&si, 0, sizeof si);
        while (waitid(P_PID, (id_t)pid_, &si, WEXITED | WNOWAIT) < 0 && errno == EINTR) {}
        { std::lock_guard<std::mutex> lk(pm_); int st = 0; while (waitpid(pid_, &st, 0) < 0 && errno == EINTR) {}
          kid_set((int)pid_, 0); code = WIFEXITED(st) ? WEXITSTATUS(st) : (WIFSIGNALED(st) ? 128 + WTERMSIG(st) : -1); pid_ = -1; }
#endif
        push({1, "", code});
    }
    std::thread th_; std::mutex mu_, pm_; std::condition_variable cv_, space_; std::deque<Msg> q_; bool started_ = false, abort_ = false, done_ = false;
#ifdef _WIN32
    HANDLE hproc_ = nullptr, hrd_ = nullptr, job_ = nullptr;
#else
    pid_t pid_ = -1; int fdr_ = -1;
#endif
};

// Run a short command to completion and capture its output (used for crontab/schtasks/--version).
// v3 FIX: run_capture had no timeout - a hung helper (notify-send without a bus, openssl waiting on stdin, sc.exe) froze the UI thread forever.
// Now bounded by timeout_s (default 60 s); on expiry the child is killed and -2 returned.
static int run_capture(const std::vector<std::string> &argv, std::string &out, int timeout_s = 60) {
    Proc p; std::string err; out.clear();
    if (const char *e = getenv("CLAMGUI_HELPER_TIMEOUT")) { int v = atoi(e); if (v > 0) timeout_s = v; }   // v3: test hook
    if (!p.start(argv, err)) { out = err; return -1; }
    Msg m; auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(timeout_s);
    for (;;) {
        if (!p.pop_for(m, 200)) {
            if (std::chrono::steady_clock::now() > deadline) { p.kill_hard(); out += "timed out\n"; return -2; }
            continue;
        }
        if (m.type == 1) return m.code;
        if (out.size() < (1u << 20)) out += m.s + "\n";
    }
}

static std::string new_id() {
    static std::random_device rd; static std::mutex m; std::lock_guard<std::mutex> lk(m);
    unsigned long long x = ((unsigned long long)rd() << 32) ^ rd() ^ (unsigned long long)std::chrono::steady_clock::now().time_since_epoch().count();
    char b[20]; snprintf(b, sizeof b, "%016llx", x); return b;
}
// ============================================================================================ v2 NEW: hashing, curl, notifications, risk scoring
// SHA-256 (FIPS 180-4) and HMAC-SHA256, used for the quarantine vault, signed exports and hash-only threat lookups.
struct Sha256 {
    uint32_t h[8]; uint64_t len = 0; unsigned char buf[64]; size_t n = 0;
    Sha256() { static const uint32_t i[8] = {0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19}; memcpy(h, i, sizeof h); }
    static uint32_t rr(uint32_t x, int k) { return (x >> k) | (x << (32 - k)); }
    void block(const unsigned char *p) {
        static const uint32_t K[64] = {
            0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
            0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
            0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
            0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3, 0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2};
        uint32_t w[64], a, b, c, d, e, f, g, hh;
        for (int i = 0; i < 16; i++) w[i] = (uint32_t)p[i * 4] << 24 | (uint32_t)p[i * 4 + 1] << 16 | (uint32_t)p[i * 4 + 2] << 8 | p[i * 4 + 3];
        for (int i = 16; i < 64; i++) { uint32_t s0 = rr(w[i - 15], 7) ^ rr(w[i - 15], 18) ^ (w[i - 15] >> 3), s1 = rr(w[i - 2], 17) ^ rr(w[i - 2], 19) ^ (w[i - 2] >> 10); w[i] = w[i - 16] + s0 + w[i - 7] + s1; }
        a = h[0]; b = h[1]; c = h[2]; d = h[3]; e = h[4]; f = h[5]; g = h[6]; hh = h[7];
        for (int i = 0; i < 64; i++) {
            uint32_t t1 = hh + (rr(e, 6) ^ rr(e, 11) ^ rr(e, 25)) + ((e & f) ^ (~e & g)) + K[i] + w[i], t2 = (rr(a, 2) ^ rr(a, 13) ^ rr(a, 22)) + ((a & b) ^ (a & c) ^ (b & c));
            hh = g; g = f; f = e; e = d + t1; d = c; c = b; b = a; a = t1 + t2;
        }
        h[0] += a; h[1] += b; h[2] += c; h[3] += d; h[4] += e; h[5] += f; h[6] += g; h[7] += hh;
    }
    void update(const void *d, size_t l) {
        const unsigned char *p = (const unsigned char *)d; len += l;
        while (l) { size_t t = std::min(l, 64 - n); memcpy(buf + n, p, t); n += t; p += t; l -= t; if (n == 64) { block(buf); n = 0; } }
    }
    void final(unsigned char out[32]) {
        uint64_t bits = len * 8; unsigned char pad = 0x80; update(&pad, 1); pad = 0; while (n != 56) update(&pad, 1);
        unsigned char lb[8]; for (int i = 0; i < 8; i++) lb[i] = (unsigned char)(bits >> (56 - 8 * i)); update(lb, 8);
        for (int i = 0; i < 8; i++) { out[i * 4] = (unsigned char)(h[i] >> 24); out[i * 4 + 1] = (unsigned char)(h[i] >> 16); out[i * 4 + 2] = (unsigned char)(h[i] >> 8); out[i * 4 + 3] = (unsigned char)h[i]; }
    }
};
static std::string hex(const unsigned char *p, size_t n) { static const char *d = "0123456789abcdef"; std::string o; for (size_t i = 0; i < n; i++) { o += d[p[i] >> 4]; o += d[p[i] & 15]; } return o; }
static std::string sha256_str(const std::string &s) { Sha256 c; c.update(s.data(), s.size()); unsigned char o[32]; c.final(o); return hex(o, 32); }
static bool sha256_file(const std::string &path, std::string &out) {
#ifdef _WIN32
    FILE *f = _wfopen(u2w(path).c_str(), L"rb");
#else
    FILE *f = fopen(path.c_str(), "rb");
#endif
    if (!f) return false;
    Sha256 c; std::vector<unsigned char> b(1 << 20); size_t n;
    while ((n = fread(b.data(), 1, b.size(), f)) > 0) c.update(b.data(), n);
    bool ok = !ferror(f); fclose(f); unsigned char o[32]; c.final(o); out = hex(o, 32); return ok;
}
static std::string hmac_sha256(const std::string &key, const std::string &msg) {
    unsigned char k[64] = {0}; if (key.size() > 64) { Sha256 c; c.update(key.data(), key.size()); c.final(k); } else memcpy(k, key.data(), key.size());
    unsigned char ip[64], op[64]; for (int i = 0; i < 64; i++) { ip[i] = k[i] ^ 0x36; op[i] = k[i] ^ 0x5c; }
    Sha256 in; in.update(ip, 64); in.update(msg.data(), msg.size()); unsigned char ih[32]; in.final(ih);
    Sha256 out; out.update(op, 64); out.update(ih, 32); unsigned char oh[32]; out.final(oh); return hex(oh, 32);
}
static bool ct_equal(const std::string &a, const std::string &b) { if (a.size() != b.size()) return false; unsigned char d = 0; for (size_t i = 0; i < a.size(); i++) d |= (unsigned char)(a[i] ^ b[i]); return d == 0; }
static std::string json_esc(const std::string &s) {
    std::string o; char b[8];
    for (unsigned char c : s) { if (c == '"' || c == '\\') { o += '\\'; o += (char)c; } else if (c < 0x20) { snprintf(b, sizeof b, "\\u%04x", c); o += b; } else o += (char)c; }
    return o;
}
static bool is_hex_n(const std::string &s, size_t n) { if (s.size() != n) return false; for (char c : s) if (!isxdigit((unsigned char)c)) return false; return true; }
static time_t file_mtime(const std::string &p) {
#ifdef _WIN32
    WIN32_FILE_ATTRIBUTE_DATA d; if (!GetFileAttributesExW(u2w(p).c_str(), GetFileExInfoStandard, &d)) return 0;
    ULARGE_INTEGER u; u.LowPart = d.ftLastWriteTime.dwLowDateTime; u.HighPart = d.ftLastWriteTime.dwHighDateTime; return (time_t)(u.QuadPart / 10000000ULL - 11644473600ULL);
#else
    struct stat st; return lstat(p.c_str(), &st) == 0 ? st.st_mtime : 0;
#endif
}
static std::string host_name() {
#ifdef _WIN32
    return env("COMPUTERNAME");
#else
    char b[256] = {0}; gethostname(b, sizeof b - 1); return b;
#endif
}
static std::string user_name() { std::string u = env("USERNAME"); if (u.empty()) u = env("USER"); return u; }

// ---- curl: HTTP without linking a TLS library.  Secrets (API keys, tokens) go through a 0600 curl config file, never argv.
struct CurlReq { std::string url, method = "GET", body; std::vector<std::string> headers, secret_headers; };
static bool url_ok(const std::string &u, std::string &err) {
    if (starts_with(u, "https://")) return true;
    for (const char *h : {"http://127.0.0.1", "http://localhost", "http://[::1]"}) if (starts_with(u, h)) { char c = u[strlen(h)]; if (c == 0 || c == ':' || c == '/') return true; }
    err = "only https:// URLs are allowed (plain http only for localhost)"; return false;
}
static std::string curl_bin() { std::string c = find_tool("curl"); return c.empty() ? "curl" : c; }
static std::vector<std::string> curl_args(const CurlReq &r, std::string &cfgfile, std::string &bodyfile, std::string &err) {
    cfgfile.clear(); bodyfile.clear();
    if (!url_ok(r.url, err)) return {};
    make_private_dir(data_dir() + "/tmp");
    std::vector<std::string> a = {curl_bin(), "-q", "-sS", "-g", "--connect-timeout", "10", "--max-time", "30", "-w", "\n%{http_code}", "--proto", starts_with(r.url, "https://") ? "=https" : "=http,https", "--proto-redir", "=https", "--max-filesize", "4194304"};
    std::string cfg;
    for (auto &h : r.secret_headers) { std::string v; for (char c : h) { if (c == '"' || c == '\\') v += '\\'; if (c != '\n' && c != '\r') v += c; } cfg += "header = \"" + v + "\"\n"; }
    if (!cfg.empty()) { cfgfile = data_dir() + "/tmp/curl-" + new_id() + ".cfg"; if (!write_file_atomic(cfgfile, cfg)) { err = "cannot write curl config"; return {}; } a.push_back("-K"); a.push_back(cfgfile); }
    for (auto &h : r.headers) { a.push_back("-H"); a.push_back(h); }
    if (r.method != "GET") {
        a.push_back("-X"); a.push_back(r.method);
        bodyfile = data_dir() + "/tmp/body-" + new_id() + ".dat"; if (!write_file_atomic(bodyfile, r.body)) { err = "cannot write request body"; return {}; }
        a.push_back("--data-binary"); a.push_back("@" + bodyfile);
    }
    a.push_back("--"); a.push_back(r.url); return a;
}
static void curl_cleanup(const std::string &cfg, const std::string &body) { std::error_code ec; if (!cfg.empty()) fs::remove(P(cfg), ec); if (!body.empty()) fs::remove(P(body), ec); }
// v4 FIX: quitting mid-request left curl config files (bearer tokens, API keys) in data/tmp for good.
static void purge_tmp() {
    std::error_code ec; time_t now = time(nullptr);
    for (fs::directory_iterator it(P(data_dir() + "/tmp"), ec), end; !ec && it != end; it.increment(ec)) { std::error_code e2; if (now - file_mtime(u8(it->path())) > 3600) fs::remove(it->path(), e2); }
}
static bool curl_parse(int rc, std::string out, int &http, std::string &body, std::string &err) {
    while (!out.empty() && (out.back() == '\n' || out.back() == '\r' || out.back() == ' ')) out.pop_back();       // tolerate trailing whitespace after the status marker
    size_t p = out.rfind('\n'); http = 0;
    if (p != std::string::npos) { http = atoi(out.c_str() + p + 1); body = out.substr(0, p); } else body = out;
    if (rc != 0 || http == 0) { err = "network error" + (body.empty() ? std::string() : ": " + trim(body.substr(0, 200))); return false; }
    return true;
}
static bool curl_sync(const CurlReq &r, int &http, std::string &body, std::string &err) {
    std::string cfg, bf; auto a = curl_args(r, cfg, bf, err); if (a.empty()) return false;
    std::string out; int rc = run_capture(a, out); curl_cleanup(cfg, bf); return curl_parse(rc, out, http, body, err);
}
struct CurlJob { std::unique_ptr<Proc> p; std::string out, cfg, body; std::function<void(bool, int, const std::string &, const std::string &)> done; };
static std::vector<std::unique_ptr<CurlJob>> g_curl;
static bool curl_async(const CurlReq &r, std::function<void(bool, int, const std::string &, const std::string &)> done, std::string &err) {
    auto j = std::make_unique<CurlJob>(); auto a = curl_args(r, j->cfg, j->body, err); if (a.empty()) return false;
    j->p = std::make_unique<Proc>(); if (!j->p->start(a, err)) { curl_cleanup(j->cfg, j->body); return false; }
    j->done = std::move(done); g_curl.push_back(std::move(j)); return true;
}
static void curl_pump() {
    for (size_t i = 0; i < g_curl.size();) {
        auto &j = *g_curl[i]; Msg m; bool fin = false; int rc = 0;
        while (j.p->pop(m, false)) { if (m.type == 0) { if (j.out.size() < (5u << 20)) j.out += m.s + "\n"; } else { fin = true; rc = m.code; break; } }
        if (!fin) { i++; continue; }
        if (!j.out.empty()) j.out.pop_back();                 // the -w marker line is the last line; drop the trailing newline we added
        int http = 0; std::string body, err; bool ok = curl_parse(rc, j.out, http, body, err); curl_cleanup(j.cfg, j.body);
        auto cb = std::move(j.done); g_curl.erase(g_curl.begin() + (long)i); if (cb) cb(ok, http, body, err);
    }
}
// minimal JSON field extraction (flat search; only used on small, trusted-format API replies)
static bool jfind_num(const std::string &b, const char *key, long &v) { size_t p = b.find(std::string("\"") + key + "\""); if (p == std::string::npos) return false; p = b.find(':', p); if (p == std::string::npos) return false; p++; while (p < b.size() && isspace((unsigned char)b[p])) p++; if (p >= b.size() || !isdigit((unsigned char)b[p])) return false; v = atol(b.c_str() + p); return true; }
static std::string jfind_str(const std::string &b, const char *key) { size_t p = b.find(std::string("\"") + key + "\""); if (p == std::string::npos) return ""; p = b.find(':', p); if (p == std::string::npos) return ""; p++; while (p < b.size() && isspace((unsigned char)b[p])) p++; if (p >= b.size() || b[p] != '"') return ""; size_t e = b.find('"', p + 1); return e == std::string::npos ? "" : sane(b.substr(p + 1, std::min<size_t>(e - p - 1, 120))); }

// ---- hash-only threat lookup (MalwareBazaar / VirusTotal): only the SHA-256 ever leaves the machine
static bool intel_build(const std::string &sha, CurlReq &r, std::string &err) {
    int prov = g_cfg.geti("intel_provider", 0); if (prov != 1 && prov != 2) { err = "Hash lookup is off - choose a provider on the Advanced tab."; return false; }
    if (!is_hex_n(sha, 64)) { err = "bad hash"; return false; }
    std::string ke = g_cfg.get("intel_key_env"); if (ke.empty()) ke = prov == 1 ? "ABUSECH_AUTH_KEY" : "VT_API_KEY";
    std::string key = env(ke.c_str()); if (key.empty()) { err = "Set the environment variable " + ke + " to your API key and restart ClamGUI."; return false; }
    for (char c : key) if (c < 0x21 || c > 0x7e) { err = "API key contains invalid characters"; return false; }
    std::string base = g_cfg.get("intel_url");
    if (prov == 1) { r.url = base.empty() ? "https://mb-api.abuse.ch/api/v1/" : base; r.method = "POST"; r.body = "query=get_info&hash=" + sha; r.headers = {"Content-Type: application/x-www-form-urlencoded"}; r.secret_headers = {"Auth-Key: " + key}; }
    else { r.url = (base.empty() ? "https://www.virustotal.com/api/v3" : base) + "/files/" + sha; r.secret_headers = {"x-apikey: " + key}; }
    return url_ok(r.url, err);
}
static std::string intel_summary(int prov, int http, const std::string &b) {
    if (prov == 1) {
        std::string st = jfind_str(b, "query_status");
        if (st == "ok") { std::string sig = jfind_str(b, "signature"), ft = jfind_str(b, "file_type"); return "KNOWN to MalwareBazaar" + (sig.empty() ? std::string() : ", family: " + sig) + (ft.empty() ? std::string() : ", type: " + ft); }
        if (st == "hash_not_found") return "Not known to MalwareBazaar (the hash was never submitted).";
        if (http == 401 || http == 403) return "MalwareBazaar rejected the API key.";
        return "Unexpected MalwareBazaar reply (HTTP " + std::to_string(http) + ")" + (st.empty() ? "" : ": " + st);
    }
    long mal = 0, sus = 0;
    if (http == 200 && jfind_num(b, "malicious", mal)) { jfind_num(b, "suspicious", sus); std::string nm = jfind_str(b, "meaningful_name"); return std::to_string(mal) + " engine(s) flag it malicious, " + std::to_string(sus) + " suspicious on VirusTotal" + (nm.empty() ? "" : " (" + nm + ")"); }
    if (http == 404) return "Not known to VirusTotal.";
    if (http == 401 || http == 403) return "VirusTotal rejected the API key.";
    return "Unexpected VirusTotal reply (HTTP " + std::to_string(http) + ")";
}

// ---- desktop notifications
static bool tray_balloon(const std::string &title, const std::string &body);     // defined with the tray code
static void notify(const std::string &title, const std::string &body) {
    if (!g_cfg.geti("notify", 1)) return;
    if (tray_balloon(title, body)) return;
#ifdef _WIN32
    // v3 FIX: title/body were spliced into the PowerShell script with only ' -> '' escaping, so typographic quotes (U+2018/2019, which
    // PowerShell also treats as quotes) in a detected file name could break out and run code.  Text now travels in env vars and is read as data.
    _wputenv_s(L"CLAMGUI_NT", u2w(title.substr(0, 200)).c_str()); _wputenv_s(L"CLAMGUI_NB", u2w(body.substr(0, 400)).c_str());
    std::string ps = "Add-Type -AssemblyName System.Windows.Forms; $n=New-Object System.Windows.Forms.NotifyIcon; $n.Icon=[System.Drawing.SystemIcons]::Shield; $n.Visible=$true; $n.ShowBalloonTip(10000,$env:CLAMGUI_NT,$env:CLAMGUI_NB,[System.Windows.Forms.ToolTipIcon]::Warning); Start-Sleep -Seconds 11; $n.Dispose()";
    std::string out; run_capture({"powershell", "-NoProfile", "-WindowStyle", "Hidden", "-Command", ps}, out, 30);
#else
    if (env("DBUS_SESSION_BUS_ADDRESS").empty()) { std::string s = "/run/user/" + std::to_string(getuid()) + "/bus"; std::error_code ec; if (fs::exists(P(s), ec)) setenv("DBUS_SESSION_BUS_ADDRESS", ("unix:path=" + s).c_str(), 1); }   // cron has no session bus variable
    std::string out; run_capture({"notify-send", "-a", "ClamGUI", "-u", "critical", "-i", "dialog-warning", title, body}, out);
#endif
}

// ---- download / recent-file triage: score files by how dangerous their type is so the riskiest are scanned first
static int risk_score(const std::string &path) {
    std::string name = u8(P(path).filename()), low; for (char c : name) low += (char)tolower((unsigned char)c);
    auto ext_of = [](const std::string &n) { size_t d = n.rfind('.'); return d == std::string::npos ? std::string() : n.substr(d + 1); };
    static const char *exe[] = {"exe", "scr", "com", "pif", "bat", "cmd", "msi", "dll", "jar", "js", "jse", "vbs", "vbe", "ps1", "wsf", "hta", "lnk", "sh", "run", "appimage", "deb", "rpm", "apk", "py", "reg", "cpl"};
    static const char *doc[] = {"docm", "xlsm", "pptm", "doc", "xls", "ppt", "rtf", "pdf", "odt", "dotm", "xlam"};
    static const char *arc[] = {"zip", "rar", "7z", "iso", "img", "gz", "tgz", "tar", "cab", "xz", "bz2", "dmg"};
    std::string e = ext_of(low); int s = 5;
    for (auto x : exe) if (e == x) s = 100;
    for (auto x : doc) if (e == x) s = std::max(s, 60);
    for (auto x : arc) if (e == x) s = std::max(s, 50);
    if (s == 100) {                                   // "invoice.pdf.exe": a document extension in front of an executable one
        std::string rest = low.substr(0, low.size() - e.size() - 1), e2 = ext_of(rest);
        for (const char *x : {"pdf", "doc", "docx", "xls", "xlsx", "jpg", "jpeg", "png", "txt", "mp3", "mp4", "zip"}) if (e2 == x) s += 60;
    }
#ifdef _WIN32
    FILE *f = _wfopen(u2w(path).c_str(), L"rb");
#else
    FILE *f = fopen(path.c_str(), "rb");
#endif
    if (f) {
        unsigned char m[4] = {0}; size_t n = fread(m, 1, 4, f); fclose(f);
        if (n >= 2 && m[0] == 'M' && m[1] == 'Z') s += 80; else if (n >= 4 && m[0] == 0x7f && m[1] == 'E' && m[2] == 'L' && m[3] == 'F') s += 80;
        else if (n >= 2 && m[0] == '#' && m[1] == '!') s += 50; else if (n >= 4 && m[0] == 0xd0 && m[1] == 0xcf && m[2] == 0x11 && m[3] == 0xe0) s += 40;
        else if (n >= 4 && m[0] == '%' && m[1] == 'P' && m[2] == 'D' && m[3] == 'F') s += 30; else if (n >= 4 && m[0] == 'P' && m[1] == 'K' && m[2] == 3 && m[3] == 4) s += 10;
    }
    return s;
}
static bool temp_download_name(const std::string &n) { std::string l; for (char c : n) l += (char)tolower((unsigned char)c); for (const char *x : {".part", ".crdownload", ".tmp", ".download", ".partial", ".opdownload"}) if (ends_with(l, x)) return true; return false; }
// Files under `dir` changed in the last `days` days, riskiest first (ties: newest first).  Bounded depth and count.
// v3 FIX: files whose names contain a newline cannot be expressed in a one-path-per-line --file-list.  They used to vanish silently
// (an attacker-controlled name could hide a file from recent/download scans).  They are now counted and reported to the user.
static std::atomic<int> g_nl_skipped{0};
static std::vector<std::string> recent_files(const std::string &dir, int days, size_t maxn = 5000, int maxdepth = 4) {
    g_nl_skipped = 0;
    std::vector<std::pair<std::pair<int, time_t>, std::string>> v; time_t now = time(nullptr), lim = now - (time_t)days * 86400; std::error_code ec;
    fs::recursive_directory_iterator it(P(dir), fs::directory_options::skip_permission_denied, ec), end;
    for (; !ec && it != end && v.size() < maxn * 4; it.increment(ec)) {
        if (it.depth() >= maxdepth) it.disable_recursion_pending();
        std::error_code e2; auto st = it->symlink_status(e2); if (e2 || st.type() != fs::file_type::regular) continue;
        std::string p = u8(it->path()); if (p.find('\n') != std::string::npos) { g_nl_skipped++; continue; }
        if (temp_download_name(u8(it->path().filename()))) continue;
        time_t mt = file_mtime(p); if (mt < lim) continue;
        v.push_back({{risk_score(p), mt}, p});
    }
    std::sort(v.begin(), v.end(), [](const auto &a, const auto &b) { return a.first != b.first ? a.first > b.first : a.second < b.second; });
    std::vector<std::string> o; for (auto &x : v) { if (o.size() >= maxn) break; o.push_back(x.second); } return o;
}
static std::string write_listfile(const std::vector<std::string> &files) {
    make_private_dir(data_dir() + "/tmp"); std::string p = data_dir() + "/tmp/list-" + new_id() + ".txt", body;
    for (auto &f : files) body += f + "\n";
    return write_file_atomic(p, body) ? p : "";
}

// ---- v2 NEW: fleet mode.  A policy file (local path or https URL) overrides a whitelist of settings; if CLAMGUI_POLICY_KEY is set the
// policy must carry a valid "hmac=" line (HMAC-SHA256 of all other lines).  Policy values are never written into the user's own settings.
static std::map<std::string, std::string> g_policy;
static const char *POLICY_KEYS[] = {"action", "scan_archives", "scan_pua", "max_file_mb", "excludes", "engine", "sched_update_on", "sched_update_time", "sched_scan_on", "sched_scan_time",
                                    "sched_scan_days", "sched_scan_path", "usb_autoscan", "dl_watch", "dl_dir", "recent_days", "notify", "intel_provider", "report_url", "report_paths",
                                    "allow_list", "verdict_cache", "skip_unchanged", "rules_pubkey"};      // v5
static std::string policy_hmac_for(const std::string &text, const std::string &key) {
    std::string o; auto lines = split(text, '\n'); if (!lines.empty() && lines.back().empty()) lines.pop_back();
    for (auto &l : lines) { std::string t = l; if (!t.empty() && t.back() == '\r') t.pop_back(); if (!starts_with(t, "hmac=")) o += t + "\n"; }
    return hmac_sha256(key, o);
}
static void overlay_policy() {                          // (re)apply g_policy on top of g_cfg
    for (auto &p : g_policy) { if (!g_cfg.managed.count(p.first)) g_cfg.shadow[p.first] = g_cfg.get(p.first); g_cfg.managed.insert(p.first); g_cfg.kv[p.first] = p.second; }
}
static void clear_policy() {                            // v4: give the user's own values back when a policy is removed or shrinks
    for (auto &k : g_cfg.managed) if (g_cfg.shadow.count(k)) g_cfg.kv[k] = g_cfg.shadow[k];
    g_cfg.managed.clear(); g_cfg.shadow.clear(); g_policy.clear();
}
static bool policy_verify(const std::string &text, const std::string &key, std::string &msg) {
    if (key.empty()) return true;
    std::string want; for (auto &l : split(text, '\n')) { std::string t = trim(l); if (starts_with(t, "hmac=")) want = t.substr(5); }
    if (!is_hex_n(want, 64) || !ct_equal(want, policy_hmac_for(text, key))) { msg = "policy REJECTED: missing or invalid hmac signature"; return false; }
    return true;
}
static bool apply_policy(std::string &msg) {
    std::string src = g_cfg.get("policy_src"); if (src.empty()) src = env("CLAMGUI_POLICY"); if (src.empty()) { clear_policy(); return true; }
    std::string text, cache = data_dir() + "/policy.cache", key = env("CLAMGUI_POLICY_KEY");
    if (starts_with(src, "http://") || starts_with(src, "https://")) {
        CurlReq r; r.url = src; int http = 0; std::string body, err;
        bool got = curl_sync(r, http, body, err) && http == 200 && body.size() < (1u << 20);
        // v4 FIX: the download overwrote the cache BEFORE the signature check, so one bad reply destroyed the last good policy.
        if (got && policy_verify(body, key, msg)) { text = body; make_private_dir(data_dir()); write_file_atomic(cache, text); }
        else {
            if (!got) msg = "policy download failed (" + (err.empty() ? "HTTP " + std::to_string(http) : err) + ")";
            msg += "; using the cached policy if any.";
            std::string why; if (!read_file(cache, text, 1u << 20) || !policy_verify(text, key, why)) text.clear();
        }
    } else if (!read_file(src, text, 1u << 20)) { msg = "cannot read policy file " + src; return false; }
    else if (!policy_verify(text, key, msg)) return false;
    if (text.empty()) return false;
    clear_policy();
    for (auto &l : split(text, '\n')) {
        std::string t = trim(l); if (t.empty() || t[0] == '#') continue; size_t e = t.find('='); if (e == std::string::npos) continue;
        std::string k = trim(t.substr(0, e)), v = unesc(t.substr(e + 1)); if (v.size() > 4096) continue;
        for (const char *ok : POLICY_KEYS) if (k == ok) { for (char &c : v) if (c == '\r') c = ' '; g_policy[k] = v; }
    }
    overlay_policy(); if (!msg.empty()) msg += " "; msg += "policy applied: " + std::to_string(g_policy.size()) + " setting(s) managed" + (key.empty() ? " (unsigned)" : " (signature verified)"); return true;
}

// ============================================================================================ virus database info
struct DbInfo { std::string name; long ver = 0, sigs = 0; time_t built = 0; bool ok = false; };
static time_t parse_vdb_time(const std::string &s) {     // "14 Oct 2024 09-34 +0000"
    static const char *mon[] = {"Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"};
    int d, y, hh, mm; char m[8] = {0};
    if (sscanf(s.c_str(), "%d %3s %d %d-%d", &d, m, &y, &hh, &mm) != 5) return 0;
    int mi = -1; for (int i = 0; i < 12; i++) if (!strcmp(m, mon[i])) mi = i;
    if (mi < 0 || d < 1 || d > 31 || y < 1970 || y > 2200) return 0;
    long long yy = y - (mi < 2), era = yy / 400, yoe = yy - era * 400, mp = (mi + 9) % 12;
    long long doy = (153 * mp + 2) / 5 + d - 1, doe = yoe * 365 + yoe / 4 - yoe / 100 + doy, days = era * 146097 + doe - 719468;
    return (time_t)(days * 86400 + hh * 3600 + mm * 60);
}
static DbInfo read_db(const std::string &dir, const std::string &base) {
    DbInfo best; best.name = base;
    for (const char *ext : {".cld", ".cvd"}) {
        std::string t; std::string p = dir + "/" + base + ext;
        FILE *f =
#ifdef _WIN32
            _wfopen(u2w(p).c_str(), L"rb");
#else
            fopen(p.c_str(), "rb");
#endif
        if (!f) continue;
        char h[512]; size_t n = fread(h, 1, sizeof h - 1, f); fclose(f); h[n] = 0;
        auto fld = split(std::string(h, strnlen(h, 256)), ':');       // ClamAV-VDB:time:version:sigs:...
        if (fld.size() < 4 || fld[0] != "ClamAV-VDB") continue;
        long v = atol(fld[2].c_str());
        if (!best.ok || v > best.ver) { best.ok = true; best.ver = v; best.sigs = atol(fld[3].c_str()); best.built = parse_vdb_time(fld[1]); }
    }
    return best;
}
static bool has_any_db(const std::string &dir) {
    static const char *ex[] = {".cvd", ".cld", ".cud", ".ndb", ".hdb", ".hsb", ".ldb", ".ldu", ".cdb", ".mdb", ".msb", ".hdu", ".ndu", ".pdb", ".gdb", ".wdb", ".idb", ".cbc", ".yar", ".yara", ".fp", ".sfp", ".ftm", ".crb", ".cat"};
    std::error_code ec;
    for (fs::directory_iterator it(P(dir), ec), end; !ec && it != end; it.increment(ec)) {
        std::string e = u8(it->path().extension());
        for (auto x : ex) if (e == x) return true;
    }
    return false;
}

// ============================================================================================ quarantine
struct QItem { std::string id, threat, path, sha; time_t when = 0; unsigned long long size = 0; };   // v2: sha = SHA-256 of the stored file
static std::string qdir() { return g_cfg.get("quarantine_dir"); }

// Cross-process lock around index rewrites (GUI + scheduled scan may run at the same time).
class FileLock {
public:
    explicit FileLock(const std::string &p) {
#ifdef _WIN32
        h_ = CreateFileW(u2w(p).c_str(), GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
        if (h_ != INVALID_HANDLE_VALUE) { OVERLAPPED o{}; LockFileEx(h_, LOCKFILE_EXCLUSIVE_LOCK, 0, 1, 0, &o); }
#else
        fd_ = open(p.c_str(), O_RDWR | O_CREAT | O_CLOEXEC, 0600); if (fd_ >= 0) while (flock(fd_, LOCK_EX) < 0 && errno == EINTR) {}
#endif
    }
    ~FileLock() {
#ifdef _WIN32
        if (h_ != INVALID_HANDLE_VALUE) CloseHandle(h_);
#else
        if (fd_ >= 0) close(fd_);
#endif
    }
private:
#ifdef _WIN32
    HANDLE h_ = INVALID_HANDLE_VALUE;
#else
    int fd_ = -1;
#endif
};

static std::string iso_time(time_t t);
static void audit(const std::string &event, const std::string &detail);

// ============================================================================================ v5 NEW: tamper-evident audit log
// Each line is  seq <TAB> time <TAB> event <TAB> detail <TAB> mac  where mac = HMAC(key, previous mac + "\n" + the first four fields).
// Editing, inserting, reordering or removing a line breaks the chain.  Cutting lines off the END can only be noticed against a head
// value kept elsewhere (--audit-head).  A program running as the same user can read the key file: set CLAMGUI_AUDIT_KEY to avoid that.
static std::string audit_path() { return data_dir() + "/audit.log"; }
static std::string audit_key() {
    std::string k = env("CLAMGUI_AUDIT_KEY"); if (!k.empty()) return k;
    std::string kf = config_dir() + "/audit.key"; if (read_file(kf, k, 4096)) { k = trim(k); if (is_hex_n(k, 64)) return k; }
    std::random_device rd; unsigned char b[32]; for (auto &c : b) c = (unsigned char)(rd() & 0xff);
    make_private_dir(config_dir()); k = hex(b, 32); write_file_atomic(kf, k + "\n"); return k;
}
static std::string read_tail(const std::string &path, size_t maxb) {       // last maxb bytes: appending must not cost O(file size)
    std::string o;
#ifdef _WIN32
    FILE *f = _wfopen(u2w(path).c_str(), L"rb");
#else
    FILE *f = fopen(path.c_str(), "rb");
#endif
    if (!f) return o;
    if (fseek(f, 0, SEEK_END) == 0) { long n = ftell(f); if (n > 0) { long from = n > (long)maxb ? n - (long)maxb : 0; if (fseek(f, from, SEEK_SET) == 0) { o.resize((size_t)(n - from)); o.resize(fread(&o[0], 1, o.size(), f)); } } }
    fclose(f); return o;
}
static void audit(const std::string &event, const std::string &detail) {
    make_private_dir(data_dir()); FileLock lk(data_dir() + "/audit.lock");
    std::string key = audit_key(), tail = read_tail(audit_path(), 65536), prev; long long seq = 0;
    bool torn = !tail.empty() && tail.back() != '\n';
    auto lines = split(tail, '\n');
    for (size_t i = lines.size(); i-- > 0;) { auto f = split(lines[i], '\t'); if (f.size() == 5 && is_hex_n(f[4], 64)) { seq = atoll(f[0].c_str()); prev = f[4]; break; } }
    std::string body = std::to_string(seq + 1) + "\t" + iso_time(time(nullptr)) + "\t" + esc(event) + "\t" + esc(detail.substr(0, 4000));
    std::string line = (torn ? "\n" : "") + body + "\t" + hmac_sha256(key, prev + "\n" + body) + "\n";
#ifdef _WIN32
    FILE *f = _wfopen(u2w(audit_path()).c_str(), L"ab"); if (!f) return;
#else
    int fd = open(audit_path().c_str(), O_WRONLY | O_APPEND | O_CREAT | O_CLOEXEC, 0600); if (fd < 0) return;
    FILE *f = fdopen(fd, "ab"); if (!f) { close(fd); return; }
#endif
    fwrite(line.data(), 1, line.size(), f); fclose(f);
}
struct AuditRow { std::string when, event, detail; };
// Verifies the whole chain.  `expect` ("seq:mac", from --audit-head) additionally detects a log that was cut short or replaced.
static bool audit_verify(std::string &msg, const std::string &expect = "", std::vector<AuditRow> *rows = nullptr, std::string *head = nullptr) {
    FileLock lk(data_dir() + "/audit.lock");
    std::string t, key = audit_key(), prev; long long n = 0, bad = 0; bool found = expect.empty();
    std::error_code ec; if (fs::exists(P(audit_path()), ec) && (!read_file(audit_path(), t, 256u << 20) || t.size() > (256u << 20))) { msg = "audit log is unreadable or too large"; return false; }
    for (auto &l : split(t, '\n')) {
        if (l.empty()) continue;
        auto f = split(l, '\t'); n++;
        bool ok = f.size() == 5 && atoll(f[0].c_str()) == n && ct_equal(f[4], hmac_sha256(key, prev + "\n" + l.substr(0, l.rfind('\t'))));
        if (!ok && !bad) bad = n;
        if (f.size() == 5) { prev = f[4]; if (f[0] + ":" + f[4] == expect) found = true; if (rows) rows->push_back({f[1], unesc(f[2]), unesc(f[3])}); }
    }
    if (head) *head = n ? std::to_string(n) + ":" + prev : "0:";
    if (bad) { msg = "AUDIT LOG ALTERED: the chain breaks at line " + std::to_string(bad) + " of " + std::to_string(n) + "."; return false; }
    if (!found) { msg = "AUDIT LOG ALTERED: the expected head entry is missing - entries were removed from the end, or the log was replaced."; return false; }
    msg = std::to_string(n) + " entr" + (n == 1 ? "y" : "ies") + ", chain intact."; return true;
}

// ---- v5 NEW: allow list for false positives.  Keyed by SHA-256 of the file content, so a changed file is detected again.
struct Allow { std::string sha; time_t added = 0, expires = 0; std::string note; };
static std::string allow_path() { return data_dir() + "/allow.tsv"; }
static std::vector<Allow> allow_load() {
    std::vector<Allow> v; std::string t; if (!read_file(allow_path(), t, 4u << 20)) return v;
    for (auto &l : split(t, '\n')) { auto f = split(l, '\t'); if (f.size() < 4 || !is_hex_n(f[0], 64)) continue; v.push_back({f[0], (time_t)atoll(f[1].c_str()), (time_t)atoll(f[2].c_str()), unesc(f[3])}); }
    return v;
}
static bool allow_save(const std::vector<Allow> &v) {
    std::string o; for (auto &a : v) o += a.sha + "\t" + std::to_string((long long)a.added) + "\t" + std::to_string((long long)a.expires) + "\t" + esc(a.note) + "\n";
    return write_file_atomic(allow_path(), o);
}
static bool allow_edit(std::string sha, bool add, int days, const std::string &note) {      // days <= 0: no expiry
    for (char &c : sha) c = (char)tolower((unsigned char)c);
    if (!is_hex_n(sha, 64)) return false;
    bool changed = false;
    {
        make_private_dir(data_dir()); FileLock lk(data_dir() + "/allow.lock");
        auto v = allow_load(); size_t before = v.size();
        v.erase(std::remove_if(v.begin(), v.end(), [&](const Allow &a) { return a.sha == sha; }), v.end()); changed = v.size() != before;
        if (add) { time_t now = time(nullptr); v.push_back({sha, now, days > 0 ? now + (time_t)days * 86400 : 0, note}); changed = true; }
        if (changed && !allow_save(v)) return false;
    }
    if (changed) audit(add ? "allow-add" : "allow-remove", sha + (add ? (days > 0 ? " for " + std::to_string(days) + " day(s) " : " permanently ") + note : ""));
    return changed;
}
static bool allow_has(const std::string &sha) {
    if (sha.empty() || !g_cfg.geti("allow_list", 1)) return false;
    time_t now = time(nullptr); for (auto &a : allow_load()) if (a.sha == sha && (!a.expires || a.expires > now)) return true;
    return false;
}
static std::vector<QItem> q_list() {
    std::vector<QItem> v; std::string t;
    if (!read_file(qdir() + "/index.tsv", t, 32u << 20)) return v;
    for (auto &l : split(t, '\n')) {
        auto f = split(l, '\t'); if (f.size() < 5) continue;
        QItem q; q.id = unesc(f[0]); q.when = (time_t)atoll(f[1].c_str()); q.threat = unesc(f[2]); q.path = unesc(f[3]); q.size = strtoull(f[4].c_str(), nullptr, 10);
        if (f.size() > 5 && is_hex_n(f[5], 64)) q.sha = f[5];
        bool idok = q.id.size() == 16; for (char c : q.id) if (!isxdigit((unsigned char)c)) idok = false;   // ids become file names: accept only 16 hex digits
        if (idok) v.push_back(q);
    }
    return v;
}
static bool q_write_index(const std::vector<QItem> &v) {
    std::string o; for (auto &q : v) o += esc(q.id) + "\t" + std::to_string((long long)q.when) + "\t" + esc(q.threat) + "\t" + esc(q.path) + "\t" + std::to_string(q.size) + "\t" + q.sha + "\n";
    return write_file_atomic(qdir() + "/index.tsv", o);
}
// v4 FIX: move without ever following a symlink or replacing an existing file (rename() silently overwrote a file that appeared
// between the "is the name free?" check and the move; the cross-device copy followed a symlink swapped in after the scan).
static bool move_noreplace(const fs::path &from, const fs::path &to, std::string &err) {
#ifdef _WIN32
    if (MoveFileExW(from.c_str(), to.c_str(), MOVEFILE_COPY_ALLOWED | MOVEFILE_WRITE_THROUGH)) return true;
    err = "cannot move the file (Windows error " + std::to_string(GetLastError()) + ")"; return false;
#else
#ifdef SYS_renameat2
    if (syscall(SYS_renameat2, AT_FDCWD, from.c_str(), AT_FDCWD, to.c_str(), 1u /* RENAME_NOREPLACE */) == 0) return true;
    if (errno != EXDEV && errno != EINVAL && errno != ENOSYS) { err = strerror(errno); return false; }
#endif
    int in = open(from.c_str(), O_RDONLY | O_NOFOLLOW | O_CLOEXEC); if (in < 0) { err = strerror(errno); return false; }
    struct stat st; if (fstat(in, &st) != 0 || !S_ISREG(st.st_mode)) { close(in); err = "not a regular file"; return false; }
    int out = open(to.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600); if (out < 0) { err = strerror(errno); close(in); return false; }
    std::vector<char> b(1 << 20); bool ok = true;
    for (;;) {
        ssize_t n = read(in, b.data(), b.size()); if (n < 0 && errno == EINTR) continue; if (n < 0) ok = false; if (n <= 0) break;
        for (ssize_t off = 0; ok && off < n;) { ssize_t w = write(out, b.data() + off, (size_t)(n - off)); if (w < 0 && errno == EINTR) continue; if (w <= 0) ok = false; else off += w; }
        if (!ok) break;
    }
    ok = ok && fsync(out) == 0; close(in); ok = close(out) == 0 && ok;
    if (!ok) { err = "copy failed"; unlink(to.c_str()); return false; }
    if (unlink(from.c_str()) != 0) { err = std::string("copied but cannot remove original: ") + strerror(errno); unlink(to.c_str()); return false; }
    return true;
#endif
}
// Only regular files are acted on (lstat semantics): a symlink swapped in after the scan is never followed.
static bool is_plain_file(const std::string &p, unsigned long long &size) {
    std::error_code ec; auto st = fs::symlink_status(P(p), ec);
    if (ec || st.type() != fs::file_type::regular) return false;
    size = (unsigned long long)fs::file_size(P(p), ec); if (ec) size = 0; return true;
}
static bool q_add(const std::string &path, const std::string &threat, std::string &err) {
    unsigned long long sz; if (!is_plain_file(path, sz)) { err = "not a regular file (already removed or replaced)"; return false; }
    make_private_dir(qdir()); FileLock lk(qdir() + "/.lock");
    // v4 FIX: an index that exists but cannot be read must not be replaced by a one-entry index.
    std::error_code ec; std::string idx; if (fs::exists(P(qdir() + "/index.tsv"), ec) && (!fs::is_regular_file(P(qdir() + "/index.tsv"), ec) || !read_file(qdir() + "/index.tsv", idx, 32u << 20) || idx.size() > (32u << 20))) { err = "quarantine index is unreadable or too large - nothing was moved"; return false; }
    std::string id = new_id(); fs::path dest = P(qdir()) / P(id + ".quar"); unsigned long long dsz;
    if (!move_noreplace(P(path), dest, err)) return false;
    if (!is_plain_file(u8(dest), dsz)) { std::string e2; move_noreplace(dest, P(path), e2); err = "the file was replaced by a link - nothing was quarantined"; return false; }   // v4
#ifndef _WIN32
    chmod(u8(dest).c_str(), 0400);        // quarantined file: not writable, not executable
#endif
    std::string sha; sha256_file(u8(dest), sha);      // v2: hash the stored copy (not the original) so the vault records exactly what it holds
    auto v = q_list(); v.push_back({id, threat, path, sha, time(nullptr), dsz});
    if (!q_write_index(v)) {                          // v4 FIX: put the file back instead of orphaning it in the vault with no entry
        std::string e2;
#ifndef _WIN32
        chmod(u8(dest).c_str(), 0600);
#endif
        err = move_noreplace(dest, P(path), e2) ? "quarantine index could not be written - the file was left in place" : "quarantine index could not be written (file is stored as " + id + ".quar)"; return false;
    }
    audit("quarantine", threat + " | " + path + " | sha256 " + sha);                                   // v5
    return true;
}
// Restore.  v2: the stored file's SHA-256 is verified first (refuse on mismatch unless force).  With `sandbox` set the file is COPIED
// into that folder as "<name>.infected" (never overwriting) and stays in the vault, for safe analysis.
static bool q_restore(const std::string &id, std::string &outpath, std::string &err, const std::string &sandbox = "", bool force = false) {
    FileLock lk(qdir() + "/.lock"); auto v = q_list();
    for (size_t i = 0; i < v.size(); i++) if (v[i].id == id) {
        fs::path src = P(qdir()) / P(id + ".quar"), dst; std::error_code ec;
        if (!fs::exists(symlink_status(src, ec))) { err = "quarantined file is missing"; return false; }
        if (!v[i].sha.empty() && !force) { std::string h; if (!sha256_file(u8(src), h) || h != v[i].sha) { err = "INTEGRITY CHECK FAILED: the stored file no longer matches its recorded SHA-256 (use --force to override)"; return false; } }
        std::string want = sandbox.empty() ? v[i].path : u8(P(sandbox) / P(v[i].path).filename()) + ".infected";
        dst = P(want);
        for (int n = 0; fs::exists(fs::symlink_status(dst, ec)); n++) { dst = P(want + ".restored" + (n ? std::to_string(n) : "")); if (n > 50) { err = "cannot find a free file name"; return false; } }   // never overwrite
        fs::create_directories(dst.parent_path(), ec);
        if (!sandbox.empty()) {
            fs::copy_file(src, dst, fs::copy_options::none, ec); if (ec) { err = ec.message(); return false; }
#ifndef _WIN32
            chmod(u8(dst).c_str(), 0400);       // analysis copy: read-only, never executable
#endif
            outpath = u8(dst); audit("analysis-copy", v[i].path + " -> " + outpath); return true;
        }
        if (!move_noreplace(src, dst, err)) return false;                 // v4: never overwrites
#ifndef _WIN32
        chmod(u8(dst).c_str(), 0600);
#endif
        outpath = u8(dst); audit("restore", v[i].threat + " | " + outpath + (force ? " (forced)" : "")); v.erase(v.begin() + (long)i); if (!q_write_index(v)) err = "restored, but the quarantine index could not be updated"; return true;
    }
    err = "no such quarantine item"; return false;
}
static bool q_delete(const std::string &id, std::string &err) {
    FileLock lk(qdir() + "/.lock"); auto v = q_list();
    for (size_t i = 0; i < v.size(); i++) if (v[i].id == id) {
        std::error_code ec; fs::remove(P(qdir()) / P(id + ".quar"), ec);
        if (ec) { err = ec.message(); return false; }
        audit("quarantine-delete", v[i].threat + " | " + v[i].path);
        v.erase(v.begin() + (long)i); return q_write_index(v);
    }
    err = "no such quarantine item"; return false;
}

// ---- v2 NEW: tamper-evident evidence export.  A JSON manifest of the vault is signed with an Ed25519 key (via the openssl CLI) so a
// third party holding the .pub.pem can verify it; where openssl is missing it falls back to an HMAC-SHA256 that only this machine can verify.
static std::string vault_hmac_key() {
    std::string kf = config_dir() + "/vault.key", k; read_file(kf, k, 4096); k = trim(k);
    if (is_hex_n(k, 64)) return k;
    std::random_device rd; unsigned char b[32]; for (auto &c : b) c = (unsigned char)(rd() & 0xff);
    make_private_dir(config_dir()); k = hex(b, 32); write_file_atomic(kf, k + "\n"); return k;
}
static std::string iso_time(time_t t) { struct tm g;
#ifdef _WIN32
    gmtime_s(&g, &t);
#else
    gmtime_r(&t, &g);
#endif
    char b[40]; strftime(b, sizeof b, "%Y-%m-%dT%H:%M:%SZ", &g); return b; }
static bool q_export(const std::string &out, std::string &msg) {
    FileLock lk(qdir() + "/.lock"); auto v = q_list();
    std::string j = "{\n \"generator\": \"ClamGUI v" CLAMGUI_VERSION "\",\n \"created\": \"" + iso_time(time(nullptr)) + "\",\n \"host\": \"" + json_esc(host_name()) + "\",\n \"user\": \"" + json_esc(user_name()) + "\",\n \"items\": [";
    for (size_t i = 0; i < v.size(); i++) {
        std::string sha = v[i].sha; if (sha.empty()) sha256_file(qdir() + "/" + v[i].id + ".quar", sha);
        j += std::string(i ? "," : "") + "\n  {\"id\": \"" + v[i].id + "\", \"time\": \"" + iso_time(v[i].when) + "\", \"threat\": \"" + json_esc(v[i].threat) + "\", \"path\": \"" + json_esc(v[i].path) + "\", \"size\": " + std::to_string(v[i].size) + ", \"sha256\": \"" + sha + "\"}";
    }
    j += "\n ]\n}\n";
    if (!write_file_atomic(out, j)) { msg = "cannot write " + out; return false; }
    std::string ossl = find_tool("openssl"), cap;
    if (!ossl.empty()) {
        std::string key = config_dir() + "/vault_ed25519.pem"; std::error_code ec;
        make_private_dir(config_dir());
        if (!fs::exists(P(key), ec) && run_capture({ossl, "genpkey", "-algorithm", "ED25519", "-out", key}, cap) != 0) ossl.clear();
#ifndef _WIN32
        else chmod(key.c_str(), 0600);
#endif
        if (!ossl.empty() && run_capture({ossl, "pkeyutl", "-sign", "-inkey", key, "-rawin", "-in", out, "-out", out + ".sig"}, cap) == 0 &&
            run_capture({ossl, "pkey", "-in", key, "-pubout", "-out", out + ".pub.pem"}, cap) == 0) {
            std::string fp; sha256_file(out + ".pub.pem", fp);
            msg = "Exported " + std::to_string(v.size()) + " item(s) to " + out + "\nSigned with Ed25519: " + out + ".sig\nPublic key: " + out + ".pub.pem (fingerprint " + fp.substr(0, 16) + ")\nGive the public key to the verifier through a separate channel.";
            return true;
        }
    }
    std::string h = hmac_sha256(vault_hmac_key(), j);
    if (!write_file_atomic(out + ".hmac", "hmac-sha256=" + h + "\n")) { msg = "cannot write signature"; return false; }
    msg = "Exported " + std::to_string(v.size()) + " item(s) to " + out + "\nopenssl was not available: signed with HMAC-SHA256 (" + out + ".hmac), verifiable only on this machine.";
    return true;
}
static bool q_verify_export(const std::string &file, std::string &msg) {
    std::string j; if (!read_file(file, j, 64u << 20)) { msg = "cannot read " + file; return false; }
    std::error_code ec; bool sig_ok = false; std::string how;
    if (fs::exists(P(file + ".sig"), ec) && fs::exists(P(file + ".pub.pem"), ec)) {
        std::string ossl = find_tool("openssl"), cap; if (ossl.empty()) { msg = "openssl is needed to verify an Ed25519 signature"; return false; }
        sig_ok = run_capture({ossl, "pkeyutl", "-verify", "-pubin", "-inkey", file + ".pub.pem", "-rawin", "-in", file, "-sigfile", file + ".sig"}, cap) == 0;
        std::string fp; sha256_file(file + ".pub.pem", fp); how = "Ed25519, key fingerprint " + fp.substr(0, 16) + " (compare it with the one you were given)";
    } else if (fs::exists(P(file + ".hmac"), ec)) {
        std::string t; read_file(file + ".hmac", t, 4096); t = trim(t); std::string want = starts_with(t, "hmac-sha256=") ? t.substr(12) : "";
        sig_ok = is_hex_n(want, 64) && ct_equal(want, hmac_sha256(vault_hmac_key(), j)); how = "HMAC-SHA256 (local key)";
    } else { msg = "no signature file (.sig/.pub.pem or .hmac) next to the manifest"; return false; }
    if (!sig_ok) { msg = "SIGNATURE INVALID - the manifest was modified or signed with a different key. (" + how + ")"; return false; }
    // cross-check the vault against the manifest
    int match = 0, bad = 0, missing = 0; size_t pos = 0;
    while ((pos = j.find("\"id\": \"", pos)) != std::string::npos) {
        pos += 7; std::string id = j.substr(pos, 16); size_t sp = j.find("\"sha256\": \"", pos); if (sp == std::string::npos) break; std::string want = j.substr(sp + 11, 64);
        std::string h; if (!is_hex_n(id, 16) || !sha256_file(qdir() + "/" + id + ".quar", h)) { missing++; continue; } if (h == want) match++; else bad++;
    }
    msg = "Signature valid: " + how + "\nVault check: " + std::to_string(match) + " file(s) match, " + std::to_string(bad) + " CHANGED, " + std::to_string(missing) + " no longer in this vault.";
    return bad == 0;
}

// ============================================================================================ scan session (GUI-independent)
struct Threat { std::string name, path, action, sha; bool confirmed = false, done = false; };   // v4: confirmed = safe to act on

// ---- managed clamd (v2): a long-lived daemon makes GUI scans start instantly (signatures load once) and also backs real-time protection
static bool g_daemon_ready = false;                      // set by the GUI when clamd printed its "ready" line
static std::string daemon_conf() { return data_dir() + "/clamd.conf"; }
[[maybe_unused]] static std::string daemon_sock() { return data_dir() + "/clamd.sock"; }
static bool write_daemon_conf(std::string &err) {
    make_private_dir(data_dir());
    auto clean = [](std::string x) { for (char &c : x) if (c == '\n' || c == '\r') c = ' '; return x; };
    int mb = g_cfg.geti("max_file_mb", 100); if (mb < 1 || mb > 4000) mb = 100;
    std::string o = "# generated by ClamGUI v" CLAMGUI_VERSION "\nDatabaseDirectory " + clean(db_dir()) + "\n";
    if (!g_cfg.get("certs_dir").empty()) o += "CVDCertsDirectory " + clean(g_cfg.get("certs_dir")) + "\n";
    o += "Foreground yes\nLogTime yes\nMaxThreads 4\nStreamMaxLength " + std::to_string(mb) + "M\nMaxFileSize " + std::to_string(mb) + "M\nFollowFileSymlinks no\nFollowDirectorySymlinks no\n";
    o += std::string("ScanArchive ") + (g_cfg.geti("scan_archives", 1) ? "yes" : "no") + "\nDetectPUA " + (g_cfg.geti("scan_pua", 0) ? "yes" : "no") + "\n";
    for (auto &l : split(g_cfg.get("excludes"), '\n')) { std::string r = trim(clean(l)); if (!r.empty()) o += "ExcludePath " + r + "\n"; }
#ifdef _WIN32
    o += "TCPSocket 3310\nTCPAddr 127.0.0.1\n";
#else
    o += "LocalSocket " + daemon_sock() + "\nLocalSocketMode 600\n"; if (geteuid() == 0) o += "User root\n";
#endif
    if (!write_file_atomic(daemon_conf(), o)) { err = "cannot write " + daemon_conf(); return false; }
    return true;
}

// ============================================================================================ v5 NEW: canary files (ransomware tripwire)
// Small random files planted where ransomware would find them.  Any change, rename or removal raises an alert.  Detection only.
struct Canary { std::string path, sha; time_t planted = 0; std::string state; };     // state: "" intact, "changed", "missing"
static const size_t CANARY_SIZE = 4096;
static std::string canary_path() { return data_dir() + "/canary.tsv"; }
static std::vector<Canary> canary_load() {
    std::vector<Canary> v; std::string t; if (!read_file(canary_path(), t, 1u << 20)) return v;
    for (auto &l : split(t, '\n')) { auto f = split(l, '\t'); if (f.size() < 3 || !is_hex_n(f[1], 64)) continue; Canary c; c.path = unesc(f[0]); c.sha = f[1]; c.planted = (time_t)atoll(f[2].c_str()); v.push_back(c); }
    return v;
}
static bool canary_save(const std::vector<Canary> &v) {
    std::string o; for (auto &c : v) o += esc(c.path) + "\t" + c.sha + "\t" + std::to_string((long long)c.planted) + "\n";
    return write_file_atomic(canary_path(), o);
}
static std::string canary_state(const Canary &c) {
    unsigned long long sz; std::error_code ec; if (!fs::exists(fs::symlink_status(P(c.path), ec))) return "missing";
    std::string h; if (!is_plain_file(c.path, sz) || sz != CANARY_SIZE || !sha256_file(c.path, h) || h != c.sha) return "changed";   // size first: never hash something huge
    return "";
}
static std::vector<Canary> canary_check() { auto v = canary_load(); for (auto &c : v) c.state = canary_state(c); return v; }
static bool canary_plant(const std::string &dir, std::string &out) {
    std::error_code ec; fs::path d = fs::absolute(P(dir), ec); if (ec || !fs::is_directory(d, ec)) { out = "not a folder: " + dir; return false; }
    std::string name = "!accounts-backup-" + new_id().substr(10) + ".xlsx", p = u8(d / P(name));        // sorts first: hit early
    std::random_device rd; std::string data(CANARY_SIZE, '\0'); for (auto &c : data) c = (char)(rd() & 0xff);
#ifdef _WIN32
    HANDLE h = CreateFileW(u2w(p).c_str(), GENERIC_WRITE, 0, nullptr, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, nullptr);      // never overwrites (msvcrt has no "x" mode)
    if (h == INVALID_HANDLE_VALUE) { out = "cannot create a file in " + dir; return false; }
    DWORD done = 0; bool ok = WriteFile(h, data.data(), (DWORD)data.size(), &done, nullptr) && done == data.size(); ok = CloseHandle(h) && ok;
#else
    FILE *f = nullptr; int fd = open(p.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600); if (fd >= 0) { f = fdopen(fd, "wb"); if (!f) close(fd); }
    if (!f) { out = "cannot create a file in " + dir; return false; }
    bool ok = fwrite(data.data(), 1, data.size(), f) == data.size(); ok = fclose(f) == 0 && ok;
#endif
    Canary c; c.path = p; c.planted = time(nullptr);
    if (ok) ok = sha256_file(p, c.sha);
    if (ok) { make_private_dir(data_dir()); FileLock lk(data_dir() + "/canary.lock"); auto v = canary_load(); v.push_back(c); ok = canary_save(v); }
    if (!ok) { fs::remove(P(p), ec); out = "could not record the canary"; return false; }
    audit("canary-plant", p); out = p; return true;
}
// Forget all canaries.  A file is deleted only if it is still exactly what was planted - anything else may be evidence (or the user's).
static void canary_remove(size_t &deleted, size_t &kept) {
    deleted = kept = 0; FileLock lk(data_dir() + "/canary.lock");
    for (auto &c : canary_load()) { std::string s = canary_state(c); std::error_code ec; if (s.empty() && fs::remove(P(c.path), ec)) deleted++; else if (s != "missing") kept++; }
    canary_save({}); audit("canary-remove", std::to_string(deleted) + " deleted, " + std::to_string(kept) + " changed file(s) left in place");
}
// Returns canaries that are broken now and were not reported before (each is reported once).
static std::vector<Canary> canary_new_alerts(std::set<std::string> &seen) {
    std::vector<Canary> o; std::set<std::string> now;
    for (auto &c : canary_check()) if (!c.state.empty()) { std::string k = c.path + "\n" + c.state; now.insert(k); if (!seen.count(k)) o.push_back(c); }
    seen.swap(now);
    for (auto &c : o) audit("canary-ALERT", c.state + ": " + c.path);
    return o;
}

// ============================================================================================ v5 NEW: signed YARA rule packs
static std::string pack_name(const std::string &path) {
    std::string s = u8(P(path).stem()), o; for (char c : s) if (isalnum((unsigned char)c) || c == '-' || c == '_') o += c;
    return o.substr(0, 40);
}
// YARA "include" makes libclamav open any file named in the rule, so a pack may not use it (comments between the words included).
static bool has_include(const std::string &t) {
    for (size_t p = t.find("include"); p != std::string::npos; p = t.find("include", p + 1)) {
        size_t j = p + 7;
        for (;;) {
            while (j < t.size() && isspace((unsigned char)t[j])) j++;
            if (j + 1 < t.size() && t[j] == '/' && t[j + 1] == '*') { size_t e = t.find("*/", j + 2); j = e == std::string::npos ? t.size() : e + 2; continue; }
            if (j + 1 < t.size() && t[j] == '/' && t[j + 1] == '/') { size_t e = t.find('\n', j); j = e == std::string::npos ? t.size() : e + 1; continue; }
            break;
        }
        if (j < t.size() && t[j] == '"') return true;
    }
    return false;
}
// The pack is read once into memory; signature check, load test and install all use that copy, so it cannot be swapped in between.
static bool rules_install(const std::string &file, std::string sigfile, std::string &msg) {
    if (sigfile.empty()) sigfile = file + ".sig";
    std::string pub = g_cfg.get("rules_pubkey"), body, sig, ossl = find_tool("openssl"), name = pack_name(file), cs = g_cfg.get("clamscan");
    std::error_code ec;
    if (pub.empty() || !fs::is_regular_file(P(pub), ec)) { msg = "set the publisher's public key (PEM) first - unsigned rules are never installed"; return false; }
    if (ossl.empty()) { msg = "openssl is required to check the signature"; return false; }
    if (name.empty()) { msg = "the pack needs a file name made of letters, digits, - or _"; return false; }
    if (!fs::is_regular_file(P(file), ec) || !read_file(file, body, 2u << 20) || body.empty() || body.size() > (2u << 20)) { msg = "cannot read the pack (1 byte to 2 MB)"; return false; }
    if (!fs::is_regular_file(P(sigfile), ec) || !read_file(sigfile, sig, 4096) || sig.empty() || sig.size() > 4096) { msg = "cannot read the signature file " + sigfile; return false; }
    make_private_dir(data_dir() + "/tmp"); std::string base = data_dir() + "/tmp/pack-" + new_id(), ty = base + ".yar", ts = base + ".sig", probe = base + ".probe";
    bool ok = false; std::string out;
    if (!write_file_atomic(ty, body) || !write_file_atomic(ts, sig) || !write_file_atomic(probe, "x")) msg = "cannot write temporary files";
    else if (run_capture({ossl, "pkeyutl", "-verify", "-pubin", "-inkey", pub, "-rawin", "-in", ty, "-sigfile", ts}, out, 60) != 0) msg = "SIGNATURE INVALID - the pack was not installed";
    else if (has_include(body)) msg = "the pack uses 'include', which is not allowed";
    else if (cs.empty() || !is_exec_file(cs)) msg = "clamscan is needed to test the pack";
    else {
        int rc = run_capture({cs, "--stdout", "--database=" + ty, probe}, out, 180);       // clamscan exits 0 even for a broken rule file
        if ((rc != 0 && rc != 1) || out.find("LibClamAV Error") != std::string::npos || out.find("failed to") != std::string::npos || out.find("Known viruses: 0") != std::string::npos) msg = "ClamAV cannot load these rules - not installed";
        else { make_private_dir(db_dir()); std::string dst = db_dir() + "/clamgui_pack_" + name + ".yar"; ok = write_file_atomic(dst, body); if (ok) { std::string sha; sha256_file(dst, sha); audit("rules-install", name + " sha256 " + sha); msg = "Installed rule pack '" + name + "'."; } else msg = "cannot write into " + db_dir(); }
    }
    for (auto &f : {ty, ts, probe}) fs::remove(P(f), ec);
    return ok;
}
static std::vector<std::string> rules_list() {
    std::vector<std::string> v; std::error_code ec;
    for (fs::directory_iterator it(P(db_dir()), ec), end; !ec && it != end; it.increment(ec)) { std::string n = u8(it->path().filename()); if (starts_with(n, "clamgui_pack_") && ends_with(n, ".yar")) v.push_back(n.substr(13, n.size() - 17)); }
    std::sort(v.begin(), v.end()); return v;
}
static bool rules_remove(const std::string &name) {
    if (name.empty() || pack_name(name + ".yar") != name) return false;                 // no path characters
    std::error_code ec; if (!fs::remove(P(db_dir() + "/clamgui_pack_" + name + ".yar"), ec)) return false;
    audit("rules-remove", name); return true;
}

// ============================================================================================ v5 NEW: explain a detection (read-only)
static std::string sig_explain(const std::string &name) {
    std::string o; auto has = [&](const char *s) { return name.find(s) != std::string::npos; };
    if (name.empty()) return o;
    if (has("Eicar") || has("EICAR")) return "This is the EICAR test signature: a harmless file used to check that a scanner works.\n";
    if (starts_with(name, "YARA.")) o += "Matched a YARA rule (a pattern rule, often from a rule pack), not an official ClamAV signature.\n";
    else if (starts_with(name, "PUA.")) o += "Potentially unwanted application: not necessarily malicious (for example packers or admin tools).\n";
    else if (starts_with(name, "Heuristics.")) o += "Heuristic finding: flagged for suspicious structure or behaviour, not an exact known sample. False positives are more likely.\n";
    else { auto f = split(ends_with(name, ".UNOFFICIAL") ? name.substr(0, name.size() - 11) : name, '.'); if (f.size() >= 3) o += "Signature name: platform " + f[0] + ", category " + f[1] + ", family " + f[2].substr(0, f[2].find('-')) + ".\n"; }
    if (ends_with(name, ".UNOFFICIAL")) o += "UNOFFICIAL: it comes from a local or third-party database, not from the ClamAV project's official ones.\n";
    return o;
}
static double entropy_of(const std::string &d) {          // bits per byte: near 8 = compressed or encrypted
    if (d.empty()) return 0;
    size_t n[256] = {0}; for (unsigned char c : d) n[c]++;
    double e = 0; for (size_t k : n) if (k) { double p = (double)k / (double)d.size(); e -= p * std::log2(p); }
    return e;
}
static std::string magic_type(const std::string &d) {
    auto is = [&](const char *m, size_t len) { return d.size() >= len && memcmp(d.data(), m, len) == 0; };
    if (is("MZ", 2)) return "Windows program";
    if (is("\x7f" "ELF", 4)) return "Linux program";
    if (is("#!", 2)) return "script";
    if (is("%PDF", 4)) return "PDF document";
    if (is("PK\x03\x04", 4)) return "ZIP container (also Office documents, JAR, APK)";
    if (is("\xd0\xcf\x11\xe0", 4)) return "legacy Office document or installer";
    if (is("Rar!", 4) || is("7z\xbc\xaf", 4) || is("\x1f\x8b", 2)) return "compressed archive";
    if (is("\x89PNG", 4) || is("\xff\xd8\xff", 3) || is("GIF8", 4)) return "image";
    return d.find('\0') == std::string::npos ? "text" : "unknown binary data";
}
static bool double_extension(const std::string &path) {
    std::string low; for (char c : u8(P(path).filename())) low += (char)tolower((unsigned char)c);
    auto parts = split(low, '.'); if (parts.size() < 3) return false;
    auto in = [](const std::string &x, std::initializer_list<const char *> l) { for (auto s : l) if (x == s) return true; return false; };
    return in(parts.back(), {"exe", "scr", "com", "pif", "bat", "cmd", "js", "vbs", "ps1", "hta", "lnk", "sh", "msi", "jar"}) && in(parts[parts.size() - 2], {"pdf", "doc", "docx", "xls", "xlsx", "jpg", "jpeg", "png", "txt", "mp3", "mp4", "zip"});
}
static std::string explain_file(const std::string &path, const std::string &threat) {
    std::string o = "File: " + sane(path) + "\n"; if (!threat.empty()) o += "Detection: " + sane(threat) + "\n" + sig_explain(threat);
    unsigned long long sz; if (!is_plain_file(path, sz)) return o + "The file is no longer there (or is not a regular file), so its content cannot be examined.\n";
    std::string head;
#ifdef _WIN32
    FILE *f = _wfopen(u2w(path).c_str(), L"rb");
#else
    FILE *f = fopen(path.c_str(), "rb");
#endif
    if (f) { head.resize((size_t)std::min<unsigned long long>(sz, 4u << 20)); head.resize(head.empty() ? 0 : fread(&head[0], 1, head.size(), f)); fclose(f); }
    char e[32]; snprintf(e, sizeof e, "%.2f", entropy_of(head));
    o += "Size: " + human(sz) + "\nLast changed: " + tstamp("%Y-%m-%d %H:%M", file_mtime(path)) + "\nContent looks like: " + magic_type(head) + "\n";
    o += std::string("Entropy: ") + e + " bits/byte" + (entropy_of(head) > 7.2 ? " (high: compressed, packed or encrypted)" : "") + (sz > head.size() ? " - first 4 MB" : "") + "\n";
    std::string sha; if (sz <= (512ull << 20) && sha256_file(path, sha)) o += "SHA-256: " + sha + "\n" + (allow_has(sha) ? "This content is on your allow list.\n" : "");
    if (double_extension(path)) o += "Warning: double extension - a program dressed up as a document or picture.\n";
    std::string low; for (char c : path) low += c == '\\' ? '/' : (char)tolower((unsigned char)c);
    for (const char *w : {"/downloads/", "/temp/", "/tmp/", "/autostart/", "/startup/", "/appdata/"}) if (low.find(w) != std::string::npos) { o += std::string("Location: inside a \"") + std::string(w).substr(1, strlen(w) - 2) + "\" folder, a common place for unwanted files.\n"; break; }
    o += "\nThis is a description, not a verdict. If you believe it is a false positive, look up the hash before allowing it.\n";
    return o;
}

// ============================================================================================ v5 NEW: verdict cache (skip unchanged clean files)
struct Stamp {
    unsigned long long dev = 0, ino = 0, size = 0; long long mt = 0, ct = 0;
    bool operator==(const Stamp &o) const { return dev == o.dev && ino == o.ino && size == o.size && mt == o.mt && ct == o.ct; }
};
static bool stamp_of(const std::string &p, Stamp &s) {       // includes the metadata-change time, which ordinary programs cannot set back
#ifdef _WIN32
    HANDLE h = CreateFileW(u2w(p).c_str(), FILE_READ_ATTRIBUTES, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr, OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
    if (h == INVALID_HANDLE_VALUE) return false;
    BY_HANDLE_FILE_INFORMATION i; FILE_BASIC_INFO b;
    bool ok = GetFileInformationByHandle(h, &i) && GetFileInformationByHandleEx(h, FileBasicInfo, &b, sizeof b) && !(i.dwFileAttributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT));
    CloseHandle(h); if (!ok) return false;
    s.dev = i.dwVolumeSerialNumber; s.ino = ((unsigned long long)i.nFileIndexHigh << 32) | i.nFileIndexLow; s.size = ((unsigned long long)i.nFileSizeHigh << 32) | i.nFileSizeLow;
    s.mt = b.LastWriteTime.QuadPart; s.ct = b.ChangeTime.QuadPart;
#else
    struct stat st; if (lstat(p.c_str(), &st) != 0 || !S_ISREG(st.st_mode)) return false;
    s.dev = (unsigned long long)st.st_dev; s.ino = (unsigned long long)st.st_ino; s.size = (unsigned long long)st.st_size;
    s.mt = (long long)st.st_mtim.tv_sec * 1000000000LL + st.st_mtim.tv_nsec; s.ct = (long long)st.st_ctim.tv_sec * 1000000000LL + st.st_ctim.tv_nsec;
#endif
    return true;
}
struct VerdictCache {
    static const size_t MAXN = 200000; static const long MAX_AGE = 30 * 86400L;
    struct Ent { Stamp s; long long when; };
    std::string fp; std::map<std::string, Ent> m;
    static std::string file() { return data_dir() + "/verdicts.tsv"; }
    void load(const std::string &fingerprint) {          // any change of definitions, engine or options empties the cache
        fp = fingerprint; m.clear(); std::string t; if (!read_file(file(), t, 64u << 20)) return;
        auto lines = split(t, '\n'); if (lines.empty() || lines[0] != fp) return;
        long long now = (long long)time(nullptr);
        for (size_t i = 1; i < lines.size() && m.size() < MAXN; i++) {
            auto f = split(lines[i], '\t'); if (f.size() != 7) continue;
            Ent e; e.s.dev = strtoull(f[1].c_str(), nullptr, 10); e.s.ino = strtoull(f[2].c_str(), nullptr, 10); e.s.size = strtoull(f[3].c_str(), nullptr, 10); e.s.mt = atoll(f[4].c_str()); e.s.ct = atoll(f[5].c_str()); e.when = atoll(f[6].c_str());
            if (e.when <= now && now - e.when < MAX_AGE) m[unesc(f[0])] = e;
        }
    }
    bool clean(const std::string &p, const Stamp &s) const { auto i = m.find(p); return i != m.end() && i->second.s == s; }
    void add(const std::string &p, const Stamp &s) { if (m.size() < MAXN || m.count(p)) m[p] = {s, (long long)time(nullptr)}; }
    void save() const {
        std::string o = fp + "\n";
        for (auto &p : m) { const Stamp &s = p.second.s; o += esc(p.first) + "\t" + std::to_string(s.dev) + "\t" + std::to_string(s.ino) + "\t" + std::to_string(s.size) + "\t" + std::to_string(s.mt) + "\t" + std::to_string(s.ct) + "\t" + std::to_string(p.second.when) + "\n"; }
        make_private_dir(data_dir()); write_file_atomic(file(), o);
    }
};
static std::string scan_fingerprint(const std::vector<std::string> &args) {
    std::string s = "v" CLAMGUI_VERSION; for (auto &a : args) s += "\n" + a;
    std::vector<std::string> db; std::error_code ec; Stamp st;
    for (fs::directory_iterator it(P(db_dir()), ec), end; !ec && it != end; it.increment(ec)) { std::string p = u8(it->path()); if (stamp_of(p, st)) db.push_back(p + " " + std::to_string(st.size) + " " + std::to_string(st.mt) + " " + std::to_string(st.ct)); }
    std::sort(db.begin(), db.end()); for (auto &d : db) s += "\n" + d;
    if (!args.empty() && stamp_of(args[0], st)) s += "\nbin " + std::to_string(st.size) + " " + std::to_string(st.mt);
    return sha256_str(s);
}
// Lists the regular files under the targets for a cached folder scan.  Returns false whenever the list could miss or misname
// anything (unreadable folder, newline in a name, too many files) - the caller then scans the folders the ordinary way.
static bool walk_targets(const std::vector<std::string> &targets, std::vector<std::string> &out, size_t maxn = VerdictCache::MAXN) {
    out.clear();
    for (auto &t : targets) {
        std::error_code ec; if (t.find_first_of("\r\n") != std::string::npos) return false;
        if (fs::is_regular_file(P(t), ec)) { out.push_back(t); continue; }
        if (!fs::is_directory(P(t), ec)) return false;
        fs::recursive_directory_iterator it(P(t), ec), end; if (ec) return false;
        while (it != end) {
            std::error_code e2; auto st = it->symlink_status(e2); if (e2) return false;
            std::string p = u8(it->path());
#ifndef _WIN32
            if (st.type() == fs::file_type::directory && (p == "/proc" || p == "/sys" || p == "/dev")) it.disable_recursion_pending();
#endif
            if (st.type() == fs::file_type::regular) { if (p.find_first_of("\r\n") != std::string::npos || out.size() >= maxn) return false; out.push_back(p); }
            it.increment(ec); if (ec) return false;
        }
    }
    return true;
}

// ============================================================================================ v5 NEW: folder change events (watchers idle until something happens)
class DirWatch {
public:
    ~DirWatch() { close_(); }
    bool watching() const {
#ifdef _WIN32
        return h_ != INVALID_HANDLE_VALUE;
#else
        return wd_ >= 0;
#endif
    }
    void set(const std::string &dir) {
        if (dir == dir_ && watching()) return;
        close_(); dir_ = dir; if (dir.empty()) return;
#ifdef _WIN32
        h_ = FindFirstChangeNotificationW(u2w(dir).c_str(), FALSE, FILE_NOTIFY_CHANGE_FILE_NAME | FILE_NOTIFY_CHANGE_SIZE | FILE_NOTIFY_CHANGE_LAST_WRITE);
#else
        fd_ = inotify_init1(IN_NONBLOCK | IN_CLOEXEC); if (fd_ >= 0) wd_ = inotify_add_watch(fd_, dir.c_str(), IN_CREATE | IN_CLOSE_WRITE | IN_MOVED_TO | IN_DELETE_SELF | IN_MOVE_SELF | IN_ONLYDIR);
#endif
    }
    bool changed() {                                        // drains pending events
        bool any = false;
#ifdef _WIN32
        for (int i = 0; i < 16 && watching() && WaitForSingleObject(h_, 0) == WAIT_OBJECT_0; i++) { any = true; if (!FindNextChangeNotification(h_)) close_(); }
#else
        alignas(struct inotify_event) char b[4096]; ssize_t n;
        while (fd_ >= 0 && (n = read(fd_, b, sizeof b)) > 0) {
            any = true; bool gone = false;
            for (char *q = b; q < b + n;) { auto *ev = (struct inotify_event *)q; if (ev->mask & (IN_DELETE_SELF | IN_MOVE_SELF | IN_IGNORED)) gone = true; q += sizeof(struct inotify_event) + ev->len; }
            if (gone) { close_(); break; }                  // watch is re-created by the next set()
        }
#endif
        return any;
    }
private:
    std::string dir_;
#ifdef _WIN32
    HANDLE h_ = INVALID_HANDLE_VALUE;
    void close_() { if (h_ != INVALID_HANDLE_VALUE) FindCloseChangeNotification(h_); h_ = INVALID_HANDLE_VALUE; }
#else
    int fd_ = -1, wd_ = -1;
    void close_() { if (fd_ >= 0) close(fd_); fd_ = wd_ = -1; }
#endif
};

// ---- v5 NEW: detections per day for the dashboard chart (index days-1 = today).  Finished reports never change, so each is read once.
static std::vector<int> detections_by_day(int days, time_t now) {
    static std::map<std::string, int> cache; std::vector<int> o((size_t)days, 0); std::map<std::string, size_t> day;
    for (int i = 0; i < days; i++) day[tstamp("%Y%m%d", now - (time_t)(days - 1 - i) * 86400)] = (size_t)i;
    std::error_code ec;
    for (fs::directory_iterator it(P(reports_dir()), ec), end; !ec && it != end; it.increment(ec)) {
        std::string n = u8(it->path().filename()); if (!starts_with(n, "scan-") || n.size() < 13) continue;
        auto d = day.find(n.substr(5, 8)); if (d == day.end()) continue;
        std::string p = u8(it->path()); auto c = cache.find(p);
        if (c == cache.end()) {
            if (!(ends_with(n, "-infected.log") || ends_with(n, "-stopped.log") || ends_with(n, "-error.log") || ends_with(n, "-clean.log"))) continue;   // still running
            std::string t = read_tail(p, 512); size_t at = t.rfind(", infected "); int v = at == std::string::npos ? 0 : atoi(t.c_str() + at + 11);
            c = cache.emplace(p, v).first;
        }
        o[d->second] += c->second;
    }
    return o;
}

static bool clamd_ping();

struct ScanSession {
    std::vector<std::string> targets; std::vector<Threat> threats;
    long scanned = 0, infected = 0, errors = 0, skipped = 0; std::string summary, repPath, current, listfile, reason, engine; int code = -1; bool finished = false; size_t nlist = 0;
    // v4: two phases - the scan, then (for folder scans) a confirmation pass over exactly the detected files
    bool recursive = false, stopped = false, from_list = false; int phase = 0, main_code = -1; std::vector<std::string> base; std::set<std::string> confirmed_paths; std::string vlist;
    std::unique_ptr<Proc> proc; FILE *rep = nullptr; time_t t0 = 0;
    // v5: allow list, verdict cache, daemon confirmation
    long allowed = 0, cached = 0; std::set<std::string> listset, ok_files, confirm_set; std::map<std::string, Stamp> pending; VerdictCache vc; bool use_cache = false, confirm_daemon = false;
    long open_threats() const { return infected - allowed; }
    std::function<void(int, const std::string &)> sink;       // kind: 0 log line, 1 new detection, 2 error line, 4 detection resolved (text = index)
    ~ScanSession() { proc.reset(); if (rep) fclose(rep); drop_listfile(); std::error_code ec; if (!vlist.empty()) fs::remove(P(vlist), ec); }
    void stop() { stopped = true; if (proc) proc->kill(); }
    void drop_listfile() { if (!listfile.empty()) { std::error_code ec; fs::remove(P(listfile), ec); listfile.clear(); } }

    static std::vector<std::string> base_args() {
        std::vector<std::string> a = {g_cfg.get("clamscan"), "--stdout", "--database=" + db_dir(), "--follow-dir-symlinks=0", "--follow-file-symlinks=0", "--recursive=yes"};
        if (!g_cfg.get("certs_dir").empty()) a.push_back("--cvdcertsdir=" + g_cfg.get("certs_dir"));   // portable / custom builds have no compiled-in certs path
        a.push_back(std::string("--scan-archive=") + (g_cfg.geti("scan_archives", 1) ? "yes" : "no"));
        if (g_cfg.geti("scan_pua", 0)) a.push_back("--detect-pua=yes");
        int mb = g_cfg.geti("max_file_mb", 100); if (mb < 1 || mb > 4000) mb = 100;
        a.push_back("--max-filesize=" + std::to_string(mb) + "M");
        for (auto &l : split(g_cfg.get("excludes"), '\n')) { std::string r = trim(l); if (r.empty()) continue; a.push_back("--exclude=" + r); a.push_back("--exclude-dir=" + r); }
        return a;
    }
    // v2: if the managed clamd is ready (GUI, engine = fast) scans go through clamdscan; otherwise the classic clamscan path is used.
    bool use_daemon() const { std::string c = g_cfg.get("clamdscan"); return g_cfg.geti("engine", 0) == 1 && g_daemon_ready && !c.empty() && is_exec_file(c); }
    bool begin(const std::vector<std::string> &t, std::string &err) {
        targets = t;
        bool daemon = use_daemon();
        if (!daemon && (g_cfg.get("clamscan").empty() || !is_exec_file(g_cfg.get("clamscan")))) { err = "clamscan was not found - set its path on the Settings tab."; return false; }
        if (!has_any_db(db_dir())) { err = "There is no virus database in " + db_dir() + ".\nUse the Update tab to download one first."; return false; }
        if (targets.empty() && listfile.empty()) { err = "Nothing to scan."; return false; }
        std::vector<std::string> a;
        if (daemon) {
            a = {g_cfg.get("clamdscan"), "--config-file=" + daemon_conf(),
#ifdef _WIN32
                 "--stream",
#else
                 "--fdpass", "--multiscan",
#endif
                 "--stdout"};
            engine = "clamd (fast)";
        } else { a = base_args(); engine = "clamscan"; }
        base = a; from_list = !listfile.empty();
        if (!from_list) for (auto &x : targets) {                       // v4: absolute paths - can never parse as an option, and detections are unambiguous
            std::error_code ec; fs::path abs = fs::absolute(P(x), ec); if (!ec) x = u8(abs);
            if (fs::is_directory(P(x), ec)) recursive = true;
        }
        // v5: verdict cache.  Only with the clamscan engine - clamd may still hold older definitions than the files on disk.
        bool nothing_left = false;
        std::vector<std::string> files; bool listed = false;
        if (from_list) { std::string body; if (read_file(listfile, body, 64u << 20)) for (auto &l : split(body, '\n')) if (!l.empty()) files.push_back(l); listset.insert(files.begin(), files.end()); listed = g_cfg.geti("verdict_cache", 1) != 0; }
        else if (!daemon && recursive && g_cfg.geti("skip_unchanged", 0) && trim(g_cfg.get("excludes")).empty()) listed = walk_targets(targets, files);   // folder scans keep the confirmation pass
        if (!daemon && listed && !files.empty()) {
            use_cache = true; vc.load(scan_fingerprint(base));
            std::vector<std::string> todo;
            for (auto &f : files) { Stamp st; bool have = stamp_of(f, st); if (have && vc.clean(f, st)) { cached++; continue; } if (have) pending[f] = st; todo.push_back(f); }
            if (todo.empty()) nothing_left = true;
            else if (!from_list || cached) { std::string nl = write_listfile(todo); if (nl.empty()) { err = "cannot write the file list"; return false; } drop_listfile(); listfile = nl; }
            if (!from_list) { listset.insert(todo.begin(), todo.end()); nlist = todo.size(); }
        }
        if (!listfile.empty()) a.push_back("--file-list=" + listfile);
        else for (auto &x : targets) a.push_back(x);
        make_private_dir(reports_dir()); t0 = time(nullptr);
        std::string stem = reports_dir() + "/scan-" + tstamp("%Y%m%d-%H%M%S", t0); repPath = stem + ".log";
        { std::error_code ec; for (int n = 2; n < 100 && (fs::exists(P(repPath), ec) || fs::exists(P(repPath.substr(0, repPath.size() - 4) + "-clean.log"), ec) || fs::exists(P(repPath.substr(0, repPath.size() - 4) + "-infected.log"), ec)); n++) repPath = stem + "-" + std::to_string(n) + ".log"; }   // v4 FIX: two scans in one second overwrote each other
        std::string rp = repPath;
#ifdef _WIN32
        rep = _wfopen(u2w(rp).c_str(), L"wb");
#else
        rep = fopen(rp.c_str(), "wb");
#endif
        if (rep) {
            fprintf(rep, "ClamGUI v" CLAMGUI_VERSION " scan report\nStarted: %s\nEngine: %s\n", tstamp("%Y-%m-%d %H:%M:%S", t0).c_str(), engine.c_str());
            if (!reason.empty()) fprintf(rep, "Reason: %s\n", reason.c_str());
            if (from_list) fprintf(rep, "File list: %zu file(s), riskiest first\n\n", nlist); else { fprintf(rep, "Targets:\n"); for (auto &x : targets) fprintf(rep, "  %s\n", x.c_str()); fprintf(rep, "\n"); }
        }
        if (cached) emit(0, std::to_string(cached) + " unchanged file(s) skipped - verified clean earlier with these definitions and options.");
        if (nothing_left) { main_code = 0; finish(0); return true; }               // v5: nothing to do, no engine started
        proc = std::make_unique<Proc>(); if (!proc->start(a, err)) { if (rep) { fclose(rep); rep = nullptr; } std::error_code ec; fs::remove(P(rp), ec); return false; }
        return true;
    }
    std::string act_on(Threat &t) {
        int mode = g_cfg.geti("action", 0); std::string e; unsigned long long sz = 0;
        if (is_plain_file(t.path, sz) && sz <= (512ull << 20)) sha256_file(t.path, t.sha);       // v2: hash before any action, for reports and lookups
        if (allow_has(t.sha)) { allowed++; return "allowed (false positive list)"; }              // v5
        if (mode == 1) return q_add(t.path, t.name, e) ? "quarantined" : "FAILED: " + e;
        if (mode == 2) { if (!is_plain_file(t.path, sz)) return "FAILED: not a regular file"; std::error_code ec; fs::remove(P(t.path), ec); return ec ? "FAILED: " + ec.message() : "deleted"; }
        return "reported";
    }
    void emit(int kind, const std::string &s) { if (rep && kind != 3 && kind != 4 && kind != 1) fprintf(rep, "%s\n", s.c_str()); if (sink && kind != 3) sink(kind, s); }
    void resolve(size_t i) {                                // decide what happens to one detection, then report it
        Threat &t = threats[i]; if (t.done) return; t.done = true;
        if (t.confirmed) t.action = act_on(t);
        else t.action = stopped ? "not confirmed (scan stopped) - left in place" : "NOT CONFIRMED - left in place";
        if (rep) fprintf(rep, "%s\t%s\t%s\n", sane(t.name).c_str(), sane(t.path).c_str(), t.action.c_str());
        audit("detection", t.name + " | " + t.path + " | " + t.action);
        emit(4, std::to_string(i));
    }
    void handle(const std::string &raw) {
        std::string line = sane(raw); if (line.empty()) return;
        if (phase == 1) {                                   // confirmation pass: only remember which of the claimed files really match
            if (ends_with(raw, " FOUND")) { size_t c = raw.rfind(": "); if (c != std::string::npos) confirmed_paths.insert(raw.substr(0, c)); }
            return;
        }
        if (ends_with(line, " FOUND")) {
            size_t c = line.rfind(": "), rc = raw.rfind(": "); if (c == std::string::npos || rc == std::string::npos) { emit(0, line); return; }
            Threat t; t.path = raw.substr(0, rc); t.name = line.substr(c + 2, line.size() - c - 2 - 6);     // raw path is kept unsanitised so the file can be found again
            if (t.path.size() > 16384) t.path.clear();
            infected++; scanned++; t.action = "detected"; threats.push_back(t); ok_files.erase(t.path);
            emit(1, t.name + "\t" + sane(t.path));
            if (!recursive) {                               // explicit files / file list: the name must be exactly one we asked for
                Threat &n = threats.back();
                n.confirmed = !n.path.empty() && P(n.path).is_absolute() && (from_list ? listset.count(n.path) != 0 : std::find(targets.begin(), targets.end(), n.path) != targets.end());      // v5: a list scan only acts on listed files
                resolve(threats.size() - 1);
            }
            return;
        }
        if (ends_with(line, ": OK")) { scanned++; current = line.substr(0, line.size() - 4); if (use_cache && ends_with(raw, ": OK")) { std::string f = raw.substr(0, raw.size() - 4); if (pending.count(f)) ok_files.insert(f); } return; }
        if (ends_with(line, ": Empty file")) { skipped++; return; }
        if (ends_with(line, " ERROR") || starts_with(line, "ERROR") || line.find("Can't access file") != std::string::npos || line.find("Access denied") != std::string::npos) { errors++; emit(2, line); return; }
        if (starts_with(line, "Scanned files:") || starts_with(line, "Infected files:") || starts_with(line, "Data scanned:") || starts_with(line, "Time:") || starts_with(line, "Known viruses:") || starts_with(line, "Engine version:")) { summary += line + "\n"; }
        emit(0, line);
    }
    // v4 FIX (critical): a folder named "x\n/some/victim" made clamscan print a line that looked like a detection of /some/victim, and
    // with action = delete/quarantine the innocent file was removed.  Nothing found by a folder scan is acted on until a second
    // pass over exactly those files (no directory recursion, so no name can be spoofed) reports each of them again.
    bool start_confirm() {
        std::vector<std::string> files; std::set<std::string> seen;
        for (auto &t : threats) { unsigned long long sz; if (!t.done && !t.path.empty() && P(t.path).is_absolute() && t.path.find_first_of("\r\n") == std::string::npos && is_plain_file(t.path, sz) && seen.insert(t.path).second) files.push_back(t.path); }
        if (files.empty()) return false;
        confirm_set.insert(files.begin(), files.end());
        return launch_confirm(files, !use_daemon() && daemon_available());
    }
    // v5: a running clamd already has the definitions loaded, so it confirms in milliseconds; clamscan remains the fallback.
    static bool daemon_available() {
        std::string c = g_cfg.get("clamdscan"); if (c.empty() || !is_exec_file(c)) return false;
        if (g_daemon_ready) return true;
#ifndef _WIN32
        std::error_code ec; if (!fs::exists(P(daemon_sock()), ec)) return false;
#endif
        return clamd_ping();
    }
    bool launch_confirm(const std::vector<std::string> &files, bool via_daemon) {
        std::error_code ec; if (!vlist.empty()) fs::remove(P(vlist), ec);
        vlist = write_listfile(files); if (vlist.empty()) return false;
        std::vector<std::string> a = base;
        if (via_daemon) a = {g_cfg.get("clamdscan"), "--config-file=" + daemon_conf(),
#ifdef _WIN32
                             "--stream",
#else
                             "--fdpass",
#endif
                             "--stdout"};
        a.push_back("--file-list=" + vlist);
        auto p = std::make_unique<Proc>(); std::string err;
        if (!p->start(a, err)) { if (via_daemon) return launch_confirm(files, false); emit(2, "Could not confirm detections: " + err); return false; }
        proc = std::move(p); phase = 1; confirm_daemon = via_daemon;
        emit(0, "Confirming " + std::to_string(files.size()) + " detection(s) before acting" + (via_daemon ? " (clamd)..." : "..."));
        return true;
    }
    bool on_exit(int c) {                                   // true = the session is complete
        if (phase == 0) { main_code = c; if (!stopped && recursive && !threats.empty() && start_confirm()) return false; }
        else if (confirm_daemon && !stopped) {                      // v5: whatever clamd did not confirm is checked again by clamscan
            std::vector<std::string> rest; for (auto &f : confirm_set) if (!confirmed_paths.count(f)) rest.push_back(f);
            if (!rest.empty() && launch_confirm(rest, false)) return false;
        }
        for (size_t i = 0; i < threats.size(); i++) if (!threats[i].done) { threats[i].confirmed = !stopped && phase == 1 && confirmed_paths.count(threats[i].path) != 0; resolve(i); }
        finish(main_code); return true;
    }
    void finish(int c) {
        code = c; finished = true; time_t t1 = time(nullptr);
        const char *res = stopped ? "stopped" : (c == 0 && !errors) ? "clean" : open_threats() > 0 ? "infected" : errors ? "error" : (c == 0 || (c == 1 && infected)) ? "clean" : c == 1 ? "infected" : "error";
        if (use_cache && !stopped && (c == 0 || c == 1)) {          // v5: remember only files that did not change while being scanned
            for (auto &f : ok_files) { Stamp st; if (stamp_of(f, st) && st == pending[f]) vc.add(f, st); }
            vc.save();
        }
        audit("scan", std::string(res) + ": " + std::to_string(scanned) + " scanned, " + std::to_string(cached) + " unchanged, " + std::to_string(infected) + " detection(s), " + std::to_string(allowed) + " allowed, " + std::to_string(errors) + " error(s); " + (targets.empty() ? reason : targets[0]));
        if (rep) { fprintf(rep, "\nAllowed %ld, unchanged and skipped %ld", allowed, cached); fprintf(rep, "\nFinished: %s (exit code %d)\nScanned %ld, infected %ld, errors %ld\n", tstamp("%Y-%m-%d %H:%M:%S", t1).c_str(), c, scanned, open_threats(), errors); fclose(rep); rep = nullptr;
            std::string fin = repPath.substr(0, repPath.size() - 4) + "-" + res + ".log"; std::error_code ec; fs::rename(P(repPath), P(fin), ec); if (!ec) repPath = fin; }
        drop_listfile(); std::error_code ec; if (!vlist.empty()) { fs::remove(P(vlist), ec); vlist.clear(); }
    }
};

// ---- v2 NEW: fleet report upload (JSON over HTTPS, bearer token from CLAMGUI_REPORT_TOKEN) and desktop alerts, run after every scan
static std::string report_json(const ScanSession &s) {
    bool paths = g_cfg.geti("report_paths", 1) != 0;
    std::string j = "{\n \"generator\": \"ClamGUI v" CLAMGUI_VERSION "\",\n \"host\": \"" + json_esc(host_name()) + "\",\n \"user\": \"" + json_esc(user_name()) + "\",\n \"started\": \"" + iso_time(s.t0) + "\",\n \"reason\": \"" + json_esc(s.reason) +
                    "\",\n \"engine\": \"" + json_esc(s.engine) + "\",\n \"scanned\": " + std::to_string(s.scanned) + ", \"infected\": " + std::to_string(s.infected) + ", \"errors\": " + std::to_string(s.errors) + ", \"exit_code\": " + std::to_string(s.code) + ",\n \"threats\": [";
    for (size_t i = 0; i < s.threats.size(); i++) { auto &t = s.threats[i]; j += std::string(i ? "," : "") + "\n  {\"name\": \"" + json_esc(t.name) + "\", \"path\": \"" + json_esc(paths ? t.path : u8(P(t.path).filename())) + "\", \"sha256\": \"" + t.sha + "\", \"action\": \"" + json_esc(t.action) + "\"}"; }
    return j + "\n ]\n}\n";
}
static bool report_request(const ScanSession &s, CurlReq &r, std::string &err) {
    std::string url = g_cfg.get("report_url"); if (url.empty()) return false;
    r.url = url; r.method = "POST"; r.body = report_json(s); r.headers = {"Content-Type: application/json"};
    std::string tok = env("CLAMGUI_REPORT_TOKEN"); for (char c : tok) if (c < 0x21 || c > 0x7e) { err = "invalid CLAMGUI_REPORT_TOKEN"; return false; }
    if (!tok.empty()) r.secret_headers = {"Authorization: Bearer " + tok};
    return url_ok(url, err);
}
// sync = headless runs (wait for the upload); otherwise fire-and-forget through the pump
static std::string post_scan(const ScanSession &s, bool sync) {
    std::string note;
    if (s.open_threats() > 0 && (!s.reason.empty() || sync)) {
        std::string first; for (auto &t : s.threats) if (!starts_with(t.action, "allowed")) { first = t.name + " in " + sane(u8(P(t.path).filename()), 80); break; }
        long n = s.open_threats();
        notify("ClamGUI: " + std::to_string(n) + " threat(s) found", first + (n > 1 ? " (+" + std::to_string(n - 1) + " more)" : "") + (s.reason.empty() ? "" : " - " + s.reason));
    }
    CurlReq r; std::string err; if (!report_request(s, r, err)) { if (!err.empty()) note = "report upload skipped: " + err; return note; }
    if (sync) { int http = 0; std::string body;   /* v3 FIX: init */ if (!curl_sync(r, http, body, err)) note = "report upload failed: " + err; else if (http < 200 || http > 299) note = "report upload rejected (HTTP " + std::to_string(http) + ")"; else note = "report uploaded"; }
    else if (!curl_async(r, [](bool ok, int http, const std::string &, const std::string &e) { (void)ok; (void)http; (void)e; }, err)) note = "report upload failed: " + err;
    return note;
}
static void prune_reports(size_t keep = 200) {
    std::vector<std::string> v; std::error_code ec;
    for (fs::directory_iterator it(P(reports_dir()), ec), end; !ec && it != end; it.increment(ec)) if (it->path().extension() == ".log") v.push_back(u8(it->path()));
    std::sort(v.begin(), v.end());
    for (size_t i = 0; i + keep < v.size(); i++) fs::remove(P(v[i]), ec);
}

// ============================================================================================ update (freshclam)
static bool write_freshclam_conf(std::string &path, std::string &err) {
    make_private_dir(config_dir()); make_private_dir(db_dir());
    auto clean = [](std::string s) { for (char &c : s) if (c == '\n' || c == '\r') c = ' '; return s; };
    std::string o = "# generated by ClamGUI v" CLAMGUI_VERSION "\nDatabaseDirectory " + clean(db_dir()) + "\nDatabaseMirror database.clamav.net\nConnectTimeout 30\nReceiveTimeout 120\nScriptedUpdates yes\n";
#ifndef _WIN32
    if (geteuid() == 0) o += "DatabaseOwner root\n";       // as root freshclam would otherwise try to drop to a "clamav" user that may not exist
#endif
    if (!g_cfg.get("certs_dir").empty()) o += "CVDCertsDirectory " + clean(g_cfg.get("certs_dir")) + "\n";
    std::string h = trim(clean(g_cfg.get("proxy_host"))), pt = trim(g_cfg.get("proxy_port"));
    if (!h.empty()) { o += "HTTPProxyServer " + h + "\n"; if (!pt.empty()) { int p = atoi(pt.c_str()); if (p < 1 || p > 65535) { err = "invalid proxy port"; return false; } o += "HTTPProxyPort " + std::to_string(p) + "\n"; } }
    path = config_dir() + "/freshclam.conf";
    if (!write_file_atomic(path, o)) { err = "cannot write " + path; return false; }
    return true;
}
static std::vector<std::string> update_args(std::string &err) {
    if (g_cfg.get("freshclam").empty() || !is_exec_file(g_cfg.get("freshclam"))) { err = "freshclam was not found - set its path on the Settings tab."; return {}; }
    std::string conf; if (!write_freshclam_conf(conf, err)) return {};
    return {g_cfg.get("freshclam"), "--config-file=" + conf, "--datadir=" + db_dir(), "--stdout"};
}

// ============================================================================================ scheduling (Task Scheduler / cron)
static bool valid_hhmm(const std::string &s) { int h, m; char x; return s.size() == 5 && sscanf(s.c_str(), "%d:%d%c", &h, &m, &x) == 2 && s[2] == ':' && h >= 0 && h < 24 && m >= 0 && m < 60; }
#ifndef _WIN32
static std::string sq(const std::string &s) { std::string o = "'"; for (char c : s) { if (c == '\'') o += "'\\''"; else o += c; } return o + "'"; }
#endif
#ifndef _WIN32
static const char *CRON_BEGIN = "# BEGIN clamgui", *CRON_END = "# END clamgui";
#endif

static bool sched_apply(bool upd_on, const std::string &upd_time, bool scan_on, const std::string &scan_time, const std::string &days, std::string &msg) {
    if (upd_on && !valid_hhmm(upd_time)) { msg = "Update time must be HH:MM (24 h)."; return false; }
    if (scan_on && !valid_hhmm(scan_time)) { msg = "Scan time must be HH:MM (24 h)."; return false; }
    if (scan_on && days.find('1') == std::string::npos) { msg = "Select at least one day for the scheduled scan."; return false; }
    std::string exe = exe_path(); if (exe.empty()) { msg = "Cannot determine the program path."; return false; }
#ifdef _WIN32
    static const char *dn[] = {"MON", "TUE", "WED", "THU", "FRI", "SAT", "SUN"}; std::string out;
    if (exe.size() > 220) { msg = "The program path is too long for Task Scheduler (261 characters including arguments). Move ClamGUI to a shorter folder."; return false; }   // v4 FIX: checked before the old tasks are deleted
    auto del = [&](const char *name) { run_capture({"schtasks", "/Delete", "/TN", name, "/F"}, out); };
    del("ClamGUI Update"); del("ClamGUI Scan");
    if (upd_on) { if (run_capture({"schtasks", "/Create", "/F", "/TN", "ClamGUI Update", "/TR", "\"" + exe + "\" --scheduled-update", "/SC", "DAILY", "/ST", upd_time}, out) != 0) { msg = "schtasks failed:\n" + out; return false; } }
    if (scan_on) {
        std::string d; for (int i = 0; i < 7 && i < (int)days.size(); i++) if (days[i] == '1') { if (!d.empty()) d += ","; d += dn[i]; }
        if (run_capture({"schtasks", "/Create", "/F", "/TN", "ClamGUI Scan", "/TR", "\"" + exe + "\" --scheduled-scan", "/SC", "WEEKLY", "/D", d, "/ST", scan_time}, out) != 0) { msg = "schtasks failed:\n" + out; return false; }
    }
    msg = std::string("Scheduled tasks updated (") + (upd_on ? "update on" : "update off") + ", " + (scan_on ? "scan on" : "scan off") + ").";
    return true;
#else
    std::string cur, cleaned; int rc = run_capture({"crontab", "-l"}, cur);
    if (rc < 0) { msg = "crontab is not available on this system."; return false; }
    // v4 FIX (data loss): ANY failure of "crontab -l" was treated as "empty", and the user's whole crontab was then replaced by ours.
    if (rc != 0 && cur.find("no crontab for") == std::string::npos && !(cur.find("can't open") != std::string::npos && cur.find("No such file") != std::string::npos)) {
        msg = "Could not read your current crontab, so nothing was changed:\n" + sane(cur, 300); return false; }
    bool skip = false;
    if (rc == 0) { auto lines = split(cur, '\n'); if (!lines.empty() && lines.back().empty()) lines.pop_back();
        for (auto &l : lines) { if (l == CRON_BEGIN) { skip = true; continue; } if (l == CRON_END) { skip = false; continue; } if (!skip) cleaned += l + "\n"; } }
    // v4 FIX (data loss): a BEGIN marker without END silently dropped every line after it.
    if (skip) { msg = std::string("Your crontab has \"") + CRON_BEGIN + "\" without \"" + CRON_END + "\". Fix it with crontab -e; nothing was changed."; return false; }
    std::string qexe; for (char c : sq(exe)) { if (c == '%') qexe += '\\'; qexe += c; }        // v4 FIX: cron turns a bare % into a newline
    std::string blk;
    if (upd_on) blk += std::to_string(atoi(upd_time.c_str() + 3)) + " " + std::to_string(atoi(upd_time.c_str())) + " * * * " + qexe + " --scheduled-update >/dev/null 2>&1\n";
    if (scan_on) { std::string d; for (int i = 0; i < 7 && i < (int)days.size(); i++) if (days[i] == '1') { if (!d.empty()) d += ","; d += std::to_string(i + 1 == 7 ? 0 : i + 1); }
        blk += std::to_string(atoi(scan_time.c_str() + 3)) + " " + std::to_string(atoi(scan_time.c_str())) + " * * " + d + " " + qexe + " --scheduled-scan >/dev/null 2>&1\n"; }
    if (!blk.empty()) cleaned += std::string(CRON_BEGIN) + "\n" + blk + CRON_END + "\n";
    make_private_dir(config_dir()); std::string tmp = config_dir() + "/crontab.tmp";
    if (!write_file_atomic(tmp, cleaned)) { msg = "cannot write temporary crontab"; return false; }
    std::string out; rc = run_capture({"crontab", tmp}, out); std::error_code ec; fs::remove(P(tmp), ec);
    if (rc != 0) { msg = "crontab failed:\n" + out; return false; }
    msg = std::string("Crontab updated (") + (upd_on ? "update on" : "update off") + ", " + (scan_on ? "scan on" : "scan off") + ").";
    return true;
#endif
}
static std::string sched_status() {
    std::string out;
#ifdef _WIN32
    std::string r;
    for (const char *n : {"ClamGUI Update", "ClamGUI Scan"}) { run_capture({"schtasks", "/Query", "/TN", n, "/FO", "LIST"}, out); r += std::string(n) + ": " + (out.find("Next Run Time") != std::string::npos ? "installed\n" : "not installed\n"); }
    return r;
#else
    if (run_capture({"crontab", "-l"}, out) != 0) return "No crontab entries (or crontab unavailable).";
    std::string r; bool in = false; for (auto &l : split(out, '\n')) { if (l == CRON_BEGIN) { in = true; continue; } if (l == CRON_END) in = false; else if (in) r += l + "\n"; }
    return r.empty() ? "No ClamGUI schedule installed." : r;
#endif
}

// ============================================================================================ headless modes
#ifdef _WIN32
static void attach_console() { if (AttachConsole(ATTACH_PARENT_PROCESS)) { freopen("CONOUT$", "w", stdout); freopen("CONOUT$", "w", stderr); } }
#else
static void attach_console() {}
#endif

// v2: optional file list (risk-ordered), reason (used for notifications / reports), report upload + desktop alert after the scan
static int cli_scan(const std::vector<std::string> &targets, bool quiet, const std::string &listfile = "", size_t nlist = 0, const std::string &reason = "") {
    ScanSession s; s.listfile = listfile; s.nlist = nlist; s.reason = reason;
    s.sink = [&](int k, const std::string &t) { if ((quiet && k == 0) || k == 1) return; if (k == 4) { const Threat &h = s.threats[(size_t)atol(t.c_str())]; printf("FOUND: %s: %s [%s]\n", sane(h.path).c_str(), h.name.c_str(), h.action.c_str()); } else printf("%s\n", t.c_str()); fflush(stdout); };
    std::string err; if (!s.begin(targets, err)) { fprintf(stderr, "error: %s\n", err.c_str()); return 2; }
    Msg m; while (!s.finished) { s.proc->pop(m, true); if (m.type == 1) { if (s.on_exit(m.code)) break; continue; } s.handle(m.s); }
    printf("Scanned %ld files, %ld infected, %ld errors (report: %s)\n", s.scanned, s.infected, s.errors, s.repPath.c_str());
    if (s.allowed) printf("%ld detection(s) are on the allow list\n", s.allowed);
    std::string note = post_scan(s, true); if (!note.empty()) printf("%s\n", note.c_str());
    prune_reports();
    if (s.open_threats() > 0 || (s.code == 1 && !s.infected)) return 1;
    return (s.code == 0 || (s.code == 1 && s.allowed)) && !s.errors ? 0 : 2;          // v5: only-allowed detections count as clean
}
static int cli_scan_recent(const std::string &dir, int days) {
    auto files = recent_files(dir, days); if (g_nl_skipped > 0) fprintf(stderr, "warning: %d file(s) with a newline in the name could not be listed and were NOT scanned\n", g_nl_skipped.load());   // v3
    if (files.empty()) { printf("No files changed in the last %d day(s) under %s\n", days, dir.c_str()); return 0; }
    std::string lf = write_listfile(files); if (lf.empty()) { fprintf(stderr, "error: cannot write the file list\n"); return 2; }
    printf("Scanning %zu recent file(s) under %s, riskiest first\n", files.size(), dir.c_str());
    return cli_scan({}, false, lf, files.size(), "recent files");
}
static int cli_lookup(const std::string &sha) {
    CurlReq r; std::string err; if (!intel_build(sha, r, err)) { fprintf(stderr, "error: %s\n", err.c_str()); return 2; }
    int http = 0; std::string body; if (!curl_sync(r, http, body, err)) { fprintf(stderr, "error: %s\n", err.c_str()); return 2; }
    printf("%s\n", intel_summary(g_cfg.geti("intel_provider", 0), http, body).c_str()); return 0;
}
static int cli_update() {
    std::string err; auto a = update_args(err); if (a.empty()) { fprintf(stderr, "error: %s\n", err.c_str()); return 2; }
    Proc p; if (!p.start(a, err)) { fprintf(stderr, "error: %s\n", err.c_str()); return 2; }
    make_private_dir(reports_dir()); std::string rp = reports_dir() + "/update-" + tstamp("%Y%m%d-%H%M%S", time(nullptr)) + ".log", body; Msg m; int code;
    for (;;) { p.pop(m, true); if (m.type == 1) { code = m.code; break; } std::string l = sane(m.s); printf("%s\n", l.c_str()); body += l + "\n"; if (body.size() > (4u << 20)) body.resize(4u << 20); }
    write_file_atomic(rp.substr(0, rp.size() - 4) + (code == 0 ? "-clean" : "-error") + ".log", "ClamGUI v" CLAMGUI_VERSION " update report\n\n" + body + "\nExit code " + std::to_string(code) + "\n");
    return code == 0 ? 0 : 2;
}
static int cli_quarantine(const std::string &op, const std::string &id, const std::string &to = "", bool force = false) {
    std::string err, out;
    if (op == "list") { for (auto &q : q_list()) printf("%s\t%s\t%s\t%s\t%s\t%s\n", q.id.c_str(), tstamp("%Y-%m-%d %H:%M:%S", q.when).c_str(), q.threat.c_str(), q.path.c_str(), human(q.size).c_str(), q.sha.c_str()); return 0; }
    if (op == "restore") { if (!q_restore(id, out, err, to, force)) { fprintf(stderr, "error: %s\n", err.c_str()); return 2; } printf("%s to %s\n", to.empty() ? "restored" : "analysis copy written", out.c_str()); return 0; }
    if (op == "export") { if (!q_export(id, out)) { fprintf(stderr, "error: %s\n", out.c_str()); return 2; } printf("%s\n", out.c_str()); return 0; }
    if (op == "verify") { bool ok = q_verify_export(id, out); printf("%s\n", out.c_str()); return ok ? 0 : 2; }
    if (!q_delete(id, err)) { fprintf(stderr, "error: %s\n", err.c_str()); return 2; } printf("deleted\n"); return 0;
}
// v5: allow list, audit log, canaries, rule packs, explain
static int cli_v5(const std::string &mode, const std::string &arg, const std::string &extra, const std::string &sig, const std::string &threat, int days) {
    if (mode == "--explain") { std::printf("%s", explain_file(arg, threat).c_str()); unsigned long long sz; return is_plain_file(arg, sz) ? 0 : 2; }
    if (mode == "--allow") { if (!allow_edit(arg, true, days, extra)) { fprintf(stderr, "error: need a 64-digit SHA-256 and a writable data folder\n"); return 2; } printf("allowed\n"); return 0; }
    if (mode == "--unallow") { if (!allow_edit(arg, false, 0, "")) { fprintf(stderr, "error: not on the allow list\n"); return 2; } printf("removed\n"); return 0; }
    if (mode == "--allow-list") { for (auto &a : allow_load()) printf("%s\t%s\t%s\n", a.sha.c_str(), a.expires ? tstamp("%Y-%m-%d", a.expires).c_str() : "never", sane(a.note).c_str()); return 0; }
    if (mode == "--audit-verify") { std::string m; bool ok = audit_verify(m, arg); printf("%s\n", m.c_str()); return ok ? 0 : 2; }
    if (mode == "--audit-head") { std::string m, h; bool ok = audit_verify(m, "", nullptr, &h); if (!ok) { fprintf(stderr, "%s\n", m.c_str()); return 2; } printf("%s\n", h.c_str()); return 0; }
    if (mode == "--canary-plant") { std::string o; if (!canary_plant(arg, o)) { fprintf(stderr, "error: %s\n", o.c_str()); return 2; } printf("%s\n", o.c_str()); return 0; }
    if (mode == "--canary-check") { int bad = 0; auto v = canary_check(); for (auto &c : v) { printf("%s\t%s\n", c.state.empty() ? "intact" : c.state.c_str(), sane(c.path).c_str()); if (!c.state.empty()) bad++; } printf("%zu canary file(s), %d broken\n", v.size(), bad); return bad ? 1 : 0; }
    if (mode == "--canary-remove") { size_t d, k; canary_remove(d, k); printf("%zu removed, %zu changed file(s) left in place\n", d, k); return 0; }
    if (mode == "--rules-install") { std::string m; bool ok = rules_install(arg, sig, m); fprintf(ok ? stdout : stderr, "%s\n", m.c_str()); return ok ? 0 : 2; }
    if (mode == "--rules-list") { for (auto &n : rules_list()) printf("%s\n", n.c_str()); return 0; }
    if (!rules_remove(arg)) { fprintf(stderr, "error: no such rule pack\n"); return 2; } printf("removed\n"); return 0;
}
static void usage() {
    printf("ClamGUI v" CLAMGUI_VERSION " - graphical front-end for ClamAV\n\nUsage: clamgui [options] [PATH ...]\n"
           "  PATH ...               open the GUI and scan these files/folders\n"
           "  --scan PATH ...        headless scan (exit 0 clean, 1 infected, 2 error)\n"
           "  --scheduled-scan       headless scan of the folder set on the Schedule tab\n"
           "  --scheduled-update     headless signature update\n"
           "  --install-schedule | --remove-schedule   apply / remove the schedule stored in the settings\n"
           "  --scan-recent [DIR] [--days N]   scan files changed in the last N days (default 14) under DIR (default: Downloads), riskiest first\n"
           "  --quarantine-list | --restore ID [--to DIR] [--force] | --delete ID\n"
           "      --restore ID --to DIR writes a read-only analysis copy (name.infected) and keeps the item in the vault\n"
           "  --export-evidence FILE | --verify-export FILE   signed (Ed25519 via openssl, else HMAC) manifest of the quarantine vault\n"
           "  --lookup SHA256        hash-only lookup (MalwareBazaar / VirusTotal; configure on the Advanced tab)\n"
           "  --sha256 FILE...       print SHA-256 hashes;  --policy-sign FILE  append an hmac= line (key in CLAMGUI_POLICY_KEY)\n"
           "  --service              run clamd + clamrt in the background without the GUI (systemd / Windows service)\n"
           "  --print-systemd-unit   (Linux) print a hardened systemd unit for --service\n"
           "  --install-service | --remove-service   (Windows) register / remove the background service (asks for administrator rights)\n"
           "  --install-filemanager | --remove-filemanager   (Linux) add / remove Nautilus, Dolphin, Thunar menu entries\n"
           "  --explain FILE [--threat NAME]   describe a file and what a detection name means (read-only)\n"
           "  --allow SHA256 [--days N] [--note TEXT] | --unallow SHA256 | --allow-list    false-positive allow list\n"
           "  --audit-verify [HEAD] | --audit-head     check the tamper-evident audit log / print its head to keep elsewhere\n"
           "  --canary-plant DIR | --canary-check | --canary-remove    ransomware tripwire files (check: exit 1 if broken)\n"
           "  --rules-install FILE.yar [--sig FILE] | --rules-list | --rules-remove NAME   signed YARA rule packs\n"
           "  --home DIR             store config and data under DIR (portable mode)\n"
           "  --version | --help\nEnvironment: CLAMGUI_HOME=DIR stores config and data under DIR\n");
}

// ============================================================================================ v2 NEW: real-time arguments, supervisor / service, file-manager menus, watchers
// clamd's stdout is a pipe, so its "ready" line can be delayed by buffering: also ask the daemon itself (clamdscan --ping, exit 0 on PONG).
static bool clamd_ping() {
    std::string c = g_cfg.get("clamdscan"); if (c.empty() || !is_exec_file(c)) return false;
    std::string out; return run_capture({c, "--config-file=" + daemon_conf(), "--ping", "1:1"}, out) == 0;
}
static bool clamd_ready_line(const std::string &l) { return l.find("Self checking every") != std::string::npos || l.find("Listening daemon") != std::string::npos || l.find("Bound to") != std::string::npos; }
// clamrt command line from the settings (shared by the GUI Real-time tab and the background service)
static std::vector<std::string> build_clamrt_args(std::string &err) {
    std::string rt = g_cfg.get("clamrt"); if (rt.empty() || !is_exec_file(rt)) { err = "clamrt was not found - set its path on the Settings tab."; return {}; }
    std::vector<std::string> a = {rt};
    for (auto &l : split(g_cfg.get("rt_paths"), '\n')) { std::string t = trim(l); if (!t.empty()) { a.push_back("--path"); a.push_back(t); } }
    if (a.size() == 1) { err = "No folders to watch - add at least one."; return {}; }
#ifdef _WIN32
    a.push_back("--clamd-host"); a.push_back("127.0.0.1"); a.push_back("--clamd-port"); a.push_back("3310");
#else
    a.push_back("--clamd-socket"); a.push_back(daemon_sock());
#endif
    if (g_cfg.geti("rt_action", 0) == 1) { std::string qd = data_dir() + "/rt-quarantine"; make_private_dir(qd); a.push_back("--action"); a.push_back("quarantine"); a.push_back("--quarantine-dir"); a.push_back(qd); }
    else { a.push_back("--action"); a.push_back("report"); }
    if (g_cfg.geti("rt_blockexec", 0)) a.push_back("--block-exec");
    return a;
}

// ---- supervisor: keeps clamd + clamrt running (restart with back-off).  Used by `--service` (systemd unit or Windows service).
static std::atomic<bool> g_svc_stop(false);
static void svc_log(const std::string &s) {
    std::string line = tstamp("%Y-%m-%d %H:%M:%S", time(nullptr)) + " " + sane(s) + "\n"; fputs(line.c_str(), stdout); fflush(stdout);
    make_private_dir(data_dir()); std::string lf = data_dir() + "/service.log"; std::error_code ec;
    if (fs::exists(P(lf), ec) && fs::file_size(P(lf), ec) > (5u << 20)) fs::rename(P(lf), P(lf + ".1"), ec);       // simple rotation
#ifdef _WIN32
    FILE *f = _wfopen(u2w(lf).c_str(), L"ab");
#else
    FILE *f = fopen(lf.c_str(), "ab");
#endif
    if (f) { fputs(line.c_str(), f); fclose(f); }
}
static bool svc_sleep(int ms) { for (int i = 0; i < ms / 50 && !g_svc_stop; i++) std::this_thread::sleep_for(std::chrono::milliseconds(50)); return !g_svc_stop; }
static int run_supervisor() {
    int backoff = 1; svc_log("ClamGUI v" CLAMGUI_VERSION " supervisor starting");
    std::set<std::string> canary_seen; time_t canary_at = 0;                // v5
    while (!g_svc_stop) {
        std::string err; std::string cd = g_cfg.get("clamd");
        if (cd.empty() || !is_exec_file(cd)) { svc_log("clamd not found - set it in the settings"); if (!svc_sleep(30000)) break; continue; }
        if (!has_any_db(db_dir())) { svc_log("no virus database in " + db_dir() + " - waiting"); if (!svc_sleep(30000)) break; continue; }
        auto ra = build_clamrt_args(err); if (ra.empty()) { svc_log(err); if (!svc_sleep(30000)) break; continue; }
        if (!write_daemon_conf(err)) { svc_log(err); if (!svc_sleep(30000)) break; continue; }
        Proc clamd, rt; time_t started = time(nullptr); bool ready = false, rt_on = false;
        if (!clamd.start({cd, "--config-file=" + daemon_conf()}, err)) { svc_log(err); if (!svc_sleep(backoff * 1000)) break; backoff = std::min(backoff * 2, 60); continue; }
        svc_log("clamd started, loading signatures");
        bool dead = false; Msg m; bool ready_now = false; time_t last_ping = 0;
        while (!g_svc_stop && !dead) {
            bool any = false;
            while (clamd.pop(m, false)) { any = true; if (m.type == 1) { svc_log("clamd exited (code " + std::to_string(m.code) + ")"); dead = true; break; } if (!ready && clamd_ready_line(m.s)) ready_now = true; }
            if (!ready && !dead && !ready_now && time(nullptr) != last_ping) { last_ping = time(nullptr); if (clamd_ping()) ready_now = true; }
            if (ready_now && !ready && !dead) { ready = true; svc_log("clamd ready"); if (!rt.start(ra, err)) { svc_log("clamrt: " + err); dead = true; } else { rt_on = true; svc_log("clamrt started"); } }
            if (time(nullptr) - canary_at >= 3) { canary_at = time(nullptr); for (auto &c : canary_new_alerts(canary_seen)) { svc_log("CANARY " + c.state + ": " + c.path); notify("ClamGUI: canary file " + c.state, sane(c.path)); } }
            while (!dead && rt_on && rt.pop(m, false)) { any = true; if (m.type == 1) { svc_log("clamrt exited (code " + std::to_string(m.code) + ")"); dead = true; break; } svc_log("clamrt: " + m.s); }
            if (!ready && time(nullptr) - started > 600) { svc_log("clamd did not become ready in 10 minutes"); dead = true; }
            if (!any) std::this_thread::sleep_for(std::chrono::milliseconds(50));
        }
        clamd.kill(); if (rt_on) rt.kill();
        for (int i = 0; i < 100; i++) { Msg x; bool c = false; while (clamd.pop(x, false)) if (x.type == 1) c = true; bool r = !rt_on; while (rt_on && rt.pop(x, false)) if (x.type == 1) r = true; if (c && r) break; std::this_thread::sleep_for(std::chrono::milliseconds(50)); }
        if (g_svc_stop) break;
        if (time(nullptr) - started > 60) backoff = 1;
        svc_log("restarting in " + std::to_string(backoff) + " s"); if (!svc_sleep(backoff * 1000)) break; backoff = std::min(backoff * 2, 60);
    }
    svc_log("supervisor stopped"); return 0;
}
[[maybe_unused]] static void print_systemd_unit() {
    std::string exe = exe_path();
    if (!starts_with(exe, "/usr/") && !starts_with(exe, "/opt/")) exe = "/usr/local/sbin/clamgui";
    std::string qx; for (char c : exe) { if (c == '%') qx += '%'; if (c == '"' || c == '\\') qx += '\\'; qx += c; }
    if (exe.find_first_of(" \t'\"\\") != std::string::npos) qx = "\"" + qx + "\"";          // v4 FIX: a path with spaces broke ExecStart
    printf("# /etc/systemd/system/clamgui.service   (generated by ClamGUI v" CLAMGUI_VERSION ")\n"
           "# Install:  sudo install -m 0755 clamgui_v" CLAMGUI_VERSION "_linux_x86_64 /usr/local/sbin/clamgui\n"
           "#           sudo mkdir -p /var/lib/clamgui/config && sudo cp ~/.config/clamgui/clamgui.conf /var/lib/clamgui/config/\n"
           "#           sudo systemctl daemon-reload && sudo systemctl enable --now clamgui\n"
           "[Unit]\nDescription=ClamGUI real-time protection (clamd + clamrt)\nAfter=network.target\n\n"
           "[Service]\nExecStart=%s --home /var/lib/clamgui --service\nRestart=always\nRestartSec=2\nOOMScoreAdjust=-900\n"
           "NoNewPrivileges=yes\nProtectSystem=full\nProtectKernelModules=yes\nProtectKernelTunables=yes\nProtectControlGroups=yes\nLockPersonality=yes\nPrivateTmp=yes\n\n"
           "[Install]\nWantedBy=multi-user.target\n", qx.c_str());
}

#ifdef _WIN32
static SERVICE_STATUS_HANDLE g_ssh = nullptr;
static void svc_report(DWORD state, DWORD wait = 0) { SERVICE_STATUS st{}; st.dwServiceType = SERVICE_WIN32_OWN_PROCESS; st.dwCurrentState = state; st.dwControlsAccepted = state == SERVICE_START_PENDING ? 0 : (SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN); st.dwWaitHint = wait; if (g_ssh) SetServiceStatus(g_ssh, &st); }
static DWORD WINAPI svc_ctrl(DWORD c, DWORD, LPVOID, LPVOID) { if (c == SERVICE_CONTROL_STOP || c == SERVICE_CONTROL_SHUTDOWN) { svc_report(SERVICE_STOP_PENDING, 15000); g_svc_stop = true; return NO_ERROR; } return c == SERVICE_CONTROL_INTERROGATE ? NO_ERROR : ERROR_CALL_NOT_IMPLEMENTED; }
static void WINAPI svc_main(DWORD, LPWSTR *) { g_ssh = RegisterServiceCtrlHandlerExW(L"ClamGUI", svc_ctrl, nullptr); svc_report(SERVICE_START_PENDING, 5000); svc_report(SERVICE_RUNNING); run_supervisor(); svc_report(SERVICE_STOPPED); }
static int run_service_dispatcher() { SERVICE_TABLE_ENTRYW t[] = {{(LPWSTR)L"ClamGUI", svc_main}, {nullptr, nullptr}}; return StartServiceCtrlDispatcherW(t) ? 0 : 2; }
static bool is_admin() { BOOL a = FALSE; PSID g = nullptr; SID_IDENTIFIER_AUTHORITY nt = SECURITY_NT_AUTHORITY; if (AllocateAndInitializeSid(&nt, 2, SECURITY_BUILTIN_DOMAIN_RID, DOMAIN_ALIAS_RID_ADMINS, 0, 0, 0, 0, 0, 0, &g)) { CheckTokenMembership(nullptr, g, &a); FreeSid(g); } return a != FALSE; }
// Elevated installer: runs only with administrator rights.  Creates a machine-wide home under ProgramData (config not writable by normal
// users), copies the current settings + virus database, registers an auto-start service with restart-on-failure and starts it.
// v4 FIX (privilege escalation): the service runs as SYSTEM, so every program it starts and every folder it reads must be writable
// only by administrators.  Previously any path from the user's settings was accepted, and a ProgramData\clamgui folder pre-created
// by a standard user stayed owned (and therefore re-permissionable) by that user.
static bool admin_only_location(const std::string &p) {
    auto low = [](std::string x) { for (char &c : x) c = c == '/' ? '\\' : (char)tolower((unsigned char)c); return x; };
    std::string q = low(p); if (q.find("\\..\\") != std::string::npos) return false;
    for (const char *v : {"ProgramFiles", "ProgramFiles(x86)", "ProgramW6432", "SystemRoot"}) { std::string r = low(env(v)); if (!r.empty() && starts_with(q, (r + "\\").c_str())) return true; }
    return false;
}
static bool is_reparse(const std::string &p) { DWORD a = GetFileAttributesW(u2w(p).c_str()); return a != INVALID_FILE_ATTRIBUTES && (a & FILE_ATTRIBUTE_REPARSE_POINT); }
static bool service_install_now(std::string &msg) {
    for (const std::string &x : {exe_path(), g_cfg.get("clamd"), g_cfg.get("clamrt")})
        if (x.empty() || !admin_only_location(x)) { msg = "For safety the background service only runs programs installed under Program Files.\nNot accepted: " + (x.empty() ? std::string("(clamd or clamrt is not configured)") : x); return false; }
    std::string home = env("ProgramData"); if (home.empty()) home = "C:\\ProgramData"; home += "\\clamgui"; std::error_code ec;
    fs::create_directories(P(home + "\\config"), ec); fs::create_directories(P(home + "\\data\\db"), ec);
    for (const std::string &d : {home, home + "\\config", home + "\\data", home + "\\data\\db"}) if (is_reparse(d)) { msg = "Refusing to use " + d + ": it is a junction or link."; return false; }
    std::string out;                                              // v4: take ownership, then SYSTEM + Administrators only; abort if either fails
    if (run_capture({"icacls", home, "/setowner", "*S-1-5-32-544", "/T", "/C", "/L"}, out) != 0 ||
        run_capture({"icacls", home, "/inheritance:r", "/grant:r", "*S-1-5-18:(OI)(CI)F", "*S-1-5-32-544:(OI)(CI)F"}, out) != 0 ||
        run_capture({"icacls", home + "\\*", "/reset", "/T", "/C", "/L"}, out) != 0) { msg = "Could not secure " + home + ":\n" + sane(out, 300); return false; }
    Config c = g_cfg; for (auto &m : c.managed) if (c.shadow.count(m)) c.kv[m] = c.shadow[m];
    c.kv["db_dir"] = home + "\\data\\db"; c.kv["quarantine_dir"] = home + "\\data\\quarantine";
    std::string old_db = g_cfg.get("db_dir"); for (fs::directory_iterator it(P(old_db), ec), end; !ec && it != end; it.increment(ec)) { std::string e = u8(it->path().extension()); if (e == ".cvd" || e == ".cld" || e == ".cud") fs::copy_file(it->path(), P(home + "\\data\\db") / it->path().filename(), fs::copy_options::overwrite_existing, ec); }
    std::string o = "# ClamGUI service settings\n"; for (auto &p : c.kv) o += p.first + "=" + esc(p.second) + "\n";
    if (!write_file_atomic(home + "\\config\\clamgui.conf", o)) { msg = "cannot write the service settings"; return false; }
    SC_HANDLE m = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_ALL_ACCESS); if (!m) { msg = "cannot open the service manager (run as administrator)"; return false; }
    std::wstring cmd = L"\"" + u2w(exe_path()) + L"\" --home \"" + u2w(home) + L"\" --service";
    SC_HANDLE sv = OpenServiceW(m, L"ClamGUI", SERVICE_ALL_ACCESS);
    if (!sv) sv = CreateServiceW(m, L"ClamGUI", L"ClamGUI Real-time Protection", SERVICE_ALL_ACCESS, SERVICE_WIN32_OWN_PROCESS, SERVICE_AUTO_START, SERVICE_ERROR_NORMAL, cmd.c_str(), nullptr, nullptr, nullptr, nullptr, nullptr);
    else ChangeServiceConfigW(sv, SERVICE_NO_CHANGE, SERVICE_AUTO_START, SERVICE_NO_CHANGE, cmd.c_str(), nullptr, nullptr, nullptr, nullptr, nullptr, nullptr);
    if (!sv) { msg = "CreateService failed (error " + std::to_string(GetLastError()) + ")"; CloseServiceHandle(m); return false; }
    SC_ACTION acts[3] = {{SC_ACTION_RESTART, 5000}, {SC_ACTION_RESTART, 15000}, {SC_ACTION_RESTART, 60000}}; SERVICE_FAILURE_ACTIONSW fa{}; fa.dwResetPeriod = 86400; fa.cActions = 3; fa.lpsaActions = acts; ChangeServiceConfig2W(sv, SERVICE_CONFIG_FAILURE_ACTIONS, &fa);
    StartServiceW(sv, 0, nullptr); CloseServiceHandle(sv); CloseServiceHandle(m);
    msg = "Service \"ClamGUI Real-time Protection\" installed and started.\nSettings and database were copied to " + home + ".\nRe-run Install after changing settings or updating the database."; return true;
}
static bool service_remove_now(std::string &msg) {
    SC_HANDLE m = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_ALL_ACCESS); if (!m) { msg = "cannot open the service manager (run as administrator)"; return false; }
    SC_HANDLE sv = OpenServiceW(m, L"ClamGUI", SERVICE_ALL_ACCESS); if (!sv) { CloseServiceHandle(m); msg = "service is not installed"; return false; }
    SERVICE_STATUS st; ControlService(sv, SERVICE_CONTROL_STOP, &st); Sleep(1500); bool ok = DeleteService(sv) != 0; CloseServiceHandle(sv); CloseServiceHandle(m); msg = ok ? "Service removed." : "DeleteService failed"; return ok;
}
// Non-elevated caller: relaunch ourselves with "runas" (UAC prompt) and wait.
static bool service_elevated(const wchar_t *flag, std::string &msg) {
    SHELLEXECUTEINFOW sei{}; sei.cbSize = sizeof sei; sei.fMask = SEE_MASK_NOCLOSEPROCESS; sei.lpVerb = L"runas"; std::wstring exe = u2w(exe_path()); sei.lpFile = exe.c_str(); sei.lpParameters = flag; sei.nShow = SW_HIDE;
    if (!ShellExecuteExW(&sei)) { msg = "elevation was cancelled or failed"; return false; }
    WaitForSingleObject(sei.hProcess, 120000); DWORD ec = 1; GetExitCodeProcess(sei.hProcess, &ec); CloseHandle(sei.hProcess); msg = ec == 0 ? "done" : "the elevated helper reported an error"; return ec == 0;
}
#endif

// ---- Linux file-manager integration (Nautilus script, Dolphin service menu, Thunar custom action, application launcher)
#ifndef _WIN32
static std::string xdg_data() { std::string x = env("XDG_DATA_HOME"); return x.empty() ? home_dir() + "/.local/share" : x; }
static std::string xdg_conf() { std::string x = env("XDG_CONFIG_HOME"); return x.empty() ? home_dir() + "/.config" : x; }
static std::string desktop_exec(const std::string &exe) {      // Exec= value: double-quote, escape specials, then double every backslash (string layer)
    std::string q = "\""; for (char c : exe) { if (c == '"' || c == '\\' || c == '$' || c == '`') q += '\\'; if (c == '%') q += '%'; q += c; }
    q += "\""; std::string o; for (char c : q) { o += c; if (c == '\\') o += '\\'; } return o;
}
static std::string xml_esc(const std::string &s) { std::string o; for (char c : s) { if (c == '&') o += "&amp;"; else if (c == '<') o += "&lt;"; else if (c == '>') o += "&gt;"; else if (c == '\'') o += "&apos;"; else o += c; } return o; }
static bool fm_write(const std::string &path, const std::string &data, bool exec) {
    std::error_code ec; fs::create_directories(P(path).parent_path(), ec);
    std::string tmp = path + ".tmp"; FILE *f = fopen(tmp.c_str(), "wb"); if (!f) return false; bool ok = fwrite(data.data(), 1, data.size(), f) == data.size(); ok = fclose(f) == 0 && ok;
    if (!ok) return false;
    chmod(tmp.c_str(), exec ? 0755 : 0644); fs::rename(P(tmp), P(path), ec); return !ec;
}
static const char *THUNAR_MARK = "clamgui-scan-1";
static bool fm_install(std::string &msg) {
    std::string exe = exe_path(); if (exe.empty()) { msg = "cannot determine the program path"; return false; }
    bool ok = true; std::string d = xdg_data();
    ok &= fm_write(d + "/nautilus/scripts/Scan with ClamGUI", "#!/bin/sh\n# ClamGUI v" CLAMGUI_VERSION " file-manager script\nIFS='\n'\nset -f\n[ -n \"$NAUTILUS_SCRIPT_SELECTED_FILE_PATHS\" ] || exit 0\nexec " + sq(exe) + " $NAUTILUS_SCRIPT_SELECTED_FILE_PATHS\n", true);
    ok &= fm_write(d + "/kio/servicemenus/clamgui-scan.desktop", "[Desktop Entry]\nType=Service\nMimeType=all/all;inode/directory;\nActions=clamguiscan;\nX-KDE-Priority=TopLevel\nX-KDE-ServiceTypes=KonqPopupMenu/Plugin\n\n[Desktop Action clamguiscan]\nName=Scan with ClamGUI\nIcon=security-high\nExec=" + desktop_exec(exe) + " %F\n", true);
    ok &= fm_write(d + "/applications/clamgui.desktop", "[Desktop Entry]\nType=Application\nName=ClamGUI\nComment=ClamAV front-end\nExec=" + desktop_exec(exe) + " %F\nIcon=security-high\nTerminal=false\nCategories=System;Security;\nMimeType=inode/directory;application/octet-stream;\n", false);
    std::string uca = xdg_conf() + "/Thunar/uca.xml", t; read_file(uca, t, 4u << 20);
    if (t.find(THUNAR_MARK) == std::string::npos) {
        if (t.empty()) t = "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<actions>\n</actions>\n";
        size_t e = t.rfind("</actions>");
        if (e == std::string::npos) { msg = "Thunar's uca.xml has an unexpected format; left untouched. "; }
        else { t.insert(e, std::string("<action>\n\t<icon>security-high</icon>\n\t<name>Scan with ClamGUI</name>\n\t<unique-id>") + THUNAR_MARK + "</unique-id>\n\t<command>" + xml_esc(sq(exe)) + " %F</command>\n\t<description>Scan the selected files with ClamGUI</description>\n\t<patterns>*</patterns>\n\t<directories/>\n\t<audio-files/>\n\t<image-files/>\n\t<other-files/>\n\t<text-files/>\n\t<video-files/>\n</action>\n"); ok &= fm_write(uca, t, false); }
    }
    msg += ok ? "Added: Nautilus script, Dolphin service menu, Thunar custom action and an application launcher.\n(Restart the file manager to see them.)" : "Some entries could not be written.";
    return ok;
}
static bool fm_remove(std::string &msg) {
    std::string d = xdg_data(); std::error_code ec;
    for (const char *f : {"/nautilus/scripts/Scan with ClamGUI", "/kio/servicemenus/clamgui-scan.desktop", "/applications/clamgui.desktop"}) fs::remove(P(d + f), ec);
    std::string uca = xdg_conf() + "/Thunar/uca.xml", t; if (read_file(uca, t, 4u << 20)) {
        size_t m = t.find(THUNAR_MARK);
        if (m != std::string::npos) { size_t a = t.rfind("<action>", m), b = t.find("</action>", m); if (a != std::string::npos && b != std::string::npos) { b += 9; if (b < t.size() && t[b] == '\n') b++; t.erase(a, b - a); fm_write(uca, t, false); } }
    }
    msg = "File-manager entries removed."; return true;
}
#endif

// ---- watchers (polled from the GUI loop): removable drives and the Downloads folder
static std::vector<std::string> removable_mounts() {
    std::vector<std::string> v;
#ifdef _WIN32
    DWORD m = GetLogicalDrives(); for (int i = 0; i < 26; i++) if (m & (1u << i)) { wchar_t r[4] = {(wchar_t)(L'A' + i), L':', L'\\', 0}; if (GetDriveTypeW(r) == DRIVE_REMOVABLE) v.push_back(w2u(r)); }
#else
    std::string mf = env("CLAMGUI_MOUNTS"), t; bool any = !mf.empty(); if (mf.empty()) mf = "/proc/mounts";     // CLAMGUI_MOUNTS lets tests fake the mount table
    if (!read_file(mf, t, 1u << 20)) return v;
    for (auto &l : split(t, '\n')) {
        auto f = split(l, ' '); if (f.size() < 3) continue; std::string mp;
        for (size_t i = 0; i < f[1].size(); i++) { if (f[1][i] == '\\' && i + 3 < f[1].size() + 0 && isdigit((unsigned char)f[1][i + 1])) { mp += (char)strtol(f[1].substr(i + 1, 3).c_str(), nullptr, 8); i += 3; } else mp += f[1][i]; }   // \040 = space
        static const char *fsx[] = {"tmpfs", "proc", "sysfs", "devtmpfs", "devpts", "cgroup", "cgroup2", "overlay", "squashfs", "autofs"}; bool skip = false; for (auto x : fsx) if (f[2] == x) skip = true;
        if (skip) continue;
        if (any || starts_with(mp, "/media/") || starts_with(mp, "/run/media/")) v.push_back(mp);
    }
#endif
    return v;
}
struct DlState { unsigned long long size = 0; time_t mtime = 0; int stable = 0; bool scanned = false; };
// Files that appeared in the watched folder and stopped changing between two polls (a finished download).  Riskiest first.
static std::vector<std::string> new_stable_files(const std::string &dir, std::map<std::string, DlState> &seen, bool &first) {
    std::vector<std::string> ready; std::error_code ec; std::set<std::string> present;
    for (fs::directory_iterator it(P(dir), fs::directory_options::skip_permission_denied, ec), end; !ec && it != end; it.increment(ec)) {
        std::error_code e2; auto st = it->symlink_status(e2); if (e2 || st.type() != fs::file_type::regular) continue;
        std::string p = u8(it->path()); if (p.find('\n') != std::string::npos || temp_download_name(u8(it->path().filename()))) continue;
        unsigned long long sz = (unsigned long long)fs::file_size(it->path(), e2); time_t mt = file_mtime(p); present.insert(p);
        auto f = seen.find(p);
        if (f == seen.end()) { DlState d; d.size = sz; d.mtime = mt; d.scanned = first; seen[p] = d; continue; }     // first sight: pre-existing files are never scanned, new ones wait one poll
        DlState &d = f->second;
        if (d.size != sz || d.mtime != mt) { d.size = sz; d.mtime = mt; d.stable = 0; d.scanned = false; continue; }
        if (!d.scanned && ++d.stable >= 1) { d.scanned = true; ready.push_back(p); }
    }
    for (auto it = seen.begin(); it != seen.end();) { if (!present.count(it->first)) it = seen.erase(it); else ++it; }
    first = false;
    std::sort(ready.begin(), ready.end(), [](const std::string &a, const std::string &b) { return risk_score(a) > risk_score(b); });
    return ready;
}

// ============================================================================================ GUI
// v4: redesigned interface.  Sidebar navigation, a status dashboard, one visual language (theme colours, flat rounded surfaces,
// real tables), light/dark themes, drag-and-drop scanning, keyboard shortcuts, and non-blocking notices instead of "OK" boxes.

// ---- theme ----------------------------------------------------------------------------------
struct Theme { Fl_Color bg, card, border, text, muted, accent, accent2, ok, warn, bad, nav, navtext, navsel, input, zebra, sel, soft; };
static Theme T;
static Fl_Color rgb(unsigned v) { return fl_rgb_color((uchar)(v >> 16), (uchar)(v >> 8), (uchar)v); }
static void flat_box(int x, int y, int w, int h, Fl_Color c) {          // replaces the bevelled FLTK boxes everywhere, dialogs included
    fl_color(Fl::draw_box_active() ? c : fl_inactive(c)); fl_rectf(x, y, w, h); fl_color(T.border); fl_rect(x, y, w, h);
}
static void flat_frame(int x, int y, int w, int h, Fl_Color) { fl_color(T.border); fl_rect(x, y, w, h); }
static void apply_theme(bool dark) {
    if (dark) T = {rgb(0x0f1420), rgb(0x182030), rgb(0x2a3448), rgb(0xe6eaf2), rgb(0x93a0b8), rgb(0x3b82f6), rgb(0x60a5fa), rgb(0x22c55e), rgb(0xf59e0b), rgb(0xef4444), rgb(0x0a0e17), rgb(0xaab4c8), rgb(0x1e2a44), rgb(0x0f1626), rgb(0x1c2537), rgb(0x1e3a5f), rgb(0x222c41)};
    else      T = {rgb(0xf3f5f9), rgb(0xffffff), rgb(0xdde2ea), rgb(0x172033), rgb(0x626d82), rgb(0x2563eb), rgb(0x1d4ed8), rgb(0x15803d), rgb(0xb45309), rgb(0xc62828), rgb(0x111a2e), rgb(0xb8c2d8), rgb(0x233253), rgb(0xffffff), rgb(0xf7f9fc), rgb(0xdbeafe), rgb(0xeef2f8)};
    auto split_rgb = [](Fl_Color c, uchar &r, uchar &g, uchar &b) { Fl::get_color(c, r, g, b); };
    uchar r, g, b; split_rgb(T.bg, r, g, b); Fl::background(r, g, b); split_rgb(T.input, r, g, b); Fl::background2(r, g, b); split_rgb(T.text, r, g, b); Fl::foreground(r, g, b);
    Fl::set_color(FL_SELECTION_COLOR, T.accent);
    Fl::scheme("none");
    Fl::set_boxtype(FL_UP_BOX, flat_box, 1, 1, 2, 2); Fl::set_boxtype(FL_DOWN_BOX, flat_box, 1, 1, 2, 2); Fl::set_boxtype(FL_THIN_UP_BOX, flat_box, 1, 1, 2, 2); Fl::set_boxtype(FL_THIN_DOWN_BOX, flat_box, 1, 1, 2, 2);
    Fl::set_boxtype(FL_UP_FRAME, flat_frame, 1, 1, 2, 2); Fl::set_boxtype(FL_DOWN_FRAME, flat_frame, 1, 1, 2, 2);
    Fl::scrollbar_size(12);
#ifdef _WIN32
    Fl::set_font(FL_HELVETICA, " Segoe UI"); Fl::set_font(FL_HELVETICA_BOLD, "BSegoe UI"); Fl::set_font(FL_COURIER, " Consolas");
#endif
}

// ---- drawing helpers ------------------------------------------------------------------------
static void round_fill(int x, int y, int w, int h, int r, Fl_Color c) {
    fl_color(c); if (r * 2 > h) r = h / 2; if (r * 2 > w) r = w / 2; int d = r * 2;
    fl_rectf(x + r, y, w - d, h); fl_rectf(x, y + r, w, h - d);
    fl_pie(x, y, d, d, 90, 180); fl_pie(x + w - d, y, d, d, 0, 90); fl_pie(x, y + h - d, d, d, 180, 270); fl_pie(x + w - d, y + h - d, d, d, 270, 360);
}
static void round_card(int x, int y, int w, int h, int r, Fl_Color fill, Fl_Color line) { round_fill(x, y, w, h, r, line); round_fill(x + 1, y + 1, w - 2, h - 2, r - 1, fill); }
static void text_at(const std::string &s, int x, int y, int w, int h, Fl_Color c, int font, int size, Fl_Align a = FL_ALIGN_LEFT) {
    fl_font(font, size); fl_color(c); fl_push_clip(x, y, w, h); fl_draw(s.c_str(), x, y, w, h, a, nullptr, 0); fl_pop_clip();   // symbols off: '@' is literal
}
static std::string fit(const std::string &s, int w) {               // middle ellipsis: both ends of a long path stay readable
    if ((int)fl_width(s.c_str()) <= w) return s;
    for (size_t keep = std::min<size_t>(s.size(), 400); keep > 4; keep = keep * 9 / 10) {
        size_t a = keep / 3, b = keep - a; size_t i = a, j = s.size() - b;
       
        while (i > 0 && ((unsigned char)s[i] & 0xc0) == 0x80) i--;   // never cut a UTF-8 sequence
        while (j < s.size() && ((unsigned char)s[j] & 0xc0) == 0x80) j++;
        std::string t = s.substr(0, i) + "..." + s.substr(j); if ((int)fl_width(t.c_str()) <= w) return t;
    }
    return "...";
}
enum Icon { IC_HOME, IC_SCAN, IC_UPDATE, IC_QUAR, IC_REPORT, IC_SHIELD, IC_CLOCK, IC_BOLT, IC_SLIDERS, IC_GEAR, IC_EYE, IC_CHECK };
static void draw_icon(int id, int x, int y, Fl_Color c) {           // 18x18 line icons, no image files needed
    fl_color(c); fl_line_style(FL_SOLID | FL_CAP_ROUND | FL_JOIN_ROUND, 2);
    switch (id) {
    case IC_HOME: fl_line(x + 1, y + 9, x + 9, y + 2); fl_line(x + 9, y + 2, x + 17, y + 9); fl_line(x + 4, y + 8, x + 4, y + 16); fl_line(x + 4, y + 16, x + 14, y + 16); fl_line(x + 14, y + 16, x + 14, y + 8); break;
    case IC_SCAN: fl_arc(x + 2, y + 2, 11, 11, 0, 360); fl_line(x + 11, y + 11, x + 16, y + 16); break;
    case IC_UPDATE: fl_arc(x + 2, y + 2, 14, 14, 40, 320); fl_line(x + 14, y + 1, x + 14, y + 6); fl_line(x + 14, y + 6, x + 9, y + 6); break;
    case IC_QUAR: fl_rect(x + 2, y + 7, 14, 10); fl_arc(x + 5, y + 1, 8, 11, 0, 180); break;
    case IC_REPORT: fl_rect(x + 3, y + 1, 12, 16); fl_line(x + 6, y + 6, x + 12, y + 6); fl_line(x + 6, y + 9, x + 12, y + 9); fl_line(x + 6, y + 12, x + 10, y + 12); break;
    case IC_SHIELD: fl_loop(x + 9, y + 1, x + 16, y + 4, x + 14, y + 12); fl_loop(x + 9, y + 1, x + 2, y + 4, x + 4, y + 12); fl_line(x + 4, y + 12, x + 9, y + 17); fl_line(x + 9, y + 17, x + 14, y + 12); break;
    case IC_CLOCK: fl_arc(x + 1, y + 1, 16, 16, 0, 360); fl_line(x + 9, y + 5, x + 9, y + 9); fl_line(x + 9, y + 9, x + 12, y + 11); break;
    case IC_BOLT: fl_line(x + 10, y + 1, x + 4, y + 10); fl_line(x + 4, y + 10, x + 13, y + 8); fl_line(x + 13, y + 8, x + 8, y + 17); break;
    case IC_SLIDERS: for (int i = 0; i < 3; i++) { int ly = y + 3 + i * 6; fl_line(x + 1, ly, x + 17, ly); fl_pie(x + (i == 1 ? 3 : 10), ly - 3, 6, 6, 0, 360); } break;
    case IC_EYE: fl_arc(x + 1, y + 3, 16, 12, 0, 360); fl_pie(x + 6, y + 6, 6, 6, 0, 360); break;
    case IC_CHECK: fl_rect(x + 2, y + 2, 14, 14); fl_line(x + 5, y + 9, x + 8, y + 12); fl_line(x + 8, y + 12, x + 13, y + 6); break;
    case IC_GEAR: fl_arc(x + 4, y + 4, 10, 10, 0, 360); for (int i = 0; i < 8; i++) { double a = i * 0.785398; fl_line(x + 9 + (int)lround(6 * cos(a)), y + 9 + (int)lround(6 * sin(a)), x + 9 + (int)lround(8 * cos(a)), y + 9 + (int)lround(8 * sin(a))); } break;
    }
    fl_line_style(0);
}

// ---- widgets --------------------------------------------------------------------------------
class Card : public Fl_Widget {                     // background surface with an optional heading; controls are laid on top of it
public:
    Card(int x, int y, int w, int h, const char *title = nullptr) : Fl_Widget(x, y, w, h, title) {}
    void draw() override { fl_color(T.bg); fl_rectf(x(), y(), w(), h()); round_card(x(), y(), w(), h(), 10, T.card, T.border); if (label()) text_at(label(), x() + 16, y() + 10, w() - 32, 20, T.text, FL_HELVETICA_BOLD, 14); }
};
class Btn : public Fl_Button {
public:
    enum Kind { PRIMARY, SECONDARY, DANGER, GHOST };
    Kind kind; bool hover = false; Fl_Color under;
    Btn(int x, int y, int w, int h, const char *l, Kind k, Fl_Callback *cb, void *d = nullptr) : Fl_Button(x, y, w, h, l), kind(k), under(T.card) { callback(cb, d); }
    void draw() override {
        bool on = active_r(), down = value() != 0;
        Fl_Color fill = kind == PRIMARY ? T.accent : kind == DANGER ? T.bad : kind == GHOST ? under : T.soft, ink = (kind == PRIMARY || kind == DANGER) ? FL_WHITE : T.text;
        if (!on) { fill = T.soft; ink = fl_color_average(T.muted, T.soft, 0.65f); }
        else if (down) fill = fl_color_average(fill, FL_BLACK, 0.82f);
        else if (hover) fill = fl_color_average(fill, (kind == PRIMARY || kind == DANGER) ? FL_BLACK : T.accent, 0.88f);
        fl_color(under); fl_rectf(x(), y(), w(), h()); round_fill(x(), y(), w(), h(), 7, fill);
        if (Fl::focus() == this && on) { fl_color(T.accent2); fl_line_style(FL_DOT, 1); fl_rect(x() + 3, y() + 3, w() - 6, h() - 6); fl_line_style(0); }
        text_at(label() ? label() : "", x() + 4, y(), w() - 8, h(), ink, FL_HELVETICA_BOLD, 13, FL_ALIGN_CENTER);
    }
    int handle(int e) override {
        if (e == FL_ENTER) { hover = true; redraw(); return 1; }
        if (e == FL_LEAVE) { hover = false; redraw(); return 1; }
        return Fl_Button::handle(e);
    }
};
class Toggle : public Fl_Button {                   // on/off switch with its caption to the right
public:
    Toggle(int x, int y, int w, int h, const char *l) : Fl_Button(x, y, w, h, l) { type(FL_TOGGLE_BUTTON); }
    void draw() override {
        fl_color(T.card); fl_rectf(x(), y(), w(), h());
        int ty = y() + (h() - 20) / 2; Fl_Color track = value() ? T.accent : T.border; if (!active_r()) track = T.soft;
        round_fill(x(), ty, 38, 20, 10, track); fl_color(FL_WHITE); fl_pie(x() + (value() ? 20 : 2), ty + 2, 16, 16, 0, 360);
        if (Fl::focus() == this) { fl_color(T.accent2); fl_line_style(FL_DOT, 1); fl_rect(x() - 2, ty - 2, 42, 24); fl_line_style(0); }
        text_at(label() ? label() : "", x() + 48, y(), w() - 48, h(), active_r() ? T.text : T.muted, FL_HELVETICA, 13);
    }
};
class NavItem : public Fl_Button {
public:
    int icon; bool current = false, hover = false; std::string badge;
    NavItem(int x, int y, int w, int h, const char *l, int ic, Fl_Callback *cb, void *d) : Fl_Button(x, y, w, h, l), icon(ic) { callback(cb, d); box(FL_NO_BOX); }
    void draw() override {
        fl_color(T.nav); fl_rectf(x(), y(), w(), h());
        if (current || hover) round_fill(x() + 8, y() + 2, w() - 16, h() - 4, 7, current ? T.navsel : fl_color_average(T.navsel, T.nav, 0.6f));
        if (current) round_fill(x() + 8, y() + 9, 4, h() - 18, 2, T.accent2);
        Fl_Color ink = current ? FL_WHITE : T.navtext; draw_icon(icon, x() + 22, y() + (h() - 18) / 2, ink);
        text_at(label(), x() + 52, y(), w() - 90, h(), ink, current ? FL_HELVETICA_BOLD : FL_HELVETICA, 14);
        if (!badge.empty()) { fl_font(FL_HELVETICA_BOLD, 11); int bw = std::max(20, (int)fl_width(badge.c_str()) + 12); round_fill(x() + w() - bw - 16, y() + (h() - 18) / 2, bw, 18, 9, T.bad); text_at(badge, x() + w() - bw - 16, y() + (h() - 18) / 2, bw, 18, FL_WHITE, FL_HELVETICA_BOLD, 11, FL_ALIGN_CENTER); }
    }
    int handle(int e) override {
        if (e == FL_ENTER) { hover = true; redraw(); return 1; }
        if (e == FL_LEAVE) { hover = false; redraw(); return 1; }
        return Fl_Button::handle(e);
    }
};
class Hero : public Fl_Widget {                     // the dashboard's one-glance answer: am I protected?
public:
    int level = 1; std::string head, sub;           // 0 ok, 1 attention, 2 at risk
    Hero(int x, int y, int w, int h) : Fl_Widget(x, y, w, h) {}
    void set(int l, const std::string &a, const std::string &b) { if (l == level && a == head && b == sub) return; level = l; head = a; sub = b; redraw(); }
    void draw() override {
        Fl_Color c = level == 0 ? T.ok : level == 1 ? T.warn : T.bad;
        fl_color(T.bg); fl_rectf(x(), y(), w(), h()); round_card(x(), y(), w(), h(), 12, T.card, T.border); round_fill(x() + 1, y() + 14, 6, h() - 28, 3, c);
        int sx = x() + 34, sy = y() + 24;
        fl_color(c); fl_polygon(sx, sy + 12, sx + 36, sy, sx + 72, sy + 12, sx + 68, sy + 56); fl_polygon(sx, sy + 12, sx + 68, sy + 56, sx + 36, sy + 82, sx + 4, sy + 56);
        fl_color(FL_WHITE); fl_line_style(FL_SOLID | FL_CAP_ROUND | FL_JOIN_ROUND, 7);
        if (level == 0) { fl_line(sx + 21, sy + 40, sx + 32, sy + 52); fl_line(sx + 32, sy + 52, sx + 52, sy + 28); }
        else if (level == 1) { fl_line(sx + 36, sy + 22, sx + 36, sy + 45); fl_line(sx + 36, sy + 58, sx + 36, sy + 59); }
        else { fl_line(sx + 24, sy + 28, sx + 48, sy + 52); fl_line(sx + 48, sy + 28, sx + 24, sy + 52); }
        fl_line_style(0);
        text_at(head, x() + 132, y() + 30, w() - 150, 34, T.text, FL_HELVETICA_BOLD, 24);
        text_at(sub, x() + 132, y() + 66, w() - 150, 20, T.muted, FL_HELVETICA, 13);
    }
};
class Stat : public Fl_Widget {
public:
    std::string value = "-", note; Fl_Color vc;
    Stat(int x, int y, int w, int h, const char *cap) : Fl_Widget(x, y, w, h, cap), vc(T.text) {}
    void set(const std::string &v, const std::string &n, Fl_Color c) { if (v == value && n == note && c == vc) return; value = v; note = n; vc = c; redraw(); }
    void draw() override {
        fl_color(T.bg); fl_rectf(x(), y(), w(), h()); round_card(x(), y(), w(), h(), 10, T.card, T.border);
        text_at(label(), x() + 14, y() + 10, w() - 24, 18, T.muted, FL_HELVETICA, 12);
        fl_font(FL_HELVETICA_BOLD, 20); text_at(fit(value, w() - 28), x() + 14, y() + 32, w() - 24, 28, vc, FL_HELVETICA_BOLD, 20);
        fl_font(FL_HELVETICA, 11); text_at(fit(note, w() - 28), x() + 14, y() + 62, w() - 24, 16, T.muted, FL_HELVETICA, 11);
    }
};
class Activity : public Fl_Widget {                 // indeterminate bar: clamscan does not say how many files remain, so no fake percentage
public:
    int phase = 0, mode = 0;                        // 0 idle, 1 running, 2 done ok, 3 done threats, 4 done errors/stopped
    Activity(int x, int y, int w, int h) : Fl_Widget(x, y, w, h) {}
    void set(int m) { mode = m; redraw(); }
    void tick() { if (mode == 1) { phase = (phase + 9) % 1000; redraw(); } }
    void draw() override {
        fl_color(T.card); fl_rectf(x(), y(), w(), h()); round_fill(x(), y(), w(), h(), h() / 2, T.soft);
        if (mode == 1) { int bw = w() / 4, px = x() + (w() + bw) * phase / 1000 - bw; fl_push_clip(x(), y(), w(), h()); round_fill(px, y(), bw, h(), h() / 2, T.accent); fl_pop_clip(); }
        else if (mode) round_fill(x(), y(), w(), h(), h() / 2, mode == 2 ? T.ok : mode == 3 ? T.bad : T.warn);
    }
};
struct Row { std::vector<std::string> c; int tone = 0; };     // tone colours the status column: 0 normal, 1 good, 2 warning, 3 bad
class DataTable : public Fl_Table_Row {
public:
    std::vector<std::string> head; std::vector<int> wid; int flex, tone_col; std::vector<Row> data; std::string empty;
    DataTable(int x, int y, int w, int h, std::vector<std::string> hd, std::vector<int> wd, int flexcol, int tonecol, const char *emptytext)
        : Fl_Table_Row(x, y, w, h), head(std::move(hd)), wid(std::move(wd)), flex(flexcol), tone_col(tonecol), empty(emptytext) {
        box(FL_DOWN_BOX); color(T.card); selection_color(T.sel); type(SELECT_MULTI);
        cols((int)head.size()); col_header(1); col_header_height(28); row_header(0); row_height_all(28); col_resize(0); end(); layout_cols();
        vscrollbar->color(T.soft); hscrollbar->color(T.soft);
    }
    void layout_cols() {
        int used = 0; for (size_t i = 0; i < wid.size(); i++) if ((int)i != flex) used += wid[i];
        int room = w() - 4 - ((rows() * 28 + 28 > h()) ? Fl::scrollbar_size() : 0);
        for (size_t i = 0; i < wid.size(); i++) col_width((int)i, (int)i == flex ? std::max(80, room - used) : wid[i]);
    }
    void resize(int X, int Y, int W, int H) override { Fl_Table_Row::resize(X, Y, W, H); layout_cols(); }
    void set(std::vector<Row> d) { data = std::move(d); rows(0); rows((int)data.size()); row_height_all(28); layout_cols(); redraw(); }
    void update_row(size_t i, const Row &r) { if (i < data.size()) { data[i] = r; redraw(); } }
    std::vector<size_t> selected() { std::vector<size_t> v; for (int r = 0; r < rows() && (size_t)r < data.size(); r++) if (row_selected(r)) v.push_back((size_t)r); return v; }
    void draw() override {
        Fl_Table_Row::draw();
        if (data.empty()) text_at(empty, x() + 10, y() + 36, w() - 20, std::max(20, h() - 46), T.muted, FL_HELVETICA, 13, FL_ALIGN_CENTER);
    }
    void draw_cell(TableContext ctx, int R, int C, int X, int Y, int W, int H) override {
        if (C < 0 || (size_t)C >= head.size()) return;
        if (ctx == CONTEXT_COL_HEADER) {
            fl_push_clip(X, Y, W, H); fl_color(T.soft); fl_rectf(X, Y, W, H); fl_color(T.border); fl_line(X, Y + H - 1, X + W, Y + H - 1); fl_pop_clip();
            text_at(head[(size_t)C], X + 8, Y, W - 10, H, T.muted, FL_HELVETICA_BOLD, 12); return;
        }
        if (ctx != CONTEXT_CELL || R < 0 || (size_t)R >= data.size()) return;
        fl_push_clip(X, Y, W, H); fl_color(row_selected(R) ? T.sel : (R % 2 ? T.zebra : T.card)); fl_rectf(X, Y, W, H); fl_pop_clip();
        const Row &r = data[(size_t)R]; if ((size_t)C >= r.c.size()) return;
        Fl_Color ink = T.text; int font = FL_HELVETICA;
        if (C == tone_col && r.tone) { ink = r.tone == 1 ? T.ok : r.tone == 2 ? T.warn : T.bad; font = FL_HELVETICA_BOLD; }
        fl_font(font, 12); text_at(fit(r.c[(size_t)C], W - 14), X + 8, Y, W - 10, H, ink, font, 12);
    }
};

// ---- v5 NEW: detections-per-day chart, scrolling pages for small screens -----------------------
class Timeline : public Fl_Widget {
public:
    std::vector<int> v;
    Timeline(int x, int y, int w, int h) : Fl_Widget(x, y, w, h) {}
    void set(std::vector<int> d) { if (d != v) { v = std::move(d); redraw(); } }
    void draw() override {
        fl_color(T.bg); fl_rectf(x(), y(), w(), h()); round_card(x(), y(), w(), h(), 10, T.card, T.border);
        long total = 0; int top = 1; for (int n : v) { total += n; top = std::max(top, n); }
        text_at("Detections, last " + std::to_string(v.size()) + " days", x() + 14, y() + 8, w() / 2, 18, T.text, FL_HELVETICA_BOLD, 13);
        text_at(total ? std::to_string(total) + " in total" : "none", x() + w() / 2, y() + 8, w() / 2 - 14, 18, T.muted, FL_HELVETICA, 12, FL_ALIGN_RIGHT);
        if (v.empty()) return;
        int left = x() + 14, width = w() - 28, base = y() + h() - 22, room = std::max(10, h() - 58), n = (int)v.size();
        fl_color(T.border); fl_line(left, base, left + width, base);
        for (int i = 0; i < n; i++) {
            int bx = left + width * i / n + 4, bw = std::max(3, width / n - 8);
            if (!v[i]) continue;
            int bh = std::max(3, (int)((long long)room * v[i] / top));
            round_fill(bx, base - bh, bw, bh, 3, T.bad);
            text_at(std::to_string(v[i]), bx - 4, base - bh - 14, bw + 8, 14, T.text, FL_HELVETICA, 10, FL_ALIGN_CENTER);
        }
        time_t now = time(nullptr);
        text_at(tstamp("%d %b", now - (time_t)(n - 1) * 86400), left, base + 4, 80, 14, T.muted, FL_HELVETICA, 10);
        text_at("today", left + width - 80, base + 4, 80, 14, T.muted, FL_HELVETICA, 10, FL_ALIGN_RIGHT);
    }
};
// A page keeps its designed size; when the window is smaller it scrolls instead of squeezing controls on top of each other.
class PageScroll : public Fl_Scroll {
public:
    Fl_Group *inner = nullptr; int mw, mh;
    PageScroll(int x, int y, int w, int h) : Fl_Scroll(x, y, w, h), mw(w - 14), mh(h) {}   // the right margin may sit under a vertical scrollbar
    void resize(int X, int Y, int W, int H) override {
        scroll_to(0, 0); Fl_Widget::resize(X, Y, W, H); if (!inner) return;
        int sb = Fl::scrollbar_size();
        inner->resize(X, Y, std::max(W - (H < mh ? sb : 0), mw), std::max(H - (W < mw ? sb : 0), mh)); redraw();
    }
};

// ---- state ----------------------------------------------------------------------------------
enum { PG_HOME, PG_SCAN, PG_UPDATE, PG_QUAR, PG_REPORT, PG_RT, PG_SCHED, PG_AUTO, PG_ADV, PG_SET, PG_PROT, PG_TRUST, PG_COUNT };
static const char *PG_NAME[PG_COUNT] = {"Home", "Scan", "Updates", "Quarantine", "Reports", "Real-time", "Schedule", "Auto-protect", "Advanced", "Settings", "Protection", "Trust & audit"};
static const char *PG_SUB[PG_COUNT] = {"Protection status at a glance", "Check files, folders and drives for malware", "Virus definitions", "Isolated files - nothing here can run", "History of scans and updates",
                                       "Watch folders and check files as they are used", "Automatic updates and scans", "Drives, downloads, notifications and the tray", "Lookups, fleet management and integration", "Programs, folders and scan options",
                                       "Canary files, signed rule packs and faster rescans", "False-positive allow list and the tamper-evident log"};
static Fl_Double_Window *g_win;
static Fl_Group *g_page[PG_COUNT]; static NavItem *g_nav[PG_COUNT]; static int g_cur = PG_HOME;
static Fl_Box *g_status, *g_title, *g_subtitle, *g_toast;
// home
static Hero *hero; static Stat *st_db, *st_last, *st_quar, *st_rt; static DataTable *tbl_recent;
// scan
static Fl_Input *in_path; static Fl_Choice *ch_quick; static Btn *b_scan, *b_stop, *b_qsel, *b_dsel, *b_lookup, *b_clear; static Activity *act;
static Fl_Box *lb_count, *lb_current, *lb_detail; static DataTable *tbl_det; static Fl_Text_Display *td_scan; static Fl_Text_Buffer *tb_scan;
// update
static Btn *b_update, *b_updstop; static Fl_Text_Display *td_upd; static Fl_Text_Buffer *tb_upd; static DataTable *tbl_db;
// quarantine
static DataTable *tbl_q; static std::vector<QItem> g_qitems; static Fl_Box *lb_qinfo;
// reports
static DataTable *tbl_rep; static Fl_Text_Display *td_rep; static Fl_Text_Buffer *tb_rep; static std::vector<std::string> g_replist;
// real-time
static Fl_Multiline_Input *in_rtpaths; static Fl_Choice *ch_rtact; static Toggle *ck_rtblock; static Btn *b_rt; static Fl_Text_Display *td_rt; static Fl_Text_Buffer *tb_rt; static Fl_Box *lb_rt;
// schedule
static Toggle *ck_supd, *ck_sscan; static Fl_Check_Button *ck_day[7]; static Fl_Input *in_supdt, *in_sscant, *in_sscanp; static Fl_Text_Display *td_sched; static Fl_Text_Buffer *tb_sched;
// settings
static Fl_Input *in_tool[5], *in_db, *in_qd, *in_certs, *in_phost, *in_pport; static Toggle *ck_arch, *ck_pua; static Fl_Int_Input *in_maxmb; static Fl_Choice *ch_action; static Fl_Multiline_Input *in_excl;
// auto / advanced
static Toggle *ck_usb, *ck_dlw, *ck_notify, *ck_tray, *ck_reppaths; static Fl_Input *in_dldir, *in_ikenv, *in_iurl, *in_policy, *in_reporturl; static Fl_Int_Input *in_recent;
static Fl_Choice *ch_engine, *ch_intel; static Fl_Box *lb_auto, *lb_adv;
// v5
static Timeline *chart; static DataTable *tbl_canary, *tbl_packs, *tbl_allow, *tbl_audit; static Fl_Input *in_pubkey; static Toggle *ck_vcache, *ck_skip, *ck_allow; static Fl_Box *lb_audit;
static std::set<std::string> g_canary_seen; static std::vector<std::string> g_packs; static std::vector<Allow> g_allow;
static Fl_Double_Window *g_explain; static Fl_Text_Display *g_explain_td; static Fl_Text_Buffer *g_explain_tb;
static DirWatch g_dlwatch; static int g_dl_idle = 0;
static void refresh_protect(); static void refresh_trust(); static void canary_poll();
static Fl_Text_Display *mklog(int x, int y, int w, int h, Fl_Text_Buffer *&b);
static std::string c_text(const Canary &c) { return "a canary file was " + std::string(c.state == "missing" ? "removed or renamed" : "changed") + ": " + sane(c.path, 200); }
static void audit_settings(const std::map<std::string, std::string> &before) {      // records which settings changed, and to what
    std::string d; for (auto &p : g_cfg.kv) { auto i = before.find(p.first); if (i == before.end() || i->second != p.second) d += (d.empty() ? "" : "; ") + p.first + "=" + p.second; }
    if (!d.empty()) audit("settings", d);
}

struct QJob { std::vector<std::string> targets; std::string listfile, reason; size_t nlist = 0; };
static std::deque<QJob> g_jobq;                                     // scans waiting for the current one to finish (USB, downloads, recent files)
static std::set<std::string> g_usb_known; static bool g_usb_init = false;
static std::map<std::string, DlState> g_dl_seen; static bool g_dl_first = true; static std::string g_dl_dir_seen;
static int g_tick = 0, g_ping_tick = 0; static bool g_daemon_restart = false, g_quit = false;
static bool tray_active(); static void tray_refresh(); static void tray_init();
static std::unique_ptr<ScanSession> g_scan; static std::unique_ptr<Proc> g_upd, g_clamd, g_rt;
static int g_rtstage = 0;                               // 0 off, 1 clamd loading, 2 protecting
static volatile sig_atomic_t g_sigquit = 0;            // set by SIGINT/SIGTERM/SIGHUP: the pump stops children and exits cleanly
// v4: detections live here, not in the scan session, so an automatic scan can no longer wipe results the user has not dealt with
static std::vector<Threat> g_det; static std::vector<size_t> g_detmap;
static std::string g_last_text;

static void refresh_db_status(); static void refresh_home(); static void refresh_quarantine(); static void refresh_reports(); static void refresh_sched(); static void show_page(int p);
static void load_settings_ui(); static void load_auto_ui(); static void build_gui(); static void cb_close(Fl_Widget *, void *);

static void log_to(Fl_Text_Display *d, Fl_Text_Buffer *b, const std::string &s) {
    if (b->length() > (2 << 20)) { int cut = b->line_end(1 << 20); b->remove(0, std::min(cut + 1, b->length())); }   // v4: trim at a line end, never mid-character
    b->append(sane(s).c_str()); b->append("\n"); d->insert_position(b->length()); d->show_insert_position();
}
// v5 FIX: sane() turns every control character into '?', so multi-line text (reports, schedule status) showed as one long line.
static std::string sane_lines(const std::string &s, size_t maxlen = 4u << 20) {
    std::string o; for (auto &l : split(s, '\n')) { std::string x = l; if (!x.empty() && x.back() == '\r') x.pop_back(); if (o.size() >= maxlen) break; o += sane(x, maxlen - o.size()) + "\n"; }
    if (!o.empty()) o.pop_back();
    return o;
}
static void set_text(Fl_Text_Buffer *b, const std::string &s) { b->text(sane_lines(s).c_str()); }
static void set_label(Fl_Widget *w, const std::string &s) { std::string e = at_esc(s); if (e != (w->label() ? w->label() : "")) { w->copy_label(e.c_str()); w->redraw(); } }
static void toast_hide(void *) { if (g_toast) { g_toast->hide(); g_win->redraw(); } }
static void toast(const std::string &s) {           // short confirmations that do not interrupt
    if (!g_toast) return;
    fl_font(FL_HELVETICA_BOLD, 13); int w = std::min(g_win->w() - 260, (int)fl_width(s.c_str()) + 40);
    g_toast->resize(g_win->w() - w - 20, g_win->h() - 74, w, 40); set_label(g_toast, s); g_toast->show(); g_win->redraw();
    Fl::remove_timeout(toast_hide); Fl::add_timeout(3.5, toast_hide);
}
static void open_path(const std::string &p) {
#ifdef _WIN32
    ShellExecuteW(nullptr, L"open", u2w(p).c_str(), nullptr, nullptr, SW_SHOWNORMAL);
#else
    // v4 FIX (regression from v3): the opened file manager stayed our child, in a group that was killed when ClamGUI quit.  Fully detached now.
    posix_spawn_file_actions_t fa; posix_spawn_file_actions_init(&fa);
    for (int fd = 0; fd < 3; fd++) posix_spawn_file_actions_addopen(&fa, fd, "/dev/null", fd ? O_WRONLY : O_RDONLY, 0);
    posix_spawnattr_t at; posix_spawnattr_init(&at); posix_spawnattr_setpgroup(&at, 0); posix_spawnattr_setflags(&at, POSIX_SPAWN_SETPGROUP);
    std::string prog = "xdg-open", arg = p; char *av[] = {&prog[0], &arg[0], nullptr}; pid_t pid = 0;
    int rc = posix_spawnp(&pid, av[0], &fa, &at, av, environ); posix_spawnattr_destroy(&at); posix_spawn_file_actions_destroy(&fa);
    if (rc != 0) fl_alert("Cannot run xdg-open: %s", strerror(rc));
    else std::thread([pid] { int st; while (waitpid(pid, &st, 0) < 0 && errno == EINTR) {} }).detach();
#endif
}
static std::string choose(bool dir, const char *title, const std::string &start = "") {
    Fl_Native_File_Chooser fc; fc.title(title); fc.type(dir ? Fl_Native_File_Chooser::BROWSE_DIRECTORY : Fl_Native_File_Chooser::BROWSE_FILE);
    if (!start.empty()) fc.directory(start.c_str());
    return fc.show() == 0 && fc.filename() ? fc.filename() : "";
}

// ---- dashboard ------------------------------------------------------------------------------
static bool unresolved(const Threat &t) { return t.done && t.action != "quarantined" && t.action != "deleted" && !starts_with(t.action, "allowed"); }
static size_t unresolved_count() { size_t n = 0; for (auto &t : g_det) if (unresolved(t)) n++; return n; }
struct DbSum { bool any = false; long sigs = 0; time_t newest = 0; long days = 0; };
static DbSum db_summary() {
    DbSum s; s.any = has_any_db(db_dir());
    for (const char *b : {"main", "daily", "bytecode"}) { DbInfo d = read_db(db_dir(), b); if (d.ok) { if (d.built > s.newest) s.newest = d.built; if (std::string(b) != "bytecode") s.sigs += d.sigs; } }
    if (s.newest) s.days = std::max(0L, (long)((time(nullptr) - s.newest) / 86400));
    return s;
}
static void report_rows(std::vector<Row> &rows, std::vector<std::string> &paths, size_t limit) {
    std::error_code ec; std::vector<std::string> v;
    for (fs::directory_iterator it(P(reports_dir()), ec), end; !ec && it != end; it.increment(ec)) if (it->path().extension() == ".log") v.push_back(u8(it->path()));
    std::sort(v.begin(), v.end(), [](const std::string &a, const std::string &b) { std::string x = u8(P(a).stem()), y = u8(P(b).stem()); x.erase(0, x.find('-') + 1); y.erase(0, y.find('-') + 1); return x > y; });   // by time, not by scan/update
    for (auto &p : v) {
        if (rows.size() >= limit) break;
        std::string n = u8(P(p).stem()); auto f = split(n, '-'); if (f.size() < 3 || f[1].size() != 8 || f[2].size() != 6) continue;
        std::string when = f[1].substr(0, 4) + "-" + f[1].substr(4, 2) + "-" + f[1].substr(6, 2) + "  " + f[2].substr(0, 2) + ":" + f[2].substr(2, 2);
        std::string res = f.size() > 3 ? f.back() : "running"; if (!res.empty() && isdigit((unsigned char)res[0])) res = "running";
        Row r; r.tone = res == "clean" ? 1 : res == "infected" ? 3 : 2; r.c = {when, f[0] == "update" ? "Update" : "Scan", res}; rows.push_back(r); paths.push_back(p);
    }
}
static void refresh_home() {
    if (!hero) return;
    DbSum d = db_summary(); size_t bad = unresolved_count(); bool scanning = g_scan && !g_scan->finished;
    chart->set(detections_by_day(14, time(nullptr)));
    if (!g_canary_seen.empty()) hero->set(2, "A canary file was changed or removed", "Disconnect from the network and check this computer - see the Protection page.");
    else if (!d.any) hero->set(2, "No virus definitions installed", "Open Updates and download them - nothing can be detected until then.");
    else if (bad) hero->set(2, std::to_string(bad) + (bad == 1 ? " threat needs your attention" : " threats need your attention"), "Review them on the Scan page.");
    else if (d.newest && d.days > 7) hero->set(1, "Definitions are " + std::to_string(d.days) + " days old", "Update now to detect recent threats.");
    else if (g_rtstage != 2) hero->set(1, g_rtstage == 1 ? "Real-time protection is starting" : "Real-time protection is off", "On-demand scanning is ready. Turn on real-time protection to check files as they arrive.");
    else hero->set(0, "Real-time protection is on", scanning ? "A scan is running." : "Definitions are current and no threats are waiting.");
    if (!d.any) st_db->set("Missing", "download needed", T.bad);
    else if (d.newest) st_db->set(d.days == 0 ? "Today" : std::to_string(d.days) + (d.days == 1 ? " day old" : " days old"), std::to_string(d.sigs) + " signatures", d.days > 7 ? T.warn : T.ok);
    else st_db->set("Custom", "local signatures only", T.text);
    std::vector<Row> rows; std::vector<std::string> paths; report_rows(rows, paths, 40);
    const Row *last = nullptr; for (auto &r : rows) if (r.c[1] == "Scan" && r.c[2] != "running") { last = &r; break; }
    if (last) st_last->set(last->c[2] == "clean" ? "Clean" : last->c[2] == "infected" ? "Threats found" : last->c[2] == "stopped" ? "Stopped" : "Errors", last->c[0], last->tone == 1 ? T.ok : last->tone == 3 ? T.bad : T.warn);
    else st_last->set("Never", "run your first scan", T.muted);
    auto q = q_list(); unsigned long long tot = 0; for (auto &i : q) tot += i.size;
    st_quar->set(std::to_string(q.size()), q.empty() ? "nothing isolated" : human(tot) + " isolated", T.text);
    st_rt->set(g_rtstage == 2 ? "On" : g_rtstage == 1 ? "Starting" : "Off", g_cfg.geti("dl_watch", 0) || g_cfg.geti("usb_autoscan", 0) ? "auto-scan watchers on" : "watchers off", g_rtstage == 2 ? T.ok : T.warn);
    tbl_recent->set(rows);
}
static void refresh_badges() {
    size_t bad = unresolved_count(); std::string b = bad ? std::to_string(bad) : "";
    if (g_nav[PG_SCAN] && g_nav[PG_SCAN]->badge != b) { g_nav[PG_SCAN]->badge = b; g_nav[PG_SCAN]->redraw(); }
}
static void refresh_db_status() {
    DbSum d = db_summary(); std::string s;
    if (!d.any) s = "Definitions: not installed"; else if (d.newest) s = "Definitions: " + tstamp("%Y-%m-%d", d.newest); else s = "Definitions: custom";
    s += std::string("     Real-time: ") + (g_rtstage == 2 ? "on" : g_rtstage == 1 ? "starting" : "off");
    if (g_cfg.geti("engine", 0) == 1) s += std::string("     Engine: clamd ") + (g_daemon_ready ? "ready" : g_clamd ? "loading" : "off");
    if (!g_cfg.managed.empty()) s += "     Managed by policy";
    set_label(g_status, s);
    std::vector<Row> rows;
    for (const char *b : {"main", "daily", "bytecode"}) { DbInfo i = read_db(db_dir(), b); Row r; if (i.ok) { r.tone = 1; r.c = {b, std::to_string(i.ver), std::to_string(i.sigs), tstamp("%Y-%m-%d %H:%M", i.built), "Installed"}; } else { r.tone = 2; r.c = {b, "-", "-", "-", "Not installed"}; } rows.push_back(r); }
    tbl_db->set(rows); refresh_home();
}

// ---- scan -----------------------------------------------------------------------------------
static Row det_row(const Threat &t) {
    Row r; r.c = {t.name, sane(t.path), t.done ? t.action : "confirming..."};
    r.tone = !t.done ? 2 : (t.action == "quarantined" || t.action == "deleted" || starts_with(t.action, "allowed")) ? 1 : t.action == "reported" ? 3 : 2; return r;
}
static void refresh_det() { std::vector<Row> v; for (auto &t : g_det) v.push_back(det_row(t)); tbl_det->set(v); refresh_badges(); }
static void update_counts() {
    if (!g_scan) { set_label(lb_count, g_last_text.empty() ? "Ready to scan." : g_last_text); set_label(lb_current, "Drop files or folders onto this window, or choose a target above."); act->set(0); return; }
    long secs = (long)(time(nullptr) - g_scan->t0);
    std::string s = "Scanned " + std::to_string(g_scan->scanned) + "     Detections " + std::to_string(g_scan->infected) + "     Errors " + std::to_string(g_scan->errors) + "     " + std::to_string(secs / 60) + "m " + std::to_string(secs % 60) + "s";
    std::string cur;
    if (!g_scan->finished) { cur = g_scan->phase == 1 ? "Confirming detections before acting..." : g_scan->current.empty() ? "Loading virus definitions..." : sane(g_scan->current, 400); if (cur.size() > 100) cur = "..." + cur.substr(cur.size() - 97); if (act->mode != 1) act->set(1); act->tick(); }
    else { cur = g_scan->stopped ? "Scan stopped." : g_scan->open_threats() > 0 ? "Finished: threats found." : g_scan->code == 0 || (g_scan->allowed && !g_scan->errors) ? "Finished: no threats found." : "Finished with errors - see the log."; act->set(g_scan->stopped ? 4 : g_scan->open_threats() > 0 ? 3 : g_scan->code == 0 || (g_scan->allowed && !g_scan->errors) ? 2 : 4); g_last_text = s; }
    set_label(lb_count, s); set_label(lb_current, cur);
}
static void scan_buttons() { bool run = g_scan && !g_scan->finished; if (run) { b_scan->deactivate(); b_stop->activate(); b_clear->deactivate(); } else { b_scan->activate(); b_stop->deactivate(); b_clear->activate(); } }
// one entry point for manual, queued (USB / download / recent) scans.  Interactive = user clicked: show dialogs and switch to the Scan page.
static void start_scan_job(QJob j, bool interactive) {
    if (g_scan && !g_scan->finished) { if (interactive) fl_message("%s", "A scan is already running."); else g_jobq.push_front(std::move(j)); return; }
    std::vector<std::string> present;                       // v4 FIX: one vanished target used to cancel the whole request
    for (auto &t : j.targets) { std::error_code ec; if (fs::exists(P(t), ec)) present.push_back(t); else log_to(td_scan, tb_scan, "Skipped (not found): " + t); }
    if (!j.targets.empty() && present.empty()) { if (interactive) fl_alert("Cannot find:\n%s", j.targets[0].c_str()); return; }
    auto sess = std::make_unique<ScanSession>(); sess->listfile = j.listfile; sess->nlist = j.nlist; sess->reason = j.reason;
    sess->sink = [](int k, const std::string &t) {
        if (!g_scan) return;
        if (k == 1) { if (g_det.size() >= 5000) { g_detmap.push_back((size_t)-1); return; } g_detmap.push_back(g_det.size()); g_det.push_back(g_scan->threats.back()); refresh_det(); log_to(td_scan, tb_scan, "Detected: " + t); return; }
        if (k == 4) { size_t i = (size_t)atol(t.c_str()); if (i < g_detmap.size() && g_detmap[i] < g_det.size() && i < g_scan->threats.size()) { g_det[g_detmap[i]] = g_scan->threats[i]; tbl_det->update_row(g_detmap[i], det_row(g_det[g_detmap[i]])); refresh_badges(); log_to(td_scan, tb_scan, "FOUND: " + g_det[g_detmap[i]].name + " - " + sane(g_det[g_detmap[i]].path) + " [" + g_det[g_detmap[i]].action + "]"); } return; }
        log_to(td_scan, tb_scan, t);
    };
    std::string what = !j.listfile.empty() ? std::to_string(j.nlist) + " file(s), riskiest first" : std::to_string(present.size()) + " target(s)";
    tb_scan->text(""); g_detmap.clear();
    auto prev = std::move(g_scan); g_scan = std::move(sess);             // the sink reads g_scan
    std::string err; if (!g_scan->begin(present, err)) { g_scan = std::move(prev); if (interactive) fl_alert("%s", err.c_str()); else log_to(td_scan, tb_scan, "Auto-scan could not start: " + err); return; }
    log_to(td_scan, tb_scan, (j.reason.empty() ? "Scanning " : "Scanning (" + j.reason + ") ") + what + " with " + g_scan->engine + "...");
    if (interactive) show_page(PG_SCAN);
    scan_buttons(); update_counts();
    if (g_scan->finished) { log_to(td_scan, tb_scan, "Report saved: " + g_scan->repPath); refresh_reports(); refresh_home(); toast("Nothing changed since the last clean scan"); }   // v5: all files cached
}
static void start_scan(const std::vector<std::string> &targets) { QJob j; j.targets = targets; start_scan_job(std::move(j), true); }
static void cb_scan(Fl_Widget *, void *) { std::string p = trim(in_path->value()); if (p.empty()) { fl_message("Enter or browse for a file or folder to scan."); return; } g_cfg.set("scan_path", p); start_scan({p}); }
static void cb_stop(Fl_Widget *, void *) { if (g_scan && !g_scan->finished) { g_scan->stop(); log_to(td_scan, tb_scan, "Scan stopped by user - detections that were not yet confirmed are left in place."); } }
static void cb_file(Fl_Widget *, void *) { std::string p = choose(false, "Choose a file to scan"); if (!p.empty()) in_path->value(p.c_str()); }
static void cb_dir(Fl_Widget *, void *) { std::string p = choose(true, "Choose a folder to scan"); if (!p.empty()) in_path->value(p.c_str()); }
static std::string home_sub(const char *n) {
#ifdef _WIN32
    return home_dir() + "\\" + n;
#else
    return home_dir() + "/" + n;
#endif
}
static void cb_quick(Fl_Widget *, void *) {
#ifdef _WIN32
    const std::string root = "C:\\";
#else
    const std::string root = "/";
#endif
    std::string p; switch (ch_quick->value()) { case 0: p = home_dir(); break; case 1: p = home_sub("Downloads"); break; case 2: p = home_sub("Documents"); break; case 3: p = root; break; default: return; }
    in_path->value(p.c_str());
}
static void cb_home_quick(Fl_Widget *, void *) {
    std::string p = g_cfg.get("dl_dir"); std::error_code ec; if (!fs::is_directory(P(p), ec)) p = home_dir();
    in_path->value(p.c_str()); start_scan({p});
}
static void cb_home_folder(Fl_Widget *, void *) { std::string p = choose(true, "Choose a folder to scan"); if (!p.empty()) { in_path->value(p.c_str()); start_scan({p}); } }
static void threat_act(bool del) {
    auto sel = tbl_det->selected(); if (sel.empty()) { toast("Select one or more detections first."); return; }
    std::vector<size_t> ids = sel; size_t done = 0, refused = 0;
    for (size_t i : ids) {
        if (i >= g_det.size()) continue;
        Threat &t = g_det[i];
        if (!t.done || !t.confirmed || t.action == "quarantined" || t.action == "deleted") { refused++; continue; }   // v4: only confirmed detections
        std::string e, now; bool ok; unsigned long long sz;
        if (!is_plain_file(t.path, sz)) { ok = false; e = "no longer a regular file"; }
        else if (!t.sha.empty() && (!sha256_file(t.path, now) || now != t.sha)) { ok = false; e = "file changed since it was scanned - scan it again"; }   // v4
        else if (del) { std::error_code ec; ok = fs::remove(P(t.path), ec) && !ec; if (!ok) e = "cannot delete"; }
        else ok = q_add(t.path, t.name, e);
        t.action = ok ? (del ? "deleted" : "quarantined") : "FAILED: " + e; if (ok) done++;
    }
    refresh_det(); refresh_home();
    toast(std::to_string(done) + (del ? " file(s) deleted" : " file(s) quarantined") + (refused ? ", " + std::to_string(refused) + " skipped (unconfirmed or already handled)" : ""));
}
static void cb_qsel(Fl_Widget *, void *) { threat_act(false); }
static void cb_dsel(Fl_Widget *, void *) { if (tbl_det->selected().empty()) { toast("Select one or more detections first."); return; } if (fl_choice("Permanently delete the selected files?", "Cancel", "Delete", nullptr) == 1) threat_act(true); }
static void cb_clear(Fl_Widget *, void *) { if (g_scan && !g_scan->finished) return; g_det.clear(); g_detmap.clear(); set_label(lb_detail, ""); refresh_det(); refresh_home(); }
static void cb_detsel(Fl_Widget *, void *) { auto s = tbl_det->selected(); set_label(lb_detail, s.size() == 1 && s[0] < g_det.size() ? sane(g_det[s[0]].path) : s.empty() ? "" : std::to_string(s.size()) + " selected"); }
// hash-only lookup of the selected detection (MalwareBazaar / VirusTotal).  Only the SHA-256 leaves the machine.
static void cb_lookup(Fl_Widget *, void *) {
    auto s = tbl_det->selected(); if (s.empty() || s[0] >= g_det.size()) { toast("Select a detection first."); return; }
    Threat t = g_det[s[0]]; std::string sha = t.sha;
    if (sha.empty()) for (auto &q : q_list()) if (q.path == t.path && !q.sha.empty()) sha = q.sha;      // quarantined: the vault recorded the hash
    if (sha.empty()) { unsigned long long sz; if (is_plain_file(t.path, sz)) sha256_file(t.path, sha); }
    if (sha.empty()) { toast("The file is no longer available, so its hash is unknown."); return; }
    CurlReq r; std::string err; if (!intel_build(sha, r, err)) { fl_alert("%s", err.c_str()); return; }
    int prov = g_cfg.geti("intel_provider", 0); std::string name = t.name;
    set_label(lb_detail, "Looking up " + sha.substr(0, 16) + "... (only the hash is sent)");
    if (!curl_async(r, [prov, sha, name](bool ok, int http, const std::string &body, const std::string &e) {
            std::string res = ok ? intel_summary(prov, http, body) : "Lookup failed: " + e;
            log_to(td_scan, tb_scan, "Lookup " + name + " sha256 " + sha + ": " + res); set_label(lb_detail, name + ": " + res); toast("Lookup finished - see the line under the list.");   // v4: a modal box here stalled the pump
        }, err)) fl_alert("%s", err.c_str());
}
static void cb_recent(Fl_Widget *, void *) {
    int days = atoi(in_recent->value()); if (days < 1 || days > 3650) { fl_alert("Days must be 1-3650."); return; }
    std::string dir = trim(in_dldir->value()); std::error_code ec; if (!fs::is_directory(P(dir), ec)) { fl_alert("Folder not found:\n%s", dir.c_str()); return; }
    auto files = recent_files(dir, days); if (g_nl_skipped > 0) fl_alert("%d file(s) with a newline in the name cannot be scanned from a list and were skipped.", g_nl_skipped.load());   // v3
    if (files.empty()) { toast("No files changed in the last " + std::to_string(days) + " day(s)."); return; }
    QJob j; j.listfile = write_listfile(files); j.nlist = files.size(); j.reason = "recent files"; if (j.listfile.empty()) { fl_alert("Cannot write the file list."); return; }
    start_scan_job(std::move(j), true);
}

// ---- update ---------------------------------------------------------------------------------
static void cb_update(Fl_Widget *, void *) {
    if (g_upd) { toast("An update is already running."); return; }
    std::string err; auto a = update_args(err); if (a.empty()) { fl_alert("%s", err.c_str()); return; }
    auto p = std::make_unique<Proc>(); if (!p->start(a, err)) { fl_alert("%s", err.c_str()); return; }
    g_upd = std::move(p); tb_upd->text(""); log_to(td_upd, tb_upd, "Starting freshclam..."); b_update->deactivate(); b_updstop->activate(); show_page(PG_UPDATE);
}
static void cb_updstop(Fl_Widget *, void *) { if (g_upd) { g_upd->kill(); log_to(td_upd, tb_upd, "Cancelling..."); } }

// ---- quarantine -----------------------------------------------------------------------------
static void refresh_quarantine() {
    g_qitems = q_list(); std::vector<Row> v; unsigned long long tot = 0;
    for (auto &q : g_qitems) { tot += q.size; Row r; r.c = {tstamp("%Y-%m-%d %H:%M", q.when), sane(q.threat), sane(q.path), human(q.size)}; v.push_back(r); }
    tbl_q->set(v); set_label(lb_qinfo, std::to_string(g_qitems.size()) + " item(s), " + human(tot) + " in " + sane(qdir()));
}
static std::vector<std::string> q_selected() { std::vector<std::string> v; for (size_t i : tbl_q->selected()) if (i < g_qitems.size()) v.push_back(g_qitems[i].id); return v; }
static void cb_qrestore(Fl_Widget *, void *) {
    auto ids = q_selected(); if (ids.empty()) { toast("Select an item first."); return; }
    if (fl_choice("The restored file is still infected.\nRestore it anyway?", "Cancel", "Restore", nullptr) != 1) return;
    size_t ok = 0;
    for (auto &id : ids) {
        std::string out, err;
        if (!q_restore(id, out, err)) {
            if (starts_with(err, "INTEGRITY") && fl_choice("%s\n\nRestore anyway?", "Cancel", "Restore anyway", nullptr, err.c_str()) == 1 && q_restore(id, out, err, "", true)) { ok++; continue; }
            fl_alert("Restore failed: %s", err.c_str()); break;
        }
        ok++;
    }
    refresh_quarantine(); refresh_home(); if (ok) toast(std::to_string(ok) + " file(s) restored");
}
static void cb_qdelete(Fl_Widget *, void *) {
    auto ids = q_selected(); if (ids.empty()) { toast("Select an item first."); return; }
    if (fl_choice("Permanently delete %d item(s)?", "Cancel", "Delete", nullptr, (int)ids.size()) != 1) return;
    for (auto &id : ids) { std::string err; if (!q_delete(id, err)) { fl_alert("Delete failed: %s", err.c_str()); break; } }
    refresh_quarantine(); refresh_home();
}
static void cb_qall(Fl_Widget *, void *) {
    if (g_qitems.empty()) return;
    if (fl_choice("Permanently delete ALL %d quarantined items?", "Cancel", "Delete all", nullptr, (int)g_qitems.size()) != 1) return;
    auto items = g_qitems; size_t failed = 0; for (auto &q : items) { std::string err; if (!q_delete(q.id, err)) failed++; }
    refresh_quarantine(); refresh_home(); if (failed) fl_alert("%d item(s) could not be deleted.", (int)failed);      // v4: failures were silent
}
static std::string choose_save(const char *title, const std::string &preset) {
    Fl_Native_File_Chooser fc; fc.title(title); fc.type(Fl_Native_File_Chooser::BROWSE_SAVE_FILE); fc.preset_file(preset.c_str()); fc.options(Fl_Native_File_Chooser::SAVEAS_CONFIRM);
    return fc.show() == 0 && fc.filename() ? fc.filename() : "";
}
static void cb_qsandbox(Fl_Widget *, void *) {
    auto ids = q_selected(); if (ids.size() != 1) { toast("Select exactly one item."); return; }
    std::string d = choose(true, "Folder for a read-only analysis copy"); if (d.empty()) return;
    std::string out, err; if (!q_restore(ids[0], out, err, d)) fl_alert("Failed: %s", err.c_str()); else fl_message("Analysis copy written (read-only, name ends in .infected; the item stays in the vault):\n%s", out.c_str());
}
static void cb_qexport(Fl_Widget *, void *) {
    std::string f = choose_save("Save signed evidence manifest", "clamgui-evidence-" + tstamp("%Y%m%d", time(nullptr)) + ".json"); if (f.empty()) return;
    std::string msg; bool ok = q_export(f, msg); if (ok) fl_message("%s", msg.c_str()); else fl_alert("%s", msg.c_str());
}
static void cb_qverify(Fl_Widget *, void *) {
    std::string f = choose(false, "Choose the evidence manifest (.json)"); if (f.empty()) return;
    std::string msg; bool ok = q_verify_export(f, msg); if (ok) fl_message("%s", msg.c_str()); else fl_alert("%s", msg.c_str());
}
static void cb_qopen(Fl_Widget *, void *) { make_private_dir(qdir()); open_path(qdir()); }

// ---- reports --------------------------------------------------------------------------------
static void refresh_reports() { std::vector<Row> rows; g_replist.clear(); report_rows(rows, g_replist, 500); tbl_rep->set(rows); tb_rep->text(""); }
static void cb_rep(Fl_Widget *, void *) { auto s = tbl_rep->selected(); if (s.empty() || s.back() >= g_replist.size()) return; std::string t; if (read_file(g_replist[s.back()], t, 4u << 20)) set_text(tb_rep, t); }
static void cb_repdel(Fl_Widget *, void *) { auto s = tbl_rep->selected(); if (s.empty()) { toast("Select a report first."); return; } std::error_code ec; for (size_t i : s) if (i < g_replist.size()) fs::remove(P(g_replist[i]), ec); refresh_reports(); refresh_home(); }
static void cb_repopen(Fl_Widget *, void *) { make_private_dir(reports_dir()); open_path(reports_dir()); }

// ---- real-time + managed clamd (the same daemon serves fast GUI scans and real-time protection)
static void rt_ui() {
    b_rt->label(g_rtstage ? "Stop protection" : "Turn on protection"); b_rt->kind = g_rtstage ? Btn::SECONDARY : Btn::PRIMARY; b_rt->redraw();
}
static void daemon_start(bool say = true) {
    if (g_clamd) return;
    std::string cd = g_cfg.get("clamd"), err;
    if (cd.empty() || !is_exec_file(cd)) { if (say) log_to(td_rt, tb_rt, "clamd was not found - set its path on the Settings page."); return; }
    if (!has_any_db(db_dir())) { if (say) log_to(td_rt, tb_rt, "No virus database yet - install one on the Updates page."); return; }
    if (!write_daemon_conf(err)) { log_to(td_rt, tb_rt, err); return; }
    auto p = std::make_unique<Proc>(); if (!p->start({cd, "--config-file=" + daemon_conf()}, err)) { log_to(td_rt, tb_rt, "ERROR: " + err); return; }
    g_clamd = std::move(p); g_daemon_ready = false; log_to(td_rt, tb_rt, "Starting clamd (loading signatures can take a while)..."); refresh_db_status();
}
static void daemon_stop() { if (g_clamd) g_clamd->kill(); g_daemon_ready = false; }
static void daemon_settings_changed() {       // engine / scan options changed: restart the daemon so it re-reads them
    bool want = g_cfg.geti("engine", 0) == 1 || g_rtstage != 0;
    if (g_clamd) { g_daemon_restart = want; daemon_stop(); } else if (want) daemon_start(false);
}
static void rt_off(const char *why) { g_rtstage = 0; rt_ui(); set_label(lb_rt, why); refresh_db_status(); tray_refresh(); }
static void rt_stop() {
    if (g_rt) g_rt->kill();
    g_rtstage = 0; if (g_cfg.geti("engine", 0) != 1) daemon_stop();      // keep the daemon when it also serves fast scans
    rt_off("Real-time protection is off.");
}
static void rt_start_clamrt() {
    std::string err; auto a = build_clamrt_args(err); if (a.empty()) { log_to(td_rt, tb_rt, err); rt_stop(); return; }
    auto p = std::make_unique<Proc>(); if (!p->start(a, err)) { log_to(td_rt, tb_rt, "ERROR: " + err); rt_stop(); return; }
    g_rt = std::move(p); g_rtstage = 2; rt_ui(); set_label(lb_rt, "Real-time protection is on."); log_to(td_rt, tb_rt, "clamrt started."); refresh_db_status(); tray_refresh();
}
static void cb_rt(Fl_Widget *, void *) {
    if (g_rtstage != 0) { log_to(td_rt, tb_rt, "Stopping..."); rt_stop(); return; }
    if (g_rt) { toast("The previous session is still shutting down - try again in a second."); return; }
    g_cfg.set("rt_paths", in_rtpaths->value()); g_cfg.set("rt_action", std::to_string(ch_rtact->value())); g_cfg.set("rt_blockexec", ck_rtblock->value() ? "1" : "0"); g_cfg.save();
    std::string err; if (build_clamrt_args(err).empty()) { fl_alert("%s\n(clamrt is the real-time watcher from the clamrt project.)", err.c_str()); return; }
    if (g_cfg.get("clamd").empty() || !is_exec_file(g_cfg.get("clamd"))) { fl_alert("clamd was not found - set its path on the Settings page."); return; }
    if (!has_any_db(db_dir())) { fl_alert("Install a virus database first (Updates page)."); return; }
    tb_rt->text(""); g_rtstage = 1; rt_ui();
    if (g_clamd && g_daemon_ready) { set_label(lb_rt, "Starting clamrt..."); rt_start_clamrt(); }
    else { set_label(lb_rt, "Starting clamd..."); daemon_start(); if (!g_clamd) rt_off("Real-time protection is off."); }
    refresh_db_status();
}

// ---- schedule -------------------------------------------------------------------------------
static void refresh_sched() { set_text(tb_sched, sched_status()); }
static void cb_sched_apply(Fl_Widget *, void *) {
    std::string days; for (int i = 0; i < 7; i++) days += ck_day[i]->value() ? '1' : '0';
    std::string sp = trim(in_sscanp->value());
    if (ck_sscan->value() && sp.empty()) { fl_alert("Choose the folder the scheduled scan should check."); return; }
    g_cfg.set("sched_update_on", ck_supd->value() ? "1" : "0"); g_cfg.set("sched_update_time", trim(in_supdt->value()));
    g_cfg.set("sched_scan_on", ck_sscan->value() ? "1" : "0"); g_cfg.set("sched_scan_time", trim(in_sscant->value())); g_cfg.set("sched_scan_path", sp); g_cfg.set("sched_scan_days", days);
    std::string msg; bool ok = sched_apply(ck_supd->value(), trim(in_supdt->value()), ck_sscan->value(), trim(in_sscant->value()), days, msg);
    if (ok) { g_cfg.save(); toast(msg); } else fl_alert("%s", msg.c_str());
    refresh_sched();
}
static void cb_sched_pick(Fl_Widget *, void *) { std::string p = choose(true, "Folder for the scheduled scan"); if (!p.empty()) in_sscanp->value(p.c_str()); }

// ---- settings -------------------------------------------------------------------------------
static void cb_tool_pick(Fl_Widget *, void *d) { int i = (int)(intptr_t)d; std::string p = choose(false, "Choose the program"); if (!p.empty()) in_tool[i]->value(p.c_str()); }
static void cb_dir_pick(Fl_Widget *, void *d) { Fl_Input *w = (Fl_Input *)d; std::string p = choose(true, "Choose a folder"); if (!p.empty()) w->value(p.c_str()); }
static const char *TOOL_NAMES[] = {"clamscan", "freshclam", "clamd", "clamrt", "clamdscan"};
static void lock_managed() {                        // v4: policy-controlled settings are visibly read-only instead of silently reverting
    auto lk = [](Fl_Widget *w, const char *k) { if (g_cfg.managed.count(k)) { w->deactivate(); w->tooltip("Set by your administrator's policy"); } };
    lk(ch_action, "action"); lk(ck_arch, "scan_archives"); lk(ck_pua, "scan_pua"); lk(in_maxmb, "max_file_mb"); lk(in_excl, "excludes"); lk(ch_engine, "engine"); lk(ck_supd, "sched_update_on"); lk(in_supdt, "sched_update_time");
    lk(ck_sscan, "sched_scan_on"); lk(in_sscant, "sched_scan_time"); lk(in_sscanp, "sched_scan_path"); lk(ck_usb, "usb_autoscan"); lk(ck_dlw, "dl_watch"); lk(in_dldir, "dl_dir"); lk(in_recent, "recent_days"); lk(ck_notify, "notify"); lk(ch_intel, "intel_provider"); lk(in_reporturl, "report_url"); lk(ck_reppaths, "report_paths");
    lk(ck_allow, "allow_list"); lk(ck_vcache, "verdict_cache"); lk(ck_skip, "skip_unchanged"); lk(in_pubkey, "rules_pubkey");
}
static void load_settings_ui() {
    for (int i = 0; i < 5; i++) in_tool[i]->value(g_cfg.get(TOOL_NAMES[i]).c_str());
    in_db->value(g_cfg.get("db_dir").c_str()); in_qd->value(g_cfg.get("quarantine_dir").c_str()); in_certs->value(g_cfg.get("certs_dir").c_str());
    in_phost->value(g_cfg.get("proxy_host").c_str()); in_pport->value(g_cfg.get("proxy_port").c_str());
    ck_arch->value(g_cfg.geti("scan_archives", 1) != 0); ck_pua->value(g_cfg.geti("scan_pua", 0) != 0); in_maxmb->value(g_cfg.get("max_file_mb").c_str());
    ch_action->value(std::max(0, std::min(2, g_cfg.geti("action", 0)))); in_excl->value(g_cfg.get("excludes").c_str());
}
static void cb_detect(Fl_Widget *, void *) { int n = 0; for (int i = 0; i < 5; i++) { std::string p = find_tool(TOOL_NAMES[i]); in_tool[i]->value(p.c_str()); if (!p.empty()) n++; } toast(std::to_string(n) + " of 5 programs found - press Save to keep them."); }
static void cb_save(Fl_Widget *, void *) {
    int mb = atoi(in_maxmb->value()); if (mb < 1 || mb > 4000) { fl_alert("Maximum file size must be 1-4000 MB."); return; }
    std::string pp = trim(in_pport->value()); if (!pp.empty()) { int p = atoi(pp.c_str()); if (p < 1 || p > 65535) { fl_alert("Proxy port must be 1-65535."); return; } }
    for (const char *s : {in_db->value(), in_qd->value()}) if (!*s || trim(s).empty()) { fl_alert("Database and quarantine folders cannot be empty."); return; }
    for (int i = 0; i < 5; i++) { std::string v = trim(in_tool[i]->value()); if (!v.empty() && !is_exec_file(v)) { fl_alert("%s: \"%s\" is not an executable file.", TOOL_NAMES[i], v.c_str()); return; } }   // v4: validate all before changing any
    auto before = g_cfg.kv;
    for (int i = 0; i < 5; i++) g_cfg.set(TOOL_NAMES[i], trim(in_tool[i]->value()));
    g_cfg.set("db_dir", trim(in_db->value())); g_cfg.set("quarantine_dir", trim(in_qd->value())); g_cfg.set("certs_dir", trim(in_certs->value()));
    g_cfg.set("proxy_host", trim(in_phost->value())); g_cfg.set("proxy_port", pp);
    g_cfg.set("scan_archives", ck_arch->value() ? "1" : "0"); g_cfg.set("scan_pua", ck_pua->value() ? "1" : "0"); g_cfg.set("max_file_mb", std::to_string(mb));
    g_cfg.set("action", std::to_string(ch_action->value())); g_cfg.set("excludes", in_excl->value());
    if (!g_cfg.save()) { fl_alert("Cannot save settings to %s", g_cfg.path().c_str()); return; }
    audit_settings(before); overlay_policy(); load_settings_ui(); daemon_settings_changed();
    refresh_db_status(); refresh_quarantine(); toast("Settings saved");
}
#ifdef _WIN32
static void cb_shell_on(Fl_Widget *, void *) {
    std::string exe = exe_path(); std::wstring cmd = L"\"" + u2w(exe) + L"\" \"%1\""; bool ok = true;
    for (const wchar_t *base : {L"Software\\Classes\\*\\shell\\ClamGUI", L"Software\\Classes\\Directory\\shell\\ClamGUI"}) {
        HKEY k; std::wstring b = base, c = b + L"\\command";
        if (RegCreateKeyExW(HKEY_CURRENT_USER, b.c_str(), 0, nullptr, 0, KEY_SET_VALUE, nullptr, &k, nullptr) == ERROR_SUCCESS) { const wchar_t *t = L"Scan with ClamGUI"; RegSetValueExW(k, nullptr, 0, REG_SZ, (const BYTE *)t, (DWORD)((wcslen(t) + 1) * 2)); RegCloseKey(k); } else ok = false;
        if (RegCreateKeyExW(HKEY_CURRENT_USER, c.c_str(), 0, nullptr, 0, KEY_SET_VALUE, nullptr, &k, nullptr) == ERROR_SUCCESS) { RegSetValueExW(k, nullptr, 0, REG_SZ, (const BYTE *)cmd.c_str(), (DWORD)((cmd.size() + 1) * 2)); RegCloseKey(k); } else ok = false;
    }
    fl_message("%s", ok ? "Explorer context menu \"Scan with ClamGUI\" installed for this user." : "Could not write the registry keys.");
}
static void cb_shell_off(Fl_Widget *, void *) {
    RegDeleteTreeW(HKEY_CURRENT_USER, L"Software\\Classes\\*\\shell\\ClamGUI"); RegDeleteTreeW(HKEY_CURRENT_USER, L"Software\\Classes\\Directory\\shell\\ClamGUI");
    toast("Explorer context menu entry removed.");
}
#endif
// exclude presets (appended to the exclude list, never duplicated)
static void cb_preset(Fl_Widget *w, void *) {
    static const char *rx[] = {
        "", "[/\\\\](\\.cache|Cache|Code Cache|GPUCache|Cache2)[/\\\\]",                  // browser / app caches
        "\\.(vdi|vmdk|qcow2|vhdx?|ova|vbox-prev)$",                                          // virtual-machine disk images
        "[/\\\\]node_modules[/\\\\]"};                                                  // node_modules trees
    int i = ((Fl_Choice *)w)->value(); if (i <= 0 || i > 3 || !in_excl->active()) return;
    std::string cur = in_excl->value();
    for (auto &l : split(cur, '\n')) if (trim(l) == rx[i]) return;
    if (!cur.empty() && cur.back() != '\n') cur += '\n';
    in_excl->value((cur + rx[i]).c_str());
}
static void load_auto_ui() {
    ch_engine->value(g_cfg.geti("engine", 0) == 1 ? 1 : 0); ck_usb->value(g_cfg.geti("usb_autoscan", 0) != 0); ck_dlw->value(g_cfg.geti("dl_watch", 0) != 0); in_dldir->value(g_cfg.get("dl_dir").c_str());
    in_recent->value(g_cfg.get("recent_days").c_str()); ck_notify->value(g_cfg.geti("notify", 1) != 0); ck_tray->value(g_cfg.geti("close_to_tray", 1) != 0);
    ch_intel->value(std::max(0, std::min(2, g_cfg.geti("intel_provider", 0)))); in_ikenv->value(g_cfg.get("intel_key_env").c_str()); in_iurl->value(g_cfg.get("intel_url").c_str());
    in_policy->value(g_cfg.get("policy_src").c_str()); in_reporturl->value(g_cfg.get("report_url").c_str()); ck_reppaths->value(g_cfg.geti("report_paths", 1) != 0);
}
static void cb_auto_apply(Fl_Widget *, void *) {
    int d = atoi(in_recent->value()); if (d < 1 || d > 3650) { fl_alert("Look-back days must be 1-3650."); return; }
    std::string url = trim(in_reporturl->value()), e; if (!url.empty() && !url_ok(url, e)) { fl_alert("Report URL: %s", e.c_str()); return; }
    std::string iu = trim(in_iurl->value()); if (!iu.empty() && !url_ok(iu, e)) { fl_alert("Lookup URL: %s", e.c_str()); return; }
    std::string ke = trim(in_ikenv->value()); for (char c : ke) if (!isalnum((unsigned char)c) && c != '_') { fl_alert("The key variable name may only contain letters, digits and _."); return; }
    auto before = g_cfg.kv;
    g_cfg.set("engine", std::to_string(ch_engine->value())); g_cfg.set("usb_autoscan", ck_usb->value() ? "1" : "0"); g_cfg.set("dl_watch", ck_dlw->value() ? "1" : "0"); g_cfg.set("dl_dir", trim(in_dldir->value()));
    g_cfg.set("recent_days", std::to_string(d)); g_cfg.set("notify", ck_notify->value() ? "1" : "0"); g_cfg.set("close_to_tray", ck_tray->value() ? "1" : "0");
    g_cfg.set("intel_provider", std::to_string(ch_intel->value())); g_cfg.set("intel_key_env", ke); g_cfg.set("intel_url", iu);
    g_cfg.set("policy_src", trim(in_policy->value())); g_cfg.set("report_url", url); g_cfg.set("report_paths", ck_reppaths->value() ? "1" : "0");
    std::string pm; apply_policy(pm); overlay_policy();
    if (!g_cfg.save()) { fl_alert("Cannot save settings."); return; }
    audit_settings(before); daemon_settings_changed(); tray_refresh();
    std::string st = std::string(ck_dlw->value() ? "Watching downloads. " : "") + (ck_usb->value() ? "Scanning inserted drives. " : "") + (tray_active() ? "Tray icon active." : "No tray icon available: closing the window quits.");
    load_auto_ui(); load_settings_ui(); lock_managed(); refresh_db_status();
    set_label(lb_auto, st); set_label(lb_adv, pm.empty() ? (g_cfg.managed.empty() ? "" : "Policy active.") : pm);
    toast(pm.empty() ? "Saved" : pm);
}
static void cb_dl_pick(Fl_Widget *, void *) { std::string p = choose(true, "Folder to watch"); if (!p.empty()) in_dldir->value(p.c_str()); }
#ifndef _WIN32
static void cb_fm_on(Fl_Widget *, void *) { std::string m; fm_install(m); fl_message("%s", m.c_str()); }
static void cb_fm_off(Fl_Widget *, void *) { std::string m; fm_remove(m); toast(m); }
static void cb_unit(Fl_Widget *, void *) { fl_message("Run in a terminal:\n\n    clamgui --print-systemd-unit | sudo tee /etc/systemd/system/clamgui.service\n\nThe unit runs clamd + clamrt in the background without the GUI (see the guide for the install steps)."); }
#else
static void cb_svc_on(Fl_Widget *, void *) {
    std::string m; bool ok = is_admin() ? service_install_now(m) : service_elevated(L"--install-service-elevated", m); if (ok) fl_message("%s", m.c_str()); else fl_alert("%s", m.c_str());
}
static void cb_svc_off(Fl_Widget *, void *) {
    std::string m; bool ok = is_admin() ? service_remove_now(m) : service_elevated(L"--remove-service-elevated", m); if (ok) fl_message("%s", m.c_str()); else fl_alert("%s", m.c_str());
}
#endif
static void cb_about(Fl_Widget *, void *) {
    std::string out; std::string v = g_cfg.get("clamscan").empty() ? "not found" : (run_capture({g_cfg.get("clamscan"), "--version"}, out, 10), trim(out));
    fl_message("ClamGUI v" CLAMGUI_VERSION "\nA graphical front-end for ClamAV.\n\nEngine: %s\nConfig: %s\nData:   %s\n\nClamAV is (C) Cisco Systems, Inc. - GPLv2.", v.c_str(), config_dir().c_str(), data_dir().c_str());
}

// ---- pump: runs every 50 ms on the UI thread; drains child output without ever blocking
static bool drain(Proc &p, const std::function<void(const std::string &)> &line, const std::function<bool(int)> &ex) {
    Msg m; auto t0 = std::chrono::steady_clock::now();
    while (p.pop(m, false)) {
        if (m.type == 0) line(m.s); else return ex(m.code);
        if (std::chrono::steady_clock::now() - t0 > std::chrono::milliseconds(30)) break;       // keep the UI responsive
    }
    return false;
}
static void usb_poll() {
    if (!g_cfg.geti("usb_autoscan", 0)) { g_usb_init = false; return; }
    auto cur = removable_mounts(); std::set<std::string> now(cur.begin(), cur.end());
    if (!g_usb_init) { g_usb_known = now; g_usb_init = true; return; }           // drives already present at start are not scanned
    for (auto &m : cur) if (!g_usb_known.count(m)) { QJob j; j.targets = {m}; j.reason = "USB drive " + m; g_jobq.push_back(std::move(j)); log_to(td_scan, tb_scan, "Drive inserted: " + m + " - scan queued"); toast("Drive inserted - scanning " + m); }
    g_usb_known = now;
}
static void dl_poll() {
    if (!g_cfg.geti("dl_watch", 0)) { g_dl_seen.clear(); g_dl_first = true; g_dlwatch.set(""); return; }
    std::string dir = g_cfg.get("dl_dir"); if (dir != g_dl_dir_seen) { g_dl_seen.clear(); g_dl_first = true; g_dl_dir_seen = dir; }
    std::error_code ec; if (!fs::is_directory(P(dir), ec)) return;
    // v5: list the folder only after a change event, while a file is still settling, or as a slow fallback (network drives send no events)
    g_dlwatch.set(dir); bool event = g_dlwatch.changed(), pending = false; for (auto &x : g_dl_seen) if (!x.second.scanned) pending = true;
    if (!g_dl_first && !event && !pending && g_dlwatch.watching() && ++g_dl_idle < 10) return;
    g_dl_idle = 0;
    auto files = new_stable_files(dir, g_dl_seen, g_dl_first); if (files.empty()) return;
    QJob j; j.listfile = write_listfile(files); j.nlist = files.size(); j.reason = "new download"; if (j.listfile.empty()) return;
    g_jobq.push_back(std::move(j));
}
static void kill_children() { if (g_scan && !g_scan->finished) g_scan->stop(); if (g_upd) g_upd->kill(); if (g_rt) g_rt->kill(); if (g_clamd) g_clamd->kill(); }
static void pump(void *) {
    if (g_sigquit) { kill_children(); g_quit = true; return; }
    Fl::repeat_timeout(0.05, pump);         // v4: schedule first - a modal dialog opened from here must not stop the pump
    static bool inside = false; if (inside) return; inside = true;
    curl_pump();
    if (g_scan && !g_scan->finished) {
        bool done = drain(*g_scan->proc, [](const std::string &l) { g_scan->handle(l); }, [](int c) {
            if (!g_scan->on_exit(c)) return false;                     // confirmation pass started
            log_to(td_scan, tb_scan, "Report saved: " + g_scan->repPath);
            std::string note = post_scan(*g_scan, false); if (!note.empty()) log_to(td_scan, tb_scan, note);
            prune_reports(); scan_buttons(); tray_refresh(); return true; });
        update_counts();
        if (done) { refresh_reports(); refresh_home(); toast(g_scan->stopped ? "Scan stopped" : g_scan->open_threats() > 0 ? "Scan finished: threats found" : "Scan finished"); }
    }
    if (!(g_scan && !g_scan->finished) && !g_jobq.empty()) { QJob j = std::move(g_jobq.front()); g_jobq.pop_front(); start_scan_job(std::move(j), false); }
    if (g_upd) {
        bool done = drain(*g_upd, [](const std::string &l) { log_to(td_upd, tb_upd, l); }, [](int c) { log_to(td_upd, tb_upd, c == 0 ? "Update finished." : "Update failed (exit code " + std::to_string(c) + ")."); toast(c == 0 ? "Definitions updated" : "Update failed"); return true; });
        if (done) { g_upd.reset(); b_update->activate(); b_updstop->deactivate(); daemon_settings_changed(); refresh_db_status(); }
    }
    if (g_clamd && !g_daemon_ready && ++g_ping_tick >= 20) {                  // ~1 s: ask the daemon directly (its ready line may be buffered)
        g_ping_tick = 0;
        if (clamd_ping()) { g_daemon_ready = true; log_to(td_rt, tb_rt, "clamd is ready."); if (g_rtstage == 1) rt_start_clamrt(); refresh_db_status(); tray_refresh(); }
    }
    if (g_clamd) {
        bool done = drain(*g_clamd, [](const std::string &l) {
            log_to(td_rt, tb_rt, "clamd: " + l);
            if (!g_daemon_ready && clamd_ready_line(l)) { g_daemon_ready = true; log_to(td_rt, tb_rt, "clamd is ready."); if (g_rtstage == 1) rt_start_clamrt(); refresh_db_status(); } },
            [](int c) { log_to(td_rt, tb_rt, "clamd exited (code " + std::to_string(c) + ")."); g_daemon_ready = false; if (g_rt) g_rt->kill(); return true; });
        if (done) {
            g_clamd.reset(); g_daemon_ready = false;
            if (g_rtstage) rt_off("Real-time protection stopped (clamd exited).");
            if (g_daemon_restart) { g_daemon_restart = false; daemon_start(false); }
            refresh_db_status(); tray_refresh();
        }
    }
    if (g_rt) {
        bool done = drain(*g_rt, [](const std::string &l) { log_to(td_rt, tb_rt, l); }, [](int c) { log_to(td_rt, tb_rt, "clamrt exited (code " + std::to_string(c) + ")."); return true; });
        if (done) { g_rt.reset(); if (g_rtstage == 2) { if (g_cfg.geti("engine", 0) != 1 && g_clamd) g_clamd->kill(); rt_off("Real-time protection stopped (clamrt exited)."); } }
    }
    if (++g_tick >= 60) { g_tick = 0; usb_poll(); dl_poll(); canary_poll(); }           // every ~3 s
    inside = false;
}
static void do_quit() { kill_children(); g_cfg.save(); g_quit = true; }
static void cb_close(Fl_Widget *w, void *) {
    if (Fl::event() == FL_SHORTCUT && Fl::event_key() == FL_Escape) return;                      // v4: Esc no longer closes the app
    if (tray_active() && g_cfg.geti("close_to_tray", 1)) { w->hide(); return; }               // stay in the tray (watchers keep running)
    bool busy = (g_scan && !g_scan->finished) || g_upd || g_rtstage;
    if (busy && fl_choice("A scan, update or real-time protection is still running.\nQuit and stop it?", "Keep running", "Quit", nullptr) != 1) return;
    do_quit();
}

// ---- navigation, window, layout --------------------------------------------------------------
static void show_page(int p) {
    if (p < 0 || p >= PG_COUNT) return;
    g_cur = p;
    for (int i = 0; i < PG_COUNT; i++) { if (i == p) g_page[i]->show(); else g_page[i]->hide(); g_nav[i]->current = i == p; g_nav[i]->redraw(); }
    set_label(g_title, PG_NAME[p]); set_label(g_subtitle, PG_SUB[p]);
    if (p == PG_HOME) refresh_home(); else if (p == PG_QUAR) refresh_quarantine(); else if (p == PG_REPORT) refresh_reports(); else if (p == PG_SCHED) refresh_sched(); else if (p == PG_UPDATE) refresh_db_status(); else if (p == PG_PROT) refresh_protect(); else if (p == PG_TRUST) refresh_trust();
    g_win->redraw();
}
// ---- v5: protection (canaries, rule packs) and trust (allow list, audit log) -------------------
static void refresh_protect() {
    std::vector<Row> rows;
    for (auto &c : canary_check()) { Row r; r.tone = c.state.empty() ? 1 : 3; r.c = {c.state.empty() ? "Intact" : c.state == "missing" ? "MISSING" : "CHANGED", sane(c.path)}; rows.push_back(r); }
    tbl_canary->set(rows);
    rows.clear(); g_packs = rules_list(); for (auto &n : g_packs) { Row r; r.tone = 1; r.c = {n, "Installed"}; rows.push_back(r); }
    tbl_packs->set(rows);
    in_pubkey->value(g_cfg.get("rules_pubkey").c_str()); ck_vcache->value(g_cfg.geti("verdict_cache", 1) != 0); ck_skip->value(g_cfg.geti("skip_unchanged", 0) != 0);
}
static void cb_canary_plant(Fl_Widget *, void *) {
    std::string d = choose(true, "Choose a folder to protect with a canary file", home_dir()); if (d.empty()) return;
    std::string out; if (!canary_plant(d, out)) fl_alert("%s", out.c_str()); else toast("Canary planted");
    refresh_protect(); refresh_home();
}
static void cb_canary_remove(Fl_Widget *, void *) {
    if (canary_load().empty()) { toast("There are no canary files."); return; }
    if (fl_choice("Remove all canary files?\nChanged ones are left on disk.", "Cancel", "Remove", nullptr) != 1) return;
    size_t d, k; canary_remove(d, k); g_canary_seen.clear(); refresh_protect(); refresh_home(); tray_refresh();
    toast(std::to_string(d) + " removed" + (k ? ", " + std::to_string(k) + " changed file(s) kept" : ""));
}
static void canary_poll() {
    auto alerts = canary_new_alerts(g_canary_seen); if (alerts.empty()) return;
    for (auto &c : alerts) { log_to(td_rt, tb_rt, "CANARY " + c.state + ": " + c.path); log_to(td_scan, tb_scan, "CANARY " + c.state + ": " + c.path); }
    std::string first = c_text(alerts[0]);
    refresh_home(); if (g_cur == PG_PROT) refresh_protect(); tray_refresh(); toast("Canary alert: " + first);
    notify("ClamGUI: possible ransomware", first);
}
static void cb_canary_check(Fl_Widget *, void *) { canary_poll(); refresh_protect(); refresh_home(); toast(g_canary_seen.empty() ? "All canary files are intact" : std::to_string(g_canary_seen.size()) + " canary file(s) broken"); }
static void cb_pubkey_pick(Fl_Widget *, void *) { std::string p = choose(false, "Publisher's public key (PEM)"); if (!p.empty()) in_pubkey->value(p.c_str()); }
static void save_keys(std::initializer_list<std::pair<const char *, std::string>> kv) {
    auto before = g_cfg.kv;
    for (auto &p : kv) if (!g_cfg.managed.count(p.first)) g_cfg.set(p.first, p.second);
    if (!g_cfg.save()) fl_alert("Cannot save settings."); else audit_settings(before);
}
static void cb_pubkey_save(Fl_Widget *, void *) { save_keys({{"rules_pubkey", trim(in_pubkey->value())}}); toast("Publisher key saved"); }
static void cb_cache_toggle(Fl_Widget *, void *) { save_keys({{"verdict_cache", ck_vcache->value() ? "1" : "0"}, {"skip_unchanged", ck_skip->value() ? "1" : "0"}}); }
static void cb_pack_install(Fl_Widget *, void *) {
    std::string f = choose(false, "Signed rule pack (.yar, with .sig next to it)"); if (f.empty()) return;
    std::string msg; fl_cursor(FL_CURSOR_WAIT); Fl::check(); bool ok = rules_install(f, "", msg); fl_cursor(FL_CURSOR_DEFAULT);
    if (ok) { toast(msg); daemon_settings_changed(); } else fl_alert("%s", msg.c_str());
    refresh_protect();
}
static void cb_pack_remove(Fl_Widget *, void *) {
    auto s = tbl_packs->selected(); if (s.empty() || s[0] >= g_packs.size()) { toast("Select a rule pack first."); return; }
    if (rules_remove(g_packs[s[0]])) { toast("Rule pack removed"); daemon_settings_changed(); }
    refresh_protect();
}
static void refresh_trust() {
    g_allow = allow_load(); std::vector<Row> rows;
    for (auto &a : g_allow) { Row r; bool gone = a.expires && a.expires <= time(nullptr); r.tone = gone ? 2 : 0; r.c = {tstamp("%Y-%m-%d", a.added), !a.expires ? "Never" : gone ? "Expired" : tstamp("%Y-%m-%d", a.expires), sane(a.note), a.sha}; rows.push_back(r); }
    tbl_allow->set(rows); ck_allow->value(g_cfg.geti("allow_list", 1) != 0);
    std::string m; std::vector<AuditRow> log; bool ok = audit_verify(m, "", &log);
    rows.clear();
    for (size_t i = log.size(); i-- > 0 && rows.size() < 300;) { Row r; r.tone = log[i].event == "detection" || log[i].event == "canary-ALERT" ? 3 : 0; r.c = {sane(log[i].when), sane(log[i].event), sane(log[i].detail)}; rows.push_back(r); }
    tbl_audit->set(rows); set_label(lb_audit, m); lb_audit->labelcolor(ok ? T.ok : T.bad);
}
static void cb_allow_remove(Fl_Widget *, void *) {
    auto s = tbl_allow->selected(); if (s.empty()) { toast("Select an entry first."); return; }
    std::vector<std::string> shas; for (size_t i : s) if (i < g_allow.size()) shas.push_back(g_allow[i].sha);
    for (auto &h : shas) allow_edit(h, false, 0, "");
    refresh_trust(); toast("Removed from the allow list");
}
static void cb_allow_toggle(Fl_Widget *, void *) { save_keys({{"allow_list", ck_allow->value() ? "1" : "0"}}); refresh_trust(); }
static void cb_audit_verify(Fl_Widget *, void *) { refresh_trust(); toast("Audit log checked"); }
static void cb_audit_head(Fl_Widget *, void *) {
    std::string m, h; if (!audit_verify(m, "", nullptr, &h)) { fl_alert("%s", m.c_str()); return; }
    Fl::copy(h.c_str(), (int)h.size(), 1); toast("Head copied - keep it somewhere else to detect truncation");
}
static void cb_explain(Fl_Widget *, void *) {
    auto s = tbl_det->selected(); if (s.empty() || s[0] >= g_det.size()) { toast("Select a detection first."); return; }
    const Threat &t = g_det[s[0]];
    std::string text = explain_file(t.path, t.name) + "\nStatus: " + t.action + "\n";
    if (!g_explain) {
        auto *keep = Fl_Group::current(); Fl_Group::current(nullptr);
        g_explain = new Fl_Double_Window(640, 380, "About this detection"); g_explain->color(T.bg);
        g_explain_td = mklog(10, 10, 620, 360, g_explain_tb); g_explain->resizable(g_explain_td); g_explain->end(); Fl_Group::current(keep);
    }
    g_explain->color(T.bg); g_explain_td->color(T.input); g_explain_td->textcolor(T.text);
    set_text(g_explain_tb, text); g_explain_td->scroll(0, 0); g_explain->show(); g_explain->redraw();
}
static void cb_allow(Fl_Widget *, void *) {
    auto s = tbl_det->selected(); if (s.size() != 1 || s[0] >= g_det.size()) { toast("Select one detection first."); return; }
    if (!g_cfg.geti("allow_list", 1)) { fl_alert("The allow list is switched off (see Trust & audit)."); return; }
    Threat &t = g_det[s[0]]; unsigned long long sz;
    if (t.sha.empty() && is_plain_file(t.path, sz)) sha256_file(t.path, t.sha);
    if (t.sha.empty()) { toast("The file is no longer available, so it cannot be identified."); return; }
    int c = fl_choice("Treat this exact file content as a false positive?\nIt will not be quarantined or deleted again.\n\nLook up the hash first if you are unsure.", "Cancel", "For 30 days", "Always"); if (c != 1 && c != 2) return;
    if (!allow_edit(t.sha, true, c == 1 ? 30 : 0, t.name + " - " + u8(P(t.path).filename()))) { fl_alert("Cannot save the allow list."); return; }
    if (t.done && t.action != "quarantined" && t.action != "deleted") t.action = "allowed (false positive list)";
    refresh_det(); refresh_home(); toast("Added to the allow list");
}

static void cb_nav(Fl_Widget *, void *d) { show_page((int)(intptr_t)d); }
static void rebuild(void *) {                       // theme change: recreate the window with the new colours, keep logs and results
    int x = g_win->x(), y = g_win->y(), w = g_win->w(), h = g_win->h(), page = g_cur;
    std::string typed = in_path->value();
    Fl::remove_timeout(toast_hide); Fl_Double_Window *old = g_win; old->hide(); Fl::delete_widget(old);
    build_gui(); in_path->value(typed.c_str()); g_win->resize(x, y, w, h); g_win->show(); show_page(page);
}
static void cb_theme(Fl_Widget *, void *) { g_cfg.set("theme", g_cfg.geti("theme", 0) == 1 ? "0" : "1"); g_cfg.save(); Fl::add_timeout(0, rebuild); }
// "file:///a%20b\r\n..." or plain paths, one per line -> local paths that exist
static std::vector<std::string> parse_drop(const std::string &text) {
    std::vector<std::string> v;
    for (auto &l : split(text, '\n')) {
        std::string s = l; while (!s.empty() && (s.back() == '\r' || s.back() == '\0')) s.pop_back(); if (s.empty() || s[0] == '#') continue;
        if (starts_with(s, "file://")) {
            s.erase(0, 7); if (starts_with(s, "localhost/")) s.erase(0, 9);
            std::string d = unesc(s);
#ifdef _WIN32
            if (d.size() > 2 && d[0] == '/' && d[2] == ':') d.erase(0, 1);
#endif
            s = d;
        }
        std::error_code ec; if (P(s).is_absolute() && fs::exists(P(s), ec)) v.push_back(s);
    }
    return v;
}
class MainWindow : public Fl_Double_Window {
public:
    using Fl_Double_Window::Fl_Double_Window;
    int handle(int e) override {
        if (e == FL_DND_ENTER || e == FL_DND_DRAG || e == FL_DND_LEAVE || e == FL_DND_RELEASE) { Fl::belowmouse(this); return 1; }   // accept drops anywhere; FLTK delivers them to belowmouse()
        if (e == FL_PASTE && Fl::event_text()) {
            auto v = parse_drop(std::string(Fl::event_text(), (size_t)Fl::event_length()));
            if (v.empty()) toast("Nothing scannable was dropped."); else { in_path->value(v[0].c_str()); start_scan(v); }
            return 1;
        }
        if ((e == FL_SHORTCUT || e == FL_KEYBOARD) && (Fl::event_state() & FL_CTRL)) {
            int k = Fl::event_key(); if (k >= '1' && k <= '9') { show_page(k - '1'); return 1; } if (k == '0') { show_page(PG_SET); return 1; }
            if (k == 'o') { cb_home_folder(nullptr, nullptr); return 1; } if (k == 'q') { cb_close(this, nullptr); return 1; }
        }
        if (e == FL_SHORTCUT && Fl::event_key() == FL_F + 5) { cb_home_quick(nullptr, nullptr); return 1; }
        return Fl_Double_Window::handle(e);
    }
};
static Fl_Box *mklabel(int x, int y, int w, int h, const char *l, Fl_Color bg, Fl_Color ink, int size = 13, int font = FL_HELVETICA) {
    auto *b = new Fl_Box(x, y, w, h); b->box(FL_FLAT_BOX); b->color(bg); b->labelcolor(ink); b->labelsize(size); b->labelfont(font); b->align(FL_ALIGN_LEFT | FL_ALIGN_INSIDE | FL_ALIGN_CLIP); if (l) b->copy_label(l); return b;
}
static void style_input(Fl_Input_ *i) { i->box(FL_DOWN_BOX); i->color(T.input); i->textcolor(T.text); i->cursor_color(T.text); i->textsize(13); i->selection_color(T.accent); }
static Fl_Input *mkin(int x, int y, int w, int h, const char *cap) {
    if (cap) mklabel(x - 130, y, 124, h, cap, T.card, T.muted, 12);
    auto *i = new Fl_Input(x, y, w, h); style_input(i); return i;
}
static Fl_Choice *mkchoice(int x, int y, int w, int h, const Fl_Menu_Item *m) { auto *c = new Fl_Choice(x, y, w, h); c->box(FL_DOWN_BOX); c->color(T.input); c->textcolor(T.text); c->textsize(13); c->menu(m); c->value(0); c->selection_color(T.accent); return c; }
static Fl_Text_Display *mklog(int x, int y, int w, int h, Fl_Text_Buffer *&b) {
    if (!b) b = new Fl_Text_Buffer;
    auto *d = new Fl_Text_Display(x, y, w, h); d->buffer(b); d->box(FL_DOWN_BOX); d->color(T.input); d->textcolor(T.text); d->textfont(FL_COURIER); d->textsize(12); d->wrap_mode(Fl_Text_Display::WRAP_AT_BOUNDS, 0); d->cursor_color(T.input); return d;
}
static Btn *mkbtn(int x, int y, int w, int h, const char *l, Btn::Kind k, Fl_Callback *cb, void *d = nullptr, const char *tip = nullptr) { auto *b = new Btn(x, y, w, h, l, k, cb, d); if (tip) b->tooltip(tip); return b; }
static Fl_Group *page(int id, int x, int y, int w, int h) {                  // returns the fixed-size inside of a scrolling page
    auto *sc = new PageScroll(x, y, w, h); sc->box(FL_FLAT_BOX); sc->color(T.bg); sc->scrollbar.color(T.soft); sc->hscrollbar.color(T.soft);
    auto *g = new Fl_Group(x, y, w, h); g->box(FL_FLAT_BOX); g->color(T.bg); sc->inner = g; g_page[id] = sc; return g;
}
static void endpage(Fl_Group *g, Fl_Widget *grow) { if (grow) g->resizable(grow); else g->resizable(nullptr); g->end(); Fl_Group *sc = g->parent(); sc->end(); sc->hide(); }

static void build_gui() {
    const int W = 1080, H = 720, SB = 216, HD = 70, FT = 28;
    apply_theme(g_cfg.geti("theme", 0) == 1);
    g_win = new MainWindow(W, H, "ClamGUI v" CLAMGUI_VERSION); g_win->color(T.bg); g_win->callback(cb_close);

    // ---------------- sidebar
    { auto *sb = new Fl_Group(0, 0, SB, H); sb->box(FL_FLAT_BOX); sb->color(T.nav);
      mklabel(22, 18, SB - 30, 26, "ClamGUI", T.nav, FL_WHITE, 20, FL_HELVETICA_BOLD);
      mklabel(22, 44, SB - 30, 18, "Version " CLAMGUI_VERSION "  -  ClamAV", T.nav, T.navtext, 11);
      static const int ic[PG_COUNT] = {IC_HOME, IC_SCAN, IC_UPDATE, IC_QUAR, IC_REPORT, IC_SHIELD, IC_CLOCK, IC_BOLT, IC_SLIDERS, IC_GEAR, IC_EYE, IC_CHECK};
      static const int order[PG_COUNT] = {PG_HOME, PG_SCAN, PG_UPDATE, PG_QUAR, PG_REPORT, PG_RT, PG_SCHED, PG_AUTO, PG_PROT, PG_TRUST, PG_ADV, PG_SET};
      for (int k = 0; k < PG_COUNT; k++) { int i = order[k]; g_nav[i] = new NavItem(0, 70 + k * 40, SB, 40, PG_NAME[i], ic[i], cb_nav, (void *)(intptr_t)i); }
      auto *sp = new Fl_Box(0, 70 + PG_COUNT * 40 + 2, SB, H - (70 + PG_COUNT * 40 + 2) - 48); sp->box(FL_NO_BOX);
      auto *ab = new NavItem(0, H - 46, SB, 40, "About", IC_REPORT, cb_about, nullptr); (void)ab;
      sb->resizable(sp); sb->end(); }

    // ---------------- header + status
    { auto *hb = new Fl_Group(SB, 0, W - SB, HD); hb->box(FL_FLAT_BOX); hb->color(T.bg);
      g_title = mklabel(SB + 20, 12, 420, 30, "", T.bg, T.text, 22, FL_HELVETICA_BOLD);
      g_subtitle = mklabel(SB + 20, 42, 560, 18, "", T.bg, T.muted, 12);
      auto *th = mkbtn(W - 140, 20, 120, 32, g_cfg.geti("theme", 0) == 1 ? "Light theme" : "Dark theme", Btn::SECONDARY, cb_theme); th->under = T.bg;
      auto *sp = new Fl_Box(W - 200, 20, 10, 32); sp->box(FL_NO_BOX); hb->resizable(sp); hb->end(); }
    g_status = mklabel(SB + 20, H - FT, W - SB - 40, FT - 4, "", T.bg, T.muted, 11);

    const int X = SB + 20, Y = HD, CW = W - SB - 40, CH = H - HD - FT, B = Y + CH;       // content box; B = bottom edge
    auto *content = new Fl_Group(SB, Y, W - SB, CH); content->box(FL_FLAT_BOX); content->color(T.bg);

    // ---------------- Home
    { auto *g = page(PG_HOME, SB, Y, W - SB, CH);
      hero = new Hero(X, Y, CW, 150);
      mkbtn(X + 132, Y + 100, 130, 34, "Quick scan", Btn::PRIMARY, cb_home_quick, nullptr, "Scan your Downloads folder (F5)");
      mkbtn(X + 272, Y + 100, 140, 34, "Scan a folder...", Btn::SECONDARY, cb_home_folder, nullptr, "Ctrl+O");
      mkbtn(X + 422, Y + 100, 150, 34, "Update definitions", Btn::SECONDARY, cb_update);
      int tw = (CW - 36) / 4;
      st_db = new Stat(X, Y + 164, tw, 88, "Definitions"); st_last = new Stat(X + (tw + 12), Y + 164, tw, 88, "Last scan");
      st_quar = new Stat(X + 2 * (tw + 12), Y + 164, tw, 88, "Quarantine"); st_rt = new Stat(X + 3 * (tw + 12), Y + 164, CW - 3 * (tw + 12), 88, "Real-time protection");
      chart = new Timeline(X, Y + 264, CW, 110);
      mklabel(X, Y + 382, 300, 22, "Recent activity", T.bg, T.text, 14, FL_HELVETICA_BOLD);
      tbl_recent = new DataTable(X, Y + 408, CW, CH - 414, {"When", "Type", "Result"}, {180, 120, 160}, 2, 2, "No scans yet. Choose Quick scan above to start.");
      endpage(g, tbl_recent); }

    // ---------------- Scan
    { auto *g = page(PG_SCAN, SB, Y, W - SB, CH);
      new Card(X, Y, CW, 96);
      in_path = new Fl_Input(X + 14, Y + 12, CW - 370, 32); style_input(in_path); in_path->value(g_cfg.get("scan_path").c_str()); in_path->tooltip("File or folder to scan");
      mkbtn(X + CW - 348, Y + 12, 80, 32, "File...", Btn::SECONDARY, cb_file); mkbtn(X + CW - 262, Y + 12, 90, 32, "Folder...", Btn::SECONDARY, cb_dir);
      static const Fl_Menu_Item quick[] = {{"Home"}, {"Downloads"}, {"Documents"}, {"Whole computer"}, {nullptr}};
      ch_quick = mkchoice(X + CW - 164, Y + 12, 150, 32, quick); ch_quick->callback(cb_quick); ch_quick->tooltip("Common locations");
      b_scan = mkbtn(X + 14, Y + 52, 140, 34, "Scan now", Btn::PRIMARY, cb_scan); b_stop = mkbtn(X + 162, Y + 52, 90, 34, "Stop", Btn::SECONDARY, cb_stop); b_stop->deactivate();
      new Card(X, Y + 108, CW, 78);
      lb_count = mklabel(X + 14, Y + 116, CW - 28, 22, "Ready to scan.", T.card, T.text, 14, FL_HELVETICA_BOLD);
      act = new Activity(X + 14, Y + 142, CW - 28, 8);
      lb_current = mklabel(X + 14, Y + 156, CW - 28, 22, "", T.card, T.muted, 12);
      tbl_det = new DataTable(X, Y + 196, CW, 176, {"Threat", "File", "Status"}, {190, 300, 200}, 1, 2, "No detections."); tbl_det->callback(cb_detsel); tbl_det->when(FL_WHEN_RELEASE | FL_WHEN_CHANGED);
      b_qsel = mkbtn(X, Y + 380, 130, 32, "Quarantine", Btn::PRIMARY, cb_qsel); b_dsel = mkbtn(X + 138, Y + 380, 100, 32, "Delete", Btn::DANGER, cb_dsel);
      b_lookup = mkbtn(X + 246, Y + 380, 140, 32, "Look up hash", Btn::SECONDARY, cb_lookup, nullptr, "Online reputation by SHA-256 only"); b_clear = mkbtn(X + CW - 100, Y + 380, 100, 32, "Clear list", Btn::SECONDARY, cb_clear);
      Btn *bx = mkbtn(X + 394, Y + 380, 100, 32, "Explain", Btn::SECONDARY, cb_explain, nullptr, "What this detection means and what the file looks like");
      Btn *ba = mkbtn(X + 502, Y + 380, 100, 32, "Allow...", Btn::SECONDARY, cb_allow, nullptr, "Mark as a false positive");
      for (Btn *b : {b_qsel, b_dsel, b_lookup, b_clear, bx, ba}) b->under = T.bg;
      lb_detail = mklabel(X, Y + 418, CW, 20, "", T.bg, T.muted, 12);
      td_scan = mklog(X, Y + 442, CW, CH - 448, tb_scan);
      endpage(g, td_scan); }

    // ---------------- Updates
    { auto *g = page(PG_UPDATE, SB, Y, W - SB, CH);
      tbl_db = new DataTable(X, Y, CW, 118, {"Database", "Version", "Signatures", "Built", "State"}, {130, 100, 130, 170, 150}, 4, 4, "");
      b_update = mkbtn(X, Y + 128, 150, 34, "Update now", Btn::PRIMARY, cb_update); b_updstop = mkbtn(X + 158, Y + 128, 90, 34, "Cancel", Btn::SECONDARY, cb_updstop); b_updstop->deactivate(); b_update->under = b_updstop->under = T.bg;
      td_upd = mklog(X, Y + 174, CW, CH - 180, tb_upd);
      endpage(g, td_upd); }

    // ---------------- Quarantine
    { auto *g = page(PG_QUAR, SB, Y, W - SB, CH);
      lb_qinfo = mklabel(X, Y, CW, 22, "", T.bg, T.muted, 12);
      tbl_q = new DataTable(X, Y + 28, CW, CH - 82, {"Quarantined", "Threat", "Original location", "Size"}, {140, 200, 300, 80}, 2, -1, "Quarantine is empty.");
      int by = B - 44; Btn *bs[] = {mkbtn(X, by, 100, 34, "Restore...", Btn::SECONDARY, cb_qrestore), mkbtn(X + 108, by, 90, 34, "Delete", Btn::DANGER, cb_qdelete), mkbtn(X + 206, by, 100, 34, "Delete all", Btn::SECONDARY, cb_qall),
                                    mkbtn(X + 314, by, 110, 34, "Open folder", Btn::SECONDARY, cb_qopen), mkbtn(X + 432, by, 130, 34, "Analysis copy...", Btn::SECONDARY, cb_qsandbox), mkbtn(X + 570, by, 140, 34, "Export evidence...", Btn::SECONDARY, cb_qexport), mkbtn(X + 718, by, 90, 34, "Verify...", Btn::SECONDARY, cb_qverify)};
      for (Btn *b : bs) b->under = T.bg;
      endpage(g, tbl_q); }

    // ---------------- Reports
    { auto *g = page(PG_REPORT, SB, Y, W - SB, CH);
      tbl_rep = new DataTable(X, Y, 330, CH - 54, {"When", "Type", "Result"}, {140, 70, 100}, 0, 2, "No reports yet."); tbl_rep->callback(cb_rep); tbl_rep->when(FL_WHEN_RELEASE | FL_WHEN_CHANGED);
      td_rep = mklog(X + 342, Y, CW - 342, CH - 54, tb_rep);
      int by = B - 44; auto *a = mkbtn(X, by, 130, 34, "Delete report", Btn::SECONDARY, cb_repdel); auto *o = mkbtn(X + 138, by, 120, 34, "Open folder", Btn::SECONDARY, cb_repopen); a->under = o->under = T.bg;
      endpage(g, td_rep); }

    // ---------------- Real-time
    { auto *g = page(PG_RT, SB, Y, W - SB, CH);
      new Card(X, Y, CW, 212, "Folders to watch");
      in_rtpaths = new Fl_Multiline_Input(X + 16, Y + 36, 430, 110); style_input(in_rtpaths); in_rtpaths->value(g_cfg.get("rt_paths").c_str()); in_rtpaths->tooltip("One folder per line");
      static const Fl_Menu_Item acts[] = {{"Report only"}, {"Quarantine (clamrt folder)"}, {nullptr}};
      mklabel(X + 466, Y + 36, 200, 20, "When something is detected", T.card, T.muted, 12);
      ch_rtact = mkchoice(X + 466, Y + 58, 260, 32, acts); ch_rtact->value(std::max(0, std::min(1, g_cfg.geti("rt_action", 0))));
      ck_rtblock = new Toggle(X + 466, Y + 106, 320, 28, "Block infected programs (Linux, root)"); ck_rtblock->value(g_cfg.geti("rt_blockexec", 0) != 0);
      b_rt = mkbtn(X + 16, Y + 162, 180, 36, "Turn on protection", Btn::PRIMARY, cb_rt);
      lb_rt = mklabel(X + 210, Y + 162, CW - 230, 36, "Real-time protection is off.", T.card, T.text, 13, FL_HELVETICA_BOLD);
      td_rt = mklog(X, Y + 224, CW, CH - 230, tb_rt);
      endpage(g, td_rt); }

    // ---------------- Schedule
    { auto *g = page(PG_SCHED, SB, Y, W - SB, CH);
      new Card(X, Y, CW, 248);
      ck_supd = new Toggle(X + 16, Y + 16, 330, 30, "Update definitions every day at"); ck_supd->value(g_cfg.geti("sched_update_on", 0) != 0);
      in_supdt = new Fl_Input(X + 356, Y + 16, 80, 30); style_input(in_supdt); in_supdt->value(g_cfg.get("sched_update_time").c_str()); in_supdt->tooltip("HH:MM, 24 hour");
      ck_sscan = new Toggle(X + 16, Y + 58, 330, 30, "Scan a folder at"); ck_sscan->value(g_cfg.geti("sched_scan_on", 0) != 0);
      in_sscant = new Fl_Input(X + 356, Y + 58, 80, 30); style_input(in_sscant); in_sscant->value(g_cfg.get("sched_scan_time").c_str()); in_sscant->tooltip("HH:MM, 24 hour");
      in_sscanp = mkin(X + 146, Y + 102, CW - 270, 30, nullptr); mklabel(X + 16, Y + 102, 124, 30, "Folder to scan", T.card, T.muted, 12); in_sscanp->value(g_cfg.get("sched_scan_path").c_str()); mkbtn(X + CW - 114, Y + 102, 100, 30, "Browse...", Btn::SECONDARY, cb_sched_pick);
      mklabel(X + 16, Y + 142, 124, 26, "On these days", T.card, T.muted, 12);
      static const char *dn[] = {"Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"}; std::string dd = g_cfg.get("sched_scan_days");
      for (int i = 0; i < 7; i++) { ck_day[i] = new Fl_Check_Button(X + 146 + i * 70, Y + 142, 66, 26, dn[i]); ck_day[i]->box(FL_FLAT_BOX); ck_day[i]->color(T.card); ck_day[i]->labelcolor(T.text); ck_day[i]->down_box(FL_DOWN_BOX); ck_day[i]->selection_color(T.accent); ck_day[i]->value((size_t)i < dd.size() && dd[(size_t)i] == '1'); }
      mkbtn(X + 16, Y + 192, 160, 36, "Apply schedule", Btn::PRIMARY, cb_sched_apply);
      mklabel(X + 190, Y + 192, CW - 210, 36,
#ifdef _WIN32
          "Uses Windows Task Scheduler (runs while you are logged on).",
#else
          "Uses your user crontab (the computer must be on at that time).",
#endif
          T.card, T.muted, 12);
      mklabel(X, Y + 258, 300, 22, "Installed schedule", T.bg, T.text, 14, FL_HELVETICA_BOLD);
      td_sched = mklog(X, Y + 284, CW, CH - 290, tb_sched);
      endpage(g, td_sched); }

    // ---------------- Auto-protect
    { auto *g = page(PG_AUTO, SB, Y, W - SB, CH);
      new Card(X, Y, CW, 100, "Scan engine");
      static const Fl_Menu_Item eng[] = {{"Classic - load definitions on every scan (less memory)"}, {"Fast - keep clamd running so scans start instantly"}, {nullptr}};
      ch_engine = mkchoice(X + 16, Y + 40, 480, 32, eng);
      new Card(X, Y + 112, CW, 226, "Automatic scanning");
      ck_usb = new Toggle(X + 16, Y + 146, 600, 28, "Scan USB and removable drives when they are inserted");
      ck_dlw = new Toggle(X + 16, Y + 180, 600, 28, "Scan new files as soon as they finish downloading");
      in_dldir = mkin(X + 146, Y + 214, CW - 270, 30, "Watched folder"); mkbtn(X + CW - 114, Y + 214, 100, 30, "Browse...", Btn::SECONDARY, cb_dl_pick);
      mklabel(X + 16, Y + 252, 124, 30, "Look back (days)", T.card, T.muted, 12);
      in_recent = new Fl_Int_Input(X + 146, Y + 252, 70, 30); style_input(in_recent);
      mkbtn(X + 228, Y + 250, 190, 34, "Scan recent files now", Btn::SECONDARY, cb_recent, nullptr, "Programs and archives first");
      mklabel(X + 16, Y + 296, CW - 32, 30, "The watchers run only while ClamGUI is open or in the tray.", T.card, T.muted, 12);
      new Card(X, Y + 350, CW, 112, "Notifications and tray");
      ck_notify = new Toggle(X + 16, Y + 384, 600, 28, "Notify me when an automatic or scheduled scan finds a threat");
      ck_tray = new Toggle(X + 16, Y + 418, 600, 28, "Keep running in the system tray when the window is closed");
      auto *ap = mkbtn(X, Y + 476, 130, 36, "Apply", Btn::PRIMARY, cb_auto_apply); ap->under = T.bg;
      lb_auto = mklabel(X + 144, Y + 476, CW - 144, 36, "", T.bg, T.muted, 12);
      auto *sp = new Fl_Box(X, Y + 520, CW, CH - 522); sp->box(FL_NO_BOX);
      endpage(g, sp); }

    // ---------------- Advanced
    { auto *g = page(PG_ADV, SB, Y, W - SB, CH);
      new Card(X, Y, CW, 176, "Hash-only threat lookup");
      static const Fl_Menu_Item prov[] = {{"Off"}, {"MalwareBazaar (abuse.ch)"}, {"VirusTotal"}, {nullptr}};
      mklabel(X + 16, Y + 40, 124, 30, "Provider", T.card, T.muted, 12); ch_intel = mkchoice(X + 146, Y + 40, 260, 30, prov);
      in_ikenv = mkin(X + 146, Y + 78, 260, 30, "Key variable"); mklabel(X + 418, Y + 78, CW - 434, 30, "Environment variable holding your API key (never stored)", T.card, T.muted, 11);
      in_iurl = mkin(X + 146, Y + 116, CW - 162, 30, "URL override"); mklabel(X + 146, Y + 148, CW - 162, 20, "Only the SHA-256 of a file is ever sent.", T.card, T.muted, 11);
      new Card(X, Y + 188, CW, 140, "Fleet management");
      in_policy = mkin(X + 146, Y + 222, CW - 162, 30, "Policy file / URL"); in_reporturl = mkin(X + 146, Y + 258, CW - 162, 30, "Report URL (https)");
      ck_reppaths = new Toggle(X + 146, Y + 292, 420, 28, "Include full file paths in uploaded reports");
      new Card(X, Y + 340, CW, 112, "Integration and background service");
#ifdef _WIN32
      mkbtn(X + 16, Y + 374, 220, 32, "Install background service...", Btn::SECONDARY, cb_svc_on); mkbtn(X + 244, Y + 374, 150, 32, "Remove service", Btn::SECONDARY, cb_svc_off);
      mkbtn(X + 402, Y + 374, 190, 32, "Add Explorer menu entry", Btn::SECONDARY, cb_shell_on); mkbtn(X + 600, Y + 374, 180, 32, "Remove menu entry", Btn::SECONDARY, cb_shell_off);
      mklabel(X + 16, Y + 414, CW - 32, 30, "The service needs administrator rights and programs installed under Program Files.", T.card, T.muted, 12);
#else
      mkbtn(X + 16, Y + 374, 240, 32, "Add file-manager menu entries", Btn::SECONDARY, cb_fm_on); mkbtn(X + 264, Y + 374, 140, 32, "Remove entries", Btn::SECONDARY, cb_fm_off); mkbtn(X + 412, Y + 374, 210, 32, "systemd service instructions", Btn::SECONDARY, cb_unit);
      mklabel(X + 16, Y + 414, CW - 32, 30, "Adds \"Scan with ClamGUI\" to Nautilus, Dolphin, Thunar and the application menu.", T.card, T.muted, 12);
#endif
      auto *ap = mkbtn(X, Y + 466, 130, 36, "Apply", Btn::PRIMARY, cb_auto_apply); ap->under = T.bg;
      lb_adv = mklabel(X + 144, Y + 466, CW - 144, 36, "", T.bg, T.muted, 12);
      auto *sp = new Fl_Box(X, Y + 510, CW, CH - 512); sp->box(FL_NO_BOX);
      endpage(g, sp); }

    // ---------------- Settings
    { auto *g = page(PG_SET, SB, Y, W - SB, CH);
      new Card(X, Y, CW, 342, "Programs and folders");
      const char *tl[] = {"clamscan", "freshclam", "clamd", "clamrt", "clamdscan"}; int y = Y + 36;
      for (int i = 0; i < 5; i++, y += 33) { in_tool[i] = mkin(X + 146, y, CW - 214, 28, tl[i]); mkbtn(X + CW - 60, y, 44, 28, "...", Btn::SECONDARY, cb_tool_pick, (void *)(intptr_t)i, "Choose..."); }
      in_db = mkin(X + 146, y, CW - 214, 28, "Definitions"); mkbtn(X + CW - 60, y, 44, 28, "...", Btn::SECONDARY, cb_dir_pick, in_db); y += 33;
      in_qd = mkin(X + 146, y, CW - 214, 28, "Quarantine"); mkbtn(X + CW - 60, y, 44, 28, "...", Btn::SECONDARY, cb_dir_pick, in_qd); y += 33;
      in_certs = mkin(X + 146, y, CW - 214, 28, "Certificates"); mkbtn(X + CW - 60, y, 44, 28, "...", Btn::SECONDARY, cb_dir_pick, in_certs); y += 33;
      in_phost = mkin(X + 146, y, 380, 28, "Update proxy"); mklabel(X + 536, y, 40, 28, "Port", T.card, T.muted, 12); in_pport = new Fl_Input(X + 576, y, 80, 28); style_input(in_pport);
      new Card(X, Y + 354, CW, 210, "Scan options");
      ck_arch = new Toggle(X + 16, Y + 388, 230, 28, "Scan inside archives"); ck_pua = new Toggle(X + 260, Y + 388, 320, 28, "Detect potentially unwanted apps");
      mklabel(X + 16, Y + 426, 124, 30, "On detection", T.card, T.muted, 12);
      static const Fl_Menu_Item acts[] = {{"Report only"}, {"Move to quarantine"}, {"Delete"}, {nullptr}};
      ch_action = mkchoice(X + 146, Y + 426, 220, 30, acts);
      mklabel(X + 16, Y + 462, 124, 30, "Skip files over (MB)", T.card, T.muted, 12); in_maxmb = new Fl_Int_Input(X + 146, Y + 462, 90, 30); style_input(in_maxmb);
      static const Fl_Menu_Item pre[] = {{"Add preset..."}, {"Browser caches"}, {"VM disk images"}, {"node_modules"}, {nullptr}};
      mklabel(X + 16, Y + 498, 124, 30, "Exclude presets", T.card, T.muted, 12); auto *cp = mkchoice(X + 146, Y + 498, 220, 30, pre); cp->callback(cb_preset);
      mklabel(X + 390, Y + 420, 300, 20, "Exclude (regular expressions, one per line)", T.card, T.muted, 12);
      in_excl = new Fl_Multiline_Input(X + 390, Y + 442, CW - 406, 108); style_input(in_excl);
      auto *s1 = mkbtn(X, Y + 576, 150, 36, "Save settings", Btn::PRIMARY, cb_save); auto *s2 = mkbtn(X + 158, Y + 576, 160, 36, "Detect programs", Btn::SECONDARY, cb_detect); s1->under = s2->under = T.bg;
      auto *sp = new Fl_Box(X + 400, Y + 576, CW - 400, CH - 576 > 8 ? CH - 576 : 8); sp->box(FL_NO_BOX);
      endpage(g, sp); }
    // ---------------- Protection (v5)
    { auto *g = page(PG_PROT, SB, Y, W - SB, CH);
      new Card(X, Y, CW, 236, "Canary files (ransomware tripwire)");
      mklabel(X + 16, Y + 34, CW - 32, 20, "Decoy files in your folders. If one is changed, renamed or removed while ClamGUI runs, you are warned.", T.card, T.muted, 12);
      tbl_canary = new DataTable(X + 14, Y + 60, CW - 28, 126, {"State", "File"}, {100, 500}, 1, 0, "No canary files. Plant one in Documents or Pictures.");
      mkbtn(X + 14, Y + 194, 170, 32, "Plant in folder...", Btn::PRIMARY, cb_canary_plant); mkbtn(X + 192, Y + 194, 120, 32, "Check now", Btn::SECONDARY, cb_canary_check); mkbtn(X + 320, Y + 194, 120, 32, "Remove all", Btn::SECONDARY, cb_canary_remove);
      new Card(X, Y + 248, CW, 236, "Signed YARA rule packs");
      in_pubkey = mkin(X + 146, Y + 282, CW - 328, 30, "Publisher key"); mkbtn(X + CW - 174, Y + 282, 44, 30, "...", Btn::SECONDARY, cb_pubkey_pick, nullptr, "Choose..."); mkbtn(X + CW - 122, Y + 282, 108, 30, "Save key", Btn::SECONDARY, cb_pubkey_save);
      tbl_packs = new DataTable(X + 14, Y + 320, CW - 28, 114, {"Pack", "State"}, {300, 120}, 0, 1, "No rule packs installed. Only packs signed by your publisher key are accepted.");
      mkbtn(X + 14, Y + 442, 170, 32, "Install pack...", Btn::PRIMARY, cb_pack_install); mkbtn(X + 192, Y + 442, 120, 32, "Remove", Btn::SECONDARY, cb_pack_remove);
      new Card(X, Y + 496, CW, 112, "Faster rescans");
      ck_vcache = new Toggle(X + 16, Y + 528, 360, 28, "Skip unchanged files (recent and download scans)"); ck_vcache->callback(cb_cache_toggle);
      ck_skip = new Toggle(X + 400, Y + 528, CW - 416, 28, "Also skip them in folder scans"); ck_skip->callback(cb_cache_toggle);
      mklabel(X + 16, Y + 566, CW - 32, 30, "clamscan engine only. Any new definitions or option change rescans everything; entries expire after 30 days.", T.card, T.muted, 12);
      auto *sp = new Fl_Box(X, Y + 610, CW, CH - 612); sp->box(FL_NO_BOX);
      endpage(g, sp); }

    // ---------------- Trust & audit (v5)
    { auto *g = page(PG_TRUST, SB, Y, W - SB, CH);
      new Card(X, Y, CW, 250, "Allow list (false positives)");
      tbl_allow = new DataTable(X + 14, Y + 34, CW - 28, 162, {"Added", "Expires", "Note", "SHA-256"}, {100, 100, 240, 300}, 3, 1, "Nothing is allowed. Use \"Allow...\" on a detection to add one.");
      mkbtn(X + 14, Y + 206, 130, 32, "Remove", Btn::SECONDARY, cb_allow_remove);
      ck_allow = new Toggle(X + 170, Y + 208, 320, 28, "Honour the allow list"); ck_allow->callback(cb_allow_toggle);
      new Card(X, Y + 262, CW, CH - 268, "Audit log (newest first)");
      tbl_audit = new DataTable(X + 14, Y + 296, CW - 28, CH - 356, {"Time (UTC)", "Event", "Detail"}, {160, 130, 400}, 2, 1, "Nothing recorded yet.");
      mkbtn(X + 14, Y + CH - 50, 130, 32, "Verify chain", Btn::SECONDARY, cb_audit_verify); mkbtn(X + 152, Y + CH - 50, 130, 32, "Copy head", Btn::SECONDARY, cb_audit_head);
      lb_audit = mklabel(X + 296, Y + CH - 50, CW - 310, 32, "", T.card, T.muted, 12);
      endpage(g, tbl_audit); }
    content->end();
    g_toast = new Fl_Box(W - 320, H - 74, 300, 40); g_toast->box(FL_FLAT_BOX); g_toast->color(rgb(0x1f2937)); g_toast->labelcolor(FL_WHITE); g_toast->labelfont(FL_HELVETICA_BOLD); g_toast->labelsize(13); g_toast->align(FL_ALIGN_CENTER | FL_ALIGN_INSIDE | FL_ALIGN_CLIP); g_toast->hide();
    g_win->resizable(content); g_win->end(); g_win->size_range(960, 620);          // v5: fits 1366x768; smaller pages scroll
    { int sx, sy, sw, sh; Fl::screen_work_area(sx, sy, sw, sh); int nw = std::max(960, std::min(W, sw - 8)), nh = std::max(620, std::min(H, sh - 40)); if (nw != W || nh != H) g_win->size(nw, nh); }
    load_settings_ui(); load_auto_ui(); lock_managed(); scan_buttons(); rt_ui();
    if (g_rtstage) set_label(lb_rt, g_rtstage == 2 ? "Real-time protection is on." : "Starting clamd...");
    if (g_upd) { b_update->deactivate(); b_updstop->activate(); }
    refresh_det(); update_counts(); refresh_db_status(); show_page(PG_HOME);
}


// ============================================================================================ v2 NEW: system tray (status icon, balloons, one-click scan)
// Windows: Shell_NotifyIcon.  Linux: XEmbed _NET_SYSTEM_TRAY docking (works with any freedesktop tray host; there is no tray on plain GNOME
// without an extension - then tray_active() stays false, "close to tray" is disabled automatically and notifications use notify-send).
static void tray_toggle_window() { if (!g_win) return; if (g_win->visible()) g_win->hide(); else { g_win->show(); g_win->wait_for_expose(); } }
static int tray_state() {                       // 0 off, 1 partial (daemon / watchers only), 2 protected, 3 threats found by the last scan
    if (unresolved_count() || !g_canary_seen.empty()) return 3;
    if (g_rtstage == 2) return 2;
    if (g_daemon_ready || g_cfg.geti("dl_watch", 0) || g_cfg.geti("usb_autoscan", 0)) return 1;
    return 0;
}
[[maybe_unused]] static std::string tray_tip() {
    static const char *t[] = {"ClamGUI - protection off", "ClamGUI - watching (real-time off)", "ClamGUI - real-time protection ON", "ClamGUI - THREATS FOUND, open to review"};
    return t[tray_state()];
}
static void tray_menu_cb(void *) {              // right click: three-way choice (robust on every tray host, no popup-menu positioning)
    int c = fl_choice("ClamGUI", "Open ClamGUI", "Scan recent downloads", "Quit");
    if (c == 0) { g_win->show(); g_win->wait_for_expose(); }
    else if (c == 1) { g_win->show(); g_win->wait_for_expose(); show_page(PG_SCAN); cb_recent(nullptr, nullptr); }
    else if (c == 2) { bool busy = (g_scan && !g_scan->finished) || g_upd || g_rtstage; if (!busy || fl_choice("Something is still running.\nQuit and stop it?", "Keep running", "Quit", nullptr) == 1) do_quit(); }
}

#ifdef _WIN32
#include <shellapi.h>
static HWND g_trayw = nullptr; static bool g_tray_on = false; static UINT g_taskbar_msg = 0; static const UINT WM_TRAYICON = WM_APP + 1;
static NOTIFYICONDATAW tray_nid() { NOTIFYICONDATAW n{}; n.cbSize = sizeof n; n.hWnd = g_trayw; n.uID = 1; return n; }
static void tray_set_tip(NOTIFYICONDATAW &n) { std::wstring w = u2w(tray_tip()); wcsncpy(n.szTip, w.c_str(), 127); n.szTip[127] = 0; }
static bool tray_add() {
    NOTIFYICONDATAW n = tray_nid(); n.uFlags = NIF_ICON | NIF_TIP | NIF_MESSAGE; n.uCallbackMessage = WM_TRAYICON; n.hIcon = LoadIconW(nullptr, MAKEINTRESOURCEW(32518)); tray_set_tip(n);
    return Shell_NotifyIconW(NIM_ADD, &n) != 0;
}
static LRESULT CALLBACK tray_proc(HWND h, UINT m, WPARAM w, LPARAM l) {
    if (m == WM_TRAYICON) { if (LOWORD(l) == WM_LBUTTONUP) Fl::add_timeout(0, [](void *) { tray_toggle_window(); }); else if (LOWORD(l) == WM_RBUTTONUP) Fl::add_timeout(0, tray_menu_cb); return 0; }
    if (m == g_taskbar_msg && g_taskbar_msg) { if (g_tray_on) tray_add(); return 0; }       // Explorer restarted: re-add the icon
    return DefWindowProcW(h, m, w, l);
}
static void tray_init() {
    WNDCLASSW wc{}; wc.lpfnWndProc = tray_proc; wc.hInstance = GetModuleHandleW(nullptr); wc.lpszClassName = L"ClamGUITray"; RegisterClassW(&wc);
    g_trayw = CreateWindowExW(0, L"ClamGUITray", L"ClamGUI", 0, 0, 0, 0, 0, HWND_MESSAGE, nullptr, wc.hInstance, nullptr); if (!g_trayw) return;
    g_taskbar_msg = RegisterWindowMessageW(L"TaskbarCreated"); g_tray_on = tray_add();
}
static bool tray_active() { return g_tray_on; }
static void tray_refresh() { if (!g_tray_on) return; NOTIFYICONDATAW n = tray_nid(); n.uFlags = NIF_TIP; tray_set_tip(n); Shell_NotifyIconW(NIM_MODIFY, &n); }
static bool tray_balloon(const std::string &title, const std::string &body) {
    if (!g_tray_on) return false;
    NOTIFYICONDATAW n = tray_nid(); n.uFlags = NIF_INFO; n.dwInfoFlags = NIIF_WARNING;
    std::wstring t = u2w(title), b = u2w(body); wcsncpy(n.szInfoTitle, t.c_str(), 63); n.szInfoTitle[63] = 0; wcsncpy(n.szInfo, b.c_str(), 255); n.szInfo[255] = 0;
    return Shell_NotifyIconW(NIM_MODIFY, &n) != 0;
}
#else
#include <FL/x.H>
#include <X11/Xlib.h>
#include <X11/Xatom.h>
static ::Window g_tw = 0; static bool g_tray_on = false; static GC g_tgc = nullptr; static int g_tray_w = 24, g_tray_h = 24;
static void tray_draw() {
    if (!g_tw || !g_tgc) return;
    unsigned char rgb[4][3] = {{140, 140, 140}, {230, 170, 30}, {40, 170, 70}, {210, 40, 40}}; int st = tray_state();
    XClearWindow(fl_display, g_tw);
    XSetForeground(fl_display, g_tgc, fl_xpixel(fl_rgb_color(rgb[st][0], rgb[st][1], rgb[st][2])));
    int d = std::min(g_tray_w, g_tray_h) - 4; if (d < 8) d = 8;
    XFillArc(fl_display, g_tw, g_tgc, (g_tray_w - d) / 2, (g_tray_h - d) / 2, (unsigned)d, (unsigned)d, 0, 360 * 64);
    XSetForeground(fl_display, g_tgc, fl_xpixel(FL_WHITE));                       // white check / cross mark
    if (st == 3) { XDrawLine(fl_display, g_tw, g_tgc, g_tray_w / 2, g_tray_h / 2 - d / 4, g_tray_w / 2, g_tray_h / 2 + d / 12); XFillRectangle(fl_display, g_tw, g_tgc, g_tray_w / 2 - 1, g_tray_h / 2 + d / 5, 2, 2); }
    else if (st == 2) { int cx = g_tray_w / 2, cy = g_tray_h / 2; XDrawLine(fl_display, g_tw, g_tgc, cx - d / 4, cy, cx - d / 12, cy + d / 5); XDrawLine(fl_display, g_tw, g_tgc, cx - d / 12, cy + d / 5, cx + d / 4, cy - d / 5); }
    XFlush(fl_display);
}
static int tray_sysevent(void *ev, void *) {      // raw X events for the tray window (FLTK does not know about it)
    XEvent *e = (XEvent *)ev; if (!g_tw || e->xany.window != g_tw) return 0;
    switch (e->type) {
    case Expose: tray_draw(); return 1;
    case ConfigureNotify: g_tray_w = e->xconfigure.width; g_tray_h = e->xconfigure.height; tray_draw(); return 1;
    case ReparentNotify: g_tray_on = e->xreparent.parent != RootWindow(fl_display, fl_screen); Fl::add_timeout(0, [](void *) { tray_refresh(); }); return 1;
    case DestroyNotify: g_tray_on = false; g_tw = 0; return 1;
    case ButtonPress: if (e->xbutton.button == 1) Fl::add_timeout(0, [](void *) { tray_toggle_window(); }); else if (e->xbutton.button == 3) Fl::add_timeout(0, tray_menu_cb); return 1;
    default: return 0;
    }
}
static void tray_init() {
    if (!fl_display) return;
    char sel[64]; snprintf(sel, sizeof sel, "_NET_SYSTEM_TRAY_S%d", fl_screen);
    Atom selatom = XInternAtom(fl_display, sel, False); ::Window mgr = XGetSelectionOwner(fl_display, selatom); if (!mgr) return;       // no tray host: stay off
    g_tw = XCreateSimpleWindow(fl_display, RootWindow(fl_display, fl_screen), 0, 0, 24, 24, 0, 0, fl_xpixel(FL_BACKGROUND_COLOR));
    XSelectInput(fl_display, g_tw, ExposureMask | ButtonPressMask | StructureNotifyMask);
    XStoreName(fl_display, g_tw, "ClamGUI");
    unsigned long info[2] = {0, 1}; Atom ei = XInternAtom(fl_display, "_XEMBED_INFO", False); XChangeProperty(fl_display, g_tw, ei, ei, 32, PropModeReplace, (unsigned char *)info, 2);
    g_tgc = XCreateGC(fl_display, g_tw, 0, nullptr);
    Fl::add_system_handler(tray_sysevent, nullptr);
    XEvent m{}; m.xclient.type = ClientMessage; m.xclient.window = mgr; m.xclient.message_type = XInternAtom(fl_display, "_NET_SYSTEM_TRAY_OPCODE", False); m.xclient.format = 32;
    m.xclient.data.l[0] = CurrentTime; m.xclient.data.l[1] = 0; m.xclient.data.l[2] = (long)g_tw;                    // SYSTEM_TRAY_REQUEST_DOCK
    XSendEvent(fl_display, mgr, False, NoEventMask, &m); XSync(fl_display, False);
}
static bool tray_active() { return g_tray_on && g_tw; }
static void tray_refresh() { if (g_tw) tray_draw(); }
static bool tray_balloon(const std::string &, const std::string &) { return false; }           // freedesktop balloons are done by notify-send
#endif

// ============================================================================================ main
#ifdef CLAMGUI_UNIT            // v5: the unit tests include this file and provide their own main()
#define CLAMGUI_MAIN clamgui_main
#else
#define CLAMGUI_MAIN main
#endif
int CLAMGUI_MAIN(int argc, char **argv) {
    std::vector<std::string> args;
#ifdef _WIN32
    { int n = 0; wchar_t **w = CommandLineToArgvW(GetCommandLineW(), &n); for (int i = 1; w && i < n; i++) args.push_back(w2u(w[i])); if (w) LocalFree(w); }   // UTF-8 arguments
    (void)argc; (void)argv;
#else
    for (int i = 1; i < argc; i++) args.push_back(argv[i]);
#endif
    std::vector<std::string> paths; std::string mode, idarg, optto, sig, note, threat; int tab = 0, days = 14; bool force = false, days_set = false;
    for (size_t i = 0; i < args.size(); i++) {
        const std::string &a = args[i];
        if (a == "--version") { attach_console(); printf("ClamGUI v" CLAMGUI_VERSION "\n"); return 0; }
        if (a == "--help" || a == "-h") { attach_console(); usage(); return 0; }
        if (a == "--scan" || a == "--scheduled-scan" || a == "--scheduled-update" || a == "--quarantine-list" || a == "--install-schedule" || a == "--remove-schedule" || a == "--sha256" || a == "--service" || a == "--print-systemd-unit" || a == "--install-filemanager" || a == "--remove-filemanager" || a == "--install-service" || a == "--remove-service" || a == "--install-service-elevated" || a == "--remove-service-elevated") mode = a;
        else if ((a == "--restore" || a == "--delete" || a == "--export-evidence" || a == "--verify-export" || a == "--lookup" || a == "--policy-sign") && i + 1 < args.size()) { mode = a; idarg = args[++i]; }
        else if (a == "--scan-recent") { mode = a; if (i + 1 < args.size() && args[i + 1].compare(0, 2, "--") != 0) idarg = args[++i]; }
        else if (a == "--days" && i + 1 < args.size()) { days = atoi(args[++i].c_str()); days_set = true; }
        else if (a == "--allow-list" || a == "--audit-head" || a == "--canary-check" || a == "--canary-remove" || a == "--rules-list") mode = a;
        else if ((a == "--explain" || a == "--allow" || a == "--unallow" || a == "--canary-plant" || a == "--rules-install" || a == "--rules-remove") && i + 1 < args.size()) { mode = a; idarg = args[++i]; }
        else if (a == "--audit-verify") { mode = a; if (i + 1 < args.size() && args[i + 1].compare(0, 2, "--") != 0) idarg = args[++i]; }
        else if (a == "--sig" && i + 1 < args.size()) sig = args[++i];
        else if (a == "--note" && i + 1 < args.size()) note = args[++i];
        else if (a == "--threat" && i + 1 < args.size()) threat = args[++i];
        else if (a == "--to" && i + 1 < args.size()) optto = args[++i];
        else if (a == "--force") force = true;
        else if (a == "--home" && i + 1 < args.size()) { static std::string h; h = args[++i];
#ifdef _WIN32
            _wputenv_s(L"CLAMGUI_HOME", u2w(h).c_str());
#else
            setenv("CLAMGUI_HOME", h.c_str(), 1);
#endif
        }
        else if (a == "--tab" && i + 1 < args.size()) tab = atoi(args[++i].c_str());
        else if (a == "--") { for (i++; i < args.size(); i++) paths.push_back(args[i]); }
        else if (a.size() > 1 && a[0] == '-' && a != "-") { attach_console(); fprintf(stderr, "unknown option: %s\n", a.c_str()); usage(); return 2; }
        else paths.push_back(a);
    }
    g_cfg.load();
    purge_tmp();
    { std::string pm; if (!apply_policy(pm) || !pm.empty()) { if (!mode.empty()) { attach_console(); fprintf(stderr, "policy: %s\n", pm.c_str()); } } }     // v2: fleet policy overlay (before anything reads the settings)
    if (!mode.empty()) {
        attach_console();
#ifndef _WIN32
        if (mode != "--service") { signal(SIGINT, cli_signal); signal(SIGTERM, cli_signal); signal(SIGHUP, cli_signal); }   // v4: take child processes with us
#endif
        if (mode == "--print-systemd-unit") {
#ifndef _WIN32
            print_systemd_unit(); return 0;
#else
            fprintf(stderr, "systemd is Linux-only\n"); return 2;
#endif
        }
        if (mode == "--install-filemanager" || mode == "--remove-filemanager") {
#ifndef _WIN32
            std::string m; bool ok = mode == "--install-filemanager" ? fm_install(m) : fm_remove(m); printf("%s\n", m.c_str()); return ok ? 0 : 2;
#else
            fprintf(stderr, "file-manager entries are Linux-only (Explorer integration is not part of this version)\n"); return 2;
#endif
        }
        if (mode == "--service") {
#ifdef _WIN32
            int r = run_service_dispatcher(); if (r == 0) return 0;               // started by the service manager
            fprintf(stderr, "not started by the service manager - running in the console (Ctrl+C to stop)\n");
            SetConsoleCtrlHandler([](DWORD) -> BOOL { g_svc_stop = true; return TRUE; }, TRUE);
#else
            signal(SIGTERM, [](int) { g_svc_stop = true; }); signal(SIGINT, [](int) { g_svc_stop = true; }); signal(SIGHUP, SIG_IGN); signal(SIGPIPE, SIG_IGN);
#endif
            return run_supervisor();
        }
#ifdef _WIN32
        if (mode == "--install-service" || mode == "--remove-service" || mode == "--install-service-elevated" || mode == "--remove-service-elevated") {
            bool inst = mode.find("install") != std::string::npos, elev = mode.find("elevated") != std::string::npos; std::string m;
            if (elev && !is_admin()) return 2;       // never re-elevate recursively
            bool ok = (inst ? (is_admin() ? service_install_now(m) : service_elevated(L"--install-service-elevated", m)) : (is_admin() ? service_remove_now(m) : service_elevated(L"--remove-service-elevated", m)));
            if (!elev) printf("%s\n", m.c_str());
            return ok ? 0 : 2;
        }
#else
        if (mode == "--install-service" || mode == "--remove-service" || mode == "--install-service-elevated" || mode == "--remove-service-elevated") { fprintf(stderr, "on Linux use: clamgui --print-systemd-unit\n"); return 2; }
#endif
        if (mode == "--explain" || mode == "--allow" || mode == "--unallow" || mode == "--allow-list" || mode == "--audit-verify" || mode == "--audit-head" || mode.compare(0, 8, "--canary") == 0 || mode.compare(0, 7, "--rules") == 0)
            { if (mode == "--allow" && days_set && (days < 1 || days > 3650)) { fprintf(stderr, "error: --days must be 1-3650 (leave it out for no expiry)\n"); return 2; } return cli_v5(mode, idarg, note, sig, threat, days_set ? days : 0); }
        if (mode == "--scan") { if (paths.empty()) { fprintf(stderr, "--scan needs at least one path\n"); return 2; } return cli_scan(paths, false); }
        if (mode == "--scheduled-scan") { std::string p = g_cfg.get("sched_scan_path"); if (p.empty()) { fprintf(stderr, "no scheduled scan folder configured\n"); return 2; } return cli_scan({p}, true, "", 0, "scheduled scan"); }
        if (mode == "--scan-recent") { std::string d = idarg.empty() ? g_cfg.get("dl_dir") : idarg; if (days < 1 || days > 3650) days = 14; return cli_scan_recent(d, days); }
        if (mode == "--lookup") return cli_lookup(idarg);
        if (mode == "--export-evidence") return cli_quarantine("export", idarg);
        if (mode == "--verify-export") return cli_quarantine("verify", idarg);
        if (mode == "--policy-sign") { std::string t, key = env("CLAMGUI_POLICY_KEY"); if (key.empty() || !read_file(idarg, t, 1u << 20)) { fprintf(stderr, "error: set CLAMGUI_POLICY_KEY and give a readable policy file\n"); return 2; } std::string body; for (auto &l : split(t, '\n')) { std::string x = l; if (!x.empty() && x.back() == '\r') x.pop_back(); if (!starts_with(x, "hmac=")) body += x + "\n"; } while (body.size() > 1 && body[body.size() - 1] == '\n' && body[body.size() - 2] == '\n') body.pop_back(); printf("%shmac=%s\n", body.c_str(), hmac_sha256(key, body).c_str()); return 0; }
        if (mode == "--sha256") { if (paths.empty()) { fprintf(stderr, "--sha256 needs at least one file\n"); return 2; } int rc = 0; for (auto &f : paths) { std::string h; if (sha256_file(f, h)) printf("%s  %s\n", h.c_str(), f.c_str()); else { fprintf(stderr, "cannot read %s\n", f.c_str()); rc = 2; } } return rc; }
        if (mode == "--scheduled-update") return cli_update();
        if (mode == "--install-schedule" || mode == "--remove-schedule") {          // apply / remove the schedule stored in the settings file
            std::string msg; bool on = mode == "--install-schedule";
            bool ok = sched_apply(on && g_cfg.geti("sched_update_on"), g_cfg.get("sched_update_time"), on && g_cfg.geti("sched_scan_on"), g_cfg.get("sched_scan_time"), g_cfg.get("sched_scan_days"), msg);
            printf("%s\n%s", msg.c_str(), sched_status().c_str()); return ok ? 0 : 2;
        }
        if (mode == "--quarantine-list") return cli_quarantine("list", "");
        return cli_quarantine(mode == "--restore" ? "restore" : "delete", idarg, optto, force);
    }
    signal(SIGINT, [](int) { g_sigquit = 1; }); signal(SIGTERM, [](int) { g_sigquit = 1; });
#ifndef _WIN32
    signal(SIGHUP, [](int) { g_sigquit = 1; }); signal(SIGPIPE, SIG_IGN);
#endif
    FL_NORMAL_SIZE = 13; Fl::lock();
    build_gui();
    g_win->show();
    show_page(tab >= 0 && tab < PG_COUNT ? tab : PG_HOME);
    Fl::add_timeout(0.05, pump);
    tray_init();
    if (g_cfg.geti("engine", 0) == 1) daemon_start(false);               // v2: fast engine = clamd starts with the GUI
    if (!paths.empty()) { std::vector<std::string> abs; for (auto &p : paths) { std::error_code ec; auto a = fs::absolute(P(p), ec); abs.push_back(ec ? p : u8(a)); } in_path->value(abs[0].c_str()); start_scan(abs); }
    while (!g_quit) Fl::wait(0.1);                  // v2: not Fl::run(), so a window hidden to the tray does not end the program
    kill_children();
    g_scan.reset(); g_upd.reset(); g_rt.reset(); g_clamd.reset();      // v4: stop and reap children before static destructors run
    for (auto &j : g_curl) curl_cleanup(j->cfg, j->body);              // v4: no request files with secrets left behind
    g_curl.clear();
    return 0;
}
