// clamgui_v5_unit_test.cpp - unit tests for ClamGUI v5.  Includes the program source (main renamed) and calls its functions directly.
// Build and run:  bash ../tools/test_clamgui_unit.sh
#define CLAMGUI_UNIT
#include "clamgui_v5.cpp"

static int g_pass = 0, g_fail = 0;
#define CHECK(x) do { if (x) g_pass++; else { g_fail++; printf("FAIL line %d: %s\n", __LINE__, #x); } } while (0)
static std::string T_;
static std::string put(const std::string &name, const std::string &body) { std::string p = T_ + "/" + name; CHECK(write_file_atomic(p, body)); return p; }

int main() {
#ifdef _WIN32
    return 0;
#else
    char tmpl[] = "/tmp/clamgui_unit.XXXXXX"; if (!mkdtemp(tmpl)) return 2; T_ = tmpl; setenv("CLAMGUI_HOME", (T_ + "/home").c_str(), 1); unsetenv("CLAMGUI_AUDIT_KEY");
    g_cfg.load(); make_private_dir(data_dir()); make_private_dir(config_dir());

    // strings and hashing
    CHECK(sha256_str("abc") == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
    CHECK(hmac_sha256("key", "The quick brown fox jumps over the lazy dog") == "f7bc83f430538424b13298e6aa6fb143ef4d59a14946175997479dbc2d1a3cd8");
    CHECK(unesc(esc("a\tb\nc%d")) == "a\tb\nc%d");

    CHECK(sane_lines("a\r\nb\n\nc\x01") == "a\nb\n\nc?");
    CHECK(sane_lines("") == "");

    // include detection
    CHECK(has_include("include \"x\""));
    CHECK(has_include("include/* c */\"x\""));
    CHECK(has_include("include // c\n \"x\""));
    CHECK(has_include("rule a{condition:false}\ninclude\t\"/etc/passwd\""));
    CHECK(!has_include("rule includes_things { condition: false }"));
    CHECK(!has_include("include"));
    CHECK(!has_include("include /* unterminated"));
    CHECK(pack_name("/x/../My Pack!.yar") == "MyPack");
    CHECK(pack_name("/x/....yar").empty());

    // explanations
    CHECK(sig_explain("Win.Trojan.Agent-123").find("platform Win, category Trojan, family Agent") != std::string::npos);
    CHECK(sig_explain("Test.Sig.UNOFFICIAL").find("family") == std::string::npos);
    CHECK(sig_explain("Win.Trojan.Zbot-9.UNOFFICIAL").find("family Zbot.") != std::string::npos);
    CHECK(sig_explain("Test.Sig.UNOFFICIAL").find("UNOFFICIAL") != std::string::npos);
    CHECK(sig_explain("YARA.r.UNOFFICIAL").find("YARA") != std::string::npos);
    CHECK(sig_explain("Win.Test.EICAR_HDB-1").find("harmless") != std::string::npos);
    CHECK(sig_explain("").empty());
    CHECK(entropy_of("") == 0);
    CHECK(entropy_of("aaaa") == 0);
    std::string all; for (int i = 0; i < 256; i++) all += (char)i;
    CHECK(entropy_of(all) > 7.99 && entropy_of(all) < 8.01);
    CHECK(magic_type("MZ..") == "Windows program");
    CHECK(magic_type("\x7f" "ELF") == "Linux program");
    CHECK(magic_type("") == "text");
    CHECK(double_extension("/a/invoice.pdf.exe"));
    CHECK(!double_extension("/a/setup.v2.exe"));
    CHECK(!double_extension("/a/photo.jpg"));
    CHECK(explain_file(T_ + "/nope", "X").find("no longer there") != std::string::npos);

    // allow list
    std::string sha = sha256_str("content");
    CHECK(!allow_has(sha));
    CHECK(!allow_edit("zz", true, 0, ""));
    CHECK(allow_edit(sha, true, 0, "note\twith tab\nand newline"));
    CHECK(allow_has(sha));
    CHECK(allow_load().size() == 1 && allow_load()[0].note == "note\twith tab\nand newline");
    CHECK(allow_edit(sha, true, 30, "again") && allow_load().size() == 1);
    g_cfg.set("allow_list", "0"); CHECK(!allow_has(sha)); g_cfg.set("allow_list", "1");
    { auto v = allow_load(); v[0].expires = time(nullptr) - 1; CHECK(allow_save(v)); CHECK(!allow_has(sha)); }
    CHECK(allow_edit(sha, false, 0, "") && allow_load().empty());
    CHECK(!allow_edit(sha, false, 0, ""));

    // audit chain: intact, edited, truncated
    { std::string m, head;
      CHECK(audit_verify(m, "", nullptr, &head));
      audit("one", "a"); audit("two", "b\tc\nd"); audit("three", "");
      std::vector<AuditRow> rows; CHECK(audit_verify(m, "", &rows, &head)); CHECK(rows.size() >= 3 && rows[rows.size() - 2].detail == "b\tc\nd");
      CHECK(audit_verify(m, head));
      std::string orig; CHECK(read_file(audit_path(), orig));
      std::string t = orig; size_t at = t.find("\ttwo\t"); CHECK(at != std::string::npos); t[at + 1] = 'T'; put("home/data/audit.log", t); CHECK(!audit_verify(m));
      t = orig.substr(0, orig.rfind('\n', orig.size() - 2) + 1); put("home/data/audit.log", t);
      CHECK(audit_verify(m)); CHECK(!audit_verify(m, head));                       // cut at the end: only the head shows it
      size_t first = orig.find('\n'); put("home/data/audit.log", orig.substr(first + 1)); CHECK(!audit_verify(m));
      put("home/data/audit.log", orig.substr(0, orig.size() - 7)); audit("four", "after a torn line"); CHECK(!audit_verify(m));   // torn line is reported, appending still works
      std::string after; read_file(audit_path(), after); CHECK(after.find("\tfour\t") != std::string::npos && after.back() == '\n');
    }

    // canaries
    { std::string d = T_ + "/docs", p, p2, m; fs::create_directory(d);
      CHECK(!canary_plant(T_ + "/missing", m));
      CHECK(canary_plant(d, p) && canary_plant(d, p2) && p != p2);
      std::set<std::string> seen; CHECK(canary_new_alerts(seen).empty());
      chmod(p.c_str(), 0600); { FILE *f = fopen(p.c_str(), "ab"); CHECK(f); fputc('x', f); fclose(f); }
      CHECK(canary_new_alerts(seen).size() == 1); CHECK(canary_new_alerts(seen).empty()); CHECK(seen.size() == 1);
      fs::rename(p2, p2 + ".locked"); auto a = canary_new_alerts(seen); CHECK(a.size() == 1 && a[0].state == "missing"); CHECK(seen.size() == 2);
      size_t del, kept; canary_remove(del, kept); CHECK(del == 0 && kept == 1); CHECK(fs::exists(p)); CHECK(canary_load().empty());
      CHECK(canary_plant(d, p)); canary_remove(del, kept); CHECK(del == 1 && !fs::exists(p));
    }

    // verdict cache
    { std::string f = put("cached.txt", "hello"); Stamp s, s2; CHECK(stamp_of(f, s)); CHECK(!stamp_of(T_, s2)); CHECK(!stamp_of(T_ + "/nope", s2));
      VerdictCache c; c.load("fp1"); CHECK(!c.clean(f, s)); c.add(f, s); c.save();
      VerdictCache d; d.load("fp1"); CHECK(d.clean(f, s));
      VerdictCache e; e.load("fp2"); CHECK(!e.clean(f, s));
      std::this_thread::sleep_for(std::chrono::milliseconds(30));
      { FILE *o = fopen(f.c_str(), "wb"); fputs("HELLO", o); fclose(o); }         // same size, new content
      CHECK(stamp_of(f, s2)); CHECK(!d.clean(f, s2));
      struct timespec ts[2]; ts[0].tv_sec = ts[1].tv_sec = s.mt / 1000000000LL; ts[0].tv_nsec = ts[1].tv_nsec = s.mt % 1000000000LL;
      CHECK(utimensat(AT_FDCWD, f.c_str(), ts, 0) == 0); CHECK(stamp_of(f, s2)); CHECK(s2.mt == s.mt && !d.clean(f, s2));       // forged mtime: ctime still differs
      CHECK(scan_fingerprint({"a"}) != scan_fingerprint({"b"}));
      std::string before = scan_fingerprint({"a"}); make_private_dir(db_dir()); write_file_atomic(db_dir() + "/x.ndb", "y"); CHECK(scan_fingerprint({"a"}) != before);
    }

    // folder walk
    { std::string d = T_ + "/walk"; fs::create_directories(d + "/sub"); put("walk/a", "1"); put("walk/sub/b", "2"); fs::create_symlink(d + "/a", d + "/link"); fs::create_directory_symlink(d + "/sub", d + "/dirlink");
      std::vector<std::string> v; CHECK(walk_targets({d}, v) && v.size() == 2);
      CHECK(!walk_targets({d}, v, 1));
      CHECK(!walk_targets({T_ + "/nope"}, v));
      { FILE *o = fopen((d + "/bad\nname").c_str(), "wb"); fclose(o); } CHECK(!walk_targets({d}, v));
    }

    // folder events
    { DirWatch w; std::string d = T_ + "/watched"; fs::create_directory(d); w.set(d); CHECK(w.watching()); CHECK(!w.changed());
      put("watched/new", "x"); CHECK(w.changed()); CHECK(!w.changed());
      fs::remove_all(d); w.changed(); CHECK(!w.watching()); w.set(d); CHECK(!w.watching()); fs::create_directory(d); w.set(d); CHECK(w.watching());
      w.set(""); CHECK(!w.watching());
    }

    // chart data
    { make_private_dir(reports_dir()); time_t now = time(nullptr);
      put("home/data/reports/scan-" + tstamp("%Y%m%d", now) + "-000001-infected.log", "x\nScanned 9, infected 3, errors 0\n");
      put("home/data/reports/scan-" + tstamp("%Y%m%d", now - 86400) + "-000001-infected.log", "Scanned 2, infected 2, errors 0\n");
      put("home/data/reports/scan-19990101-000001-infected.log", "Scanned 2, infected 7, errors 0\n");
      auto v = detections_by_day(14, now); CHECK(v.size() == 14 && v[13] == 3 && v[12] == 2 && v[0] == 0);
    }

    std::error_code ec; fs::remove_all(T_, ec);
    printf("UNIT: %d passed, %d failed\n", g_pass, g_fail);
    return g_fail ? 1 : 0;
#endif
}
