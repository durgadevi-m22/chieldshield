#include "childshield_engine.hpp"

#include <iostream>
#include <sstream>
#include <string>
#include <vector>

namespace {

// Minimal dependency-free line-delimited protocol parser for stdin.
// Protocol (tab-separated escaped fields, passed safely by Python bridge):
// Line 1: TARGET\t<id>\t<title>\t<desc>\t<labour_type>\t<cat>\t<state>\t<district>\t<loc>\t<date>\t<has_coords>\t<lat>\t<lon>\t<has_ev>
// Lines 2..N: EXISTING\t<same fields>
std::string unescape_field(const std::string& s) {
    std::string out;
    out.reserve(s.size());
    for (std::size_t i = 0; i < s.size(); ++i) {
        if (s[i] == '\\' && i + 1 < s.size()) {
            char next = s[i + 1];
            if (next == 't') out.push_back(' ');
            else if (next == 'n') out.push_back(' ');
            else if (next == 'r') out.push_back(' ');
            else if (next == '\\') out.push_back('\\');
            else out.push_back(next);
            ++i;
        } else {
            out.push_back(s[i]);
        }
    }
    return out;
}

std::vector<std::string> split_tabs(const std::string& line) {
    std::vector<std::string> parts;
    std::size_t start = 0;
    while (true) {
        std::size_t pos = line.find('\t', start);
        if (pos == std::string::npos) {
            parts.push_back(unescape_field(line.substr(start)));
            break;
        }
        parts.push_back(unescape_field(line.substr(start, pos - start)));
        start = pos + 1;
    }
    return parts;
}

childshield::ReportInput parse_record(const std::vector<std::string>& cols) {
    childshield::ReportInput r;
    if (cols.size() > 1) r.report_id = cols[1];
    if (cols.size() > 2) r.title = cols[2];
    if (cols.size() > 3) r.description = cols[3];
    if (cols.size() > 4) r.labour_type = cols[4];
    if (cols.size() > 5) r.workplace_category = cols[5];
    if (cols.size() > 6) r.state = cols[6];
    if (cols.size() > 7) r.district = cols[7];
    if (cols.size() > 8) r.general_location = cols[8];
    if (cols.size() > 9) r.date_observed = cols[9];
    if (cols.size() > 10) r.has_coords = (cols[10] == "1" || cols[10] == "true");
    if (cols.size() > 11 && !cols[11].empty()) {
        try { r.latitude = std::stod(cols[11]); } catch (...) { r.has_coords = false; }
    }
    if (cols.size() > 12 && !cols[12].empty()) {
        try { r.longitude = std::stod(cols[12]); } catch (...) { r.has_coords = false; }
    }
    if (cols.size() > 13) r.has_evidence = (cols[13] == "1" || cols[13] == "true");
    return r;
}

} // namespace

int main() {
    std::ios::sync_with_stdio(false);
    std::cin.tie(nullptr);

    childshield::ReportInput target;
    bool has_target = false;
    std::vector<childshield::ReportInput> existing;

    std::string line;
    while (std::getline(std::cin, line)) {
        if (!line.empty() && line.back() == '\r') line.pop_back();
        if (line.empty()) continue;
        auto cols = split_tabs(line);
        if (cols.empty()) continue;
        if (cols[0] == "TARGET") {
            target = parse_record(cols);
            has_target = true;
        } else if (cols[0] == "EXISTING") {
            existing.push_back(parse_record(cols));
        }
    }

    if (!has_target) {
        std::cerr << "Error: Missing TARGET record on stdin.\n";
        return 1;
    }

    auto result = childshield::analyze_report(target, existing);
    std::cout << childshield::serialize_analysis_json(result) << "\n";
    return 0;
}
