#include "childshield_engine.hpp"

#include <algorithm>
#include <cctype>
#include <cmath>
#include <ctime>
#include <iomanip>
#include <map>
#include <set>
#include <sstream>
#include <unordered_map>
#include <unordered_set>

namespace childshield {

namespace {

constexpr double kPi = 3.14159265358979323846;
constexpr double kEarthRadiusKm = 6371.0;

const std::unordered_set<std::string> kStopWords = {
    "a", "an", "the", "and", "or", "but", "in", "on", "at", "to", "for",
    "of", "with", "by", "from", "as", "is", "are", "was", "were", "be",
    "been", "being", "have", "has", "had", "do", "does", "did", "that",
    "this", "these", "those", "it", "its", "they", "them", "their", "we",
    "our", "i", "my", "me", "you", "your", "he", "she", "his", "her",
    "near", "very", "also", "around", "about", "there", "here", "who",
    "when", "where", "which", "while", "during", "some", "many", "more",
    "most", "other", "into", "over", "under", "after", "before", "seen",
    "saw", "suspected", "reported", "report", "possible", "appears"
};

struct KeywordRule {
    std::string phrase;
    double weight;
    std::string indicator;
};

const std::vector<KeywordRule> kHighRiskRules = {
    {"locked", 24.0, "Potential restricted movement / confinement"},
    {"trafficking", 28.0, "Alleged trafficking indicator"},
    {"trafficked", 28.0, "Alleged trafficking indicator"},
    {"debt bondage", 28.0, "Alleged bonded labour indicator"},
    {"bonded", 25.0, "Alleged bonded labour indicator"},
    {"beaten", 26.0, "Alleged physical abuse"},
    {"abuse", 22.0, "Alleged mistreatment or abuse"},
    {"injured", 22.0, "Reported injury or unsafe incident"},
    {"injury", 20.0, "Reported injury or unsafe incident"},
    {"toxic", 22.0, "Exposure to toxic chemicals/materials"},
    {"chemical", 20.0, "Exposure to hazardous chemicals"},
    {"chemicals", 20.0, "Exposure to hazardous chemicals"},
    {"acid", 24.0, "Exposure to corrosive substances"},
    {"firecracker", 25.0, "Explosive/pyrotechnic workplace hazard"},
    {"furnace", 22.0, "High-temperature industrial hazard"},
    {"welding", 20.0, "Hot-work / welding hazard"},
    {"machinery", 18.0, "Heavy machinery exposure"},
    {"scaffolding", 20.0, "Working at heights / fall hazard"},
    {"night shift", 22.0, "Alleged overnight work"},
    {"overnight", 20.0, "Alleged overnight work"},
    {"midnight", 20.0, "Late-night working hours"},
    {"under 10", 24.0, "Very young child alleged (under 10)"},
    {"8-year", 24.0, "Very young child alleged"},
    {"9-year", 24.0, "Very young child alleged"},
    {"10-year", 20.0, "Young child alleged"},
    {"young children", 18.0, "Multiple young children alleged"},
    {"multiple children", 16.0, "Multiple children allegedly affected"},
    {"no protective", 18.0, "Lack of protective equipment"},
    {"without safety", 18.0, "Missing safety equipment"},
    {"unpaid", 16.0, "Withheld or unpaid wages alleged"}
};

const std::vector<KeywordRule> kMediumRiskRules = {
    {"kiln", 14.0, "Brick kiln / dusty environment"},
    {"brick", 12.0, "Brick-making activity"},
    {"factory", 12.0, "Factory / industrial site"},
    {"workshop", 10.0, "Informal workshop"},
    {"construction", 14.0, "Construction labour"},
    {"pesticide", 16.0, "Agricultural chemical exposure"},
    {"heavy load", 14.0, "Heavy lifting / strenuous work"},
    {"heavy loads", 14.0, "Heavy lifting / strenuous work"},
    {"long hours", 13.0, "Extended working hours"},
    {"12 hours", 15.0, "Extended shift duration"},
    {"school hours", 14.0, "Potential disruption to schooling"},
    {"missing school", 14.0, "Potential disruption to schooling"},
    {"no school", 14.0, "Potential disruption to schooling"},
    {"tea stall", 8.0, "Commercial / food stall work"},
    {"restaurant", 9.0, "Hospitality / kitchen work"},
    {"hotel", 9.0, "Hospitality sector"},
    {"kitchen", 10.0, "Hot kitchen environment"},
    {"garage", 12.0, "Auto repair / mechanical hazards"},
    {"scrap", 12.0, "Scrap sorting / sharp debris hazard"},
    {"looms", 12.0, "Textile loom work"},
    {"garment", 11.0, "Garment production"},
    {"daily", 8.0, "Recurring daily activity"},
    {"every day", 10.0, "Recurring daily activity"}
};

const std::map<std::string, std::vector<std::string>> kCategoryKeywords = {
    {"Industrial workplaces", {"factory", "kiln", "brick", "furnace", "welding", "loom", "textile", "garment", "chemical", "firecracker", "machinery", "manufacturing", "tannery", "glass"}},
    {"Shops and commercial establishments", {"shop", "store", "market", "stall", "bazaar", "retail", "bakery", "warehouse", "delivery", "grocery", "vendor"}},
    {"Hotels and restaurants", {"hotel", "restaurant", "dhaba", "cafe", "kitchen", "dishwashing", "catering", "tea", "waiter", "hospitality", "eatery"}},
    {"Construction sites", {"construction", "scaffolding", "cement", "building", "site", "mason", "digging", "excavation", "concrete", "roadwork", "quarry"}},
    {"Agricultural activities", {"farm", "agriculture", "agricultural", "harvest", "field", "pesticide", "cotton", "sugarcane", "crop", "livestock", "plantation"}},
    {"Informal workplaces", {"garage", "mechanic", "scrap", "ragpicking", "recycling", "workshop", "domestic", "household", "begging", "street", "car wash", "carpet"}}
};

std::string trim(const std::string& s) {
    auto start = s.begin();
    while (start != s.end() && std::isspace(static_cast<unsigned char>(*start))) {
        ++start;
    }
    auto end = s.end();
    while (end != start && std::isspace(static_cast<unsigned char>(*(end - 1)))) {
        --end;
    }
    return std::string(start, end);
}

std::unordered_map<std::string, double> build_tfidf_vector(
    const std::vector<std::string>& tokens,
    const std::unordered_map<std::string, double>& idf
) {
    std::unordered_map<std::string, double> tf;
    if (tokens.empty()) return tf;

    for (const auto& t : tokens) {
        tf[t] += 1.0;
    }
    const double inv_len = 1.0 / static_cast<double>(tokens.size());
    std::unordered_map<std::string, double> vec;
    for (const auto& kv : tf) {
        auto it = idf.find(kv.first);
        double w = (it != idf.end()) ? it->second : 1.0;
        vec[kv.first] = (kv.second * inv_len) * w;
    }
    return vec;
}

double cosine_similarity(
    const std::unordered_map<std::string, double>& a,
    const std::unordered_map<std::string, double>& b
) {
    if (a.empty() || b.empty()) return 0.0;
    double dot = 0.0;
    double norm_a = 0.0;
    double norm_b = 0.0;

    for (const auto& kv : a) {
        norm_a += kv.second * kv.second;
        auto it = b.find(kv.first);
        if (it != b.end()) {
            dot += kv.second * it->second;
        }
    }
    for (const auto& kv : b) {
        norm_b += kv.second * kv.second;
    }
    if (norm_a <= 0.0 || norm_b <= 0.0) return 0.0;
    return dot / (std::sqrt(norm_a) * std::sqrt(norm_b));
}

std::string predict_category(const ReportInput& target, const std::string& lower_text) {
    std::string best_cat = target.workplace_category.empty() ? "Other suspected situations" : target.workplace_category;
    int best_hits = 0;

    for (const auto& pair : kCategoryKeywords) {
        int hits = 0;
        for (const auto& kw : pair.second) {
            if (lower_text.find(kw) != std::string::npos) {
                ++hits;
            }
        }
        if (hits > best_hits) {
            best_hits = hits;
            best_cat = pair.first;
        }
    }
    return best_cat;
}

double compute_completeness(const ReportInput& r) {
    double score = 0.0;
    if (!trim(r.title).empty()) score += 0.12;
    if (r.description.size() >= 60) score += 0.25;
    else if (r.description.size() >= 25) score += 0.14;
    if (!trim(r.labour_type).empty()) score += 0.10;
    if (!trim(r.workplace_category).empty()) score += 0.10;
    if (!trim(r.state).empty() && !trim(r.district).empty()) score += 0.15;
    if (!trim(r.general_location).empty()) score += 0.10;
    if (!trim(r.date_observed).empty()) score += 0.08;
    if (r.has_evidence) score += 0.10;
    return std::min(1.0, score);
}

bool parse_iso_date(const std::string& iso, std::tm& out_tm) {
    if (iso.size() < 10) return false;
    std::tm tm{};
    std::istringstream iss(iso.substr(0, 10));
    iss >> std::get_time(&tm, "%Y-%m-%d");
    if (iss.fail()) return false;
    out_tm = tm;
    return true;
}

} // namespace

std::string to_lower(const std::string& input) {
    std::string out = input;
    std::transform(out.begin(), out.end(), out.begin(), [](unsigned char c) {
        return static_cast<char>(std::tolower(c));
    });
    return out;
}

std::vector<std::string> tokenize(const std::string& text) {
    std::vector<std::string> tokens;
    std::string lower = to_lower(text);
    std::string current;
    for (char ch : lower) {
        if (std::isalnum(static_cast<unsigned char>(ch))) {
            current.push_back(ch);
        } else {
            if (current.size() >= 3 && kStopWords.find(current) == kStopWords.end()) {
                tokens.push_back(current);
            }
            current.clear();
        }
    }
    if (current.size() >= 3 && kStopWords.find(current) == kStopWords.end()) {
        tokens.push_back(current);
    }
    return tokens;
}

double haversine_km(double lat1, double lon1, double lat2, double lon2) {
    double d_lat = (lat2 - lat1) * kPi / 180.0;
    double d_lon = (lon2 - lon1) * kPi / 180.0;
    double r_lat1 = lat1 * kPi / 180.0;
    double r_lat2 = lat2 * kPi / 180.0;

    double a = std::sin(d_lat / 2.0) * std::sin(d_lat / 2.0) +
               std::cos(r_lat1) * std::cos(r_lat2) *
               std::sin(d_lon / 2.0) * std::sin(d_lon / 2.0);
    double c = 2.0 * std::atan2(std::sqrt(a), std::sqrt(1.0 - a));
    return kEarthRadiusKm * c;
}

double compute_date_diff_days(const std::string& iso_a, const std::string& iso_b) {
    std::tm tm_a{};
    std::tm tm_b{};
    if (!parse_iso_date(iso_a, tm_a) || !parse_iso_date(iso_b, tm_b)) {
        return 999.0;
    }
    std::time_t t_a = std::mktime(&tm_a);
    std::time_t t_b = std::mktime(&tm_b);
    if (t_a == -1 || t_b == -1) return 999.0;
    return std::fabs(std::difftime(t_a, t_b)) / 86400.0;
}

std::string json_escape(const std::string& s) {
    std::ostringstream o;
    for (unsigned char c : s) {
        switch (c) {
            case '"':  o << "\\\""; break;
            case '\\': o << "\\\\"; break;
            case '\b': o << "\\b"; break;
            case '\f': o << "\\f"; break;
            case '\n': o << "\\n"; break;
            case '\r': o << "\\r"; break;
            case '\t': o << "\\t"; break;
            default:
                if (c < 0x20) {
                    o << "\\u" << std::hex << std::setw(4) << std::setfill('0') << static_cast<int>(c);
                } else {
                    o << static_cast<char>(c);
                }
        }
    }
    return o.str();
}

AnalysisResult analyze_report(
    const ReportInput& target,
    const std::vector<ReportInput>& existing_reports
) {
    AnalysisResult res;
    std::string combined_target = target.title + " " + target.description + " " + target.labour_type + " " + target.general_location;
    std::string lower_text = to_lower(combined_target);

    // 1. Category prediction & completeness
    res.predicted_category = predict_category(target, lower_text);
    res.completeness_score = compute_completeness(target);

    // 2. Keyword extraction & risk scoring
    double score = 15.0; // baseline allegation intake score
    std::set<std::string> kw_set;
    std::set<std::string> indicator_set;

    for (const auto& rule : kHighRiskRules) {
        if (lower_text.find(rule.phrase) != std::string::npos) {
            score += rule.weight;
            kw_set.insert(rule.phrase);
            indicator_set.insert(rule.indicator);
        }
    }
    for (const auto& rule : kMediumRiskRules) {
        if (lower_text.find(rule.phrase) != std::string::npos) {
            score += rule.weight;
            kw_set.insert(rule.phrase);
            indicator_set.insert(rule.indicator);
        }
    }

    if (res.predicted_category == "Industrial workplaces" || res.predicted_category == "Construction sites") {
        score += 10.0;
        res.priority_factors.push_back("Higher-risk sector classification (" + res.predicted_category + ")");
    }
    if (target.has_evidence) {
        score += 6.0;
        res.priority_factors.push_back("Supporting evidence attached for reviewer inspection");
    }
    if (res.completeness_score >= 0.75) {
        score += 5.0;
        res.priority_factors.push_back("High report completeness (" + std::to_string(static_cast<int>(res.completeness_score * 100)) + "%)");
    }

    // 3. TF-IDF duplicate detection against existing reports
    std::vector<std::string> target_tokens = tokenize(combined_target);
    std::vector<std::vector<std::string>> all_docs;
    all_docs.push_back(target_tokens);
    for (const auto& ex : existing_reports) {
        std::string ex_text = ex.title + " " + ex.description + " " + ex.labour_type + " " + ex.general_location;
        all_docs.push_back(tokenize(ex_text));
    }

    std::unordered_map<std::string, int> doc_freq;
    for (const auto& doc : all_docs) {
        std::unordered_set<std::string> unique_terms(doc.begin(), doc.end());
        for (const auto& term : unique_terms) {
            doc_freq[term] += 1;
        }
    }

    std::unordered_map<std::string, double> idf;
    double n_docs = static_cast<double>(all_docs.size());
    for (const auto& kv : doc_freq) {
        idf[kv.first] = std::log((n_docs + 1.0) / (static_cast<double>(kv.second) + 1.0)) + 1.0;
    }

    auto target_vec = build_tfidf_vector(target_tokens, idf);

    for (std::size_t i = 0; i < existing_reports.size(); ++i) {
        const auto& ex = existing_reports[i];
        if (!target.report_id.empty() && ex.report_id == target.report_id) continue;

        auto ex_vec = build_tfidf_vector(all_docs[i + 1], idf);
        double text_sim = cosine_similarity(target_vec, ex_vec);

        double cat_score = (!target.workplace_category.empty() &&
                            to_lower(target.workplace_category) == to_lower(ex.workplace_category)) ? 1.0 : 0.0;

        double geo_score = 0.0;
        bool same_district = (!target.district.empty() && to_lower(target.district) == to_lower(ex.district));
        bool same_state = (!target.state.empty() && to_lower(target.state) == to_lower(ex.state));
        if (target.has_coords && ex.has_coords) {
            double dist_km = haversine_km(target.latitude, target.longitude, ex.latitude, ex.longitude);
            if (dist_km <= 3.0) geo_score = 1.0;
            else if (dist_km <= 10.0) geo_score = 0.78;
            else if (dist_km <= 25.0) geo_score = 0.55;
            else if (same_district) geo_score = 0.45;
        } else if (same_district && same_state) {
            geo_score = 0.75;
        } else if (same_state) {
            geo_score = 0.30;
        }

        double diff_days = compute_date_diff_days(target.date_observed, ex.date_observed);
        double temporal_score = 0.0;
        if (diff_days <= 3.0) temporal_score = 1.0;
        else if (diff_days <= 7.0) temporal_score = 0.80;
        else if (diff_days <= 21.0) temporal_score = 0.50;
        else if (diff_days <= 45.0) temporal_score = 0.25;

        double composite = 0.50 * text_sim + 0.20 * geo_score + 0.15 * cat_score + 0.15 * temporal_score;

        if (composite >= 0.48 || (text_sim >= 0.42 && same_district)) {
            DuplicateCandidate cand;
            cand.matched_report_id = ex.report_id;
            cand.similarity_score = std::round(composite * 1000.0) / 1000.0;
            cand.text_similarity = std::round(text_sim * 1000.0) / 1000.0;
            cand.geo_proximity_score = std::round(geo_score * 1000.0) / 1000.0;
            cand.temporal_score = std::round(temporal_score * 1000.0) / 1000.0;
            cand.category_score = cat_score;

            std::vector<std::string> reasons;
            if (text_sim >= 0.35) reasons.push_back("similar narrative");
            if (cat_score > 0.5) reasons.push_back("same workplace category");
            if (geo_score >= 0.5) reasons.push_back("nearby generalized area");
            if (temporal_score >= 0.5) reasons.push_back("overlapping observation dates");
            std::ostringstream rs;
            for (std::size_t r = 0; r < reasons.size(); ++r) {
                if (r > 0) rs << ", ";
                rs << reasons[r];
            }
            cand.reason = rs.str().empty() ? "multi-signal overlap" : rs.str();
            res.duplicates.push_back(cand);
        }
    }

    std::sort(res.duplicates.begin(), res.duplicates.end(), [](const DuplicateCandidate& a, const DuplicateCandidate& b) {
        return a.similarity_score > b.similarity_score;
    });
    if (res.duplicates.size() > 5) {
        res.duplicates.resize(5);
    }

    if (!res.duplicates.empty()) {
        score += 12.0;
        res.priority_factors.push_back("Corroborated by " + std::to_string(res.duplicates.size()) + " potentially related report(s)");
    }

    // Clamp priority score
    res.priority_score = std::max(0.0, std::min(100.0, score));
    if (res.priority_score >= 65.0) {
        res.suggested_priority = "High";
    } else if (res.priority_score >= 38.0) {
        res.suggested_priority = "Medium";
    } else {
        res.suggested_priority = "Low";
    }

    res.extracted_keywords.assign(kw_set.begin(), kw_set.end());
    res.risk_indicators.assign(indicator_set.begin(), indicator_set.end());

    if (!res.risk_indicators.empty()) {
        res.priority_factors.insert(res.priority_factors.begin(),
            std::to_string(res.risk_indicators.size()) + " risk indicator(s) detected in report text");
    }
    if (res.priority_factors.empty()) {
        res.priority_factors.push_back("Standard intake review required; no acute hazard keywords matched");
    }

    // Confidence correlates with completeness & keyword evidence
    double conf = 0.52 + 0.25 * res.completeness_score + std::min(0.18, static_cast<double>(res.extracted_keywords.size()) * 0.03);
    res.confidence_score = std::round(std::min(0.95, conf) * 100.0) / 100.0;

    // Neutral, reviewer-facing AI summary (never states guilt or confirmed findings)
    std::ostringstream sum;
    sum << "Allegation submitted under '" << res.predicted_category << "'";
    if (!target.district.empty() || !target.state.empty()) {
        sum << " in " << (target.district.empty() ? "unspecified district" : target.district);
        if (!target.state.empty()) sum << ", " << target.state;
    }
    sum << ". Suggested triage priority: " << res.suggested_priority
        << " (score " << static_cast<int>(std::round(res.priority_score)) << "/100). ";
    if (!res.risk_indicators.empty()) {
        sum << "Key signals flagged for reviewer attention: ";
        std::size_t limit = std::min<std::size_t>(3, res.risk_indicators.size());
        for (std::size_t i = 0; i < limit; ++i) {
            if (i > 0) sum << "; ";
            sum << res.risk_indicators[i];
        }
        sum << ". ";
    }
    if (!res.duplicates.empty()) {
        sum << res.duplicates.size() << " potentially related report(s) flagged for human comparison. ";
    }
    sum << "Manual authority verification is strictly required before any action or confirmation.";
    res.summary = sum.str();

    return res;
}

std::string serialize_analysis_json(const AnalysisResult& r) {
    std::ostringstream o;
    o << "{";
    o << "\"predicted_category\":\"" << json_escape(r.predicted_category) << "\",";
    o << "\"suggested_priority\":\"" << json_escape(r.suggested_priority) << "\",";
    o << "\"priority_score\":" << std::fixed << std::setprecision(1) << r.priority_score << ",";
    o << "\"confidence_score\":" << std::fixed << std::setprecision(2) << r.confidence_score << ",";
    o << "\"completeness_score\":" << std::fixed << std::setprecision(2) << r.completeness_score << ",";
    o << "\"model_version\":\"" << json_escape(r.model_version) << "\",";
    o << "\"requires_human_verification\":true,";
    o << "\"summary\":\"" << json_escape(r.summary) << "\",";

    auto write_str_array = [&](const std::string& key, const std::vector<std::string>& vals) {
        o << "\"" << key << "\":[";
        for (std::size_t i = 0; i < vals.size(); ++i) {
            if (i > 0) o << ",";
            o << "\"" << json_escape(vals[i]) << "\"";
        }
        o << "],";
    };

    write_str_array("extracted_keywords", r.extracted_keywords);
    write_str_array("risk_indicators", r.risk_indicators);
    write_str_array("priority_factors", r.priority_factors);

    o << "\"duplicates\":[";
    for (std::size_t i = 0; i < r.duplicates.size(); ++i) {
        const auto& d = r.duplicates[i];
        if (i > 0) o << ",";
        o << "{"
          << "\"matched_report_id\":\"" << json_escape(d.matched_report_id) << "\","
          << "\"similarity_score\":" << std::fixed << std::setprecision(3) << d.similarity_score << ","
          << "\"text_similarity\":" << std::fixed << std::setprecision(3) << d.text_similarity << ","
          << "\"geo_proximity_score\":" << std::fixed << std::setprecision(3) << d.geo_proximity_score << ","
          << "\"temporal_score\":" << std::fixed << std::setprecision(3) << d.temporal_score << ","
          << "\"category_score\":" << std::fixed << std::setprecision(1) << d.category_score << ","
          << "\"reason\":\"" << json_escape(d.reason) << "\""
          << "}";
    }
    o << "]";
    o << "}";
    return o.str();
}

} // namespace childshield
