#pragma once

#include <string>
#include <vector>

namespace childshield {

struct ReportInput {
    std::string report_id;
    std::string title;
    std::string description;
    std::string labour_type;
    std::string workplace_category;
    std::string state;
    std::string district;
    std::string general_location;
    std::string date_observed;
    double latitude = 0.0;
    double longitude = 0.0;
    bool has_coords = false;
    bool has_evidence = false;
};

struct DuplicateCandidate {
    std::string matched_report_id;
    double similarity_score = 0.0;       // 0.0 - 1.0 composite
    double text_similarity = 0.0;        // TF-IDF cosine similarity
    double geo_proximity_score = 0.0;    // 0.0 - 1.0
    double temporal_score = 0.0;         // 0.0 - 1.0
    double category_score = 0.0;         // 0.0 or 1.0
    std::string reason;
};

struct AnalysisResult {
    std::string predicted_category;
    std::string suggested_priority;      // High | Medium | Low
    double priority_score = 0.0;         // 0.0 - 100.0
    double confidence_score = 0.0;       // 0.0 - 1.0
    double completeness_score = 0.0;     // 0.0 - 1.0
    std::vector<std::string> extracted_keywords;
    std::vector<std::string> risk_indicators;
    std::vector<std::string> priority_factors;
    std::string summary;
    std::vector<DuplicateCandidate> duplicates;
    std::string model_version = "childshield-cpp-tfidf-v1.0";
    bool requires_human_verification = true;
};

// Utility functions
std::string to_lower(const std::string& input);
std::vector<std::string> tokenize(const std::string& text);
double haversine_km(double lat1, double lon1, double lat2, double lon2);
double compute_date_diff_days(const std::string& iso_a, const std::string& iso_b);
std::string json_escape(const std::string& s);

// Core engine API
AnalysisResult analyze_report(
    const ReportInput& target,
    const std::vector<ReportInput>& existing_reports
);

std::string serialize_analysis_json(const AnalysisResult& result);

} // namespace childshield
