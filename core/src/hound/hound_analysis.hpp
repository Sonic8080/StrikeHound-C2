#pragma once

#include <cstdint>
#include <string>
#include <vector>

#include "hound_store.hpp"

namespace rc::hound {

// Graph Intelligence: explainable security findings + attack-path analysis
// over the stored BloodHound snapshot. Findings describe and justify risk;
// nothing here touches a target or executes an action.

// Traversable edges for path analysis (BloodHound's abusable relationships).
bool edge_traversable(const std::string& rel);

// Relationship class: acl | membership | session | privilege.
bool is_acl_edge(const std::string& rel);
std::string edge_category(const std::string& rel);

// Relative cost of an edge when ranking multiple paths of equal hop count.
int edge_weight(const std::string& rel);

// One-line explanation of what a relationship means.
std::string edge_explanation(const std::string& rel);

// Recomputes every finding from the current graph snapshot.
std::vector<HFinding> compute_findings(const std::vector<HObject>& objects,
                                       const std::vector<HEdge>& edges, int64_t now);

struct PathStep {
  std::string from;
  std::string rel;
  std::string to;
  std::string category;
};

struct GraphPath {
  std::vector<std::string> node_ids;
  std::vector<HEdge> edges;
  std::vector<std::string> narrative;
  int hops = 0;
  int score = 0;
  std::string target_id;
  std::string target_name;
  std::string target_kind;
};

// Finds up to max_paths shortest traversable paths from source to target
// (all paths have the minimal hop count; ties are broken by risk weight).
// Returns empty when no path exists within max_depth hops.
std::vector<GraphPath> find_paths(const std::vector<HObject>& objects,
                                  const std::vector<HEdge>& edges, const std::string& source,
                                  const std::string& target, int max_depth, int max_paths);

}  // namespace rc::hound
