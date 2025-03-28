#pragma once
#include <string>
#include <vector>
#include <map>
#include <set>
#include <sstream>

namespace Neutron {

/// Represents a vulnerability finding.
struct Finding {
    std::string file;
    std::string function;
    int line = 0;
    std::string severity; // "CRITICAL", "HIGH", "MEDIUM", "LOW"
    std::string message;

    std::string toString() const {
        std::ostringstream oss;
        oss << file << ":" << line << " in " << function << " [" << severity << "] " << message;
        return oss.str();
    }
};

/// Enum for taint source kinds.
enum class TaintKind {
    USER,    // e.g., user input
    FILEIO,  // file data
    SOCKET,  // network data
    OTHER    // fallback
};

/// Utility to convert TaintKind to string.
inline std::string TaintKindToString(TaintKind tk) {
    switch (tk) {
        case TaintKind::USER:    return "USER";
        case TaintKind::FILEIO:  return "FILEIO";
        case TaintKind::SOCKET:  return "SOCKET";
        default:                 return "OTHER";
    }
}

/// Information about a freed pointer.
struct FreedPointerInfo {
    int freedLine = 0;
    std::string reason;
};

/// Data for a single path from function entry to exit.
struct PathInfo {
    std::set<std::string> conditions;  // Constraint strings (or partial Z3 expressions)
    std::map<std::string, std::set<TaintKind>> taintVars;
    std::map<std::string, FreedPointerInfo> freedPtrs;
    int lastBlockID = -1;
    bool endedInReturn = false;
};

/// Overall analysis result for a single function.
struct NeutronDataflowResult {
    std::string functionName;
    std::string fileName;
    std::vector<Finding> findings;
    std::vector<PathInfo> paths;
};

} // namespace Neutron

