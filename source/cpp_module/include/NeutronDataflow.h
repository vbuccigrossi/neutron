#pragma once

#include "NeutronDataTypes.h" // Assumes this defines Finding, TaintKind, FreedPointerInfo, PathInfo, NeutronDataflowResult, etc.
#include <clang/Analysis/CFG.h>
#include <clang/AST/ASTContext.h>
#include <string>
#include <map>
#include <set>
#include <vector>

namespace Neutron {

struct DataflowState {
    std::map<std::string, std::set<TaintKind>> TaintedVars;
    std::map<std::string, FreedPointerInfo> FreedPtrs;
    std::set<std::string> Conditions;

    void mergeFrom(const DataflowState& other);
    std::string toString() const;
};

class NeutronDataflow {
public:
    NeutronDataflow();  // Default constructor
    explicit NeutronDataflow(clang::ASTContext& ctx);

    NeutronDataflowResult analyzeFunctionWithPaths(
        const clang::CFG& cfg,
        clang::ASTContext& ctx,
        const clang::FunctionDecl* funcDecl);

    std::set<std::string> extractVarsFromExpr(const clang::Expr* expr);

private:
    clang::ASTContext* Context;

    bool processBlock(const clang::CFGBlock* Block,
                      DataflowState& state,
                      std::vector<Finding>& findings,
                      clang::ASTContext& ctx);

    bool handleStmt(const clang::Stmt* S,
                    DataflowState& state,
                    std::vector<Finding>& findings,
                    clang::ASTContext& ctx);

    void processTerminatorEdge(const clang::CFGBlock* Block,
                               const clang::CFGBlock* Succ,
                               DataflowState& state,
                               clang::ASTContext& ctx);

    bool checkFeasibilityZ3(const DataflowState& state);

    std::string stateSignature(const DataflowState& state) const;

    std::string getDeclRefName(const clang::Expr* E) const;
};

} // namespace Neutron
