#include "NeutronDataflow.h"
#include "NeutronSymbolic.h"
#include "NeutronLogger.h"
#include <clang/AST/ASTContext.h>
#include <clang/AST/Decl.h>
#include <clang/AST/Expr.h>
#include <clang/AST/Stmt.h>
#include <clang/Analysis/CFG.h>
#include <clang/Basic/SourceManager.h>
#include <z3++.h>
#include <map>
#include <set>
#include <vector>
#include <sstream>

// For Python binding
#include <pybind11/pybind11.h>
#include <pybind11/stl.h>

namespace py = pybind11;

namespace Neutron {

NeutronDataflow::NeutronDataflow() : Context(nullptr) {}
NeutronDataflow::NeutronDataflow(clang::ASTContext& ctx) : Context(&ctx) {}

NeutronDataflowResult NeutronDataflow::analyzeFunctionWithPaths(
    const clang::CFG& cfg,
    clang::ASTContext& ctx,
    const clang::FunctionDecl* funcDecl) {
    NEUTRON_LOG("Analyzing function: " << funcDecl->getNameAsString());

    NeutronDataflowResult result;
    result.functionName = funcDecl->getNameAsString();
    result.fileName = ctx.getSourceManager().getFilename(funcDecl->getLocation()).str();

    z3::context z3Ctx;
    NeutronSymbolic symbolic(z3Ctx);

    std::map<std::string, z3::expr> symbolicVars;
    std::map<std::string, std::set<TaintKind>> taintMap;
    std::map<int, PathInfo> pathStates;

    std::set<std::string> taintSources = {"getchar", "fgets", "recv", "read"};
    std::set<std::string> memoryOps = {"malloc", "free"};

    std::vector<const clang::CFGBlock*> worklist;
    worklist.push_back(&cfg.getEntry());
    std::set<int> visited;

    while (!worklist.empty()) {
        const clang::CFGBlock* block = worklist.back();
        worklist.pop_back();
        int blockID = block->getBlockID();

        if (visited.count(blockID)) continue;
        visited.insert(blockID);

        PathInfo& path = pathStates[blockID];
        path.lastBlockID = blockID;
        path.endedInReturn = (block->getTerminatorStmt() && 
                              clang::dyn_cast<clang::ReturnStmt>(block->getTerminatorStmt()));

        for (const clang::CFGElement& element : block->Elements) {
            if (element.getKind() != clang::CFGElement::Statement) continue;
            const clang::Stmt* stmt = element.castAs<clang::CFGStmt>().getStmt();

            if (const clang::BinaryOperator* binOp = clang::dyn_cast<clang::BinaryOperator>(stmt)) {
                if (binOp->isAssignmentOp()) {
                    const clang::Expr* lhs = binOp->getLHS()->IgnoreParens();
                    const clang::Expr* rhs = binOp->getRHS()->IgnoreParens();

                    if (const clang::DeclRefExpr* lhsDecl = clang::dyn_cast<clang::DeclRefExpr>(lhs)) {
                        std::string varName = lhsDecl->getDecl()->getNameAsString();
                        z3::expr rhsExpr = symbolic.exprToZ3(rhs, ctx, symbolicVars);
                        symbolicVars.emplace(varName, rhsExpr);

                        std::set<std::string> rhsVars = extractVarsFromExpr(rhs);
                        for (const std::string& rhsVar : rhsVars) {
                            if (taintMap.count(rhsVar)) {
                                path.taintVars[varName].insert(taintMap[rhsVar].begin(), taintMap[rhsVar].end());
                            }
                        }
                    }
                }
            }

            if (const clang::CallExpr* call = clang::dyn_cast<clang::CallExpr>(stmt)) {
                if (const clang::FunctionDecl* calledFunc = call->getDirectCallee()) {
                    std::string callName = calledFunc->getNameAsString();

                    if (taintSources.count(callName)) {
                        for (const clang::Expr* arg : call->arguments()) {
                            if (const clang::DeclRefExpr* declRef = clang::dyn_cast<clang::DeclRefExpr>(arg)) {
                                std::string varName = declRef->getDecl()->getNameAsString();
                                path.taintVars[varName].insert(TaintKind::USER);
                                taintMap[varName].insert(TaintKind::USER);
                                symbolicVars.emplace(varName, z3Ctx.int_const(varName.c_str()));
                            }
                        }
                    }

                    if (callName == "free") {
                        if (const clang::Expr* arg = call->getArg(0)) {
                            if (const clang::DeclRefExpr* declRef = clang::dyn_cast<clang::DeclRefExpr>(arg)) {
                                std::string ptrName = declRef->getDecl()->getNameAsString();
                                FreedPointerInfo freedInfo;
                                freedInfo.freedLine = ctx.getSourceManager().getSpellingLineNumber(call->getBeginLoc());
                                freedInfo.reason = "Freed by free()";
                                path.freedPtrs[ptrName] = freedInfo;
                            }
                        }
                    }
                }
            }
        }

        if (const clang::Stmt* terminator = block->getTerminatorStmt()) {
            if (const clang::IfStmt* ifStmt = clang::dyn_cast<clang::IfStmt>(terminator)) {
                z3::expr cond = symbolic.exprToZ3(ifStmt->getCond(), ctx, symbolicVars);
                path.conditions.insert(symbolic.stmtToString(ifStmt->getCond(), ctx));
                
                z3::solver solver(z3Ctx);
                solver.add(cond);
                if (solver.check() == z3::unsat) {
                    NEUTRON_LOG("Pruned infeasible path at block " << blockID);
                    continue;
                }
            }
        }

        for (const clang::CFGBlock* succ : block->succs()) {
            if (succ && !visited.count(succ->getBlockID())) {
                worklist.push_back(succ);
                pathStates[succ->getBlockID()] = path;
            }
        }
    }

    for (const auto& [blockID, path] : pathStates) {
        if (!path.conditions.empty() || !path.taintVars.empty() || !path.freedPtrs.empty()) {
            result.paths.push_back(path);
        }
    }

    NEUTRON_LOG("Generated data for " << funcDecl->getNameAsString() << ": " << result.paths.size() << " feasible paths");
    return result;
}

std::set<std::string> NeutronDataflow::extractVarsFromExpr(const clang::Expr* expr) {
    std::set<std::string> vars;
    if (!expr) return vars;

    if (const clang::DeclRefExpr* declRef = clang::dyn_cast<clang::DeclRefExpr>(expr)) {
        vars.insert(declRef->getDecl()->getNameAsString());
    } else {
        for (const clang::Stmt* child : expr->children()) {
            if (const clang::Expr* childExpr = clang::dyn_cast_or_null<clang::Expr>(child)) {
                std::set<std::string> childVars = extractVarsFromExpr(childExpr);
                vars.insert(childVars.begin(), childVars.end());
            }
        }
    }
    return vars;
}

void DataflowState::mergeFrom(const DataflowState& other) {
    TaintedVars.insert(other.TaintedVars.begin(), other.TaintedVars.end());
    FreedPtrs.insert(other.FreedPtrs.begin(), other.FreedPtrs.end());
    Conditions.insert(other.Conditions.begin(), other.Conditions.end());
}

std::string DataflowState::toString() const {
    std::ostringstream oss;
    oss << "TaintedVars: {";
    for (const auto& [var, taints] : TaintedVars) {
        oss << var << ": {";
        for (const auto& taint : taints) {
            oss << static_cast<int>(taint) << ",";
        }
        if (!taints.empty()) oss.seekp(-1, std::ios_base::cur); // Remove last comma
        oss << "},";
    }
    if (!TaintedVars.empty()) oss.seekp(-1, std::ios_base::cur);
    oss << "}, FreedPtrs: {";
    for (const auto& [ptr, info] : FreedPtrs) {
        oss << ptr << ": " << info.reason << "@" << info.freedLine << ",";
    }
    if (!FreedPtrs.empty()) oss.seekp(-1, std::ios_base::cur);
    oss << "}, Conditions: {";
    for (const auto& cond : Conditions) {
        oss << cond << ",";
    }
    if (!Conditions.empty()) oss.seekp(-1, std::ios_base::cur);
    oss << "}";
    return oss.str();
}

// Placeholder implementations
bool NeutronDataflow::processBlock(const clang::CFGBlock*, DataflowState&, std::vector<Finding>&, clang::ASTContext&) {
    return false;
}

bool NeutronDataflow::handleStmt(const clang::Stmt*, DataflowState&, std::vector<Finding>&, clang::ASTContext&) {
    return false;
}

void NeutronDataflow::processTerminatorEdge(const clang::CFGBlock*, const clang::CFGBlock*, DataflowState&, clang::ASTContext&) {}

bool NeutronDataflow::checkFeasibilityZ3(const DataflowState&) {
    return true;
}

std::string NeutronDataflow::stateSignature(const DataflowState& state) const {
    return state.toString();
}

std::string NeutronDataflow::getDeclRefName(const clang::Expr* E) const {
    if (const clang::DeclRefExpr* declRef = clang::dyn_cast_or_null<clang::DeclRefExpr>(E)) {
        return declRef->getDecl()->getNameAsString();
    }
    return "";
}

} // namespace Neutron

// Python bindings
PYBIND11_MODULE(neutron_dataflow, m) {
    py::class_<Neutron::PathInfo>(m, "PathInfo")
        .def(py::init<>())
        .def_readwrite("last_block_id", &Neutron::PathInfo::lastBlockID)
        .def_readwrite("ended_in_return", &Neutron::PathInfo::endedInReturn)
        .def_readwrite("taint_vars", &Neutron::PathInfo::taintVars)
        .def_readwrite("freed_ptrs", &Neutron::PathInfo::freedPtrs)
        .def_readwrite("conditions", &Neutron::PathInfo::conditions);

    py::class_<Neutron::FreedPointerInfo>(m, "FreedPointerInfo")
        .def(py::init<>())
        .def_readwrite("freed_line", &Neutron::FreedPointerInfo::freedLine)
        .def_readwrite("reason", &Neutron::FreedPointerInfo::reason);

    py::class_<Neutron::NeutronDataflowResult>(m, "NeutronDataflowResult")
        .def(py::init<>())
        .def_readwrite("function_name", &Neutron::NeutronDataflowResult::functionName)
        .def_readwrite("file_name", &Neutron::NeutronDataflowResult::fileName)
        .def_readwrite("paths", &Neutron::NeutronDataflowResult::paths);

    py::class_<Neutron::NeutronDataflow>(m, "NeutronDataflow")
        .def(py::init<>())
        // Note: analyzeFunctionWithPaths requires CFG, ASTContext, and FunctionDecl, which are harder to pass from Python.
        // For now, we'll assume a higher-level wrapper handles Clang integration.
        .def("extract_vars_from_expr", &Neutron::NeutronDataflow::extractVarsFromExpr);
}
