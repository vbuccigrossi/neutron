#pragma once

#include <string>
#include <optional>
#include <z3++.h>
#include <clang/AST/Expr.h>
#include <clang/AST/ASTContext.h>

namespace Neutron {

class NeutronSymbolic {
public:
    explicit NeutronSymbolic(z3::context& ctx) : ctx(ctx) {}
    static std::optional<z3::expr> parseConditionToZ3(const std::string& cond, z3::context& ctx);
    z3::expr exprToZ3(const clang::Expr* expr, clang::ASTContext& astCtx, 
                      std::map<std::string, z3::expr>& symbolicVars);
    std::string stmtToString(const clang::Stmt* stmt, clang::ASTContext& astCtx);

private:
    z3::context& ctx;
};

} // namespace Neutron
