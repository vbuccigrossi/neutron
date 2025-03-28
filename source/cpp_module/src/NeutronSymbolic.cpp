#include "NeutronSymbolic.h"
#include <cctype>
#include <stdexcept>
#include <sstream>
#include <optional>
#include <unordered_map>
#include <iostream>
#include <clang/AST/PrettyPrinter.h>
#include <clang/AST/ASTContext.h>

#define NEUTRON_LOG(msg) std::cerr << "[NeutronSymbolic] " << msg << std::endl

namespace Neutron {

class SymbolicParser {
public:
    SymbolicParser(const std::string& input, z3::context& ctx)
        : s(input), pos(0), ctx(ctx), errorMsg("") {}

    std::optional<z3::expr> parseExpression() {
        auto expr = parseOrExpr();
        skipWhitespace();
        if (pos != s.length()) {
            setError("Extra characters after expression");
            return std::nullopt;
        }
        if (!errorMsg.empty()) {
            return std::nullopt;
        }
        return expr;
    }

    std::string getError() const { return errorMsg; }

private:
    const std::string& s;
    size_t pos;
    z3::context& ctx;
    std::string errorMsg;
    std::unordered_map<std::string, z3::expr> varCache;

    void setError(const std::string& msg) {
        if (errorMsg.empty()) errorMsg = msg;
    }

    void skipWhitespace() {
        while (pos < s.length() && std::isspace(s[pos])) pos++;
    }

    bool match(const std::string& token) {
        skipWhitespace();
        if (s.compare(pos, token.size(), token) == 0) {
            pos += token.size();
            return true;
        }
        return false;
    }

    std::optional<z3::expr> parseOrExpr() {
        auto left = parseAndExpr();
        if (!left) return std::nullopt;
        skipWhitespace();
        while (match("||")) {
            auto right = parseAndExpr();
            if (!right) {
                setError("Invalid right operand for ||");
                return std::nullopt;
            }
            left = std::make_optional((*left) || (*right));
            skipWhitespace();
        }
        return left;
    }

    std::optional<z3::expr> parseAndExpr() {
        auto left = parseNotExpr();
        if (!left) return std::nullopt;
        skipWhitespace();
        while (match("&&")) {
            auto right = parseNotExpr();
            if (!right) {
                setError("Invalid right operand for &&");
                return std::nullopt;
            }
            left = std::make_optional((*left) && (*right));
            skipWhitespace();
        }
        return left;
    }

    std::optional<z3::expr> parseNotExpr() {
        skipWhitespace();
        if (match("!")) {
            auto operand = parseNotExpr();
            if (!operand) {
                setError("Invalid operand for !");
                return std::nullopt;
            }
            return std::make_optional(!(*operand));
        }
        return parseComparison();
    }

    std::optional<z3::expr> parseComparison() {
        auto left = parseAddExpr();
        if (!left) return std::nullopt;
        skipWhitespace();
        std::string op;
        if (match("==")) op = "==";
        else if (match("!=")) op = "!=";
        else if (match(">=")) op = ">=";
        else if (match("<=")) op = "<=";
        else if (match(">")) op = ">";
        else if (match("<")) op = "<";
        else return left;
        auto right = parseAddExpr();
        if (!right) {
            setError("Invalid right operand for comparison");
            return std::nullopt;
        }
        if (op == "==") return std::make_optional((*left) == (*right));
        if (op == "!=") return std::make_optional((*left) != (*right));
        if (op == ">=") return std::make_optional((*left) >= (*right));
        if (op == "<=") return std::make_optional((*left) <= (*right));
        if (op == ">") return std::make_optional((*left) > (*right));
        if (op == "<") return std::make_optional((*left) < (*right));
        return std::nullopt;
    }

    std::optional<z3::expr> parseAddExpr() {
        auto left = parseMulExpr();
        if (!left) return std::nullopt;
        skipWhitespace();
        while (true) {
            if (match("+")) {
                auto right = parseMulExpr();
                if (!right) {
                    setError("Invalid right operand for +");
                    return std::nullopt;
                }
                left = std::make_optional((*left) + (*right));
            } else if (match("-")) {
                auto right = parseMulExpr();
                if (!right) {
                    setError("Invalid right operand for -");
                    return std::nullopt;
                }
                left = std::make_optional((*left) - (*right));
            } else {
                break;
            }
            skipWhitespace();
        }
        return left;
    }

    std::optional<z3::expr> parseMulExpr() {
        auto left = parsePrimary();
        if (!left) return std::nullopt;
        skipWhitespace();
        while (true) {
            if (match("*")) {
                auto right = parsePrimary();
                if (!right) {
                    setError("Invalid right operand for *");
                    return std::nullopt;
                }
                left = std::make_optional((*left) * (*right));
            } else if (match("/")) {
                auto right = parsePrimary();
                if (!right) {
                    setError("Invalid right operand for /");
                    return std::nullopt;
                }
                left = std::make_optional((*left) / (*right));
            } else if (match("%")) {
                auto right = parsePrimary();
                if (!right) {
                    setError("Invalid right operand for %");
                    return std::nullopt;
                }
                left = std::make_optional(z3::mod(*left, *right));
            } else {
                break;
            }
            skipWhitespace();
        }
        return left;
    }

    std::optional<z3::expr> parsePrimary() {
        skipWhitespace();
        if (match("(")) {
            auto expr = parseExpression();
            if (!match(")")) {
                setError("Mismatched parentheses");
                return std::nullopt;
            }
            return expr;
        }
        size_t start = pos;
        while (pos < s.length() && std::isdigit(s[pos])) pos++;
        if (start < pos) {
            int val = std::stoi(s.substr(start, pos - start));
            return std::make_optional(ctx.int_val(val));
        }
        start = pos;
        if (pos < s.length() && (std::isalpha(s[pos]) || s[pos] == '_')) {
            pos++;
            while (pos < s.length() && (std::isalnum(s[pos]) || s[pos] == '_')) pos++;
            std::string var = s.substr(start, pos - start);
            auto [it, inserted] = varCache.emplace(var, ctx.int_const(var.c_str()));
            return std::make_optional(it->second);
        }
        setError("Invalid primary expression");
        return std::nullopt;
    }
};

std::optional<z3::expr> NeutronSymbolic::parseConditionToZ3(const std::string& cond, z3::context& ctx) {
    SymbolicParser parser(cond, ctx);
    auto result = parser.parseExpression();
    if (!result.has_value()) {
        NEUTRON_LOG("Failed to parse condition: " << cond << " - " << parser.getError());
    } else {
        NEUTRON_LOG("Successfully parsed condition: " << cond << " to " << *result);
    }
    return result;
}

z3::expr NeutronSymbolic::exprToZ3(const clang::Expr* expr, clang::ASTContext& astCtx, 
                                   std::map<std::string, z3::expr>& symbolicVars) {
    if (!expr) return ctx.bool_val(false);

    if (const clang::IntegerLiteral* intLit = clang::dyn_cast<clang::IntegerLiteral>(expr)) {
        int value = intLit->getValue().getSExtValue();
        return ctx.int_val(value);
    }
    if (const clang::DeclRefExpr* declRef = clang::dyn_cast<clang::DeclRefExpr>(expr)) {
        std::string varName = declRef->getDecl()->getNameAsString();
        auto it = symbolicVars.find(varName);
        if (it != symbolicVars.end()) return it->second;
        z3::expr var = ctx.int_const(varName.c_str());
        symbolicVars.emplace(varName, var);
        return var;
    }
    if (const clang::BinaryOperator* binOp = clang::dyn_cast<clang::BinaryOperator>(expr)) {
        z3::expr left = exprToZ3(binOp->getLHS(), astCtx, symbolicVars);
        z3::expr right = exprToZ3(binOp->getRHS(), astCtx, symbolicVars);
        switch (binOp->getOpcode()) {
            case clang::BO_Add: return left + right;
            case clang::BO_Sub: return left - right;
            case clang::BO_Mul: return left * right;
            case clang::BO_Div: return left / right;
            case clang::BO_EQ: return left == right;
            case clang::BO_NE: return left != right;
            case clang::BO_LT: return left < right;
            case clang::BO_GT: return left > right;
            case clang::BO_LE: return left <= right;
            case clang::BO_GE: return left >= right;
            case clang::BO_LAnd: return left && right;
            case clang::BO_LOr: return left || right;
            default: 
                NEUTRON_LOG("Unsupported binary operator: " << binOp->getOpcodeStr().str());
                return ctx.bool_val(false);
        }
    }
    if (const clang::UnaryOperator* unOp = clang::dyn_cast<clang::UnaryOperator>(expr)) {
        z3::expr operand = exprToZ3(unOp->getSubExpr(), astCtx, symbolicVars);
        if (unOp->getOpcode() == clang::UO_LNot) return !operand;
    }

    NEUTRON_LOG("Unsupported expression type");
    return ctx.bool_val(false);
}

std::string NeutronSymbolic::stmtToString(const clang::Stmt* stmt, clang::ASTContext& astCtx) {
    if (!stmt) return "";
    std::string result;
    llvm::raw_string_ostream os(result);
    stmt->printPretty(os, nullptr, astCtx.getPrintingPolicy());
    os.flush();
    return result;
}

} // namespace Neutron
