#include "NeutronBridge.h"
#include "NeutronDataflow.h"
#include "NeutronLogger.h"
#include <clang/AST/ASTConsumer.h>
#include <clang/AST/RecursiveASTVisitor.h>
#include <clang/Frontend/FrontendActions.h>
#include <clang/Frontend/CompilerInstance.h>
#include <clang/Tooling/CommonOptionsParser.h>
#include <clang/Tooling/Tooling.h>
#include <clang/Analysis/CFG.h>
#include <memory>
#include <sstream>

namespace Neutron {

class NeutronASTVisitor : public clang::RecursiveASTVisitor<NeutronASTVisitor> {
public:
    explicit NeutronASTVisitor(clang::ASTContext& context, std::vector<NeutronDataflowResult>& results)
        : Context(context), Results(results) {}

    bool VisitFunctionDecl(clang::FunctionDecl* funcDecl) {
        if (!funcDecl->hasBody() || !funcDecl->getLocation().isValid()) {
            return true; // Skip declarations without bodies or invalid locations
        }

        std::string funcName = funcDecl->getNameAsString();
        clang::SourceLocation loc = funcDecl->getLocation();
        std::string fileName = Context.getSourceManager().getFilename(loc).str();
        unsigned line = Context.getSourceManager().getSpellingLineNumber(loc);

        NEUTRON_LOG("Analyzing function: " << funcName << " in " << fileName << " at line " << line);

        // Build CFG for the function
        std::unique_ptr<clang::CFG> cfg = clang::CFG::buildCFG(funcDecl, funcDecl->getBody(), 
                                                              &Context, clang::CFG::BuildOptions());

        if (!cfg) {
             NEUTRON_LOG("Failed to build CFG for " << funcName);
            return true;
        }

        // Run NeutronDataflow analysis
        NeutronDataflow analyzer(Context);
        NeutronDataflowResult result = analyzer.analyzeFunctionWithPaths(*cfg, Context, funcDecl);

        // Ensure metadata is set
        result.fileName = fileName;
        result.functionName = funcName;

        // Note: findings may not exist if NeutronDataflowResult no longer has them
        // Remove this block if findings are handled in Python
        for (auto& finding : result.findings) {
            if (finding.line == 0) {
                finding.line = line;
            }
            finding.file = fileName;
            finding.function = funcName;
        }

        Results.push_back(result);
        return true;
    }

private:
    clang::ASTContext& Context;
    std::vector<NeutronDataflowResult>& Results;
};

class NeutronASTConsumer : public clang::ASTConsumer {
public:
    explicit NeutronASTConsumer(clang::ASTContext& context, std::vector<NeutronDataflowResult>& results)
        : Visitor(context, results) {}

    void HandleTranslationUnit(clang::ASTContext& context) override {
        Visitor.TraverseDecl(context.getTranslationUnitDecl());
    }

private:
    NeutronASTVisitor Visitor;
};

class NeutronFrontendAction : public clang::ASTFrontendAction {
public:
    explicit NeutronFrontendAction(std::vector<NeutronDataflowResult>& results) : results(results) {}

    std::unique_ptr<clang::ASTConsumer> CreateASTConsumer(
        clang::CompilerInstance& CI, clang::StringRef /*file*/) override {
        return std::make_unique<NeutronASTConsumer>(CI.getASTContext(), results);
    }

private:
    std::vector<NeutronDataflowResult>& results;  // Declared as member
};

std::vector<NeutronDataflowResult> analyzeFile(
    const std::string& filePath,
    const std::vector<std::string>& extraArgs) {
     NEUTRON_LOG("Analyzing file: " << filePath);

    std::vector<std::string> args = {"-fsyntax-only", filePath};
    args.insert(args.end(), extraArgs.begin(), extraArgs.end());

    clang::tooling::FixedCompilationDatabase compDB(".", args);
    std::vector<std::string> sources = {filePath};

    std::vector<NeutronDataflowResult> results;

    // Custom FrontendActionFactory
    struct NeutronActionFactory : public clang::tooling::FrontendActionFactory {
        std::vector<NeutronDataflowResult>& Results;
        explicit NeutronActionFactory(std::vector<NeutronDataflowResult>& r) : Results(r) {}

        std::unique_ptr<clang::FrontendAction> create() override {
            return std::make_unique<NeutronFrontendAction>(Results);
        }
    };

    clang::tooling::ClangTool Tool(compDB, sources);
    NeutronActionFactory factory(results);
    int status = Tool.run(&factory);

    if (status != 0) {
        NEUTRON_LOG("Analysis failed for " << filePath << " with status: " << status);
        return {};
    }

    NEUTRON_LOG("Completed analysis for " << filePath << " with " << results.size() << " functions analyzed");
    return results;
}

} // namespace Neutron
