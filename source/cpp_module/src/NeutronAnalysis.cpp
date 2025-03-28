#include "NeutronAnalysis.h"
#include "NeutronDataflow.h" // Assumes this defines NeutronDataflow and analyzeFunctionWithPaths
#include "NeutronLogger.h"   // Assumes NEUTRON_LOG macro for logging
#include <clang/AST/RecursiveASTVisitor.h>
#include <clang/Analysis/CFG.h>
#include <exception>

namespace Neutron {

static std::vector<NeutronDataflowResult> GlobalResults;

// Add a result to the global list
void NeutronAnalysis::addResult(const NeutronDataflowResult &r) {
    GlobalResults.push_back(r);
}

// Retrieve and clear the global results
std::vector<NeutronDataflowResult> NeutronAnalysis::takeResults() {
    auto copy = GlobalResults;
    GlobalResults.clear();
    return copy;
}

// Analyze each function in the translation unit
void NeutronASTConsumer::HandleTranslationUnit(clang::ASTContext &ctx) {
    try {
        for (auto *D : ctx.getTranslationUnitDecl()->decls()) {
            if (auto *FD = llvm::dyn_cast<clang::FunctionDecl>(D)) {
                if (FD->hasBody()) {
                    clang::CFG::BuildOptions bo;
                    auto cfg = clang::CFG::buildCFG(FD, FD->getBody(), &ctx, bo);
                    if (!cfg) {
                        NEUTRON_LOG("Failed to build CFG for function: " << FD->getNameAsString());
                        continue;
                    }
                    NeutronDataflow df;
                    auto res = df.analyzeFunctionWithPaths(*cfg, ctx, FD);
                    NeutronAnalysis::addResult(res);
                }
            }
        }
    } catch (const std::exception &ex) {
        NEUTRON_LOG("Exception in HandleTranslationUnit: " << ex.what());
    } catch (...) {
        NEUTRON_LOG("Unknown exception in HandleTranslationUnit");
    }
}

// Create the custom ASTConsumer
std::unique_ptr<clang::ASTConsumer>
NeutronAnalysisFrontendAction::CreateASTConsumer(clang::CompilerInstance &CI,
                                                 llvm::StringRef InFile) {
    return std::make_unique<NeutronASTConsumer>();
}

// Create the frontend action
clang::FrontendAction* NeutronAnalysisActionFactory::create() {
    return new NeutronAnalysisFrontendAction();
}

} // namespace Neutron
