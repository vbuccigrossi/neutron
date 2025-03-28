#pragma once

#include "NeutronDataTypes.h"
#include <clang/Frontend/FrontendAction.h>
#include <clang/AST/ASTConsumer.h>
#include <clang/AST/ASTContext.h>
#include <memory>
#include <vector>

namespace Neutron {

// Forward declaration of NeutronDataflowResult (assumed to be defined in NeutronDataTypes.h)
struct NeutronDataflowResult;

// Class to manage global analysis results
class NeutronAnalysis {
public:
    static void addResult(const NeutronDataflowResult &r);
    static std::vector<NeutronDataflowResult> takeResults();
};

// Custom ASTConsumer to analyze functions in the AST
class NeutronASTConsumer : public clang::ASTConsumer {
public:
    void HandleTranslationUnit(clang::ASTContext &ctx) override;
};

// FrontendAction to create the NeutronASTConsumer
class NeutronAnalysisFrontendAction : public clang::ASTFrontendAction {
public:
    std::unique_ptr<clang::ASTConsumer> CreateASTConsumer(clang::CompilerInstance &CI,
                                                          llvm::StringRef InFile) override;
};

// Factory for creating the FrontendAction
class NeutronAnalysisActionFactory : public clang::tooling::FrontendActionFactory {
public:
    clang::FrontendAction* create() override;
};

} // namespace Neutron
